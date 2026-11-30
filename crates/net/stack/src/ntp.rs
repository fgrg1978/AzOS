// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SNTP client (RFC 4330): one UDP exchange, handed to `azos_syscall::clock`.
//! The server is the lease's option 42 while the lease names one, else Kconfig `NTP_SERVER`. Nothing is sent until one of those is set.

use super::udp;
use core::sync::atomic::{AtomicU32, Ordering};
use azos_sync::SpinLock;

const NTP_PORT: u16 = 123;

const NTP_CLIENT_PORT: u16 = 1123;

const NTP_PKT_SIZE: usize = 48;

const NTP_TRANSMIT_TS_OFFSET: usize = 40;

/// Receive timestamp, T2 (RFC 5905 §7.3).
const NTP_RECEIVE_TS_OFFSET: usize = 32;

/// Originate timestamp (RFC 5905 §7.3). The server copies our transmit timestamp here, which makes it a nonce.
const NTP_ORIGINATE_TS_OFFSET: usize = 24;

const NTP_TS_LEN: usize = 8;

const NTP_STRATUM_OFFSET: usize = 1;

/// FNV-1a for the transmit-timestamp nonce.
const FNV_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
const FNV_PRIME:        u64 = 0x0000_0100_0000_01B3;

/// Seconds between the NTP epoch (1900-01-01) and the Unix epoch (1970-01-01).
const NTP_UNIX_EPOCH_OFFSET: u32 = 2_208_988_800;

/// Earliest era-0 stamp accepted: 2020-01-01 (Unix 1_577_836_800). No build predates it.
/// Era 0 only. Every era-1 second is 2036 or later.
const NTP_MIN_PLAUSIBLE_SEC: u32 = NTP_UNIX_EPOCH_OFFSET + 1_577_836_800;

/// Bit 0 (the most significant bit) of the Transmit Timestamp seconds.
/// RFC 4330 §3: set, the time is in 1968-2036, reckoned from 1900-01-01 (era 0). Clear, it is in 2036-2104, reckoned from 2036-02-07T06:28:16Z (era 1).
const NTP_ERA0_BIT: u32 = 0x8000_0000;

/// LI=0 (no leap), VN=4 (NTPv4), Mode=3 (client): byte 0 = 0b00_100_011.
const NTP_FLAGS_CLIENT: u8 = 0b00_100_011;

const NTP_TIMEOUT_SECS: u64 = 2;

const NTP_MAX_RETRIES: u32 = 3;

const NTP_RETRY_BACKOFF_SECS: u64 = 1;

pub(crate) fn poll_timeout_ticks(freq: u64, attempt: u32) -> u64 {
    if cfg!(feature = "ntp-fixed-timeout-canary") {
        return 20_000_000 + attempt as u64 * NTP_RETRY_BACKOFF_SECS * freq;
    }
    (NTP_TIMEOUT_SECS + attempt as u64 * NTP_RETRY_BACKOFF_SECS) * freq
}

struct NtpState {
    configured: Option<[u8; 4]>,
    /// The server the lease names. It wins over `configured`.
    leased: Option<[u8; 4]>,
    /// Unix seconds at the last successful sync.
    synced_unix_sec: u32,
    synced_clint_ticks: u64,
    valid: bool,
    exchanges: u32,
    failures: u32,
    response_ready: bool,
    response_buf: [u8; NTP_PKT_SIZE],
    /// Set only while a request is outstanding. A response outside that window is discarded.
    awaiting: bool,
    /// Nonce in the request's transmit timestamp. The server echoes it as the originate timestamp (RFC 4330 §5).
    /// An all-zero transmit timestamp would make that check impossible.
    tx_nonce: [u8; NTP_TS_LEN],
}

impl NtpState {
    const fn new() -> Self {
        NtpState {
            configured: None,
            leased: None,
            synced_unix_sec: 0,
            synced_clint_ticks: 0,
            valid: false,
            exchanges: 0,
            failures: 0,
            response_ready: false,
            response_buf: [0; NTP_PKT_SIZE],
            awaiting: false,
            tx_nonce: [0; NTP_TS_LEN],
        }
    }
}

/// Per-boot counter so two nonces minted in the same tick differ.
static NONCE_SEQ: AtomicU32 = AtomicU32::new(0);

/// Transmit-timestamp nonce. The entropy pool when seeded, otherwise counters through FNV-1a, not a TRNG.
/// With the source-address pin, a blind off-path forgery has to guess 64 bits.
fn new_tx_nonce() -> [u8; NTP_TS_LEN] {
    let mut pool = [0u8; NTP_TS_LEN];
    if crate::net_random_fill(&mut pool) {
        return pool;
    }
    let cycles = azos_wcet::read_cycles();
    let mtime  = azos_time::now();
    let seq    = NONCE_SEQ.fetch_add(1, Ordering::Relaxed);

    // Wrapping throughout. Release builds keep overflow checks, and a panic here resets the board.
    let mut h = FNV_OFFSET_BASIS;
    for b in cycles.to_le_bytes().iter()
        .chain(mtime.to_le_bytes().iter())
        .chain(seq.to_le_bytes().iter())
    {
        h ^= *b as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    h ^= h >> 33;
    h  = h.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    h ^= h >> 33;
    h  = h.wrapping_mul(0xC4CE_B9FE_1A85_EC53);
    h ^= h >> 33;
    h.to_be_bytes()
}

static NTP: SpinLock<NtpState> = SpinLock::new(NtpState::new());

/// One exchange, the four timestamps of RFC 5905 §8. T1 and T4 are monotonic. T2 and T3 are Unix nanoseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exchange {
    /// Monotonic nanoseconds when the request was sent (T1).
    pub t1_mono_ns: u64,
    /// Monotonic nanoseconds when the reply was taken (T4).
    pub t4_mono_ns: u64,
    /// Server clock when it received the request (T2), Unix ns.
    pub t2_unix_ns: u64,
    /// Server clock when it sent the reply (T3), Unix ns.
    pub t3_unix_ns: u64,
}

impl Exchange {
    /// `(offset_ns, delay_ns)` against monotonic time plus `real_offset_ns`. Offset is `((T2 - T1) + (T3 - T4)) / 2`.
    /// Delay is `(T4 - T1) - (T3 - T2)`, never negative.
    pub fn measure(&self, real_offset_ns: u64) -> (i64, u64) {
        let real = real_offset_ns as i128;
        let t1 = self.t1_mono_ns as i128 + real;
        let t4 = self.t4_mono_ns as i128 + real;
        let (t2, t3) = (self.t2_unix_ns as i128, self.t3_unix_ns as i128);
        let offset = ((t2 - t1) + (t3 - t4)) / 2;
        let delay = ((t4 - t1) - (t3 - t2)).max(0);
        (offset.clamp(i64::MIN as i128, i64::MAX as i128) as i64, delay.min(u64::MAX as i128) as u64)
    }
}

azos_common::ro_hook! {
    /// Where a successful sync delivers its [`Exchange`]. This crate has no view of the vDSO page or the leap table.
    static EXCHANGE_SINK: fn(&Exchange);
}
pub fn set_exchange_sink(f: fn(&Exchange)) {
    EXCHANGE_SINK.set(f);
}

/// Seconds and 2^-32 fractions, big-endian, as one number.
fn ntp_ts(buf: &[u8; NTP_PKT_SIZE], at: usize) -> u64 {
    let mut b = [0u8; NTP_TS_LEN];
    b.copy_from_slice(&buf[at..at + NTP_TS_LEN]);
    u64::from_be_bytes(b)
}

/// Server named by Kconfig `NTP_SERVER`. A lease server ([`set_leased_server`]) wins while one is set.
pub fn set_ntp_server(ip: [u8; 4]) {
    NTP.lock().configured = Some(ip);
}

/// Server from DHCP option 42, or `None` to use the configured one again.
pub fn set_leased_server(ip: Option<[u8; 4]>) {
    NTP.lock().leased = ip;
}

pub fn leased_server() -> Option<[u8; 4]> {
    NTP.lock().leased
}

pub fn get_ntp_server() -> Option<[u8; 4]> {
    let n = NTP.lock();
    n.leased.or(n.configured)
}

pub const RETRY_FIRST_S: u64 = 16;

/// Wait after a failure that last waited `last_s`: twice as long, at most `interval_s`.
pub fn retry_after_s(last_s: u64, interval_s: u64) -> u64 {
    last_s.saturating_mul(2).min(interval_s)
}

/// `a.b.c.d` as four decimal octets, 0..=255, nothing else. A name is not an address.
pub fn parse_ipv4(text: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = text.split('.');
    for o in out.iter_mut() {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *o = p.parse::<u16>().ok().and_then(|v| u8::try_from(v).ok())?;
    }
    parts.next().is_none().then_some(out)
}

#[cfg(not(target_os = "none"))]
pub fn reset_for_tests() {
    *NTP.lock() = NtpState::new();
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub server: Option<[u8; 4]>,
    pub synced: bool,
    /// Unix seconds the server reported at the last success. 0 means none yet.
    pub last_unix_sec: u32,
    /// Monotonic ticks since that success. 0 while `!synced`.
    pub age_ticks: u64,
    pub exchanges: u32,
    pub failures: u32,
}

pub fn status() -> Status {
    let n = NTP.lock();
    Status {
        server: n.leased.or(n.configured),
        synced: n.valid,
        last_unix_sec: n.synced_unix_sec,
        age_ticks: if n.valid {
            azos_time::now().saturating_sub(n.synced_clint_ticks)
        } else {
            0
        },
        exchanges: n.exchanges,
        failures: n.failures,
    }
}

/// Synchronize the wall clock, calling `yield_fn` each poll.
/// Unix seconds on success, or 0 on failure and when no server is configured.
pub fn ntp_sync_with_yield(yield_fn: fn()) -> u32 {
    let (mac, our_ip, server) = {
        let ntp = NTP.lock();
        let Some(server) = ntp.leased.or(ntp.configured) else { return 0 };
        (super::net_get_mac(), super::net_get_ip(), server)
    };

    let mut pkt = [0u8; NTP_PKT_SIZE];
    pkt[0] = NTP_FLAGS_CLIENT;
    // Every other field stays zero, which is a valid SNTP client request. The transmit timestamp is filled per attempt.

    for attempt in 0..NTP_MAX_RETRIES {
        // A fresh nonce per attempt, so a late reply to attempt N is not accepted as the reply to N+1.
        let nonce = new_tx_nonce();
        pkt[NTP_TRANSMIT_TS_OFFSET..NTP_TRANSMIT_TS_OFFSET + NTP_TS_LEN]
            .copy_from_slice(&nonce);

        // Arm before transmitting. The reply can land inside the first `net_poll()`, and the lock is not held across it.
        {
            let mut n = NTP.lock();
            n.response_ready = false;
            n.tx_nonce       = nonce;
            n.awaiting       = true;
        }

        // T1 is read as late as it can be, just before the frame is handed to the stack.
        let t1_ticks = azos_time::now();
        udp::send_raw(&mac, &our_ip, &server,
                      NTP_CLIENT_PORT, NTP_PORT, &pkt);

        let timeout = poll_timeout_ticks(azos_time::TIMER_FREQ, attempt);
        let deadline = t1_ticks + timeout;

        loop {
            let now = azos_time::now();
            if now >= deadline { break; }

            super::net_poll();

            // Never hold `NTP` across `net_poll()`. That path takes this same non-reentrant lock.
            let ready = NTP.lock().response_ready;
            if ready {
                // Disarm first. This request is done, and nothing further may latch a response against its nonce.
                {
                    let mut n = NTP.lock();
                    n.awaiting = false;
                }
                let buf = NTP.lock().response_buf;
                let ntp_sec = u32::from_be_bytes([
                    buf[NTP_TRANSMIT_TS_OFFSET],
                    buf[NTP_TRANSMIT_TS_OFFSET + 1],
                    buf[NTP_TRANSMIT_TS_OFFSET + 2],
                    buf[NTP_TRANSMIT_TS_OFFSET + 3],
                ]);
                // RFC 4330 §3: the seconds field wraps on 2036-02-07, and bit 0 says which side of it the time is on.
                let era1 = ntp_sec & NTP_ERA0_BIT == 0;
                // RFC 4330 §5: a zero Transmit Timestamp is discarded. All eight octets. Seconds 0 with a nonzero fraction is a real instant, the first second of era 1.
                let zero = buf[NTP_TRANSMIT_TS_OFFSET..NTP_TRANSMIT_TS_OFFSET + NTP_TS_LEN]
                    == [0u8; NTP_TS_LEN];
                // Era 0 only. A time before `NTP_MIN_PLAUSIBLE_SEC` leaves the clock alone. Era 1 is exempt, or the floor would refuse every time from 2036 on.
                if zero || (!era1 && ntp_sec < NTP_MIN_PLAUSIBLE_SEC) {
                    break;
                }
                // Unix seconds are a u32 (`synced_unix_sec`). Era 0 is `ntp_sec - offset`. Era 1 is `ntp_sec + 2^32 - offset`, which wrapping subtraction yields.
                // Era 1 tops out at 0x7FFF_FFFF + 2^32 - offset = 4_233_462_143, below 2^32, so neither era wraps the result.
                let unix_sec = ntp_sec.wrapping_sub(NTP_UNIX_EPOCH_OFFSET);
                {
                    let mut ntp = NTP.lock();
                    ntp.synced_unix_sec = unix_sec;
                    // When the reply was taken out of the stack, not the loop's `now` from before `net_poll`. That one is older by however long the poll took.
                    ntp.synced_clint_ticks = azos_time::now();
                    ntp.valid = true;
                    ntp.exchanges = ntp.exchanges.wrapping_add(1);
                }
                // T4 is read as soon as the reply is out of the stack. The server's timestamps are the packet's.
                let sink = EXCHANGE_SINK.get();
                if let Some(deliver) = sink {
                    let frac = u32::from_be_bytes([
                        buf[NTP_TRANSMIT_TS_OFFSET + 4],
                        buf[NTP_TRANSMIT_TS_OFFSET + 5],
                        buf[NTP_TRANSMIT_TS_OFFSET + 6],
                        buf[NTP_TRANSMIT_TS_OFFSET + 7],
                    ]);
                    let t3 = (unix_sec as u64) * azos_abi::time::NS_PER_SEC
                        + ((frac as u64 * azos_abi::time::NS_PER_SEC) >> 32);
                    // Holding time T3 - T2 as a signed 32.32 difference, so an era boundary between the stamps cancels. A zero Receive Timestamp holds 0.
                    let rx = ntp_ts(&buf, NTP_RECEIVE_TS_OFFSET);
                    let hold_q32 = if rx == 0 { 0 } else { ntp_ts(&buf, NTP_TRANSMIT_TS_OFFSET).wrapping_sub(rx) as i64 };
                    let hold_ns = ((hold_q32 as i128 * azos_abi::time::NS_PER_SEC as i128) >> 32) as i64;
                    let at = azos_time::now();
                    let to_ns = |t| azos_abi::time::ticks_to_ns(t, azos_time::TIMER_FREQ);
                    deliver(&Exchange {
                        t1_mono_ns: to_ns(t1_ticks),
                        t4_mono_ns: to_ns(at),
                        t2_unix_ns: t3.saturating_add_signed(-hold_ns),
                        t3_unix_ns: t3,
                    });
                }
                azos_records::kprintln!(
                    "[NTP] Synced — Unix time: {} (attempt {})",
                    unix_sec, attempt + 1
                );
                return unix_sec;
            }
            yield_fn();
        }

        // Attempt over. Disarm so a straggler cannot be matched against the next attempt.
        { NTP.lock().awaiting = false; }

        azos_records::kprintln!("[NTP] Timeout (attempt {}), retrying...", attempt + 1);
    }

    {
        let mut ntp = NTP.lock();
        ntp.failures = ntp.failures.wrapping_add(1);
    }
    azos_records::kwarn!("[NTP] Sync failed after {} attempts", NTP_MAX_RETRIES);
    0
}

/// A usable server reply (RFC 5905 §7.3): mode 4, version 1 to 4, LI not 3, stratum 1 to 15.
/// Stratum 0 is a kiss-o'-death. Its timestamp fields carry an ASCII code, not a time.
pub fn header_acceptable(data: &[u8]) -> bool {
    if data.len() < NTP_PKT_SIZE { return false; }
    let li   = (data[0] >> 6) & 0x03;
    let mode = data[0] & 0x07;
    // RFC 4330 §4: a server answers in the client's version or lower. 0 and 5-7 mean something else.
    let vn = (data[0] >> 3) & 0x07;
    if mode != 4 || li == 3 || vn == 0 || vn > 4 { return false; }
    let stratum = data[NTP_STRATUM_OFFSET];
    if stratum == 0 || stratum > 15 { return false; }
    true
}

pub fn handle_response(src_ip: &[u8; 4], src_port: u16, data: &[u8]) {
    if !header_acceptable(data) { return; }

    let mut ntp = NTP.lock();

    if !ntp.awaiting { return; }
    if ntp.response_ready { return; }   // first valid reply wins
    if ntp.leased.or(ntp.configured) != Some(*src_ip) { return; }
    if src_port != NTP_PORT { return; }

    // Originate timestamp must echo the nonce we sent.
    if data[NTP_ORIGINATE_TS_OFFSET..NTP_ORIGINATE_TS_OFFSET + NTP_TS_LEN]
        != ntp.tx_nonce
    {
        return;
    }

    ntp.response_buf[..NTP_PKT_SIZE].copy_from_slice(&data[..NTP_PKT_SIZE]);
    ntp.response_ready = true;
}
