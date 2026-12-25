// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// TCP (RFC 793, 6298, 6528, 5681). Up to `TCP_MAX_CONNS` connections. Each unacked byte is queued once and retransmitted from SND.UNA.

use azos_sync::SpinLock;

use crate::seq::{seq_in_window, fin_next_ack, seq_le, seq_lt};
use super::{ip, ipv6};
pub use azos_limits::TCP_MAX_CONNS;
use wcet_macro::wcet;

#[path = "tcp/cookie.rs"]
mod cookie;
#[path = "tcp/provenance.rs"]
mod provenance;
pub(crate) use provenance::{label_sent, recv, recv_labeled};
#[path = "tcp/heap_fit.rs"]
pub mod heap_fit;
#[path = "tcp/backlog.rs"]
mod backlog;
pub use backlog::{clamp_backlog, listen_backlog};
#[path = "tcp/index.rs"]
pub(crate) mod index;
use index::{draw_index_key, IX_KEYED};

/// Slots the demux lookups examined since boot. Public because host tests `#[path]`-include this file.
pub fn lookup_slot_touches() -> u64 { index::LOOKUP_SLOT_TOUCHES.load(core::sync::atomic::Ordering::Relaxed) }
use cookie::{cookie_accept, cookie_synack};

/// One end of a connection. The family is fixed at open. Only the pseudo-header, the frame, the MSS, and IPv4 ARP look at it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IpAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl From<[u8; 4]> for IpAddr {
    fn from(a: [u8; 4]) -> Self { IpAddr::V4(a) }
}

impl From<[u8; 16]> for IpAddr {
    fn from(a: [u8; 16]) -> Self { IpAddr::V6(a) }
}

#[cfg(feature = "qemu")]
impl core::fmt::Display for IpAddr {
    /// Dotted quad, or eight groups. No `::` compression: trace lines are grepped.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            IpAddr::V4(a) => write!(f, "{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
            IpAddr::V6(a) => {
                for i in 0..8 {
                    if i != 0 { f.write_str(":")?; }
                    write!(f, "{:x}", u16::from_be_bytes([a[2 * i], a[2 * i + 1]]))?;
                }
                Ok(())
            }
        }
    }
}

impl IpAddr {
    pub fn is_v6(&self) -> bool { matches!(self, IpAddr::V6(_)) }

    fn octets(&self) -> &[u8] {
        match self {
            IpAddr::V4(a) => &a[..],
            IpAddr::V6(a) => &a[..],
        }
    }

    /// Running sum for `len` bytes from `self` to `dst`. A mixed pair, unreachable from the entry points, sums to a value no peer accepts.
    fn pseudo_sum(&self, dst: &IpAddr, len: u16) -> u32 {
        match (self, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => ip::pseudo_checksum(s, d, ip::IP_PROTO_TCP, len),
            (IpAddr::V6(s), IpAddr::V6(d)) => ipv6::pseudo_sum(s, d, ipv6::NEXTHDR_TCP, len as u32),
            _ => u32::MAX,
        }
    }
}

/// The MSS this stack offers and uses towards `remote`.
fn mss_for(remote: &IpAddr) -> usize {
    if remote.is_v6() { TCP_MSS_V6 } else { TCP_MSS }
}

/// Receive ring (`CONFIG_TCP_BUF_SIZE`), a power of two. `crates/core/limits/build.rs` rejects anything else.
const TCP_BUF_SIZE: usize = azos_limits::TCP_BUF_SIZE;

/// Index mask for the power-of-two receive ring.
const TCP_BUF_MASK: usize = TCP_BUF_SIZE - 1;

/// Every byte from SND.UNA to SND.NXT, once. A byte that is not here cannot be retransmitted, so it is never sent.
const TCP_SND_BUF_SIZE: usize = TCP_BUF_SIZE;

/// Index mask for the send ring.
const TCP_SND_BUF_MASK: usize = TCP_SND_BUF_SIZE - 1;

/// Most bytes one `recv` copies under `TCP.lock()`. The copy is byte at a time and the lock does not preempt.
const TCP_RECV_MAX_PER_CALL: usize = azos_limits::TCP_RECV_MAX_PER_CALL;

/// Payload bytes per segment: 1500 minus a 20-byte IP header and a 20-byte TCP header.
const TCP_MSS: usize = 1460;
/// The same for IPv6: the 1500-byte MTU less a 40-byte IPv6 header and a
/// 20-byte TCP header. A 1460-byte segment would be 20 bytes over the MTU.
const TCP_MSS_V6: usize = TCP_MSS - 20;

/// Maximum TCP segment buffer size (MSS + max TCP header with options).
const TCP_SEGMENT_BUF_SIZE: usize = TCP_MSS + TCP_HDR_MAX;

/// Unscaled window (RFC 7323 §2.2) of a SYN and of a connection that did not negotiate scaling. One ring slot stays free, so a full ring is not read as empty.
const TCP_WINDOW_SIZE: u16 = window_clamp(TCP_BUF_SIZE - 1);

/// Saturate a byte count into the 16-bit window field.
const fn window_clamp(free: usize) -> u16 {
    if free > u16::MAX as usize { u16::MAX } else { free as u16 }
}

/// Shift offered on every SYN and echoed when the peer offered one (RFC 7323). The smallest that covers the ring. Shift 0 still offers the option, so the peer's window can be scaled.
const RCV_WSCALE: u8 = {
    let mut s = 0u8;
    while ((TCP_BUF_SIZE - 1) >> s) > u16::MAX as usize && s < TCP_WSCALE_MAX {
        s += 1;
    }
    s
};

/// Largest shift RFC 7323 §2.3 allows. A peer offering more is treated as
/// offering exactly this.
const TCP_WSCALE_MAX: u8 = 14;

/// Window field for `free` bytes under `shift`, rounded down. The peer multiplies it back by `2^shift`.
const fn adv_window(free: usize, shift: u8) -> u16 {
    window_clamp(free >> shift)
}

/// Minimum TCP header: 5 words.
const TCP_HDR_MIN: usize = 20;

/// Data offset of 15 words (RFC 793): 40 bytes of options.
const TCP_HDR_MAX: usize = 60;

/// Most option bytes one segment can carry.
const TCP_OPT_MAX: usize = TCP_HDR_MAX - TCP_HDR_MIN;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;
/// ECN-Echo (RFC 3168 §6.1). On a SYN with CWR, "I can do ECN". On a SYN-ACK without it, "so can I". Later, "a packet of yours was marked".
const TCP_ECE: u8 = 0x40;
/// Congestion Window Reduced (RFC 3168 §6.1.2): "I reacted to your echo".
const TCP_CWR: u8 = 0x80;

/// Kconfig `TCP_ECN`. Ask on connections this node opens, and agree when a peer asks.
const TCP_ECN: bool = azos_limits::TCP_ECN;

/// Flags of the first SYN. ECE and CWR (RFC 3168 §6.1.1) when the build asks for ECN. A retry is a plain SYN (§6.1.1.1).
const ECN_SETUP_SYN: u8 = TCP_SYN | if TCP_ECN { TCP_ECE | TCP_CWR } else { 0 };

/// Option kind: Maximum Segment Size.
const TCP_OPT_MSS: u8 = 2;

/// MSS option length: kind, length, 2-byte value.
const TCP_OPT_MSS_LEN: u8 = 4;

/// Option kind: end of list.
const TCP_OPT_EOL: u8 = 0;

/// Option kind: no-operation (padding).
const TCP_OPT_NOP: u8 = 1;

/// Remote MSS when the peer advertises none (RFC 879).
const TCP_DEFAULT_REMOTE_MSS: u16 = 536;

/// Option kind: window scale (RFC 7323 §2.2).
const TCP_OPT_WSCALE: u8 = 3;
const TCP_OPT_WSCALE_LEN: u8 = 3;

/// Option kind: SACK-permitted (RFC 2018 §2). SYN only.
const TCP_OPT_SACK_PERM: u8 = 4;
const TCP_OPT_SACK_PERM_LEN: u8 = 2;

/// Option kind: SACK (RFC 2018 §3), 2 + 8 bytes per block.
const TCP_OPT_SACK: u8 = 5;

/// Blocks per segment. Kind, length, two NOPs and 8 bytes a block fit four in 40 option bytes, and the out-of-order queue holds at most 4 ranges.
const SACK_MAX_BLOCKS: usize = 4;

/// Option kind: timestamps (RFC 7323 §3.2): TSval, TSecr.
const TCP_OPT_TS: u8 = 8;
const TCP_OPT_TS_LEN: u8 = 10;

/// NOP NOP + Timestamps on every segment once negotiated. RFC 6691: the MSS does not count options, so the sender cuts payload by this.
const TS_OPT_SPACE: usize = 12;

/// SACK blocks that fit beside Timestamps: 40 - 12 - 4 = 24 option bytes,
/// three blocks (RFC 2018 §3).
const SACK_MAX_BLOCKS_TS: usize = 3;

/// Kconfig `TCP_TIMESTAMPS`: offer and accept the Timestamps option.
const TCP_TIMESTAMPS: bool = azos_limits::TCP_TIMESTAMPS;

const ISN_EMPTY: u8 = 0;
const ISN_WEAK: u8 = 1;
const ISN_SEEDED: u8 = 2;

static ISN_STATE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(ISN_EMPTY);
// The generation invalidates cookies made before the key changed.
static ISN_SECRET: SpinLock<([u8; 32], u32)> = SpinLock::new(([0; 32], 0));

fn isn_secret_from_pool(reinitialize: bool) -> bool {
    use core::sync::atomic::Ordering::{Acquire, Release};

    let state = ISN_STATE.load(Acquire);
    if !reinitialize && state == ISN_SEEDED {
        return true;
    }
    // Keep the first weak key stable across connections until a strong one is available.
    if state != ISN_EMPTY && !crate::net_random_fill(&mut []) {
        return state == ISN_SEEDED;
    }
    let mut key = ISN_SECRET.lock();
    let current = ISN_STATE.load(Acquire);
    if current != state {
        return current == ISN_SEEDED;
    }
    let mut bytes = [0; 32];
    let seeded = crate::net_random_fill(&mut bytes);
    if seeded || current == ISN_EMPTY {
        *key = (bytes, key.1.wrapping_add(1));
        ISN_STATE.store(if seeded { ISN_SEEDED } else { ISN_WEAK }, Release);
    }
    azos_crypto::ct::secure_zero(&mut bytes);
    seeded || current == ISN_SEEDED
}

fn isn_secret_ready() -> bool {
    if cfg!(feature = "tcp-isn-static-canary") {
        return ISN_STATE.load(core::sync::atomic::Ordering::Acquire) == ISN_SEEDED;
    }
    isn_secret_from_pool(false)
}

/// Whether SYN cookies may be used: configured, and keyed by pool bytes.
fn cookies_allowed() -> bool {
    TCP_SYNCOOKIES && (cfg!(feature = "tcp-cookie-unseeded-canary") || isn_secret_ready())
}

/// The key and its generation, read together.
fn isn_key() -> ([u8; 32], u32) {
    *ISN_SECRET.lock()
}

#[doc(hidden)]
pub fn reset_isn_secret() {
    let mut key = ISN_SECRET.lock();
    key.0 = [0; 32];
    ISN_STATE.store(ISN_EMPTY, core::sync::atomic::Ordering::Release);
}

/// Initial retransmission timeout, milliseconds (RFC 6298).
const RTO_INITIAL_MS: u64 = 1000;

/// Minimum retransmission timeout, milliseconds.
const RTO_MIN_MS: u64 = 200;

/// Maximum retransmission timeout, milliseconds.
const RTO_MAX_MS: u64 = 60_000;

/// Least the variance term adds, RFC 6298 §2.3's `max(G, K*RTTVAR)`. On a steady path RTTVAR decays to 0, and G alone (1 ms) times out a resend still in flight.
const RTO_VAR_FLOOR_MS: u64 = 200;

/// Retransmissions before the connection is dead.
const RETX_MAX_ATTEMPTS: u8 = 8;

/// Milliseconds between SYN and SYN-ACK retries. Fixed, not `rto_ticks`: backing off would carry an inflated RTO into `Established`.
const SYN_RETRY_INTERVAL_MS: u64 = 1_000;

/// Retries before a half-open slot returns to `Closed`. `tcp_tick` reaps on `unacked`, which neither open path sets, so this count is the slot's lifetime.
const SYN_MAX_RETRIES: u8 = 4;

/// First wait before a zero-window probe (RFC 1122 §4.2.2.17). A window update is a bare ACK the peer never retransmits, and nothing outstanding means the RTO cannot see the stall.
const PERSIST_INITIAL_MS: u64 = 500;

/// Ceiling of the persist backoff. RFC 1122 requires the interval to grow and never to stop, so there is no maximum probe count.
const PERSIST_MAX_MS: u64 = 60_000;

/// Unanswered probes before teardown. RFC 1122 forbids dropping a peer that answers `win=0`. Any segment resets the count. The persist path skips keep-alive, so this is the only teardown.
const PERSIST_MAX_UNANSWERED: u8 = RETX_MAX_ATTEMPTS;

/// How long `FinWait2` may hold a slot. Our FIN is acknowledged and the peer may never close. 60 s, Linux `tcp_fin_timeout`.
const FIN_WAIT2_TIMEOUT_MS: u64 = 60_000;

/// CLINT ticks in one millisecond, from the board's `TIMER_FREQ`. A hard-coded 10_000 is 2.5× long on the 4 MHz JH7110, and the host suites run at 10 MHz.
const TICKS_PER_MS: u64 = azos_time::TIMER_FREQ / 1_000;

/// Milliseconds since boot (RFC 7323 §5.4). Each connection adds `TcpConn::ts_off`.
fn ts_clock(now: u64) -> u32 {
    (now / TICKS_PER_MS) as u32
}

/// RFC 7323 §5.5: a TS.Recent taken this long ago, 24 days, is no longer
/// compared against: the peer's clock may have wrapped past it meanwhile.
const PAWS_IDLE_TICKS: u64 = 24 * 86_400 * azos_time::TIMER_FREQ;

/// Longest an in-order segment's ACK is held (`CONFIG_TCP_DELACK_MS`), in
/// ticks. 0: every in-order segment is acknowledged at once.
const TCP_DELACK_TICKS: u64 = azos_limits::TCP_DELACK_MS as u64 * TICKS_PER_MS;

/// Full-sized segments of unacknowledged in-order data that force the ACK out
/// at once (`CONFIG_TCP_DELACK_SEGS`; RFC 1122: "at least every second").
const TCP_DELACK_SEGS: u32 = azos_limits::TCP_DELACK_SEGS as u32;
const _: () = assert!(TCP_DELACK_SEGS >= 1, "CONFIG_TCP_DELACK_SEGS must be at least 1");

/// A read that moves the right edge by this much (`CONFIG_TCP_WINDOW_UPDATE_SHIFT`) sends the window update at once.
const TCP_WINDOW_UPDATE_BYTES: u32 =
    (TCP_BUF_SIZE >> azos_limits::TCP_WINDOW_UPDATE_SHIFT) as u32;

/// Held ACKs leave at the end of each `net_poll` pass (`CONFIG_TCP_DELACK_PASS_FLUSH`).
pub const TCP_DELACK_PASS_FLUSH: bool = azos_limits::TCP_DELACK_PASS_FLUSH;

/// Some connection may hold an ACK. Set under the lock after `ack_pending`, cleared by [`flush_held_acks`] before it looks. An empty pass is one atomic swap.
static ACK_HELD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Pure ACKs by cause: immediate, end of a poll pass, timer, window update, piggybacked.
static ACK_STATS: [core::sync::atomic::AtomicU64; 5] =
    [const { core::sync::atomic::AtomicU64::new(0) }; 5];
const ACKS_NOW: usize = 0;
const ACKS_PASS: usize = 1;
const ACKS_TIMER: usize = 2;
const ACKS_WINDOW: usize = 3;
const ACKS_PIGGYBACK: usize = 4;

/// [`ACK_STATS`], in its order.
pub fn ack_stats() -> [u64; 5] {
    core::array::from_fn(|i| ACK_STATS[i].load(core::sync::atomic::Ordering::Relaxed))
}

fn ack_count(which: usize) {
    ACK_STATS[which].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

/// Whether any connection holds an ACK. The poller sleeps at most [`TCP_DELACK_TICKS`] while one does.
pub fn acks_held() -> bool {
    ACK_HELD.load(core::sync::atomic::Ordering::Acquire)
}

/// [`TCP_DELACK_TICKS`], for the poller's sleep bound.
pub const fn delack_ticks() -> u64 { TCP_DELACK_TICKS }

/// Keep-alive interval: 30 s of [`azos_time::TIMER_FREQ`], so it stays 30 s on every board.
const KEEPALIVE_INTERVAL_TICKS: u64 = 30 * azos_time::TIMER_FREQ;

/// Keep-alive probes before the connection is dead.
const KEEPALIVE_MAX_PROBES: u8 = 3;

/// Initial window (RFC 6928 §2): min(10×SMSS, max(2×SMSS, 14600)), not past the send ring. Set in [`TcpConn::open_window`].
const IW_SEGMENTS: u32 = 10;

/// The byte bound in RFC 6928's formula, for a small SMSS.
const IW_BYTES: u32 = 14_600;

/// Initial slow-start threshold: the receive buffer.
const SSTHRESH_INITIAL: u32 = TCP_BUF_SIZE as u32;

/// Three duplicate ACKs. Also RFC 6675 DupThresh: that many SACKed ranges, or more than DupThresh - 1 segments of SACKed bytes, mark a sequence lost.
const DUP_ACK_THRESHOLD: u8 = 3;

/// The send ring holds at least `DUP_ACK_THRESHOLD + 1` full segments. Bytes above a hole come only from what was sent after the loss. A shorter flight recovers only by timeout.
const _: () = assert!(
    TCP_SND_BUF_SIZE >= (DUP_ACK_THRESHOLD as usize + 1) * TCP_MSS,
    "TCP_BUF_SIZE must hold DUP_ACK_THRESHOLD + 1 full-size segments",
);

/// SACK blocks remembered (RFC 2018). Four, the most one ACK carries. A forgotten block costs a resend, or counts as still in the network. Both err toward sending less.
const SACK_SCOREBOARD: usize = 4;

/// Most segments one event may retransmit: an ACK after a timeout, an ACK in SACK recovery (RFC 6675 §5 (C)), or `send_data` finding a lost range. An ACK that jumps far must not burst the receive path.
const RECOVERY_RETX_BURST: usize = 4;

/// Least gap between ACKs of unacceptable segments. RFC 793 §3.9 wants one each. Answering every one lets a spoofed 4-tuple reflect one segment per segment.
const INVALID_ACK_INTERVAL_MS: u64 = 500;

/// Smallest path MTU a Fragmentation Needed message may set: 576 (RFC 791, RFC 1122 §3.3.3). A report below it is ignored, not clamped.
const PMTU_FLOOR: u16 = 576;

/// IPv4 plus TCP header octets, options not counted. Timestamps come out of the payload (`TcpConn::smss`), so MTU - 40 fits whatever the segment carries.
const PMTU_HDR_OCTETS: u16 = 40;

/// The MSS that fits `PMTU_FLOOR`: 536, RFC 879's default MSS. Also the floor
/// of the black-hole fallback.
const PMTU_MSS_FLOOR: u16 = PMTU_FLOOR - PMTU_HDR_OCTETS;

/// RFC 1191 §7 plateaus at or above `PMTU_FLOOR`, highest first. A next-hop MTU of 0 means the highest plateau below the quoted datagram.
const PMTU_PLATEAUS: [u16; 7] = [32000, 17914, 8166, 4352, 2002, 1492, 1006];

/// Full-SMSS timeouts before a PMTU black hole (RFC 2923). The MSS is then halved, floored at [`PMTU_MSS_FLOOR`] (RFC 4821). No upward search.
const PMTU_BLACKHOLE_RTOS: u8 = 3;

/// Fragmentation Needed messages examined per `PMTU_ICMP_WINDOW_TICKS`,
/// across all connections, before any checksum is computed.
const PMTU_ICMP_BUDGET_PER_WINDOW: u32 = 10;

/// 100 ms, as for resets. A real drop draws one message per oversized segment. A flood gets ten a window.
const PMTU_ICMP_WINDOW_TICKS: u64 = azos_time::TIMER_FREQ / 10;

/// Out-of-order segments buffered per connection.
const OOO_MAX_SEGMENTS: usize = 4;

/// Bytes kept per out-of-order segment. A longer segment is truncated, and the ACK and SACK cover only what was kept.
const OOO_SEGMENT_MAX_LEN: usize = TCP_MSS;

/// TIME-WAIT, milliseconds (2×MSL; MSL is 1 s on a LAN).
const TIME_WAIT_MS: u64 = 2_000;

/// Fixed-point multiplier for SRTT and RTTVAR.
const RTT_SCALE: u64 = 1000;

/// SRTT smoothing: α = 1/8, so the kept weight is 7/8.
const SRTT_ALPHA_INV: u64 = 8;

/// RTTVAR smoothing: β = 1/4, so the kept weight is 3/4.
const RTTVAR_BETA_INV: u64 = 4;

/// Clock granularity G for the RTO floor: 1 ms in ticks.
const CLOCK_GRANULARITY_TICKS: u64 = TICKS_PER_MS;

/// Byte offset of the checksum in the TCP header.
const TCP_CHECKSUM_OFFSET: usize = 16;

/// Second byte of the checksum field.
const TCP_CHECKSUM_OFFSET_HI: usize = 17;

/// Where loss recovery stands (RFC 5681 §3.2, RFC 6582, RFC 6675).
#[derive(Clone, Copy, PartialEq)]
enum Recovery {
    /// No loss being repaired.
    Open = 0,
    /// NewReno (RFC 6582), when the peer did not negotiate SACK. Entered on the third duplicate ACK, left by an ACK at or past `recover`.
    Fast = 1,
    /// A timeout. Everything in flight is resent from SND.UNA as the window reopens.
    Loss = 2,
    /// SACK recovery (RFC 6675 §5). Entered on DupThresh duplicates or when the scoreboard shows SND.UNA lost. Sends are bounded by `cwnd - pipe`. Left by an ACK at or past `recover`.
    Sack = 3,
    /// The path MTU fell (RFC 1191). In-flight data is resent from SND.UNA at the new MSS, with no congestion response. Left by an ACK at or past `recover`.
    PathMtu = 4,
}

#[derive(Clone, Copy, PartialEq)]
pub enum TcpState {
    Closed     = 0,
    Listen     = 1,
    SynSent    = 2,
    SynRcvd    = 3,
    Established= 4,
    FinWait1   = 5,
    FinWait2   = 6,
    CloseWait  = 7,
    LastAck    = 8,
    TimeWait   = 9,
}

#[repr(C, packed)]
struct TcpHdr {
    src_port: [u8; 2],
    dst_port: [u8; 2],
    seq:      [u8; 4],
    ack:      [u8; 4],
    data_off: u8,     // high 4 bits: header length in 32-bit words
    flags:    u8,
    window:   [u8; 2],
    checksum: [u8; 2],
    urgent:   [u8; 2],
}

#[derive(Clone, Copy)]
struct OooSegment {
    seq:   u32,
    len:   u16,
    data:  [u8; OOO_SEGMENT_MAX_LEN],
    valid: bool,
}

impl OooSegment {
    const fn empty() -> Self {
        Self { seq: 0, len: 0, data: [0u8; OOO_SEGMENT_MAX_LEN], valid: false }
    }
}

#[derive(Clone, Copy)]
pub struct TcpConn {
    pub state:        TcpState,
    pub local_ip:     IpAddr,
    pub local_port:   u16,
    pub remote_ip:    IpAddr,
    pub remote_port:  u16,
    pub seq:          u32,
    pub ack:          u32,
    pub was_accepted: bool,   // `socket_accept` has claimed this slot
    /// Which listener: in `Listen` its own id, in a connection the id of the listener that received it. 0 is a connection we opened: no listener may accept it.
    listener:         u32,
    /// A listener bound to a loopback address: no segment from the wire finds it.
    node_only:        bool,
    pub rx_buf:       [u8; TCP_BUF_SIZE],
    pub rx_head:      usize,
    pub rx_tail:      usize,
    // Provenance of the bytes received and, for a peer inside the node, of the bytes sent. Once a label enters a stream, its data may depend on it for its lifetime.
    rx_label:         u8,
    tx_label:         u8,

    /// SND.UNA. `seq` is SND.NXT; in-flight is exactly `snd_una != seq`.
    snd_una:          u32,
    /// Bytes in flight, once. SND.UNA is at `tx_head`. A resend is cut from here, and a SACKed range is skipped by arithmetic.
    tx_buf:           [u8; TCP_SND_BUF_SIZE],
    tx_head:          usize,
    /// When the retransmission timer last started. In the handshake and FIN states it times those retries.
    retx_time:        u64,
    rto_ticks:        u64,            // current RTO in ticks
    srtt:             u64,            // smoothed RTT (×1000 fixed-point)
    rttvar:           u64,            // RTT variance (×1000 fixed-point)
    /// Whether `srtt` holds a sample. A 0-tick RTT leaves `srtt` at 0, so the value cannot say.
    rtt_measured:     bool,
    /// Consecutive timeouts without the peer acknowledging anything new.
    retx_count:       u8,
    /// One segment is timed (RFC 6298 §3). `rtt_seq` is just past it. Cleared on a resend (Karn): that ACK cannot say which copy it answers.
    rtt_on:           bool,
    rtt_seq:          u32,
    rtt_time:         u64,

    last_activity:    u64,            // last rx/tx, ticks
    keepalive_probes: u8,             // probes sent without a reply
    /// Last probe of this persist cycle, 0 when the window is open. Separate from `last_activity`: a probe is activity, and the two timers would reset each other.
    persist_time:     u64,
    /// Persist interval in ticks, doubling up to `PERSIST_MAX_MS`. Zero means no cycle is running.
    persist_ticks:    u64,
    /// Probes since the peer last said anything. Reset by any inbound segment, not by a window that is still zero.
    persist_probes:   u8,

    cwnd:             u32,            // congestion window, bytes
    ssthresh:         u32,            // slow-start threshold
    dup_ack_count:    u8,             // duplicate ACK counter
    recovery:         Recovery,
    /// SND.NXT when recovery began (RFC 6582 `recover`). An ACK below it is partial. Outside recovery it follows one byte behind SND.UNA once an ACK passes it (`process_ack`).
    recover:          u32,
    /// Next byte recovery may retransmit. Bytes below it were already resent. RFC 6675 HighRxt + 1.
    rtx_next:         u32,
    /// RFC 6675 RescueRxt + 1. A rescue (NextSeg rule 4) is allowed only once SND.UNA is past it. After a rescue, `rescue` equals `recover`, so not again in the same recovery.
    rescue:           u32,
    /// Ranges the peer holds (RFC 2018), nearest SND.UNA first, disjoint, inside [SND.UNA, SND.NXT].
    sacked:           [(u32, u32); SACK_SCOREBOARD],
    sacked_n:         u8,
    /// When the last ACK answering an unacceptable segment went out; 0 when
    /// none has. See `INVALID_ACK_INTERVAL_MS`.
    last_invalid_ack: u64,

    remote_mss:       u16,
    /// MSS the path allows, 0 until Fragmentation Needed or a black-hole timeout lowers it. Only ever lowered. `remote_mss` is what the peer advertised.
    pmtu_mss:         u16,

    /// Peer's window in bytes, already scaled by `snd_wscale` (RFC 793 SND.WND). Bounds bytes in flight.
    remote_window:    u32,

    /// Both SYNs carried Window Scale. A shift of 0 is legal, and a SYN-ACK retry must repeat the first offer.
    wscale_ok:        bool,
    /// The peer's shift, applied to every window field we READ after the
    /// handshake. 0 unless `wscale_ok`.
    snd_wscale:       u8,
    /// Our shift, applied to every window field we WRITE after the handshake.
    /// 0 unless `wscale_ok`.
    rcv_wscale:       u8,

    /// Both SYNs carried SACK-Permitted, so our ACKs may carry SACK blocks.
    sack_ok:          bool,

    /// Both SYNs carried Timestamps. Every later segment carries it (§3.2), PAWS applies (§5), and every ACK of new data is an RTT sample (§4).
    ts_ok:            bool,
    /// Peer's clock from the newest segment that started at or before what we last acknowledged (§4.3). Echoed in TSecr.
    ts_recent:        u32,
    /// When `ts_recent` was taken (tick), for PAWS's 24-day validity (§5.5).
    ts_recent_at:     u64,
    /// Added to `ts_clock` in TSval, per connection, from the ISN's keyed hash (§7.1). The value says nothing about uptime or other connections.
    ts_off:           u32,
    /// Last.ACK.sent (§4.3): the acknowledgement our latest segment carried.
    ts_last_ack:      u32,

    /// Both ends agreed. New data leaves ECT(0), and the marks below apply.
    ecn_ok:           bool,
    /// A CE mark arrived and the sender has not said it reacted. Every segment we send carries ECE (§6.1.3).
    ecn_echo:         bool,
    /// We reacted to an echo: the next new data segment carries CWR (§6.1.2).
    ecn_cwr:          bool,
    /// SND.NXT when we last reacted. Echoes for earlier data are the same signal (§6.1.2: at most once per window).
    ecn_recover:      u32,

    ooo_buf:          [OooSegment; OOO_MAX_SEGMENTS],
    /// Sequence of the newest out-of-order segment. RFC 2018 §4 puts that block first.
    ooo_recent:       u32,

    fin_seq:          u32,            // sequence number of our FIN
    time_wait_start:  u64,            // tick when TimeWait began

    /// RCV.NXT has moved and no ACK has left yet. Cleared by every segment that carries the current `ack`.
    ack_pending:      bool,
    /// The held ACK came with PSH or a short segment. The read that empties the ring sends it (Linux `ICSK_ACK_PUSHED`).
    ack_pushed:       bool,
    /// The held ACK answers data from a poll pass, flushed when the pass ends. A window update `recv` held waits for the next data ACK or the timer.
    ack_rx:           bool,
    /// When a held ACK must leave (tick), set when it starts being held.
    ack_due:          u64,
    /// In-order bytes taken since the last ACK we sent.
    rcv_unacked:      u32,
    /// Right edge our last ACK advertised (RCV.NXT + window). Only grows, so a stale lower value makes `recv` update early.
    rcv_adv:          u32,

    /// Bumped each time [`TcpLayer::alloc`] hands the slot out. A [`TcpHandle`] from the previous owner no longer matches. `reset_conn_state` leaves it.
    gen:              u32,
    /// Position + 1 of this slot's entry in the index; 0 for none. The entry may outlive the connection until the slot is opened again.
    ix:               u32,
}

impl TcpConn {
    pub const fn new() -> Self {
        TcpConn {
            state:        TcpState::Closed,
            local_ip:     IpAddr::V4([0; 4]),
            local_port:   0,
            remote_ip:    IpAddr::V4([0; 4]),
            remote_port:  0,
            seq:          0,
            ack:          0,
            was_accepted: false,
            listener:     0,
            node_only:    false,
            gen:          0,
            ix:           0,
            rx_buf:       [0u8; TCP_BUF_SIZE],
            rx_head:      0,
            rx_tail:      0,
            rx_label:     0,
            tx_label:     0,

            snd_una:      0,
            tx_buf:       [0u8; TCP_SND_BUF_SIZE],
            tx_head:      0,
            retx_time:    0,
            rto_ticks:    0,
            srtt:         0,
            rttvar:       0,
            rtt_measured: false,
            retx_count:   0,
            rtt_on:       false,
            rtt_seq:      0,
            rtt_time:     0,

            last_activity:    0,
            keepalive_probes: 0,
            persist_time:  0,
            persist_ticks: 0,
            persist_probes: 0,

            cwnd:          0,
            ssthresh:      0,
            dup_ack_count: 0,
            // Every field of a fresh slot is zero, `Recovery::Open` included,
            // so the whole table stays in .bss rather than in the image.
            recovery:      Recovery::Open,
            recover:       0,
            rtx_next:      0,
            rescue:        0,
            sacked:        [(0, 0); SACK_SCOREBOARD],
            sacked_n:      0,
            last_invalid_ack: 0,

            remote_mss:    0,
            pmtu_mss:      0,
            remote_window: 0,

            wscale_ok:     false,
            snd_wscale:    0,
            rcv_wscale:    0,
            sack_ok:       false,

            ts_ok:         false,
            ts_recent:     0,
            ts_recent_at:  0,
            ts_off:        0,
            ts_last_ack:   0,

            ecn_ok:        false,
            ecn_echo:      false,
            ecn_cwr:       false,
            ecn_recover:   0,

            ooo_buf:       [OooSegment::empty(); OOO_MAX_SEGMENTS],
            ooo_recent:    0,

            fin_seq:       0,
            time_wait_start: 0,

            ack_pending:   false,
            ack_pushed:    false,
            ack_rx:        false,
            ack_due:       0,
            rcv_unacked:   0,
            rcv_adv:       0,
        }
    }

    /// Received by listener `id`, established, and not accepted yet. CloseWait too: the peer can FIN between polls, and the bytes stay in `rx_buf` until EOF.
    fn waits_for(&self, id: u32) -> bool {
        self.listener == id && !self.was_accepted
            && matches!(self.state, TcpState::Established | TcpState::CloseWait)
    }

    pub fn rx_available(&self) -> usize {
        if self.rx_tail >= self.rx_head {
            self.rx_tail - self.rx_head
        } else {
            TCP_BUF_SIZE - self.rx_head + self.rx_tail
        }
    }

    /// Fresh congestion and retransmission state. Called on both open paths, so `retx_time` is also the slot's birth. Zero would read as sent at boot and retransmit on the first tick.
    fn reset_conn_state(&mut self) {
        self.retx_time        = azos_time::now();
        self.rto_ticks        = RTO_INITIAL_MS * TICKS_PER_MS;
        self.srtt             = 0;
        self.rttvar           = 0;
        self.rtt_measured     = false;
        self.retx_count       = 0;
        self.tx_head          = 0;
        self.clear_send_queue();
        self.last_invalid_ack = 0;
        self.last_activity    = azos_time::now();
        self.keepalive_probes = 0;
        self.persist_time     = 0;
        self.persist_ticks    = 0;
        self.persist_probes   = 0;
        // Set in `open_window` once the SMSS is known. Nothing is sent before that.
        self.cwnd             = 0;
        self.ssthresh         = SSTHRESH_INITIAL;
        self.remote_mss       = TCP_DEFAULT_REMOTE_MSS;
        // The last connection's path says nothing about this one.
        self.pmtu_mss         = 0;
        self.rx_head          = 0;
        self.rx_tail          = 0;
        self.rx_label         = 0;
        self.tx_label         = 0;
        // Negotiated per connection. A stale shift would misread every window the new peer sends.
        self.wscale_ok        = false;
        self.snd_wscale       = 0;
        self.rcv_wscale       = 0;
        self.sack_ok          = false;
        self.ts_ok            = false;
        self.ts_recent        = 0;
        self.ts_recent_at     = 0;
        self.ts_off           = 0;
        self.ts_last_ack      = 0;
        self.ecn_ok           = false;
        self.ecn_echo         = false;
        self.ecn_cwr          = false;
        self.ecn_recover      = 0;
        // A reused slot must not splice the previous connection's bytes into this stream.
        for seg in self.ooo_buf.iter_mut() {
            seg.valid = false;
        }
        self.ooo_recent       = 0;
        self.ack_pending      = false;
        self.ack_pushed       = false;
        self.ack_rx           = false;
        self.ack_due          = 0;
        self.rcv_unacked      = 0;
        self.rcv_adv          = 0;
        // A reused slot starts unclaimed. Otherwise one `accept` leaves the listener deaf to the next client.
        self.was_accepted     = false;
    }

    /// Send sequence starts at `iss`. Nothing is in flight, and no recovery point sits ahead of the first byte.
    fn set_iss(&mut self, iss: u32) {
        self.seq         = iss;
        self.snd_una     = iss;
        self.rtx_next    = iss;
        self.recover     = iss;
        self.ecn_recover = iss;
    }

    /// SND.UNA catches SND.NXT. The slot is closing or resetting, so nothing will acknowledge those bytes.
    fn clear_send_queue(&mut self) {
        self.snd_una       = self.seq;
        self.rtx_next      = self.seq;
        self.recovery      = Recovery::Open;
        self.sacked_n      = 0;
        self.dup_ack_count = 0;
        self.rtt_on        = false;
    }

    /// Bytes in flight: SND.NXT - SND.UNA.
    fn flight(&self) -> u32 {
        self.seq.wrapping_sub(self.snd_una)
    }

    /// MSS, options not counted (RFC 6691): the peer's, ours, and the path's once lowered.
    fn mss_limit(&self) -> u32 {
        let ours = mss_for(&self.remote_ip) as u32;
        let path = if self.pmtu_mss == 0 { ours } else { self.pmtu_mss as u32 };
        (self.remote_mss as u32).min(ours).min(path)
    }

    /// Most payload one segment carries (RFC 5681 SMSS): `mss_limit` less Timestamps when negotiated.
    fn smss(&self) -> u32 {
        self.mss_limit() - if self.ts_ok { TS_OPT_SPACE as u32 } else { 0 }
    }

    /// Our TSval now.
    fn ts_val(&self, now: u64) -> u32 {
        ts_clock(now).wrapping_add(self.ts_off)
    }

    /// Options after the handshake: Timestamps when negotiated (RFC 7323 §3.2, every segment but a reset), then SACK blocks, and ECE while a mark is owed. Records Last.ACK.sent.
    fn seg_opts(&mut self, now: u64, sack: bool) -> Opts {
        let ece = if self.ecn_echo { TCP_ECE } else { 0 };
        let mut o = Opts { b: [0; TCP_OPT_MAX], n: 0, flags: ece };
        if self.ts_ok {
            o.n = put_ts(&mut o.b, self.ts_val(now), self.ts_recent);
            self.ts_last_ack = self.ack;
        }
        if sack {
            let max = if self.ts_ok { SACK_MAX_BLOCKS_TS } else { SACK_MAX_BLOCKS };
            o.n += sack_option(self, &mut o.b[o.n..], max);
        }
        o
    }

    /// Our SYN-ACK's flags: ECE when the SYN asked for ECN and we agreed
    /// (RFC 3168 §6.1.1: ECE without CWR).
    fn synack_flags(&self) -> u8 {
        TCP_SYN | TCP_ACK | if self.ecn_ok { TCP_ECE } else { 0 }
    }

    /// What the SYN offered and this build has, decided when the SYN arrived. A retransmission repeats these options.
    fn synack_offer(&mut self, now: u64) -> SynOffer {
        let ts = if self.ts_ok {
            self.ts_last_ack = self.ack;
            Some((self.ts_val(now), self.ts_recent))
        } else {
            None
        };
        SynOffer { wscale: self.wscale_ok, sack: self.sack_ok, ts }
    }

    /// Congestion window as the handshake completes (RFC 6928 §2). One segment if our SYN or SYN-ACK was retransmitted (RFC 5681 §3.1).
    fn open_window(&mut self) {
        let smss = self.smss();
        self.cwnd = if self.retx_count != 0 {
            smss
        } else {
            (IW_SEGMENTS * smss).min((2 * smss).max(IW_BYTES))
        }.min(TCP_SND_BUF_SIZE as u32);
        // The handshake's retries are not the data's.
        self.retx_count = 0;
    }

    /// Copy `bytes` into the send ring `off` bytes past SND.UNA.
    fn tx_write(&mut self, off: usize, bytes: &[u8]) {
        let at = (self.tx_head + off) & TCP_SND_BUF_MASK;
        let first = bytes.len().min(TCP_SND_BUF_SIZE - at);
        self.tx_buf[at..at + first].copy_from_slice(&bytes[..first]);
        self.tx_buf[..bytes.len() - first].copy_from_slice(&bytes[first..]);
    }

    /// Copy `out.len()` bytes out of the send ring, starting `off` bytes past
    /// SND.UNA.
    fn tx_read(&self, off: usize, out: &mut [u8]) {
        let at = (self.tx_head + off) & TCP_SND_BUF_MASK;
        let first = out.len().min(TCP_SND_BUF_SIZE - at);
        out[..first].copy_from_slice(&self.tx_buf[at..at + first]);
        let rest = out.len() - first;
        out[first..].copy_from_slice(&self.tx_buf[..rest]);
    }

    /// The window field for this connection's current free space.
    fn adv_window(&self) -> u16 {
        adv_window(rx_free_space(self), self.rcv_wscale)
    }

    /// Window for a segment that carries `self.ack`. A held ACK goes with it, and the right edge is remembered for `recv`.
    fn advertise(&mut self) -> u16 {
        let win = self.adv_window();
        if self.ack_pending { ack_count(ACKS_PIGGYBACK); }
        self.note_ack_sent(win);
        win
    }

    fn note_ack_sent(&mut self, win: u16) {
        self.ack_pending = false;
        self.ack_pushed  = false;
        self.ack_rx      = false;
        self.rcv_unacked = 0;
        let edge = self.ack.wrapping_add((win as u32) << self.rcv_wscale);
        // Only forward. A field rounded down by the scale must not pull the remembered edge back.
        if edge.wrapping_sub(self.rcv_adv) < 1u32 << 31 { self.rcv_adv = edge; }
    }

    /// The pure ACK this connection would send now, recorded as sent.
    fn take_ack(&mut self, now: u64) -> AckOut {
        let win = self.adv_window();
        let opts = self.seg_opts(now, true);
        self.note_ack_sent(win);
        AckOut {
            src: self.local_ip, dst: self.remote_ip, sp: self.local_port, dp: self.remote_port,
            seq: self.seq, ack: self.ack, win, opts,
        }
    }

    /// Hold the ACK. `rx` answers inbound data and the poll pass sends it. Otherwise it is a window update, sent by the timer or the next data ACK.
    fn hold_ack(&mut self, now: u64, pushed: bool, rx: bool) {
        if !self.ack_pending {
            self.ack_pending = true;
            self.ack_due = now.wrapping_add(TCP_DELACK_TICKS);
        }
        self.ack_pushed |= pushed;
        self.ack_rx     |= rx;
        ACK_HELD.store(true, core::sync::atomic::Ordering::Release);
    }
}

/// A pure ACK snapshotted under the TCP lock, sent after it is dropped.
struct AckOut {
    src: IpAddr, dst: IpAddr, sp: u16, dp: u16, seq: u32, ack: u32, win: u16,
    opts: Opts,
}

fn send_ack(mac: &[u8; 6], a: &AckOut) {
    let flags = TCP_ACK | a.opts.flags;
    #[cfg(feature = "qemu")]
    trace_tx(a.sp, &a.dst, a.dp, flags, a.seq, a.ack, &[]);
    send_segment_opts(mac, &a.src, &a.dst, a.sp, a.dp, flags, a.seq, a.ack, a.win,
                      a.opts.get(), &[], 0);
}

/// Options built under the lock and sent after it drops, plus ECE while a mark is owed (RFC 3168 §6.1.3).
#[derive(Clone, Copy)]
struct Opts {
    b: [u8; TCP_OPT_MAX],
    n: usize,
    flags: u8,
}

impl Opts {
    fn get(&self) -> &[u8] { &self.b[..self.n] }
}

/// Write NOP NOP + Timestamps at the start of `out`; the octets written.
fn put_ts(out: &mut [u8], tsval: u32, tsecr: u32) -> usize {
    out[..4].copy_from_slice(&[TCP_OPT_NOP, TCP_OPT_NOP, TCP_OPT_TS, TCP_OPT_TS_LEN]);
    out[4..8].copy_from_slice(&tsval.to_be_bytes());
    out[8..12].copy_from_slice(&tsecr.to_be_bytes());
    TS_OPT_SPACE
}

/// Send held ACKs. A poll pass sends inbound-data ACKs and any whose timer ran out. `tcp_tick` sends only the latter. How many left.
pub fn flush_held_acks(due_only: bool) -> usize {
    use core::sync::atomic::Ordering;
    if !ACK_HELD.swap(false, Ordering::AcqRel) { return 0; }
    let now = azos_time::now();
    const BATCH: usize = 4;
    // Slots read per lock hold, so the hold does not grow with the table.
    const SWEEP: usize = 64;
    let mut sent = 0usize;
    let mut still_held = false;
    let mut idx = 0usize;
    let len = capacity();
    while idx < len {
        // Up to BATCH ACKs per lock hold; none is sent with the lock held.
        let mut out: [Option<AckOut>; BATCH] = [const { None }; BATCH];
        let mut n = 0usize;
        let mac = {
            let mut t = TCP.lock();
            let mac = t.our_mac;
            let stop = (idx + SWEEP).min(len);
            while idx < stop && n < BATCH {
                let c = &mut t.conns[idx];
                idx += 1;
                if !c.ack_pending { continue; }
                if !matches!(c.state, TcpState::Established | TcpState::CloseWait
                             | TcpState::FinWait1 | TcpState::FinWait2) {
                    c.ack_pending = false;
                    continue;
                }
                if (due_only || !c.ack_rx) && (now.wrapping_sub(c.ack_due) as i64) < 0 {
                    still_held = true;
                    continue;
                }
                if due_only { timer_fired(c.ack_due, now); }
                out[n] = Some(c.take_ack(now));
                n += 1;
            }
            mac
        };
        for a in out[..n].iter().flatten() {
            send_ack(&mac, a);
            ack_count(if due_only { ACKS_TIMER } else { ACKS_PASS });
        }
        sent += n;
    }
    if still_held { ACK_HELD.store(true, Ordering::Release); }
    sent
}

impl TcpConn {

    /// Largest window this connection can advertise. Unscaled, 65535, so a peer that did not offer the option keeps that cost. Scaled, the whole ring.
    fn rcv_wnd_max(&self) -> u32 {
        ((TCP_WINDOW_SIZE as u32) << self.rcv_wscale).min(TCP_BUF_SIZE as u32)
    }
}

struct TcpLayer {
    conns:        ConnTable,
    our_mac:      [u8; 6],
    our_ip:       [u8; 4],
    /// Key of the index hash, drawn once with no lock held. No connection opens before it is set.
    ix_key:       Option<[u64; 2]>,
    /// Next offset into the ephemeral range. Drawn at interface initialization.
    eph_next:     u32,
    /// Per slot, for a listener: the unaccepted connections it holds ([`listen_backlog`]). Beside the table so a connection stays the size it is. Stale in any other state.
    backlogs:     [u16; TCP_MAX_CONNS],
    /// Last listener id handed out.
    listeners:    u32,
}

impl TcpLayer {
    const fn new() -> Self {
        TcpLayer {
            conns:        ConnTable { p: core::ptr::null_mut(), len: 0 },
            our_mac:      [0; 6],
            our_ip:       [0; 4],
            ix_key:       None,
            eph_next:     0,
            backlogs:     [0; TCP_MAX_CONNS],
            listeners:    0,
        }
    }

    /// A free slot, generation advanced. Every earlier [`TcpHandle`] for the slot is stale. The one place a slot changes hands.
    fn alloc(&mut self) -> Option<usize> {
        for i in 0..self.conns.len() {
            if self.conns[i].state == TcpState::Closed {
                #[cfg(not(feature = "tcp-handle-gen-canary"))]
                { self.conns[i].gen = self.conns[i].gen.wrapping_add(1); }
                self.conns[i].listener = 0;
                return Some(i);
            }
        }
        None
    }

    /// Whether `alloc` would find a slot.
    fn has_free_slot(&self) -> bool {
        self.conns.iter().any(|c| c.state == TcpState::Closed)
    }

    /// Whether a peer may take a slot. The last `TCP_OUTBOUND_RESERVE` free slots are for our own dials.
    fn has_inbound_slot(&self) -> bool {
        if cfg!(feature = "tcp-outbound-reserve-canary") {
            return self.has_free_slot();
        }
        self.conns.iter().filter(|c| c.state == TcpState::Closed).count() > OUTBOUND_RESERVE
    }

    /// [`TcpLayer::alloc`] for a connection a peer opened.
    fn alloc_inbound(&mut self) -> Option<usize> {
        if self.has_inbound_slot() { self.alloc() } else { None }
    }

    /// Listener `id` already holds as many connections nobody has accepted as its backlog allows. Never for 0, a connection of ours.
    fn accept_queue_full(&self, id: u32) -> bool {
        if id == 0 || cfg!(feature = "tcp-accept-backlog-canary") {
            return false;
        }
        let Some(l) = self.conns.iter().position(|c| c.state == TcpState::Listen && c.listener == id) else { return false };
        let cap = if cfg!(feature = "tcp-backlog-global-canary") { backlog::ACCEPT_BACKLOG } else { self.backlogs[l] as usize };
        self.conns.iter().filter(|c| c.waits_for(id)).count() >= cap
    }

    /// Id of the listener on `port` for this family.
    fn listener_id(&self, port: u16, v6: bool, remote: bool) -> Option<u32> {
        self.listener_for(port, v6, remote).map(|i| self.conns[i].listener)
    }

    /// The listener a segment may reach, `remote` when it came from the wire.
    fn listener_for(&self, port: u16, v6: bool, remote: bool) -> Option<usize> {
        self.find_listener(port, v6).filter(|&i| !ip::hidden(self.conns[i].node_only, remote))
    }

    /// The handle of slot `idx` as it stands now.
    fn handle(&self, idx: usize) -> TcpHandle {
        TcpHandle { slot: idx as u32, gen: self.conns[idx].gen }
    }

    /// Does `r` still name the connection it was issued for?
    #[inline]
    fn live(&self, r: Ref) -> bool {
        r.idx < self.conns.len() && r.gen.map_or(true, |g| self.conns[r.idx].gen == g)
    }

    /// The connection `r` names, or `None` when its slot was reissued since `r` was taken.
    #[inline]
    fn conn(&mut self, r: Ref) -> Option<&mut TcpConn> {
        if self.live(r) { Some(&mut self.conns[r.idx]) } else { None }
    }

    /// Slot `idx` if it still holds generation `gen` in `state`: what a timer pass read, released the lock over, and now writes back.
    fn still(&mut self, idx: usize, gen: u32, state: TcpState) -> Option<&mut TcpConn> {
        let c = &mut self.conns[idx];
        (c.gen == gen && c.state == state).then_some(c)
    }

    /// A free ephemeral port, or `None` when the range is taken. Any slot that is not `Closed` holds its port, `TimeWait` included.
    /// The cursor moves past every port handed out, so two connects never share a port (Linux `__inet_hash_connect`).
    fn ephemeral_port(&mut self, exclude: Option<u16>) -> Option<u16> {
        let span = EPHEMERAL_SPAN;
        for _ in 0..span {
            let p = EPHEMERAL_MIN.wrapping_add((self.eph_next % span) as u16);
            #[cfg(not(feature = "tcp-ephemeral-port-canary"))]
            { self.eph_next = self.eph_next.wrapping_add(1); }
            if Some(p) == exclude { continue; }
            #[cfg(not(feature = "tcp-ephemeral-port-canary"))]
            if self.conns.iter().any(|c| c.state != TcpState::Closed && c.local_port == p) {
                continue;
            }
            return Some(p);
        }
        None
    }
}

/// Lowest port of the ephemeral range (`CONFIG_TCP_EPHEMERAL_PORT_MIN`).
pub const EPHEMERAL_MIN: u16 = azos_limits::TCP_EPHEMERAL_PORT_MIN as u16;
/// Highest port of the ephemeral range (`CONFIG_TCP_EPHEMERAL_PORT_MAX`).
pub const EPHEMERAL_MAX: u16 = azos_limits::TCP_EPHEMERAL_PORT_MAX as u16;
const _: () = assert!(azos_limits::TCP_EPHEMERAL_PORT_MAX <= 65535
    && EPHEMERAL_MIN != 0 && EPHEMERAL_MIN <= EPHEMERAL_MAX,
    "CONFIG_TCP_EPHEMERAL_PORT_MIN must be in 1..=CONFIG_TCP_EPHEMERAL_PORT_MAX <= 65535");
/// Ports in the ephemeral range.
const EPHEMERAL_SPAN: u32 = EPHEMERAL_MAX as u32 - EPHEMERAL_MIN as u32 + 1;

/// A connection as its owner holds it: slot and generation (`TcpConn::gen`).
/// A handle whose slot was reissued is a no-op. A bare slot index is not: closing it after a wait closes whoever holds it then.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TcpHandle {
    slot: u32,
    gen:  u32,
}

/// A slot, and the generation to check when the caller holds one. A bare `usize` checks nothing. A [`TcpHandle`] checks at every lock hold.
#[derive(Clone, Copy)]
pub(crate) struct Ref {
    idx: usize,
    gen: Option<u32>,
}

impl From<usize> for Ref {
    fn from(idx: usize) -> Ref { Ref { idx, gen: None } }
}

impl From<TcpHandle> for Ref {
    fn from(h: TcpHandle) -> Ref { Ref { idx: h.slot as usize, gen: Some(h.gen) } }
}

const INDEX_LEN: usize = index::len_for(TCP_MAX_CONNS);

/// Bytes of the connection slots followed by their fixed-size demux index.
pub const fn conn_table_bytes(len: usize) -> usize {
    len * core::mem::size_of::<TcpConn>() + core::mem::size_of::<index::Index<INDEX_LEN>>()
}

const _: () = assert!(core::mem::align_of::<TcpConn>() >= core::mem::align_of::<index::Index<INDEX_LEN>>());

/// Where the table is. Empty until the first lock of [`TCP`].
struct ConnTable {
    p: *mut TcpConn,
    len: usize,
}

// SAFETY: reached only under the `TCP` lock.
unsafe impl Send for ConnTable {}

impl ConnTable {
    fn table(&self) -> Option<(&[TcpConn], &index::Index<INDEX_LEN>)> {
        if self.p.is_null() { return None; }
        // SAFETY: the source supplies len zeroed slots followed by the aligned index;
        // the run lives for the kernel's lifetime and is accessed under TCP's lock.
        unsafe {
            Some((core::slice::from_raw_parts(self.p, self.len), &*self.p.add(self.len).cast()))
        }
    }

    fn table_mut(&mut self) -> Option<(&mut [TcpConn], &mut index::Index<INDEX_LEN>)> {
        if self.p.is_null() { return None; }
        // SAFETY: as above; the slots and index are disjoint and exclusively borrowed.
        unsafe {
            Some((core::slice::from_raw_parts_mut(self.p, self.len), &mut *self.p.add(self.len).cast()))
        }
    }
}

impl core::ops::Deref for ConnTable {
    type Target = [TcpConn];
    fn deref(&self) -> &[TcpConn] {
        self.table().map_or(&[], |(c, _)| c)
    }
}

impl core::ops::DerefMut for ConnTable {
    fn deref_mut(&mut self) -> &mut [TcpConn] {
        self.table_mut().map_or(&mut [], |(c, _)| c)
    }
}

static CONN_SOURCE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static CONN_LEN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Set at boot. The source must supply a permanent, aligned, zeroed run of
/// `conn_table_bytes(len)` bytes, or null on failure.
pub fn set_conn_source(f: fn(usize) -> *mut TcpConn) {
    CONN_SOURCE.store(f as usize, core::sync::atomic::Ordering::Relaxed);
}

#[cfg(not(target_os = "none"))]
fn fallback_conns() -> *mut TcpConn {
    #[repr(C)]
    struct Storage {
        _align: [TcpConn; 0],
        bytes: [u8; conn_table_bytes(TCP_MAX_CONNS)],
    }
    struct Host(core::cell::UnsafeCell<Storage>);
    // SAFETY: handed out to the one `TCP` table.
    unsafe impl Sync for Host {}
    static HOST: Host = Host(core::cell::UnsafeCell::new(Storage {
        _align: [], bytes: [0; conn_table_bytes(TCP_MAX_CONNS)],
    }));
    HOST.0.get().cast()
}
#[cfg(target_os = "none")]
fn fallback_conns() -> *mut TcpConn { core::ptr::null_mut() }

fn conns_source(len: usize) -> *mut TcpConn {
    let f = CONN_SOURCE.load(core::sync::atomic::Ordering::Relaxed);
    if f == 0 { return fallback_conns(); }
    // SAFETY: stored by `set_conn_source` from a `fn(usize) -> *mut TcpConn`.
    let f: fn(usize) -> *mut TcpConn = unsafe { core::mem::transmute(f) };
    f(len)
}

/// The zeroed run is made with no lock held. Publish its length with its pointer.
static CONNS: azos_sync::once_obj::OnceObj<TcpConn> = azos_sync::once_obj::OnceObj::new();

fn get_conns(len: usize) -> *mut TcpConn {
    CONNS.get(|| {
        let p = conns_source(len);
        if !p.is_null() {
            CONN_LEN.store(len, core::sync::atomic::Ordering::Relaxed);
        }
        p
    })
}

/// Make the table before the first lock of [`TCP`]. False when the memory is
/// not there or the requested length does not match the provisioned table.
pub fn provision(len: usize) -> bool {
    len != 0 && len <= TCP_MAX_CONNS && !get_conns(len).is_null()
        && CONN_LEN.load(core::sync::atomic::Ordering::Relaxed) == len
}

/// The provisioned capacity, zero before successful provisioning.
pub fn capacity() -> usize {
    if CONNS.peek().is_null() { 0 } else { CONN_LEN.load(core::sync::atomic::Ordering::Relaxed) }
}

struct TcpCell(SpinLock<TcpLayer>);

impl TcpCell {
    #[inline]
    #[track_caller]
    fn lock(&self) -> azos_sync::SpinLockGuard<'_, TcpLayer> {
        let p = get_conns(TCP_MAX_CONNS);
        let key = if IX_KEYED.load(core::sync::atomic::Ordering::Acquire) { None } else { draw_index_key() };
        let mut g = self.0.lock();
        if g.conns.p.is_null() && !p.is_null() { g.conns = ConnTable { p, len: capacity() }; }
        // Set once, under the lock and before any entry, so no entry is ever hashed under another key.
        if let (Some(k), None) = (key, g.ix_key) {
            g.ix_key = Some(k);
            IX_KEYED.store(true, core::sync::atomic::Ordering::Release);
        }
        g
    }
}

static TCP: TcpCell = TcpCell(SpinLock::new(TcpLayer::new()));

/// RFC 6528: `ISN = M + F(4-tuple, secret)`. `F` is HMAC-SHA256. Only the low 32 bits are the ISN, so a preimage costs a guess.
/// The next 32 bits are the Timestamps offset (RFC 7323 §7.1). Neither value says anything about the other.
fn generate_isn(src_ip: &IpAddr, dst_ip: &IpAddr, src_port: u16, dst_port: u16) -> (u32, u32) {
    let sp = src_port.to_be_bytes();
    let dp = dst_port.to_be_bytes();
    let (secret, _) = isn_key();
    let mac = azos_crypto::hkdf::hmac_sha256(
        &secret,
        &[src_ip.octets(), &sp[..], dst_ip.octets(), &dp[..]],
    );
    let h = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
    let ts_off = u32::from_le_bytes([mac[4], mac[5], mac[6], mac[7]]);

    // Time, so the same 4-tuple does not repeat an ISN within a boot.
    let ticks = azos_time::now();
    (h.wrapping_add(ticks as u32), ts_off)
}

/// Kconfig `TCP_SYNCOOKIES`: a listener whose half-open slots are all taken
/// answers a SYN with a cookie instead of reaping its oldest half-open slot.
const TCP_SYNCOOKIES: bool = azos_limits::TCP_SYNCOOKIES;

/// Inbound segments dropped because the listener's accept queue was full, and
/// because no slot was left outside the outbound reserve.
static QUEUE_FULL_DROPS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static NO_SLOT_DROPS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// `(accept queue full, no inbound slot)` since boot.
pub fn inbound_drop_stats() -> (u32, u32) {
    use core::sync::atomic::Ordering::Relaxed;
    (QUEUE_FULL_DROPS.load(Relaxed), NO_SLOT_DROPS.load(Relaxed))
}

/// Count an inbound segment dropped for want of a queue place (`queue`) or a
/// slot, and record it, rate-limited, as a packet refusal.
fn inbound_dropped(queue: bool, local: &IpAddr, remote: &IpAddr, lport: u16, rport: u16) {
    use core::sync::atomic::Ordering::Relaxed;
    if cfg!(feature = "tcp-inbound-drop-silent-canary") { return; }
    (if queue { &QUEUE_FULL_DROPS } else { &NO_SLOT_DROPS }).fetch_add(1, Relaxed);
    let word = |a: &IpAddr| {
        let o = a.octets();
        let at = o.len() - 4;
        u32::from_be_bytes([o[at], o[at + 1], o[at + 2], o[at + 3]])
    };
    crate::filter::refused_flow(
        crate::filter::Hook::Ingress, crate::filter::Verdict::Drop, 6, remote.is_v6(),
        word(remote), word(local), rport, lport,
    );
}

/// Kconfig `TCP_OUTBOUND_RESERVE`: free slots no inbound handshake may take.
const OUTBOUND_RESERVE: usize = azos_limits::TCP_OUTBOUND_RESERVE as usize;

/// What a peer's SYN or SYN-ACK offered.
#[derive(Clone, Copy)]
struct SynOptions {
    /// Advertised MSS, floored; `TCP_DEFAULT_REMOTE_MSS` if absent.
    mss:     u16,
    /// Window Scale shift, clamped to `TCP_WSCALE_MAX`; `None` if absent.
    wscale:  Option<u8>,
    /// SACK-Permitted was present.
    sack_ok: bool,
    /// The Timestamps option's TSval; `None` if absent.
    ts:      Option<u32>,
}

/// Which options a SYN or SYN-ACK we send carries, beyond the MSS every one of
/// them has.
#[derive(Clone, Copy)]
struct SynOffer {
    wscale: bool,
    sack:   bool,
    /// Timestamps, with this TSval and TSecr.
    ts:     Option<(u32, u32)>,
}

impl SynOffer {
    /// An active open offers everything this build has. The SYN-ACK decides what sticks. `tsval` is our clock when timestamps are on.
    const fn all(tsval: u32) -> SynOffer {
        SynOffer { wscale: true, sack: true, ts: if TCP_TIMESTAMPS { Some((tsval, 0)) } else { None } }
    }
}

/// Options of a SYN or SYN-ACK. The first MSS wins. A malformed option stops the walk, so a truncated one cannot switch scaling on.
fn parse_syn_options(data: &[u8], hdr_len: usize) -> SynOptions {
    let mut out = SynOptions { mss: TCP_DEFAULT_REMOTE_MSS, wscale: None, sack_ok: false, ts: None };
    if hdr_len <= TCP_HDR_MIN || data.len() < hdr_len {
        return out;
    }
    let opts = &data[TCP_HDR_MIN..hdr_len];
    let mut mss_seen = false;
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            TCP_OPT_EOL => break,
            TCP_OPT_NOP => { i += 1; }
            TCP_OPT_MSS if !mss_seen => {
                if i + (TCP_OPT_MSS_LEN as usize) <= opts.len()
                    && opts[i + 1] == TCP_OPT_MSS_LEN
                {
                    let mss = u16::from_be_bytes([opts[i + 2], opts[i + 3]]);
                    // An advertised MSS of 0 makes `send_data` return 0 forever. 64 is Linux `tcp_min_snd_mss`.
                    out.mss = mss.max(64);
                    mss_seen = true;
                    i += TCP_OPT_MSS_LEN as usize;
                    continue;
                }
                break;
            }
            TCP_OPT_WSCALE if out.wscale.is_none() => {
                if i + (TCP_OPT_WSCALE_LEN as usize) <= opts.len()
                    && opts[i + 1] == TCP_OPT_WSCALE_LEN
                {
                    // RFC 7323 §2.3: a shift above 14 is used as 14.
                    out.wscale = Some(opts[i + 2].min(TCP_WSCALE_MAX));
                    i += TCP_OPT_WSCALE_LEN as usize;
                    continue;
                }
                break;
            }
            TCP_OPT_SACK_PERM if !out.sack_ok => {
                if i + (TCP_OPT_SACK_PERM_LEN as usize) <= opts.len()
                    && opts[i + 1] == TCP_OPT_SACK_PERM_LEN
                {
                    out.sack_ok = true;
                    i += TCP_OPT_SACK_PERM_LEN as usize;
                    continue;
                }
                break;
            }
            TCP_OPT_TS if out.ts.is_none() => {
                if i + (TCP_OPT_TS_LEN as usize) <= opts.len()
                    && opts[i + 1] == TCP_OPT_TS_LEN
                {
                    out.ts = Some(u32::from_be_bytes([opts[i + 2], opts[i + 3],
                                                      opts[i + 4], opts[i + 5]]));
                    i += TCP_OPT_TS_LEN as usize;
                    continue;
                }
                break;
            }
            _ => {
                // Unknown, or a repeat. Skip by the length byte.
                if i + 1 >= opts.len() { break; }
                let opt_len = opts[i + 1] as usize;
                if opt_len < 2 { break; } // malformed
                i += opt_len;
                continue;
            }
        }
    }
    out
}

/// Value of the first option of `kind`, without kind and length. The walk stops at EOL or a bad length, and nothing past that is believed.
fn find_option(opts: &[u8], kind: u8) -> Option<&[u8]> {
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            TCP_OPT_EOL => return None,
            TCP_OPT_NOP => { i += 1; continue; }
            _ => {}
        }
        if i + 1 >= opts.len() { return None; }
        let len = opts[i + 1] as usize;
        if len < 2 || i + len > opts.len() { return None; }
        if opts[i] == kind { return Some(&opts[i + 2..i + len]); }
        i += len;
    }
    None
}

/// (TSval, TSecr), or `None` when the segment has none or a malformed one.
fn parse_ts(opts: &[u8]) -> Option<(u32, u32)> {
    let v = find_option(opts, TCP_OPT_TS)?;
    if v.len() != TCP_OPT_TS_LEN as usize - 2 { return None; }
    Some((u32::from_be_bytes([v[0], v[1], v[2], v[3]]), u32::from_be_bytes([v[4], v[5], v[6], v[7]])))
}

/// `ack` inside `[SND.UNA - MAX.SND.WND, SND.NXT]` (RFC 5961 §5.2), inclusive. A window update carries `SND.UNA`. The slack of one window covers segments still in flight.
fn ack_acceptable(ack: u32, snd_una: u32, snd_nxt: u32) -> bool {
    let lower = snd_una.wrapping_sub(TCP_WINDOW_SIZE as u32);
    ack.wrapping_sub(lower) <= snd_nxt.wrapping_sub(lower)
}

/// An ACK of something we could have sent, after our FIN (RFC 9293 §3.10.7.4, RFC 5961 §5). `seq` does not count the FIN, so the limit is one past it.
fn ack_credible(r: Ref, flags: u8, ack_num: u32) -> bool {
    if flags & TCP_ACK == 0 { return false; }
    let mut t = TCP.lock();
    let Some(c) = t.conn(r) else { return false };
    ack_acceptable(ack_num, c.snd_una, c.seq.wrapping_add(1))
}

/// RFC 793 §3.3 for a synchronised connection, every segment. The window is `rcv_wnd_max`, so a retransmission overlapping RCV.NXT is kept.
/// A zero-length segment at `RCV.NXT - 1` (keep-alive, persist) is not acceptable. The caller ACKs it (RFC 793 §3.9).
fn segment_acceptable(seq_num: u32, seg_len: usize, rcv_nxt: u32, rcv_wnd: u32) -> bool {
    if seq_in_window(seq_num, rcv_nxt, rcv_wnd) {
        return true;
    }
    seg_len > 0
        && seq_in_window(seq_num.wrapping_add(seg_len as u32 - 1), rcv_nxt, rcv_wnd)
}

/// Update SRTT, RTTVAR, and RTO from one sample.
fn update_rtt(conn: &mut TcpConn, measured_ticks: u64) {
    let r = measured_ticks * RTT_SCALE; // scale to fixed-point

    if !conn.rtt_measured {
        // First sample (RFC 6298 §2.2). Keyed on the flag: a 0-tick sample is still a measurement.
        conn.srtt   = r;
        conn.rttvar = r / 2;
        conn.rtt_measured = true;
    } else {
        let diff = if conn.srtt > r { conn.srtt - r } else { r - conn.srtt };
        conn.rttvar = (conn.rttvar * (RTTVAR_BETA_INV - 1) + diff) / RTTVAR_BETA_INV;

        conn.srtt = (conn.srtt * (SRTT_ALPHA_INV - 1) + r) / SRTT_ALPHA_INV;
    }

    // SRTT + max(G, 4*RTTVAR, floor). G is below the floor; RFC 6298 §2.3 still writes it.
    let rttvar_component = conn.rttvar * 4 / RTT_SCALE;
    let floor = CLOCK_GRANULARITY_TICKS.max(RTO_VAR_FLOOR_MS * TICKS_PER_MS);
    let k_rttvar = if rttvar_component > floor { rttvar_component } else { floor };
    let rto = conn.srtt / RTT_SCALE + k_rttvar;

    let rto_min = RTO_MIN_MS * TICKS_PER_MS;
    let rto_max = RTO_MAX_MS * TICKS_PER_MS;
    conn.rto_ticks = if rto < rto_min {
        rto_min
    } else if rto > rto_max {
        rto_max
    } else {
        rto
    };
}

/// Configure the TCP layer with our addresses.
pub fn init(mac: [u8; 6], ip: [u8; 4]) {
    isn_secret_from_pool(true);
    let mut eph = [0; 4];
    crate::net_random_fill(&mut eph);
    let mut t = TCP.lock();
    t.eph_next = u32::from_le_bytes(eph);
    t.our_mac = mac;
    t.our_ip  = ip;
}

/// New local address. Every checksum uses this copy. A stale one fails every checksum. Live slots keep the endpoints they opened with.
pub fn set_our_ip(ip: [u8; 4]) {
    let mut t = TCP.lock();
    t.our_ip = ip;
}

/// Does a connection or listener of ours use local `port`?
pub(crate) fn port_in_use(port: u16) -> bool {
    TCP.lock().conns.iter().any(|c| c.state != TcpState::Closed && c.local_port == port)
}

/// Listen on `port`. Returns the slot index or -1. By slot: for this crate's
/// host tests; everything else holds a [`TcpHandle`] ([`TcpHandle::listen`]).
#[allow(dead_code, reason = "only cfg(test) drives the slot-index listener")]
pub(crate) fn listen(port: u16) -> i32 {
    listen_h(port, false, false, 0).map_or(-1, |h| h.slot as i32)
}

/// A listener of one family: it takes connections to any address of that
/// family. An IPv4 listener holds our IPv4 address, an IPv6 one the
/// unspecified address `::`, which also says which family it is. `None` when
/// another listener of the family holds `port` (a second one would never see a
/// connection), or when no slot is free.
fn listen_h(port: u16, v6: bool, node_only: bool, backlog: usize) -> Option<TcpHandle> {
    let mut t = TCP.lock();
    let ip = if v6 { IpAddr::V6([0; 16]) } else { IpAddr::V4(t.our_ip) };
    if !cfg!(feature = "listen-dup-canary") && t.find_listener(port, v6).is_some() {
        return None;
    }
    // A listener is not a dial of ours: it leaves the outbound reserve alone.
    let idx = t.alloc_inbound()?;
    t.conns[idx].state      = TcpState::Listen;
    t.conns[idx].local_ip   = ip;
    t.conns[idx].local_port = port;
    t.conns[idx].remote_ip  = if v6 { IpAddr::V6([0; 16]) } else { IpAddr::V4([0; 4]) };
    t.conns[idx].remote_port = 0;
    t.backlogs[idx]         = listen_backlog(backlog);
    t.listeners = t.listeners.wrapping_add(1).max(1);
    t.conns[idx].listener   = t.listeners;
    t.conns[idx].node_only  = node_only;
    if !t.index(idx) { return None; }
    Some(t.handle(idx))
}


/// Start a connection. The index, or -1. Not established until `Established`.
/// -1 also when another slot holds the 4-tuple outside `TimeWait`. Does not block on ARP: a queued SYN can be retransmitted before it leaves. [`connect_with_yield`] resolves first.
/// `src_port == 0` picks an ephemeral port under the same lock hold. -1 when the range is exhausted.
#[allow(dead_code, reason = "only cfg(test) drives the slot-index connector")]
pub(crate) fn connect<A: Into<IpAddr>>(dst_ip: A, dst_port: u16, src_port: u16) -> i32 {
    connect_h(dst_ip, dst_port, src_port).map_or(-1, |h| h.slot as i32)
}

fn connect_h<A: Into<IpAddr>>(dst_ip: A, dst_port: u16, src_port: u16) -> Option<TcpHandle> {
    let dst_ip: IpAddr = dst_ip.into();
    // Drawing the key takes the pool's lock. Not while the connection table is held.
    if !cfg!(feature = "tcp-isn-draw-under-lock-canary") { isn_secret_ready(); }
    let mut t = TCP.lock();
    // Our address towards this destination. IPv6 is the one `ipv6` picks. None before `ipv6_init`.
    let ip = match dst_ip {
        IpAddr::V4(_) => IpAddr::V4(t.our_ip),
        IpAddr::V6(d) => {
            if !ipv6::ipv6_ready() { return None; }
            IpAddr::V6(ipv6::ipv6_source_for(&d)?)
        }
    };
    let mac = t.our_mac;
    // A looped-back SYN with identical endpoints would complete a simultaneous open with itself.
    let src_port = if src_port == 0 { t.ephemeral_port((ip == dst_ip).then_some(dst_port))? } else { src_port };

    // A live connection already holds this 4-tuple (RFC 793 §2.7, §3.9). A second slot would not be the one `find_conn` returns. TIME-WAIT is reclaimed below.
    for c in t.conns.iter() {
        if c.state != TcpState::Closed
            && c.state != TcpState::Listen
            && c.state != TcpState::TimeWait
            && c.local_ip == ip
            && c.local_port == src_port
            && c.remote_ip == dst_ip
            && c.remote_port == dst_port
        {
            return None;
        }
    }

    // TIME-WAIT for this 4-tuple is reclaimed. The new ISS sits past the previous connection's sequences and past the RCV.NXT a peer compares a SYN against (RFC 1122 §4.2.2.13, RFC 6191).
    let mut iss_floor: Option<u32> = None;
    for c in t.conns.iter_mut() {
        if c.state == TcpState::TimeWait
            && c.local_ip == ip
            && c.local_port == src_port
            && c.remote_ip == dst_ip
            && c.remote_port == dst_port
        {
            iss_floor = Some(c.seq.wrapping_add(1));
            c.state = TcpState::Closed;
            c.clear_send_queue();
        }
    }

    let idx = t.alloc()?;
    let h = t.handle(idx);
    if cfg!(feature = "tcp-isn-draw-under-lock-canary") { isn_secret_ready(); }
    let (mut seq, ts_off) = generate_isn(&ip, &dst_ip, src_port, dst_port);
    if let Some(floor) = iss_floor {
        if !seq_lt(floor, seq) {
            seq = floor.wrapping_add(1);
        }
    }
    t.conns[idx].state       = TcpState::SynSent;
    t.conns[idx].local_ip    = ip;
    t.conns[idx].local_port  = src_port;
    t.conns[idx].remote_ip   = dst_ip;
    t.conns[idx].remote_port = dst_port;
    if !t.index(idx) { return None; }
    t.conns[idx].ack         = 0;
    t.conns[idx].reset_conn_state();
    t.conns[idx].set_iss(seq);
    t.conns[idx].ts_off = ts_off;
    let tsval = t.conns[idx].ts_val(azos_time::now());
    // A SYN to our own address is answered before `send_syn_segment` returns, by code that takes this lock.
    drop(t);
    send_syn_segment(&mac, &ip, &dst_ip, src_port, dst_port, ECN_SETUP_SYN, seq, 0,
                     SynOffer::all(tsval));
    // The SYN's retransmission needs `tcp_tick`, and this runs in the
    // caller's context, not the poller's: tell the poller.
    timer_kick();
    Some(h)
}

/// [`connect`] after the peer's MAC is cached. A queued SYN can be retransmitted before it leaves. Falls back after [`CONNECT_ARP_BUDGET_US`].
#[expect(dead_code, reason = "the slot-index connector is retained alongside the handle-based ARP retry API")]
pub(crate) fn connect_with_yield<A: Into<IpAddr>, F: FnMut()>(
    dst_ip:   A,
    dst_port: u16,
    src_port: u16,
    yield_fn: F,
) -> i32 {
    connect_with_yield_h(dst_ip, dst_port, src_port, yield_fn).map_or(-1, |h| h.slot as i32)
}

fn connect_with_yield_h<A: Into<IpAddr>, F: FnMut()>(
    dst_ip:   A,
    dst_port: u16,
    src_port: u16,
    mut yield_fn: F,
) -> Option<TcpHandle> {
    let dst_ip: IpAddr = dst_ip.into();
    // Copy the addresses out so the ARP request does not hold `TCP.lock`.
    let (our_mac, our_ip) = { let t = TCP.lock(); (t.our_mac, t.our_ip) };

    // A timeout still calls `connect`. IPv6 has no ARP.
    if let IpAddr::V4(d) = dst_ip {
        let _ = resolve_peer_mac(&our_mac, &our_ip, &d, CONNECT_ARP_BUDGET_US, &mut yield_fn);
    }

    connect_h(dst_ip, dst_port, src_port)
}

/// µs to wait for the peer MAC before a DATA segment: one `companion_client` period (50 ms). `rt_motor_task` SAFE-STOPs after 500 ms. `ip::send` already queues an ARP miss.
pub const SEND_ARP_BUDGET_US: u64 = 50_000;

/// Same, for `connect`. Larger: no control loop is waiting on it.
pub const CONNECT_ARP_BUDGET_US: u64 = 500_000;

/// Iteration cap for [`resolve_peer_mac`] if the timer stops. The deadline is the real bound.
pub const ARP_RESOLVE_SPIN_CAP: u32 = 5_000_000;

/// [`send_data`] after an IPv4 MAC lookup. An ARP miss still sends: a negative is a dead connection, and a queued miss is not.
pub(crate) fn send_data_with_yield<F: FnMut()>(r: impl Into<Ref>, data: &[u8], mut yield_fn: F) -> i32 {
    let r = r.into();
    let (our_mac, our_ip, dst_ip) = {
        let t = TCP.lock();
        if !t.live(r) { return -1; }
        (t.our_mac, t.our_ip, t.conns[r.idx].remote_ip)
    };
    // IPv6 has no ARP; its frames leave without a resolution step.
    let IpAddr::V4(dst_ip) = dst_ip else { return send_data(r, data) };
    // A timeout still sends. This survives a slow reply; it does not promise one.
    let _ = resolve_peer_mac(&our_mac, &our_ip, &dst_ip, SEND_ARP_BUDGET_US, &mut yield_fn);
    send_data(r, data)
}

/// Wait up to `budget_us` for the peer MAC. A yield count is not a stall bound. True if the cache has it when this stops.
fn resolve_peer_mac<F: FnMut()>(
    our_mac: &[u8; 6], our_ip: &[u8; 4], dst_ip: &[u8; 4],
    budget_us: u64, mut yield_fn: F,
) -> bool {
    if ip::loopback_endpoint(our_mac, our_ip, dst_ip).is_some() { return true; }
    // Solicited and fresh only: an unsolicited entry would aim the SYN at a forger. Stale gets a unicast re-check (`ARP_REACHABLE_TICKS`).
    if crate::arp::lookup_solicited_verified(our_mac, our_ip, dst_ip).is_some() { return true; }
    // Arm before the request leaves, so the reply can wake this task.
    let armed = crate::wait::ARP_WAITERS.arm();
    crate::arp::send_request(our_mac, our_ip, dst_ip);

    let freq = azos_time::TIMER_FREQ;
    let deadline_ticks = budget_us.saturating_mul(freq) / 1_000_000;
    let start = azos_time::now();
    let mut spins: u32 = 0;
    loop {
        if crate::arp::lookup_solicited_verified(our_mac, our_ip, dst_ip).is_some() {
            #[cfg(feature = "arp-timing")]
            {
                let el = azos_time::now().wrapping_sub(start);
                azos_records::kprintln!("[ARPTIME] resolved in {} us ({} spins)",
                    el.saturating_mul(1_000_000) / freq, spins);
            }
            return true;
        }
        if azos_time::now().wrapping_sub(start) >= deadline_ticks {
            #[cfg(feature = "arp-timing")]
            azos_records::kprintln!("[ARPTIME] gave up after {} us ({} spins)",
                budget_us, spins);
            return false;
        }
        if spins >= ARP_RESOLVE_SPIN_CAP {
            return false;   // clock is not advancing; do not hang here
        }
        armed.wait(start.wrapping_add(deadline_ticks), &mut yield_fn);
        spins += 1;
    }
}

/// One segment. Returns bytes that left, 0 to retry, or -1 if the connection cannot send. A negative is fatal to callers, so it never means queued.
/// In flight is `min(cwnd, peer window)` minus bytes already out (RFC 793 §3.7, RFC 5681 §3.1). Each byte is copied into the send ring once.
pub(crate) fn send_data(r: impl Into<Ref>, data: &[u8]) -> i32 {
    let r = r.into();
    let n = send_data_inner(r, data);
    // The first byte in flight starts the retransmission timer.
    if n > 0 { note_conn(r.idx); }
    n
}

fn send_data_inner(r: Ref, data: &[u8]) -> i32 {
    let idx = r.idx;
    let now = azos_time::now();
    // One lock hold for the reserve and the copy: two senders must not both take the same SND.NXT.
    let (mac, ip, start, n, ack_val, dst_ip, src_port, dst_port, our_win, opts, flags, ecn) = {
        let mut t = TCP.lock();
        if !t.live(r) { return -1; }
        let (mac, ip) = (t.our_mac, t.conns[idx].local_ip);
        let c = &mut t.conns[idx];
        // RFC 1122 §4.2.2.13: CloseWait still sends until this side calls `close`.
        if c.state != TcpState::Established && c.state != TcpState::CloseWait { return -1; }

        // Window closed. The persist timer reopens it. The caller retries.
        if c.remote_window == 0 { return 0; }

        let flight = c.flight() as usize;
        let usable = if c.recovery == Recovery::Sack {
            // RFC 6675 NextSeg (2): new data only after rule (1), and only while `cwnd - pipe` fits one segment. A lost range still waiting goes first.
            let smss = c.smss();
            let room = c.cwnd.saturating_sub(sack_pipe(c, smss));
            if room < smss { return 0; }
            if sack_next_seg(c, smss, false).is_some() {
                drop(t);
                retransmit(r, &mac, &ip, Resend::SackLost);
                return 0;
            }
            (room as usize).min(
                (c.remote_window as usize).min(TCP_SND_BUF_SIZE).saturating_sub(flight),
            )
        } else {
            let window = (c.cwnd as usize)
                .min(c.remote_window as usize)
                .min(TCP_SND_BUF_SIZE);
            window.saturating_sub(flight)
        };
        let want = data.len().min(c.smss() as usize);
        let n = want.min(usable);
        if n == 0 { return 0; }
        // RFC 1122 §4.2.3.4: with data in flight, skip a sliver when the caller has a full segment. Nothing in flight means send what fits.
        if n < want && flight != 0 { return 0; }

        let start = c.seq;
        c.tx_write(flight, &data[..n]);
        c.seq = start.wrapping_add(n as u32);
        if flight == 0 {
            // RFC 6298 §5.1: start the timer when data goes out and none was outstanding.
            c.retx_time  = now;
            c.retx_count = 0;
        }
        // With timestamps every ACK of new data is a sample, so nothing here needs timing.
        if !c.rtt_on && !c.ts_ok {
            c.rtt_on   = true;
            c.rtt_seq  = c.seq;
            c.rtt_time = now;
        }
        c.last_activity = now;
        let opts = c.seg_opts(now, false);
        // New data: ECT(0) on an ECN connection (RFC 3168 §6.1.2), and CWR on
        // the first segment after a reaction to an echo.
        let flags = TCP_ACK | opts.flags | if c.ecn_cwr { TCP_CWR } else { 0 };
        c.ecn_cwr = false;
        let ecn = if c.ecn_ok { ip::ECN_ECT0 } else { 0 };
        (mac, ip, start, n, c.ack, c.remote_ip, c.local_port, c.remote_port, c.advertise(), opts,
         flags, ecn)
    };
    let send_data_slice = &data[..n];

    // Live window, not `TCP_WINDOW_SIZE`. The peer trusts the latest number, so a data segment after a tight ACK must not reopen a full buffer (RFC 7323 scaling makes the constant worse).
    // The bytes on the wire are the caller's, already in the ring.
    let result = send_segment_with_window(&mac, &ip, &dst_ip, src_port, dst_port,
                                          flags, start, ack_val, send_data_slice,
                                          our_win, opts.get(), ecn);
    if result == 0 {
        return n as i32;
    }

    // The segment did not leave. Roll the reservation back so -1 means nothing of this call is in the stream. Only valid if nothing was appended past it and SND.UNA has not entered it.
    let end = start.wrapping_add(n as u32);
    let mut t = TCP.lock();
    // Slot reused while the lock was dropped. Leave the new owner alone.
    if !t.live(r) { return -1; }
    let c = &mut t.conns[idx];
    // The ACK this segment carried never left. Hold it again, and a CWR it carried, for the next send.
    c.hold_ack(now, false, true);
    if flags & TCP_CWR != 0 { c.ecn_cwr = true; }
    if c.seq == end && seq_le(c.snd_una, start) {
        c.seq = start;
        if seq_lt(start, c.rtx_next) {
            c.rtx_next = start;
        }
        if c.rtt_on && c.rtt_seq == end {
            c.rtt_on = false;
        }
        // A full transmit ring takes nothing for now, like a full window.
        return if result == ip::SEND_FULL { 0 } else { -1 };
    }
    // The bytes are queued. -1 here would make the caller send them twice.
    n as i32
}

/// Yields [`send_all_with_yield`] takes before giving up. Milliseconds each under QEMU TCG, far less on hardware.
pub const SEND_ALL_MAX_YIELDS: u32 = 10_000;

/// Is anything this connection sent still unacknowledged (SND.UNA != SND.NXT)?
pub(crate) fn is_unacked(r: impl Into<Ref>) -> bool {
    let r = r.into();
    let t = TCP.lock();
    t.live(r) && t.conns[r.idx].flight() != 0
}

/// Push `data` through [`send_data`] without waiting for ACKs. Yields only when that returns 0. Returns bytes handed to the wire, not acknowledged.
pub(crate) fn send_all_with_yield<F: FnMut()>(
    r: impl Into<Ref>,
    data: &[u8],
    mut yield_fn: F,
) -> usize {
    let r = r.into();
    let mut sent_total: usize = 0;
    let mut yields: u32 = 0;
    // One TX batch per run, flushed around every yield so a parked task does not hold frames.
    let mut batch = crate::net_tx_batch_begin();
    while sent_total < data.len() && yields < SEND_ALL_MAX_YIELDS {
        let n = send_data(r, &data[sent_total..]);
        if n < 0 {
            break;
        }
        if n == 0 {
            crate::net_tx_batch_end(batch);
            yield_fn();
            batch = crate::net_tx_batch_begin();
            yields += 1;
            continue;
        }
        sent_total += n as usize;
    }
    crate::net_tx_batch_end(batch);
    sent_total
}

/// Iteration cap for [`send_all_until`] if the timer stops. The deadline is the real bound.
pub const SEND_ALL_UNTIL_SPIN_CAP: u32 = 5_000_000;

/// [`send_all_with_yield`] bounded by `budget_us` on the clock. A yield count is not a duration, and a high-priority caller must sleep in `wait_fn`.
/// `wait_fn` runs only when `send_data` returns 0 and the budget remains. Returns bytes handed to the stack.
pub(crate) fn send_all_until<F: FnMut()>(
    r: impl Into<Ref>,
    data: &[u8],
    budget_us: u64,
    mut wait_fn: F,
) -> usize {
    let r = r.into();
    let freq = azos_time::TIMER_FREQ;
    let budget_ticks = budget_us.saturating_mul(freq) / 1_000_000;
    let start = azos_time::now();
    let mut sent_total: usize = 0;
    let mut waits: u32 = 0;
    // an ACK that opens the window wakes this task (see `crate::wait`).
    let armed = crate::wait::TCP_WAITERS.arm();
    // Flushed around every wait so a parked task does not hold frames.
    let mut batch = crate::net_tx_batch_begin();
    while sent_total < data.len() {
        let n = send_data(r, &data[sent_total..]);
        if n < 0 {
            break;
        }
        if n == 0 {
            if azos_time::now().wrapping_sub(start) >= budget_ticks
                || waits >= SEND_ALL_UNTIL_SPIN_CAP
            {
                break;
            }
            crate::net_tx_batch_end(batch);
            armed.wait(start.wrapping_add(budget_ticks), &mut wait_fn);
            batch = crate::net_tx_batch_begin();
            waits += 1;
            continue;
        }
        sent_total += n as usize;
    }
    crate::net_tx_batch_end(batch);
    sent_total
}

fn recv_inner(r: Ref, buf: &mut [u8], label: &mut u32) -> i32 {
    let idx = r.idx;
    let (n, params, kick) = {
        let mut t = TCP.lock();
        if !t.live(r) { return -1; }
        let c = &mut t.conns[idx];
        let avail = c.rx_available();
        if avail == 0 {
            if matches!(c.state, TcpState::CloseWait | TcpState::LastAck
                        | TcpState::TimeWait | TcpState::Closed) {
                return -1;
            }
            return 0;
        }
        let n = avail.min(buf.len()).min(TCP_RECV_MAX_PER_CALL);
        if n > 0 { *label = c.rx_label.into(); }
        for i in 0..n {
            buf[i] = c.rx_buf[c.rx_head & TCP_BUF_MASK];
            c.rx_head = (c.rx_head + 1) & TCP_BUF_MASK;
        }
        // RFC 1122 §4.2.3.3: send a window update now when the edge moved by min(ring/2, SMSS) and the peer is near stall, or a pushed ACK is held on an empty ring. Otherwise hold it.
        let free     = rx_free_space(c) as u32;
        let left     = c.rcv_adv.wrapping_sub(c.ack);
        let left     = if left >= 1u32 << 31 { 0 } else { left };
        let gain     = c.ack.wrapping_add(free).wrapping_sub(c.rcv_adv);
        let gain     = if gain >= 1u32 << 31 { 0 } else { gain };
        let sws      = ((TCP_BUF_SIZE / 2) as u32).min(c.smss());
        let opened   = n > 0 && gain >= sws;
        let urgent   = TCP_DELACK_TICKS == 0
            || (opened && (free >= left.saturating_mul(2) || gain >= TCP_WINDOW_UPDATE_BYTES))
            || (n > 0 && c.ack_pending && c.ack_pushed && c.rx_available() == 0);
        let mut kick = false;
        let params   = if urgent {
            let a = c.take_ack(azos_time::now());
            Some((t.our_mac, a))
        } else {
            if opened {
                kick = !c.ack_pending;
                c.hold_ack(azos_time::now(), false, false);
            }
            None
        };
        (n, params, kick)
    };
    if let Some((mac, a)) = params {
        send_ack(&mac, &a);
        ack_count(ACKS_WINDOW);
    }
    // A held update outside a poll pass: wake a poller so `tcp_tick` meets the deadline.
    if kick { timer_kick(); }
    n as i32
}

/// RST with SND.NXT, then drop the slot. A reset outside the peer's window is discarded. [`close`] tells the peer nothing outside Established/CloseWait.
pub(crate) fn abort(r: impl Into<Ref>) {
    let r = r.into();
    let idx = r.idx;
    let (mac, ip, state, lp, rp, rip, seq) = {
        let t = TCP.lock();
        if !t.live(r) { return; }
        let c = &t.conns[idx];
        // Our SYN of a half-open connection took one sequence number that `seq` does not show yet.
        let nxt = c.seq.wrapping_add((c.state == TcpState::SynRcvd) as u32);
        (t.our_mac, c.local_ip, c.state, c.local_port, c.remote_port, c.remote_ip, nxt)
    };
    if state == TcpState::Closed || state == TcpState::Listen { return; }

    // A RST's window is ignored by its receiver; the constant is as good as any.
    let _ = send_segment(&mac, &ip, &rip, lp, rp, TCP_RST, seq, 0, &[], TCP_WINDOW_SIZE, &[]);

    let mut t = TCP.lock();
    if !t.live(r) { return; }
    t.conns[idx].state   = TcpState::Closed;
    t.conns[idx].reset_conn_state();
}

/// FIN and move Established to FinWait1, or CloseWait to LastAck. True iff a FIN was sent. Other states stay for the caller.
fn send_fin_and_advance(r: Ref) -> bool {
    let idx = r.idx;
    let (mac, ip, seq, ack_val, dst_ip, src_port, dst_port, win, opts) = {
        let mut t = TCP.lock();
        if !t.live(r) { return false; }
        let mac = t.our_mac;
        let c = &mut t.conns[idx];
        // Loopback can acknowledge the FIN inside send_segment.
        c.state = match c.state {
            TcpState::Established => TcpState::FinWait1,
            TcpState::CloseWait   => TcpState::LastAck,
            _ => return false,
        };
        c.fin_seq = c.seq;
        // Data in flight already has a timer. Its last ACK starts the FIN timer.
        if c.flight() == 0 {
            c.retx_time = azos_time::now();
            c.retx_count = 0;
        }
        let opts = c.seg_opts(azos_time::now(), false);
        (mac, c.local_ip, c.seq, c.ack, c.remote_ip, c.local_port, c.remote_port,
         c.advertise(), opts)
    };
    send_segment(&mac, &ip, &dst_ip, src_port, dst_port, TCP_FIN | TCP_ACK | opts.flags, seq,
                 ack_val, &[], win, opts.get());
    true
}

pub(crate) fn close(r: impl Into<Ref>) {
    let r = r.into();
    // The FIN's retransmission timer (or FIN-WAIT/LAST-ACK's).
    if send_fin_and_advance(r) { note_conn(r.idx); return; }
    // Any other state: drop the slot and tell the peer nothing, unless it is no longer this caller's.
    let mut t = TCP.lock();
    let Some(c) = t.conn(r) else { return };
    let listener = (c.state == TcpState::Listen).then_some(c.listener);
    c.state = TcpState::Closed;
    c.clear_send_queue();
    drop(t);
    if let Some(id) = listener { reset_unaccepted(id); }
}

/// Listener `id` is gone: reset what it received and nobody accepted. The next listener on the port must not get it, and nobody else would free the slots.
fn reset_unaccepted(id: u32) {
    if cfg!(feature = "tcp-orphan-children-canary") { return; }
    loop {
        let child = {
            let t = TCP.lock();
            t.conns.iter()
                .position(|c| c.waits_for(id) || (c.listener == id && c.state == TcpState::SynRcvd))
                .map(|i| t.handle(i))
        };
        let Some(h) = child else { return };
        abort(h);
    }
}

/// Accept from the IPv4 listener on `local_port`. Slot index, or -1. Host tests use the slot. Everyone else holds a [`TcpHandle`].
#[cfg(test)]
pub(crate) fn accept(local_port: u16) -> i32 {
    TcpHandle::accept(local_port).map_or(-1, |h| h.slot as i32)
}

#[cfg(test)]
fn listener_on(port: u16, v6: bool) -> Option<TcpHandle> {
    let t = TCP.lock();
    t.find_listener(port, v6).map(|i| t.handle(i))
}

/// A connection `listener` received and nobody has taken, marked so it is not accepted twice. `None` for a handle that is not a live listener: its port says nothing about whose a connection is.
fn accept_from(listener: TcpHandle) -> Option<TcpHandle> {
    let mut t = TCP.lock();
    let l = t.conn(listener.into()).filter(|c| c.state == TcpState::Listen)?;
    let (id, port, v6) = (l.listener, l.local_port, l.local_ip.is_v6());
    let i = t.conns.iter().position(|c| {
        if cfg!(feature = "tcp-accept-by-port-canary") {
            c.local_port == port && c.local_ip.is_v6() == v6 && c.waits_for(c.listener)
        } else {
            c.waits_for(id)
        }
    })?;
    t.conns[i].was_accepted = true;
    Some(t.handle(i))
}

/// IPv4 ingress. The checksum covers the pseudo-header and is mandatory (RFC 793 §3.1), so a mismatch is a drop.
pub fn handle_checked(src_ip: &[u8; 4], dst_ip: &[u8; 4], data: &[u8]) {
    handle_checked_ce(src_ip, dst_ip, data, false);
}

/// [`handle_checked`] when the IPv4 header said CE (`ce`): a router marked the packet (RFC 3168 §5).
pub fn handle_checked_ce(src_ip: &[u8; 4], dst_ip: &[u8; 4], data: &[u8], ce: bool) {
    handle_ingress(src_ip, dst_ip, data, ce, true);
}

pub(crate) fn handle_ingress(src_ip: &[u8; 4], dst_ip: &[u8; 4], data: &[u8], ce: bool, remote: bool) {
    handle_checked_inner(&IpAddr::V4(*src_ip), &IpAddr::V4(*dst_ip), data, ce, remote);
    // May have armed a deadline the sleeping poll task does not know about.
    note_all();
}

/// [`handle_checked`] for IPv6. Checksummed over the IPv6 pseudo-header (RFC 8200 §8.1). `ce` means the Traffic Class said CE.
pub fn handle_checked_v6(src_ip: &[u8; 16], dst_ip: &[u8; 16], data: &[u8], ce: bool) {
    handle_checked_inner(&IpAddr::V6(*src_ip), &IpAddr::V6(*dst_ip), data, ce, true);
    // May have armed a deadline the sleeping poll task does not know about.
    note_all();
}

fn handle_checked_inner(src_ip: &IpAddr, dst_ip: &IpAddr, data: &[u8], ce: bool, remote: bool) {
    if data.len() < TCP_HDR_MIN { return; }
    // TCP has no length field. The segment is what IP already sliced.
    let tcp_len = match u16::try_from(data.len()) { Ok(n) => n, Err(_) => return };

    // The sum includes the stored checksum. A valid segment folds to 0xFFFF, so the complement is 0.
    let pseudo = src_ip.pseudo_sum(dst_ip, tcp_len);
    if tcp_checksum(pseudo, data) != 0 { return; }

    handle(src_ip, dst_ip, data, ce, remote);
    // Wake TCP waiters now, not at the next 1 ms poll. No lock is held.
    crate::wait::TCP_WAITERS.notify();
}

/// Store inbound bytes, or hold them out of order, and ACK only what was stored. Empty payload does nothing. RFC 1122 §4.2.2.13: our FIN does not stop the peer.
fn process_inbound_payload(
    r: Ref, mac: &[u8; 6], ip: &IpAddr, seq: u32, payload: &[u8],
    expected_ack: u32, rcv_wnd: u32, fin: bool, psh: bool, marked: bool, now: u64, remote: bool,
) {
    if payload.is_empty() { return; }
    // A start behind RCV.NXT is a partial retransmit: keep the new tail. Nothing new is a lost ACK (RFC 793 §3.9), so ACK again, unless a FIN rides along.
    let behind = expected_ack.wrapping_sub(seq);
    let (seq, payload) = if behind != 0 && behind < 1u32 << 31 {
        if behind as usize >= payload.len() {
            if !fin { send_invalid_ack(r, mac, ip, now); }
            return;
        }
        (expected_ack, &payload[behind as usize..])
    } else {
        (seq, payload)
    };
    if seq == expected_ack {
        // ACK only bytes actually stored. Acking past a full ring would drop the tail while the sender advanced.
        let mut t = TCP.lock();
        let label = t.data_label(r, remote);
        let Some(c) = t.conn(r) else { return };
        let mut stored: u32 = 0;
        for &b in payload {
            let next = (c.rx_tail + 1) & TCP_BUF_MASK;
            if next == c.rx_head {
                // Ring full. Do not ACK the rest. The peer retransmits after the window opens.
                break;
            }
            c.rx_buf[c.rx_tail] = b;
            c.rx_tail = next;
            stored += 1;
        }
        if stored != 0 { c.rx_label |= label; }
        c.ack = seq.wrapping_add(stored);
        c.last_activity = now;
        c.rcv_unacked = c.rcv_unacked.saturating_add(stored);

        let had_ooo = c.ooo_buf.iter().any(|s| s.valid);
        flush_ooo_segments(c);

        // RFC 1122 §4.2.3.2: hold the ACK unless delayed ACK is off, RFC 5681 §4.2's every-second-segment or hole-fill applies, the ring or window is about to stall, or the segment was marked (RFC 3168). A FIN is ACKed on its own.
        let smss = c.smss();
        let quick = TCP_DELACK_TICKS == 0
            || c.rcv_unacked >= TCP_DELACK_SEGS.saturating_mul(smss)
            || had_ooo
            || (stored as usize) < payload.len()
            || rx_free_space(c) < smss as usize
            || marked;
        if !quick {
            let pushed = psh || (payload.len() as u32) < smss;
            c.hold_ack(now, pushed, true);
            return;
        }
        // ACK the free window. SACK names what is held past a hole.
        let a = c.take_ack(now);
        drop(t);
        send_ack(mac, &a);
        ack_count(ACKS_NOW);
    } else if seq.wrapping_sub(expected_ack) < rcv_wnd {
        // Out of order, still inside the window.
        let mut t = TCP.lock();
        let label = t.data_label(r, remote);
        let Some(c) = t.conn(r) else { return };
        store_ooo_segment(c, seq, payload, label);
        c.ooo_recent = seq;
        c.last_activity = now;
        // Duplicate ACK at once (RFC 5681 §4.2). SACK names what arrived.
        let a = c.take_ack(now);
        drop(t);
        send_ack(mac, &a);
        ack_count(ACKS_NOW);
    }
    // Outside the window: left unacknowledged. FinWait1/FinWait2 have no gate above this, so the peer's timer resends it.
}

/// A segment whose checksum `handle_checked` already verified. That is the only caller.
fn handle(src_ip: &IpAddr, dst_ip: &IpAddr, data: &[u8], ce: bool, remote: bool) {
    if data.len() < TCP_HDR_MIN { return; }
    let hdr = unsafe { &*(data.as_ptr() as *const TcpHdr) };
    let dst_port  = u16::from_be_bytes(hdr.dst_port);
    let src_port  = u16::from_be_bytes(hdr.src_port);
    let seq       = u32::from_be_bytes(hdr.seq);
    let ack_num   = u32::from_be_bytes(hdr.ack);
    let flags     = hdr.flags;

    #[cfg(feature = "qemu")]
    {
        let off_hdr = ((hdr.data_off >> 4) as usize) * 4;
        let off_hdr = if off_hdr < TCP_HDR_MIN { TCP_HDR_MIN } else { off_hdr };
        let pl_len = data.len().saturating_sub(off_hdr);
        azos_records::kprintln!(
            "[TCP-RX] src={}:{} -> :{} flags=0x{:02x} seq={} ack={} pl={}B",
            src_ip, src_port,
            dst_port, flags, seq, ack_num, pl_len
        );
    }
    // Peer's window, unscaled. Outbound flight is capped by it.
    let peer_win  = u16::from_be_bytes(hdr.window);
    let off       = ((hdr.data_off >> 4) as usize) * 4;
    // data_off below 5, or past the segment, is malformed. Clamping would read option bytes as payload.
    if off < TCP_HDR_MIN || off > data.len() { return; }
    let payload   = &data[off..];
    // RFC 7323 §3.2: (TSval, TSecr). Meaningful only if timestamps were negotiated.
    let ts_in     = parse_ts(&data[TCP_HDR_MIN..off]);

    // Answer from the address the segment was sent to when an interface owns it, else from the primary. A broadcast `dst_ip` is owned by none, so it is never the source of the reply.
    let owned = match dst_ip { IpAddr::V4(d) => ip::iface_owning(d).is_some(), IpAddr::V6(_) => true };
    let (mac, ip) = {
        let t = TCP.lock();
        (t.our_mac, if owned { *dst_ip } else { IpAddr::V4(t.our_ip) })
    };
    let now = azos_time::now();

    let idx_opt = { let t = TCP.lock(); t.find_conn(&ip, dst_port, src_ip, src_port).map(|i| t.handle(i)) };

    // Bare SYN for a listening 4-tuple in TIME-WAIT: the peer is reconnecting. RFC 1122 §4.2.2.13 takes it only past the old RCV.NXT. The TIME-WAIT arm answers only FINs.
    let idx_opt = match idx_opt {
        Some(h) if flags & (TCP_SYN | TCP_ACK | TCP_RST) == TCP_SYN => {
            let mut t = TCP.lock();
            let listening = t.listener_for(dst_port, src_ip.is_v6(), remote).is_some();
            let Some(c) = t.conn(h.into()) else { return };
            if c.state == TcpState::TimeWait && listening && seq_lt(c.ack, seq) {
                c.state = TcpState::Closed;
                c.clear_send_queue();
                None
            } else {
                Some(h)
            }
        }
        other => other,
    };

    if let Some(h) = idx_opt {
        let r = Ref::from(h);
        // RFC 793 §3.4: a valid RST closes a synchronised connection and frees the slot. An unvalidated one would pin it.
        if flags & TCP_RST != 0 {
            // SynSent and SynRcvd are checked too. Any sequence would close a connecting socket.
            let mut t = TCP.lock();
            let Some(c) = t.conn(r) else { return };
            let (st, rcv_nxt, iss) = (c.state, c.ack, c.seq);
            let acceptable = match st {
                // RFC 793 §3.4: meaningful only if it ACKs our SYN. Otherwise any RST kills the connect and the ISN buys nothing.
                TcpState::SynSent => {
                    flags & TCP_ACK != 0 && ack_num == iss.wrapping_add(1)
                }
                // RFC 793: ignore a RST in Listen. `find_conn` matches a Listen slot, so a spoof from 0.0.0.0:0 would destroy the listener.
                TcpState::Listen | TcpState::Closed => false,
                // RFC 5961 §3.2: exactly RCV.NXT. An in-window RST is ignored. A challenge ACK would reflect through `send_rst`. A real reset that overtook unread data ends by timeout.
                _ => seq == rcv_nxt,
            };
            if !acceptable {
                return;
            }
            c.state          = TcpState::Closed;
            c.clear_send_queue();
            c.retx_count     = 0;
            c.was_accepted   = false;
            return;
        }
        // RFC 7323 §5.3 R1: PAWS, after the RST check. A reset is never refused for its timestamp.
        let seg_len = payload.len() + (flags & (TCP_SYN | TCP_FIN) != 0) as usize;
        if !paws_admits(r, &mac, &ip, seq, seg_len, ts_in, now) {
            return;
        }
        let Some(state) = TCP.lock().conn(r).map(|c| c.state) else { return };
        match state {
            TcpState::SynSent if flags & TCP_ACK != 0 => {
                // RFC 793 §3.4: SEG.ACK must be ISS+1. Anything else is reset at SEG.ACK, their number, so it cannot close ours. Budgeted in `send_rst`. Not an RFC 5961 challenge ACK.
                let Some(iss) = TCP.lock().conn(r).map(|c| c.seq) else { return };
                if ack_num != iss.wrapping_add(1) {
                    send_rst(&mac, &ip, src_ip, dst_port, src_port, flags, seq, ack_num, 0);
                    return;
                }
                if flags & TCP_SYN == 0 { return; }
                let peer_opts = parse_syn_options(data, off);
                {
                    let mut t = TCP.lock();
                    let Some(c) = t.conn(r) else { return };
                    // RFC 793 §3.3: the SYN took one sequence number, so SND.NXT is ISS+1 before the first data byte.
                    c.seq   = c.seq.wrapping_add(1);
                    c.snd_una  = c.seq;
                    c.rtx_next = c.seq;
                    c.ack   = seq.wrapping_add(1);
                    c.state = TcpState::Established;
                    // Unscaled window our SYN advertised. `recv` measures updates from this edge.
                    c.rcv_adv = c.ack.wrapping_add(TCP_WINDOW_SIZE as u32);
                    c.remote_mss    = peer_opts.mss;
                    // On only when this SYN-ACK echoes an option our SYN offered.
                    if let Some(shift) = peer_opts.wscale {
                        c.wscale_ok  = true;
                        c.snd_wscale = shift;
                        c.rcv_wscale = RCV_WSCALE;
                    }
                    c.sack_ok       = peer_opts.sack_ok;
                    // Timestamps were offered only when this build has them.
                    if let (true, Some(tsval)) = (TCP_TIMESTAMPS, peer_opts.ts) {
                        c.ts_ok        = true;
                        c.ts_recent    = tsval;
                        c.ts_recent_at = now;
                    }
                    // ECN-setup SYN-ACK: ECE and no CWR, and only the first SYN asked (RFC 3168 §6.1.1).
                    c.ecn_ok = TCP_ECN && c.retx_count == 0
                        && flags & (TCP_ECE | TCP_CWR) == TCP_ECE;
                    // A SYN-ACK window is never scaled (RFC 7323 §2.2).
                    c.remote_window = peer_win as u32;
                    c.last_activity = now;
                    c.keepalive_probes = 0;
                    c.open_window();
                }
                // The first segment without SYN: its window is scaled.
                let Some(a) = TCP.lock().conn(r).map(|c| c.take_ack(now)) else { return };
                send_ack(&mac, &a);
            }
            // Simultaneous open (RFC 793 §3.4, figure 8): answer a crossed SYN with a SYN-ACK from our ISS and wait in SynRcvd. An option is on only if their SYN carries it.
            TcpState::SynSent if flags & TCP_SYN != 0 => {
                let peer_opts = parse_syn_options(data, off);
                let (iss, ack_n, offer) = {
                    let mut t = TCP.lock();
                    let Some(c) = t.conn(r) else { return };
                    c.ack   = seq.wrapping_add(1);
                    c.state = TcpState::SynRcvd;
                    c.remote_mss = peer_opts.mss;
                    if let Some(shift) = peer_opts.wscale {
                        c.wscale_ok  = true;
                        c.snd_wscale = shift;
                        c.rcv_wscale = RCV_WSCALE;
                    }
                    c.sack_ok = peer_opts.sack_ok;
                    if let (true, Some(tsval)) = (TCP_TIMESTAMPS, peer_opts.ts) {
                        c.ts_ok        = true;
                        c.ts_recent    = tsval;
                        c.ts_recent_at = now;
                    }
                    // Both SYNs must be ECN-setup, and ours only if it was the first.
                    c.ecn_ok = TCP_ECN && c.retx_count == 0
                        && flags & (TCP_ECE | TCP_CWR) == TCP_ECE | TCP_CWR;
                    // A SYN's window is never scaled (RFC 7323 §2.2).
                    c.remote_window = peer_win as u32;
                    // The SynRcvd retry timer resends the SYN-ACK from here.
                    c.retx_time  = now;
                    c.retx_count = 0;
                    c.last_activity = now;
                    (c.seq, c.ack, (c.synack_offer(now), c.synack_flags()))
                };
                send_syn_segment(&mac, &ip, src_ip, dst_port, src_port,
                                 offer.1, iss, ack_n, offer.0);
            }
            TcpState::SynRcvd if flags & TCP_ACK != 0 => {
                // RFC 793 §3.4 / RFC 6528: SEG.ACK must be ISS+1, or an off-path ACK completes a spoofed handshake. A miss resets at SEG.ACK (RFC 793 §3.9) and leaves the half-open slot. Budgeted in `send_rst`.
                let mut t = TCP.lock();
                let Some(listener) = t.conn(r).map(|c| c.listener) else { return };
                // A full accept queue leaves the child half-open. Its SYN-ACK is retried until one is taken.
                if t.accept_queue_full(listener) {
                    drop(t);
                    inbound_dropped(true, &ip, src_ip, dst_port, src_port);
                    return;
                }
                let Some(c) = t.conn(r) else { return };
                if ack_num != c.seq.wrapping_add(1) {
                    drop(t);
                    send_rst(&mac, &ip, src_ip, dst_port, src_port, flags, seq, ack_num, 0);
                    return;
                }
                if flags & TCP_SYN != 0 {
                    // Simultaneous open, second half. Their SYN must be the one already ACKed.
                    if seq.wrapping_add(1) != c.ack { return; }
                    c.seq      = c.seq.wrapping_add(1);
                    c.snd_una  = c.seq;
                    c.rtx_next = c.seq;
                    c.state    = TcpState::Established;
                    c.rcv_adv  = c.ack.wrapping_add(TCP_WINDOW_SIZE as u32);
                    // Still a SYN, so the window is unscaled.
                    c.remote_window = peer_win as u32;
                    c.last_activity = now;
                    c.keepalive_probes = 0;
                    c.open_window();
                    let a = c.take_ack(now);
                    drop(t);
                    send_ack(&mac, &a);
                    return;
                }
                c.seq   = c.seq.wrapping_add(1);
                c.snd_una  = c.seq;
                c.rtx_next = c.seq;
                c.state = TcpState::Established;
                // Unscaled window from our SYN-ACK. `recv` measures from this edge.
                c.rcv_adv = c.ack.wrapping_add(TCP_WINDOW_SIZE as u32);
                // Not a SYN, so scale by the shift the exchange agreed.
                c.remote_window = (peer_win as u32) << c.snd_wscale;
                c.last_activity = now;
                c.keepalive_probes = 0;
                c.open_window();
            }
            // RFC 1122 §4.2.2.13: CloseWait still sends, so its ACKs must move SND.UNA or the RTO runs until teardown. A retransmitted FIN is already past `ack`.
            TcpState::Established | TcpState::CloseWait => {
                // A bare ACK still updates the window and the congestion state.
                let fin = flags & TCP_FIN != 0;
                let Some((expected_ack, rcv_wnd)) = TCP.lock().conn(r).map(|c| (c.ack, c.rcv_wnd_max())) else { return };
                if !segment_acceptable(seq, payload.len() + fin as usize, expected_ack, rcv_wnd) {
                    // RFC 793 §3.9: drop an unacceptable segment and ACK it, never RST. `send_invalid_ack` caps that. A lost ACK and a keep-alive are waiting for it.
                    send_invalid_ack(r, &mac, &ip, now);
                    return;
                }

                // RFC 5961 §5.2 / RFC 9293 §3.10.7.4: the ACK must cover something we sent. A segment with the bit clear is dropped whole. An ACK more than one window behind waits on the peer's timer.
                let ack_present = flags & TCP_ACK != 0;
                if !cfg!(feature = "tcp-no-ack-canary") && !ack_present {
                    return;
                }
                let ack_ok = ack_present && {
                    let Some((snd_una, snd_nxt)) = TCP.lock().conn(r).map(|c| (c.snd_una, c.seq)) else { return };
                    ack_acceptable(ack_num, snd_una, snd_nxt)
                };
                if ack_present && !ack_ok {
                    return;
                }

                if ack_ok {
                    process_ack(r, &mac, &ip, ack_num, peer_win,
                                payload.is_empty() && flags & (TCP_SYN | TCP_FIN) == 0,
                                &data[TCP_HDR_MIN..off], ts_in.map(|t| t.1),
                                flags & TCP_ECE != 0, now);
                }

                // RFC 9293 §3.10.7.4: CloseWait ignores text that starts at RCV.NXT. A repeat from before the FIN is still ACKed.
                let marked = ecn_note(r, flags, ce);
                let behind = expected_ack.wrapping_sub(seq);
                let repeat = behind != 0 && behind < 1u32 << 31 && behind as usize >= payload.len();
                if state != TcpState::CloseWait || repeat
                    || cfg!(feature = "tcp-closewait-data-canary")
                {
                    process_inbound_payload(r, &mac, &ip,
                                            seq, payload, expected_ack, rcv_wnd, fin,
                                            flags & TCP_PSH != 0, marked, now, remote);
                }

                if flags & TCP_FIN != 0 {
                    // RFC 5961: a FIN must sit in the window. The check above also admits a keep-alive at RCV.NXT-1, which is not a teardown.
                    if !seq_in_window(seq, expected_ack, rcv_wnd) {
                        return;
                    }
                    let mut t = TCP.lock();
                    let Some(c) = t.conn(r) else { return };
                    // Consume the FIN only once `ack` has reached seq+len. A short store or an out-of-order payload must not be ACKed as if it landed. The peer retransmits.
                    if c.ack != seq.wrapping_add(payload.len() as u32) {
                        return;
                    }
                    c.ack = c.ack.wrapping_add(1);
                    c.state = TcpState::CloseWait;
                    c.last_activity = now;
                    let a = c.take_ack(now);
                    drop(t);
                    send_ack(&mac, &a);
                }
            }
            // RFC 1122 §4.2.2.13: we sent the FIN and the peer may still send. Trailing data is stored and ACKed.
            TcpState::FinWait1 => {
                // Same drop as the synchronised arm: the payload is stored on `seq` alone.
                if !ack_credible(r, flags, ack_num) { return; }
                let fin = flags & TCP_FIN != 0;
                let Some((expected_ack, rcv_wnd)) = TCP.lock().conn(r).map(|c| (c.ack, c.rcv_wnd_max())) else { return };
                let marked = ecn_note(r, flags, ce);
                process_inbound_payload(r, &mac, &ip,
                                        seq, payload, expected_ack, rcv_wnd, fin,
                                        flags & TCP_PSH != 0, marked, now, remote);
                ack_data_in_fin_state(r, &mac, &ip, seq, ack_num, flags, peer_win,
                                      payload.len(), expected_ack, rcv_wnd,
                                      &data[TCP_HDR_MIN..off], ts_in.map(|t| t.1), now);
                {
                    let mut t = TCP.lock();
                    let Some(c) = t.conn(r) else { return };
                    if ack_num == c.fin_seq.wrapping_add(1) {
                        // The FIN must be in the window, or any sequence walks us into TimeWait. Out of window falls through to FinWait2. Consume it only once `ack` reached seq+len, or a short store is ACKed as if it landed.
                        if flags & TCP_FIN != 0
                            && seq_in_window(seq, expected_ack, rcv_wnd)
                            && c.ack == seq.wrapping_add(payload.len() as u32)
                        {
                            // Simultaneous close: FIN+ACK goes to TimeWait.
                            c.ack = fin_next_ack(seq, payload.len());
                            c.state = TcpState::TimeWait;
                            c.time_wait_start = now;
                            let a = c.take_ack(now);
                            drop(t);
                            send_ack(&mac, &a);
                        } else {
                            c.state = TcpState::FinWait2;
                            // FinWait2's bound in `tcp_tick` measures from here. `retx_time` is free: the FIN it tracked was just ACKed.
                            c.retx_time = now;
                        }
                    } else if flags & TCP_FIN != 0 {
                        // Their FIN crossed ours. The ACK covers data before the FIN, not the FIN. Same window and landed tests.
                        if !seq_in_window(seq, expected_ack, rcv_wnd) { return; }
                        if c.ack != seq.wrapping_add(payload.len() as u32) { return; }
                        c.ack = fin_next_ack(seq, payload.len());
                        c.state = TcpState::TimeWait;
                        c.time_wait_start = now;
                        let a = c.take_ack(now);
                        drop(t);
                        send_ack(&mac, &a);
                    }
                }
            }
            TcpState::FinWait2 => {
                if !ack_credible(r, flags, ack_num) { return; }
                let Some((expected_ack, rcv_wnd)) = TCP.lock().conn(r).map(|c| (c.ack, c.rcv_wnd_max())) else { return };
                let marked = ecn_note(r, flags, ce);
                process_inbound_payload(r, &mac, &ip,
                                        seq, payload, expected_ack, rcv_wnd,
                                        flags & TCP_FIN != 0, flags & TCP_PSH != 0, marked, now, remote);
                if flags & TCP_FIN != 0 {
                    let mut t = TCP.lock();
                    let Some(c) = t.conn(r) else { return };
                    // Any sequence would close the connection and park `ack` anywhere.
                    if !seq_in_window(seq, expected_ack, rcv_wnd) { return; }
                    // Consume the FIN only once every byte ahead of it has landed.
                    if c.ack != seq.wrapping_add(payload.len() as u32) { return; }
                    c.ack = fin_next_ack(seq, payload.len());
                    c.state = TcpState::TimeWait;
                    c.time_wait_start = now;
                    let a = c.take_ack(now);
                    drop(t);
                    send_ack(&mac, &a);
                }
            }
            TcpState::LastAck => {
                if flags & TCP_ACK != 0 {
                    // Data sent from CloseWait may still be in flight.
                    let Some((expected_ack, rcv_wnd)) = TCP.lock().conn(r).map(|c| (c.ack, c.rcv_wnd_max())) else { return };
                    ack_data_in_fin_state(r, &mac, &ip, seq, ack_num, flags, peer_win,
                                          payload.len(), expected_ack, rcv_wnd,
                                          &data[TCP_HDR_MIN..off], ts_in.map(|t| t.1), now);
                    let mut t = TCP.lock();
                    let Some(c) = t.conn(r) else { return };
                    // Only SEG.ACK == FIN+1. Any ACK would free the slot while the peer still holds it.
                    if ack_num != c.fin_seq.wrapping_add(1) { return; }
                    c.state = TcpState::Closed;
                    c.clear_send_queue();
                }
            }
            TcpState::TimeWait => {
                // RFC 793 §3.5: a FIN here means our final ACK was lost. Re-ACK and restart TIME-WAIT, or the slot is reused while the peer is still talking. Only a FIN, or two TIME-WAIT stacks answer each other. The FIN is the one before RCV.NXT. Any other sequence would let a known 4-tuple pin the slot.
                if flags & TCP_FIN != 0 {
                    let a = {
                        let mut t = TCP.lock();
                        let Some(c) = t.conn(r) else { return };
                        let text = if cfg!(feature = "tcp-timewait-raw-seq-canary") { 0 } else { data.len().saturating_sub(off) as u32 };
                        let fin_seq = seq.wrapping_add(text);
                        if !cfg!(feature = "tcp-timewait-any-fin-canary")
                            && fin_seq.wrapping_add(1) != c.ack
                        {
                            return;
                        }
                        c.time_wait_start = now;
                        c.take_ack(now)
                    };
                    send_ack(&mac, &a);
                }
            }
            _ => {}
        }
        return;
    }

    let listener_idx = { TCP.lock().listener_for(dst_port, src_ip.is_v6(), remote) };
    if listener_idx.is_none() {
        // No match and no listener: RST, or the peer waits out its timer. SYN and FIN count as one byte each. `data` includes the header, so the payload starts at `off`. A reset of the wrong sequence is discarded.
        let seg_len = data.len().saturating_sub(off) as u32
            + if flags & TCP_SYN != 0 { 1 } else { 0 }
            + if flags & TCP_FIN != 0 { 1 } else { 0 };
        send_rst(&mac, &ip, src_ip, dst_port, src_port, flags, seq, ack_num, seg_len);
        return;
    }
    if listener_idx.is_some() {
        // RFC 793 §3.9 LISTEN, in order: ignore RST, reset anything with ACK (it names data this port never sent, a 1:1 reflection), then a SYN may open.
        if flags & TCP_RST != 0 { return; }
        if flags & TCP_ACK != 0 {
            // Cookie handshake, third leg (RFC 4987 §3.6): the slot is made now and this segment is its first.
            if flags & TCP_SYN == 0 && cookies_allowed() && cookie_budget_allows(now)
                && cookie_accept(&ip, src_ip, dst_port, src_port, seq, ack_num, peer_win,
                                 ts_in, now, remote).is_some()
            {
                timer_kick();
                return handle(src_ip, dst_ip, data, ce, remote);
            }
            send_rst(&mac, &ip, src_ip, dst_port, src_port, flags, seq, ack_num, 0);
            return;
        }
        if flags & TCP_SYN != 0 {
            let peer_opts = parse_syn_options(data, off);
            let cookies = cookies_allowed();
            let mut opened = None;
            let admitted = TCP.lock().admit_syn(dst_port, src_ip.is_v6(), remote, cookies, now, |c| {
                isn_secret_ready();
                let (our_seq, ts_off) = generate_isn(&ip, src_ip, dst_port, src_port);
                c.state       = TcpState::SynRcvd;
                c.local_ip    = ip;
                c.local_port  = dst_port;
                c.remote_ip   = *src_ip;
                c.remote_port = src_port;
                c.reset_conn_state();
                c.set_iss(our_seq);
                c.ack = seq.wrapping_add(1);
                c.remote_mss = peer_opts.mss;
                // Echo only what the SYN offered (RFC 7323 §2.2).
                if let Some(shift) = peer_opts.wscale {
                    c.wscale_ok  = true;
                    c.snd_wscale = shift;
                    c.rcv_wscale = RCV_WSCALE;
                }
                c.sack_ok = peer_opts.sack_ok;
                c.ts_off  = ts_off;
                if let (true, Some(tsval)) = (TCP_TIMESTAMPS, peer_opts.ts) {
                    c.ts_ok        = true;
                    c.ts_recent    = tsval;
                    c.ts_recent_at = now;
                }
                // An ECN-setup SYN carries ECE and CWR (RFC 3168 §6.1.1).
                c.ecn_ok = TCP_ECN && flags & (TCP_ECE | TCP_CWR) == TCP_ECE | TCP_CWR;
                opened = Some((our_seq, c.ack, c.synack_offer(now), c.synack_flags()));
            });
            match (admitted, opened) {
                (SynAdmit::Open, Some((our_seq, ack_n, offer, offer_flags))) => {
                    send_syn_segment(&mac, &ip, src_ip, dst_port, src_port,
                                     offer_flags, our_seq, ack_n, offer);
                    // The child left Listen or Closed, so its SYN-ACK retry needs `tcp_tick`.
                    timer_kick();
                }
                (SynAdmit::QueueFull, _) => inbound_dropped(true, &ip, src_ip, dst_port, src_port),
                (SynAdmit::NoSlot, _) => inbound_dropped(false, &ip, src_ip, dst_port, src_port),
                (SynAdmit::Cookie, _) => {
                    cookie_synack(&mac, &ip, src_ip, dst_port, src_port, seq, flags, &peer_opts, now);
                }
                _ => {}
            }
        }
    }
}

/// What one inbound SYN to a listener came to.
enum SynAdmit {
    QueueFull,
    NoSlot,
    Cookie,
    Open,
    Ignored,
}

impl TcpLayer {
    /// Decides one SYN and acts on it in one lock hold: no other hart can take the slot or the victim between the check and the use. `open` fills the slot it was given.
    fn admit_syn(&mut self, port: u16, v6: bool, remote: bool, cookies: bool, now: u64, open: impl FnOnce(&mut TcpConn)) -> SynAdmit {
        // Looked up in this lock hold: a listener closed since then would leave a connection nobody can accept.
        let Some(id) = self.listener_id(port, v6, remote) else { return SynAdmit::Ignored };
        if self.accept_queue_full(id) { return SynAdmit::QueueFull; }
        let half_open = self.conns.iter()
            .filter(|c| c.state == TcpState::SynRcvd && c.local_port == port)
            .count();
        let max_half_open = self.conns.len() / 2;
        // Cookies when half-open slots or the table are full. The SYN-ACK is stateless. Past the budget, reap instead.
        if (half_open >= max_half_open || !self.has_inbound_slot())
            && cookies
            && cookie_budget_allows(now)
        {
            return SynAdmit::Cookie;
        }
        if half_open >= max_half_open {
            // A trickle at the reaper's cadence (~5 s) keeps this cap full. Reap the oldest so a new SYN is not dropped behind it.
            let oldest = self.conns.iter().enumerate()
                .filter(|(_, c)| c.state == TcpState::SynRcvd && c.local_port == port)
                .min_by_key(|(_, c)| c.retx_time)
                .map(|(i, _)| i);
            let Some(victim) = oldest else { return SynAdmit::Ignored };
            self.conns[victim].state = TcpState::Closed;
            self.conns[victim].reset_conn_state();
        }
        let Some(i) = self.alloc_inbound() else { return SynAdmit::NoSlot };
        open(&mut self.conns[i]);
        self.conns[i].listener = id;
        if !self.index(i) { return SynAdmit::NoSlot; }
        SynAdmit::Open
    }
}

/// What an inbound ACK asks the sender to resend once the lock is dropped.
#[derive(Clone, Copy, PartialEq)]
enum Resend {
    None,
    /// One segment: the first byte not yet resent in this recovery and not SACKed, below `limit`.
    One { limit: u32 },
    /// After a timeout: as many segments as the collapsed window admits, at most `RECOVERY_RETX_BURST`, below `recover`.
    Window,
    /// RFC 6675 §5 steps (4.3)-(4.5): the segment at SND.UNA, then (C).
    SackEntry,
    /// RFC 6675 §5 (C): while `cwnd - pipe` admits a segment, what `NextSeg` names by rules (1), (3) and (4). Rule (2) is `send_data`'s. The ring holds no unsent bytes here.
    Sack,
    /// (C) restricted to rule (1). `send_data` has new data and must send lost ranges first.
    SackLost,
}

/// Apply an acceptable ACK. A SACK peer's duplicate is RFC 6675 (`sack_learn`). Otherwise RFC 5681: `dup_candidate` means no data, SYN, or FIN.
/// A duplicate also needs SND.UNA, data in flight, and the same window. A window update or data with nothing new to ACK is not a loss. `tsecr` is the RTT sample (RFC 7323 §4). `ece` is ECN-Echo (RFC 3168).
fn process_ack(
    r: Ref, mac: &[u8; 6], ip: &IpAddr, ack_num: u32, peer_win: u16,
    dup_candidate: bool, opts: &[u8], tsecr: Option<u32>, ece: bool, now: u64,
) {
    let resend = {
        let mut t = TCP.lock();
        let Some(c) = t.conn(r) else { return };
        c.last_activity = now;
        c.keepalive_probes = 0;
        // A `win=0` ACK is a healthy answer. Only silence is not.
        c.persist_probes = 0;
        // Scaled by the peer's shift. Every segment here is past the SYN exchange.
        let prev_window = c.remote_window;
        c.remote_window = (peer_win as u32) << c.snd_wscale;
        let smss = c.smss();
        // An ACK past SND.NXT covers our FIN. The data it acknowledges ends at SND.NXT.
        let ack = if seq_lt(c.seq, ack_num) { c.seq } else { ack_num };
        // RFC 6675 Update(). `sack_new` is §2's duplicate: bytes above the cumulative ACK not SACKed before, whatever else the segment carries.
        let sack_new = c.sack_ok && sack_learn(c, opts, ack);

        let mut resend = if seq_lt(c.snd_una, ack) {
            let acked = ack.wrapping_sub(c.snd_una);
            c.tx_head = (c.tx_head + acked as usize) & TCP_SND_BUF_MASK;
            c.snd_una = ack;
            if seq_lt(c.rtx_next, ack) {
                c.rtx_next = ack;
            }
            sack_prune(c);
            if c.ts_ok {
                // RFC 7323 §4.2: an ACK of new data echoes the clock of the segment it answers, a retransmission included, so there is no Karn rule. 0 is no echo. An echo from the future, or older than any RTO, is not ours.
                if let Some(e) = tsecr.filter(|&e| e != 0) {
                    let ms = c.ts_val(now).wrapping_sub(e);
                    if (ms as u64) <= RTO_MAX_MS {
                        update_rtt(c, ms as u64 * TICKS_PER_MS);
                    }
                }
            } else if c.rtt_on && seq_le(c.rtt_seq, ack) {
                let sample = now.saturating_sub(c.rtt_time);
                update_rtt(c, sample);
                c.rtt_on = false;
            }
            c.retx_count    = 0;
            c.dup_ack_count = 0;
            // RFC 6298 §5.3: restart the timer for whatever is still in flight.
            c.retx_time = now;

            match c.recovery {
                Recovery::Open => {
                    // RFC 6582 §3.2 step 1: once SND.UNA passes the last recovery point, park `recover` one byte behind. Left where recovery set it, the wrap reads it as ahead again after 2^31 bytes.
                    if seq_lt(c.recover, ack) {
                        c.recover = ack.wrapping_sub(1);
                    }
                    grow_cwnd(c, acked, smss);
                    Resend::None
                }
                Recovery::Fast if seq_le(c.recover, ack) => {
                    // RFC 6582 §3.2 step 3: a full ACK deflates to ssthresh, or the flight if smaller, so recovery does not end in a burst.
                    c.cwnd = c.ssthresh.min(c.flight().max(smss) + smss);
                    c.recovery = Recovery::Open;
                    Resend::None
                }
                Recovery::Fast => {
                    // Partial ACK (step 5): resend the next hole, deflate by what was ACKed, and add one segment back if at least one was.
                    c.cwnd = c.cwnd.saturating_sub(acked);
                    if acked >= smss {
                        c.cwnd = c.cwnd.saturating_add(smss);
                    }
                    c.cwnd = c.cwnd.max(smss);
                    Resend::One { limit: c.recover }
                }
                // RFC 6675 §5 (A): a cumulative ACK past RecoveryPoint ends recovery. `cwnd` stayed at `ssthresh`. The scoreboard above the new SND.UNA is kept.
                Recovery::Sack if seq_le(c.recover, ack) => {
                    c.recovery = Recovery::Open;
                    Resend::None
                }
                // (B): the ACK does not cover RecoveryPoint. SetPipe() and (C) run in `retransmit`.
                Recovery::Sack => Resend::Sack,
                Recovery::Loss | Recovery::PathMtu => {
                    grow_cwnd(c, acked, smss);
                    if seq_le(c.recover, ack) {
                        c.recovery = Recovery::Open;
                        Resend::None
                    } else {
                        Resend::Window
                    }
                }
            }
        } else if !c.sack_ok
            && dup_candidate
            && ack == c.snd_una
            && c.flight() != 0
            && c.remote_window == prev_window
        {
            // RFC 5681 duplicate ACK, for a peer without SACK. A SACK peer's duplicates are RFC 6675's, below.
            c.dup_ack_count = c.dup_ack_count.saturating_add(1);
            match c.recovery {
                Recovery::Fast => {
                    // RFC 5681 §3.2 step 4: each further duplicate left the network, so inflate the window.
                    c.cwnd = c.cwnd.saturating_add(smss);
                    Resend::None
                }
                // Fast retransmit on the third duplicate (RFC 5681 §3.2), unless SND.UNA is still at or behind the previous recovery point (RFC 6582 §3.2 step 1).
                Recovery::Open
                    if c.dup_ack_count == DUP_ACK_THRESHOLD
                        && seq_lt(c.recover, c.snd_una) =>
                {
                    c.ssthresh = (c.flight() / 2).max(2 * smss);
                    c.cwnd     = c.ssthresh.saturating_add(3 * smss);
                    c.recovery = Recovery::Fast;
                    c.recover  = c.seq;
                    c.rtx_next = c.snd_una;
                    Resend::One { limit: c.seq }
                }
                _ => Resend::None,
            }
        } else {
            Resend::None
        };

        // RFC 3168 §6.1.2: an echo of a mark on data sent after `ecn_recover` halves the window once per window, unless a loss recovery already cut it. CWR on the next new segment stops the echo.
        if ece && c.ecn_ok && seq_lt(c.ecn_recover, ack) {
            c.ecn_recover = c.seq;
            c.ecn_cwr     = true;
            if matches!(c.recovery, Recovery::Open | Recovery::PathMtu) {
                c.ssthresh = (c.flight() / 2).max(2 * smss);
                c.cwnd     = c.cwnd.min(c.ssthresh);
            }
        }

        // RFC 6675 §5, after the cumulative part: an ACK with new SACK information counts as a duplicate whatever else it did.
        if c.sack_ok {
            match c.recovery {
                Recovery::Open if sack_new => {
                    c.dup_ack_count = c.dup_ack_count.saturating_add(1);
                    // Step (1): DupThresh duplicates, which also catches segments too small for `IsLost`. Step (2): IsLost(HighACK+1). No RecoveryPoint guard (§5.1): Open is reached only by an ACK at or past `recover`. Step (3), Limited Transmit, is not implemented.
                    if c.dup_ack_count >= DUP_ACK_THRESHOLD
                        || seq_lt(c.snd_una, sack_lost_below(c, smss))
                    {
                        // (4.1) RecoveryPoint = HighData. (4.2) ssthresh = cwnd = FlightSize/2, floored at two segments (RFC 5681 eq. 4). No inflation: `pipe` replaces it.
                        c.recover  = c.seq;
                        c.ssthresh = (c.flight() / 2).max(2 * smss);
                        c.cwnd     = c.ssthresh;
                        c.recovery = Recovery::Sack;
                        // (4.3) sets HighRxt and RescueRxt in `retransmit`, when the segment at SND.UNA is cut.
                        c.rtx_next = c.snd_una;
                        c.rescue   = c.snd_una;
                        resend = Resend::SackEntry;
                    }
                }
                // (B)/(C) run for every ACK during recovery. A data segment or a window update moves the scoreboard as much as a duplicate does.
                Recovery::Sack => resend = Resend::Sack,
                _ => {}
            }
            // Restart the retx timer on new SACK during SACK recovery, including the ACK that starts it. RFC 6675 takes those bytes out of `sack_pipe`. Timed only from the cumulative ACK, a recovery longer than one RTO times out with the resend still in flight. Outside recovery a new SACK does not restart it.
            if sack_new && c.recovery == Recovery::Sack {
                c.retx_time = now;
            }
        }
        resend
    };
    retransmit(r, mac, ip, resend);
}

/// Grow `cwnd` by `acked` bytes (RFC 3465). Slow start adds at most 2 SMSS per ACK. Above `ssthresh`, SMSS * acked / cwnd. Per-ACK counting (RFC 5681 §3.1) halves both against a delayed-ACK receiver. Never past the send ring.
fn grow_cwnd(c: &mut TcpConn, acked: u32, smss: u32) {
    let inc = if c.cwnd < c.ssthresh {
        // Stop at ssthresh in one step (Linux `tcp_slow_start`). The rest of this ACK is congestion avoidance, so a cumulative ACK after a timeout does not jump the halved estimate.
        acked.min(smss.saturating_mul(2)).min(c.ssthresh - c.cwnd)
    } else {
        let acked = acked.min(c.cwnd.max(1)) as u64;
        ((smss as u64 * acked / c.cwnd.max(1) as u64) as u32).max(1)
    };
    c.cwnd = c.cwnd.saturating_add(inc).min(TCP_SND_BUF_SIZE as u32);
}

/// Resend what `process_ack` chose, one segment per lock hold, from the send ring, skipping SACKed bytes, never past the peer's window. `rtx_next` is how far this recovery has resent. A retransmission ends the RTT sample (Karn).
fn retransmit(r: Ref, mac: &[u8; 6], ip: &IpAddr, resend: Resend) {
    let max = match resend {
        Resend::None       => return,
        Resend::One { .. } => 1,
        Resend::Window | Resend::SackEntry | Resend::Sack | Resend::SackLost => RECOVERY_RETX_BURST,
    };
    let mut buf = [0u8; TCP_MSS];
    for i in 0..max {
        let (seq, len, ack, rip, lp, rp, win, opts) = {
            let mut t = TCP.lock();
            let Some(c) = t.conn(r) else { return };
            let from = if seq_lt(c.rtx_next, c.snd_una) { c.snd_una } else { c.rtx_next };
            // `rescue`: NextSeg rule (4), which moves RescueRxt and not HighRxt.
            let (s, mut len, rescue) = match resend {
                Resend::None => return,
                Resend::One { limit } => match next_hole(c, from, limit) {
                    Some((s, len)) => (s, len, false),
                    None => return,
                },
                Resend::Window => match next_hole(c, from, c.recover) {
                    Some((s, len)) => (s, len, false),
                    None => return,
                },
                // (4.3): the first segment presumed dropped, whatever `pipe` says. SND.UNA is never SACKed.
                Resend::SackEntry if i == 0 => {
                    if c.recovery != Recovery::Sack { return; }
                    match next_hole(c, c.snd_una, c.seq) {
                        Some((s, len)) => (s, len, false),
                        None => return,
                    }
                }
                // (C): SetPipe() again per segment. Each one moves HighRxt, and another ACK may have moved the scoreboard.
                Resend::SackEntry | Resend::Sack | Resend::SackLost => {
                    if c.recovery != Recovery::Sack { return; }
                    let smss = c.smss();
                    if c.cwnd.saturating_sub(sack_pipe(c, smss)) < smss { return; }
                    match sack_next_seg(c, smss, resend != Resend::SackLost) {
                        Some(seg) => seg,
                        None => return,
                    }
                }
            };
            let wnd_end = c.snd_una.wrapping_add(c.remote_window);
            if !seq_lt(s, wnd_end) {
                return;
            }
            len = len.min(wnd_end.wrapping_sub(s) as usize);
            // After a timeout, SND.UNA through this segment counts against the one-segment window as it reopens.
            if resend == Resend::Window
                && s.wrapping_sub(c.snd_una).saturating_add(len as u32) > c.cwnd
            {
                return;
            }
            c.tx_read(s.wrapping_sub(c.snd_una) as usize, &mut buf[..len]);
            if rescue {
                // Rule (4): RescueRxt = RecoveryPoint. HighRxt must not move.
                c.rescue = c.recover;
            } else {
                // (C.2) HighRxt is the last byte of this segment. For (4.3) RescueRxt is too.
                c.rtx_next = s.wrapping_add(len as u32);
                if resend == Resend::SackEntry && i == 0 {
                    c.rescue = c.rtx_next;
                }
            }
            c.rtt_on = false;
            let opts = c.seg_opts(azos_time::now(), false);
            (s, len, c.ack, c.remote_ip, c.local_port, c.remote_port, c.advertise(), opts)
        };
        // Live window, as in `send_data`. Not-ECT: a retransmission is never marked (RFC 3168 §6.1.5).
        send_segment_with_window(mac, ip, &rip, lp, rp, TCP_ACK | opts.flags, seq, ack,
                                 &buf[..len], win, opts.get(), 0);
    }
}

/// First unsacked run at or after `from` and before `limit`: its start, and at most one segment, stopping at the next SACKed range.
fn next_hole(c: &TcpConn, from: u32, limit: u32) -> Option<(u32, usize)> {
    let blocks = &c.sacked[..c.sacked_n as usize];
    let mut s = from;
    // Sorted and disjoint, so one pass steps over every range covering `s`.
    for &(l, r) in blocks {
        if seq_le(l, s) && seq_lt(s, r) {
            s = r;
        }
    }
    if !seq_lt(s, limit) {
        return None;
    }
    let mut end = limit;
    for &(l, _) in blocks {
        if seq_lt(s, l) && seq_lt(l, end) {
            end = l;
        }
    }
    Some((s, end.wrapping_sub(s).min(c.smss()) as usize))
}

fn sack_high(c: &TcpConn) -> Option<u32> {
    if c.sacked_n == 0 { None } else { Some(c.sacked[c.sacked_n as usize - 1].1) }
}

/// RFC 6675 `IsLost` as a boundary: unsacked bytes below it are lost. SND.UNA when nothing is. `IsLost(S)` needs DupThresh discontiguous SACKed sequences, or more than (DupThresh-1)*SMSS SACKed bytes, above S.
/// Ranges stand in for segment boundaries. Adjacent SACKed segments merge and count once. For an SMSS the byte count decides. Smaller segments start recovery on DupThresh duplicates without `IsLost` (§5 step 1).
fn sack_lost_below(c: &TcpConn, smss: u32) -> u32 {
    let mut ranges = 0u8;
    let mut bytes = 0u32;
    for k in (0..c.sacked_n as usize).rev() {
        let (l, r) = c.sacked[k];
        ranges += 1;
        bytes = bytes.saturating_add(r.wrapping_sub(l));
        if ranges >= DUP_ACK_THRESHOLD
            || bytes > (DUP_ACK_THRESHOLD as u32 - 1).saturating_mul(smss)
        {
            return l;
        }
    }
    c.snd_una
}

/// RFC 6675 `SetPipe()`: bytes from SND.UNA to SND.NXT still believed in the network. An unsacked byte counts once if not lost, and again if retransmitted below `rtx_next`. Lost bytes and resent bytes are both prefixes.
fn sack_pipe(c: &TcpConn, smss: u32) -> u32 {
    let una = c.snd_una;
    let flight = c.flight();
    let unsacked_below = |x: u32| -> u32 {
        let mut held = 0u32;
        for &(l, r) in &c.sacked[..c.sacked_n as usize] {
            let lo = l.wrapping_sub(una);
            let hi = r.wrapping_sub(una).min(x);
            if lo < hi {
                held += hi - lo;
            }
        }
        x.saturating_sub(held)
    };
    let lost = sack_lost_below(c, smss).wrapping_sub(una).min(flight);
    let resent = if seq_lt(una, c.rtx_next) { c.rtx_next.wrapping_sub(una).min(flight) } else { 0 };
    (unsacked_below(flight) - unsacked_below(lost)) + unsacked_below(resent)
}

/// RFC 6675 `NextSeg()` during recovery: start, length, and whether it is rule (4). Rule (2) is `send_data`. With `beyond_lost` false only rule (1) applies.
fn sack_next_seg(c: &TcpConn, smss: u32, beyond_lost: bool) -> Option<(u32, usize, bool)> {
    let from = if seq_lt(c.rtx_next, c.snd_una) { c.snd_una } else { c.rtx_next };
    // (1) First unsacked lost byte above HighRxt. The loss boundary is the left edge of a SACKed range.
    if let Some((s, len)) = next_hole(c, from, sack_lost_below(c, smss)) {
        return Some((s, len, false));
    }
    if !beyond_lost {
        return None;
    }
    // (3) The same, without the loss test.
    if let Some(high) = sack_high(c) {
        if let Some((s, len)) = next_hole(c, from, high) {
            return Some((s, len, false));
        }
    }
    // (4) One rescue retransmission per recovery, once HighACK is past RescueRxt, so a tail loss still draws an ACK before the timer.
    if seq_lt(c.rescue, c.snd_una) {
        let n = c.sacked_n as usize;
        // [lo, top): the highest run of bytes not SACKed.
        let (lo, top) = if n == 0 {
            (c.snd_una, c.seq)
        } else if c.sacked[n - 1].1 == c.seq {
            (if n >= 2 { c.sacked[n - 2].1 } else { c.snd_una }, c.sacked[n - 1].0)
        } else {
            (c.sacked[n - 1].1, c.seq)
        };
        if seq_lt(lo, top) {
            let len = top.wrapping_sub(lo).min(smss);
            return Some((top.wrapping_sub(len), len as usize, true));
        }
    }
    None
}

/// Fold SACK blocks into the scoreboard. True if any named bytes above `ack` that were not already held (RFC 6675 §2).
/// A block counts only strictly above SND.UNA and not past SND.NXT. One at SND.UNA loses to the cumulative ACK. A false block only delays those bytes until the next timeout, which forgets every block (RFC 2018 §8).
fn sack_learn(c: &mut TcpConn, opts: &[u8], ack: u32) -> bool {
    let mut new = false;
    let Some(v) = find_option(opts, TCP_OPT_SACK) else { return false };
    if v.is_empty() || v.len() % 8 != 0 { return false; }
    for b in v.chunks_exact(8) {
        let l = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        let r = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
        if seq_lt(c.snd_una, l) && seq_lt(l, r) && seq_le(r, c.seq) {
            let above = if seq_lt(l, ack) { ack } else { l };
            if seq_lt(above, r) && !sack_holds(c, above, r) {
                new = true;
            }
            sack_insert(c, l, r);
        }
    }
    new
}

/// True if one scoreboard range already covers [l, r). Ranges that touch are merged on insert.
fn sack_holds(c: &TcpConn, l: u32, r: u32) -> bool {
    c.sacked[..c.sacked_n as usize]
        .iter()
        .any(|&(a, b)| seq_le(a, l) && seq_le(r, b))
}

/// Merge [l, r) in, sorted by distance from SND.UNA. When full, drop the highest range: one needless retransmission, never a lost byte.
fn sack_insert(c: &mut TcpConn, mut l: u32, mut r: u32) {
    let una = c.snd_una;
    let mut kept = [(0u32, 0u32); SACK_SCOREBOARD + 1];
    let mut n = 0usize;
    for &(a, b) in &c.sacked[..c.sacked_n as usize] {
        if seq_le(a, r) && seq_le(l, b) {
            if seq_lt(a, l) { l = a; }
            if seq_lt(r, b) { r = b; }
        } else {
            kept[n] = (a, b);
            n += 1;
        }
    }
    let off = l.wrapping_sub(una);
    let mut k = n;
    while k > 0 && kept[k - 1].0.wrapping_sub(una) > off {
        kept[k] = kept[k - 1];
        k -= 1;
    }
    kept[k] = (l, r);
    let n = (n + 1).min(SACK_SCOREBOARD);
    c.sacked[..n].copy_from_slice(&kept[..n]);
    c.sacked_n = n as u8;
}

/// Drop every range SND.UNA has reached, including one it stopped inside (reneged).
fn sack_prune(c: &mut TcpConn) {
    let una = c.snd_una;
    let mut n = 0usize;
    for k in 0..c.sacked_n as usize {
        let (l, r) = c.sacked[k];
        if seq_lt(una, l) {
            c.sacked[n] = (l, r);
            n += 1;
        }
    }
    c.sacked_n = n as u8;
}

/// ACKs of data still in flight in FinWait1 or LastAck. The FIN goes out at SND.NXT with data unacked, so retrying only the FIN leaves a lost segment unsent. Same gates as Established. The FIN counts as sent.
fn ack_data_in_fin_state(
    r: Ref, mac: &[u8; 6], ip: &IpAddr, seq: u32, ack_num: u32, flags: u8,
    peer_win: u16, payload_len: usize, expected_ack: u32, rcv_wnd: u32,
    opts: &[u8], tsecr: Option<u32>, now: u64,
) {
    if flags & TCP_ACK == 0 { return; }
    let (snd_una, snd_nxt) = {
        let mut t = TCP.lock();
        let Some(c) = t.conn(r) else { return };
        (c.snd_una, c.seq)
    };
    if snd_una == snd_nxt { return; }
    let fin = flags & TCP_FIN != 0;
    if !segment_acceptable(seq, payload_len + fin as usize, expected_ack, rcv_wnd) { return; }
    if !ack_acceptable(ack_num, snd_una, snd_nxt.wrapping_add(1)) { return; }
    process_ack(r, mac, ip, ack_num, peer_win,
                payload_len == 0 && !fin && flags & TCP_SYN == 0, opts, tsecr,
                flags & TCP_ECE != 0, now);
}

/// RFC 3168 §6.1.3: CWR ends the echo of marks before it. A CE mark starts one. True when this segment was marked on an ECN connection, so its ACK leaves at once.
fn ecn_note(r: Ref, flags: u8, ce: bool) -> bool {
    let mut t = TCP.lock();
    let Some(c) = t.conn(r) else { return false };
    if !c.ecn_ok { return false; }
    if flags & TCP_CWR != 0 { c.ecn_echo = false; }
    if ce { c.ecn_echo = true; }
    ce
}

/// RFC 7323 §5.3. False when PAWS refuses the segment (R1: TSval behind TS.Recent, at most 24 days old) after an ACK (R2). Otherwise TS.Recent advances when it is in the window and at or before the last ACK (§4.3).
/// A segment with no Timestamps is taken. RFC 7323 §3.2 allows a drop. Linux takes it.
fn paws_admits(
    r: Ref, mac: &[u8; 6], ip: &IpAddr, seq: u32, seg_len: usize,
    ts: Option<(u32, u32)>, now: u64,
) -> bool {
    let Some((tsval, _)) = ts else { return true };
    {
        let mut t = TCP.lock();
        let Some(c) = t.conn(r) else { return false };
        if !c.ts_ok || matches!(c.state, TcpState::Closed | TcpState::Listen | TcpState::SynSent) {
            return true;
        }
        let behind = (tsval.wrapping_sub(c.ts_recent) as i32) < 0;
        if !behind || now.wrapping_sub(c.ts_recent_at) >= PAWS_IDLE_TICKS {
            if segment_acceptable(seq, seg_len, c.ack, c.rcv_wnd_max())
                && seq_le(seq, c.ts_last_ack)
            {
                c.ts_recent    = tsval;
                c.ts_recent_at = now;
            }
            return true;
        }
    }
    send_invalid_ack(r, mac, ip, now);
    false
}

/// ACK of where we are for an unacceptable segment (RFC 793 §3.9), at most once per `INVALID_ACK_INTERVAL_MS` per connection.
fn send_invalid_ack(r: Ref, mac: &[u8; 6], ip: &IpAddr, now: u64) {
    let (rip, lp, rp, seq_n, ack_n, win, opts) = {
        let mut t = TCP.lock();
        let Some(c) = t.conn(r) else { return };
        if c.last_invalid_ack != 0
            && now.wrapping_sub(c.last_invalid_ack) < INVALID_ACK_INTERVAL_MS * TICKS_PER_MS
        {
            return;
        }
        c.last_invalid_ack = now.max(1);
        // An ACK like any other, so it repeats what is held out of order.
        let opts = c.seg_opts(now, true);
        (c.remote_ip, c.local_port, c.remote_port, c.seq, c.ack, c.advertise(), opts)
    };
    #[cfg(feature = "qemu")]
    trace_tx(lp, &rip, rp, TCP_ACK, seq_n, ack_n, &[]);
    send_segment_opts(mac, ip, &rip, lp, rp, TCP_ACK | opts.flags, seq_n, ack_n, win,
                      opts.get(), &[], 0);
}

/// Every held entry fits in one SACK option, so every one is reported: what
/// `store_ooo_segment` relies on when it refuses to evict. Beside Timestamps,
/// three fit, and it holds three.
const _: () = assert!(OOO_MAX_SEGMENTS <= SACK_MAX_BLOCKS && SACK_MAX_BLOCKS_TS <= OOO_MAX_SEGMENTS);

/// Hold an out-of-order segment, or drop it when no slot is free.
fn store_ooo_segment(c: &mut TcpConn, seg_seq: u32, data: &[u8], label: u8) {
    let copy_len = data.len().min(OOO_SEGMENT_MAX_LEN);
    if copy_len == 0 { return; }

    // A resend of the same sequence may be longer. Keep the longer copy.
    for i in 0..OOO_MAX_SEGMENTS {
        if c.ooo_buf[i].valid && c.ooo_buf[i].seq == seg_seq {
            if copy_len > c.ooo_buf[i].len as usize {
                c.ooo_buf[i].data[..copy_len].copy_from_slice(&data[..copy_len]);
                c.ooo_buf[i].len = copy_len as u16;
                c.rx_label |= label;
            }
            return;
        }
    }

    // Never evict. A held entry was SACKed, and eviction is reneging (RFC 2018 §8). A dropped arrival was never reported. With timestamps only three blocks fit.
    let cap = if c.sack_ok && c.ts_ok { SACK_MAX_BLOCKS_TS } else { OOO_MAX_SEGMENTS };
    let Some(s) = (0..cap).find(|&i| !c.ooo_buf[i].valid) else { return };
    c.ooo_buf[s].seq = seg_seq;
    c.ooo_buf[s].len = copy_len as u16;
    c.ooo_buf[s].data[..copy_len].copy_from_slice(&data[..copy_len]);
    c.ooo_buf[s].valid = true;
    c.rx_label |= label;
}

/// Deliver held segments RCV.NXT has reached. Skip a front a retransmission already covered. A SACK block must not name a range below the cumulative ACK.
fn flush_ooo_segments(c: &mut TcpConn) {
    let mut flushed = true;
    while flushed {
        flushed = false;
        for i in 0..OOO_MAX_SEGMENTS {
            if !c.ooo_buf[i].valid { continue; }
            let len = c.ooo_buf[i].len as usize;
            // How far RCV.NXT is past this entry. One still ahead is within a window, so the wrap reads as more than 2^31.
            let behind = c.ack.wrapping_sub(c.ooo_buf[i].seq);
            if behind >= 1u32 << 31 { continue; }
            if behind as usize >= len {
                c.ooo_buf[i].valid = false;
                continue;
            }
            // Advance `ack` only by the bytes actually stored.
            let mut j = behind as usize;
            while j < len {
                let next = (c.rx_tail + 1) & TCP_BUF_MASK;
                if next == c.rx_head { break; }
                c.rx_buf[c.rx_tail] = c.ooo_buf[i].data[j];
                c.rx_tail = next;
                j += 1;
            }
            c.ack = c.ack.wrapping_add((j - behind as usize) as u32);
            if j == len {
                c.ooo_buf[i].valid = false;
                flushed = true;
                break; // restart scan since ack changed
            }
            // Ring filled mid-segment. Keep the tail, re-based at RCV.NXT, or the next flush finds it below `ack`. Stop, or the loop spins.
            let seg = &mut c.ooo_buf[i];
            seg.data.copy_within(j..len, 0);
            seg.seq = seg.seq.wrapping_add(j as u32);
            seg.len = (len - j) as u16;
            return;
        }
    }
}

/// Bytes the receive ring can still take. One slot stays free so full is not empty.
fn rx_free_space(c: &TcpConn) -> usize {
    let used = c.rx_available();
    TCP_BUF_SIZE.saturating_sub(used).saturating_sub(1)
}

/// SACK option (RFC 2018 §3) for the out-of-order queue, at most `max_blocks`. 0 if SACK was not negotiated or nothing sits past RCV.NXT.
/// Every block is bytes actually stored. A held segment is cut to `OOO_SEGMENT_MAX_LEN`. The most recent arrival goes first (§4).
fn sack_option(c: &TcpConn, out: &mut [u8], max_blocks: usize) -> usize {
    if !c.sack_ok { return 0; }
    let wnd = c.rcv_wnd_max();

    // (start, end) as offsets from RCV.NXT, sorted by start.
    let mut blocks = [(0u32, 0u32); OOO_MAX_SEGMENTS];
    let mut n = 0usize;
    for seg in c.ooo_buf.iter() {
        if !seg.valid || seg.len == 0 { continue; }
        let off = seg.seq.wrapping_sub(c.ack);
        if off == 0 || off >= wnd { continue; }
        let mut k = n;
        while k > 0 && blocks[k - 1].0 > off {
            blocks[k] = blocks[k - 1];
            k -= 1;
        }
        blocks[k] = (off, off + seg.len as u32);
        n += 1;
    }
    if n == 0 { return 0; }

    let mut m = 0usize;
    for k in 0..n {
        if m > 0 && blocks[k].0 <= blocks[m - 1].1 {
            blocks[m - 1].1 = blocks[m - 1].1.max(blocks[k].1);
        } else {
            blocks[m] = blocks[k];
            m += 1;
        }
    }

    let recent = c.ooo_recent.wrapping_sub(c.ack);
    if let Some(p) = (0..m).find(|&k| recent >= blocks[k].0 && recent < blocks[k].1) {
        let first = blocks[p];
        let mut k = p;
        while k > 0 {
            blocks[k] = blocks[k - 1];
            k -= 1;
        }
        blocks[0] = first;
    }

    let m = m.min(max_blocks);
    out[0] = TCP_OPT_NOP;
    out[1] = TCP_OPT_NOP;
    out[2] = TCP_OPT_SACK;
    out[3] = (2 + 8 * m) as u8;
    for (k, &(start, end)) in blocks[..m].iter().enumerate() {
        let at = 4 + 8 * k;
        out[at..at + 4].copy_from_slice(&c.ack.wrapping_add(start).to_be_bytes());
        out[at + 4..at + 8].copy_from_slice(&c.ack.wrapping_add(end).to_be_bytes());
    }
    4 + 8 * m
}

/// [`send_segment`] without the qemu trace. Data and probes would flood it.
fn send_segment_with_window(
    our_mac: &[u8; 6], our_ip: &IpAddr, dst_ip: &IpAddr,
    src_port: u16, dst_port: u16, flags: u8,
    seq: u32, ack: u32, data: &[u8], window: u16, opts: &[u8], ecn: u8,
) -> i32 {
    send_segment_opts(our_mac, our_ip, dst_ip, src_port, dst_port,
                      flags, seq, ack, window, opts, data, ecn)
}

/// The only place a TCP header is written. `opts` is padded to 32-bit words because `data_off` counts words. `ecn` is the IP ECN field: `ip::ECN_ECT0` for new data on an ECN connection, else 0 (RFC 3168 §6.1.4-6).
fn send_segment_opts(
    our_mac: &[u8; 6], our_ip: &IpAddr, dst_ip: &IpAddr,
    src_port: u16, dst_port: u16, flags: u8,
    seq: u32, ack: u32, window: u16, opts: &[u8], data: &[u8], ecn: u8,
) -> i32 {
    if opts.len() > TCP_OPT_MAX || opts.len() % 4 != 0 { return -1; }
    let hdr_len = TCP_HDR_MIN + opts.len();
    let tcp_len = hdr_len + data.len();
    // Return the send result. Swallowing a failure would advance `seq` over bytes the peer never saw.
    if tcp_len > TCP_SEGMENT_BUF_SIZE { return -1; }

    let mut buf = [0u8; TCP_SEGMENT_BUF_SIZE];
    let hdr = unsafe { &mut *(buf.as_mut_ptr() as *mut TcpHdr) };
    hdr.src_port = src_port.to_be_bytes();
    hdr.dst_port = dst_port.to_be_bytes();
    hdr.seq      = seq.to_be_bytes();
    hdr.ack      = ack.to_be_bytes();
    hdr.data_off = ((hdr_len / 4) as u8) << 4;
    hdr.flags    = flags;
    hdr.window   = window.to_be_bytes();
    hdr.checksum = [0, 0];
    hdr.urgent   = [0, 0];
    buf[TCP_HDR_MIN..hdr_len].copy_from_slice(opts);
    buf[hdr_len..tcp_len].copy_from_slice(data);

    let pseudo = our_ip.pseudo_sum(dst_ip, tcp_len as u16);
    let cs = tcp_checksum(pseudo, &buf[..tcp_len]);
    buf[TCP_CHECKSUM_OFFSET]    = (cs >> 8) as u8;
    buf[TCP_CHECKSUM_OFFSET_HI] = (cs & 0xff) as u8;

    match (our_ip, dst_ip) {
        // Don't Fragment on every segment (RFC 1191 §3). A smaller path answers with Fragmentation Needed, or shows up as a black hole in `tcp_tick`.
        (IpAddr::V4(src), IpAddr::V4(dst)) =>
            ip::send_ecn(our_mac, src, dst, ip::IP_PROTO_TCP, &buf[..tcp_len], ecn),
        // IPv6 never fragments in the network. The MSS already kept the segment inside the MTU.
        (IpAddr::V6(src), IpAddr::V6(dst)) => ipv6::tcp_send(src, dst, &buf[..tcp_len], ecn),
        _ => -1,
    }
}

/// True when [`tcp_tick`] has clock work. False means every connection is Closed or Listen, so nothing falls due until [`connect`] or an inbound SYN. Both call [`timer_kick`].
pub fn tick_needed() -> bool {
    let t = TCP.lock();
    t.conns.iter().any(|c| c.state != TcpState::Closed && c.state != TcpState::Listen)
}

azos_common::ro_hook! {
    /// Runs when a connection leaves Closed or Listen, so [`tick_needed`] may have turned true. Unset means none. The kernel parks the poller's wake here.
    static TIMER_KICK: fn();
}

/// Register [`TIMER_KICK`]. It runs in task context, without the TCP lock.
pub fn set_timer_kick(f: fn()) {
    TIMER_KICK.set(f);
}

fn timer_kick() {
    if let Some(f) = TIMER_KICK.get() {
        f();
    }
}

/// When the net poll task will next wake by itself, in ticks; 0 while it
/// runs (it recomputes its deadline before sleeping, so nothing it arms
/// needs a kick). Set by [`poll_sleep_until`] / [`poll_running`].
static POLL_WAKE_AT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// TCP timer events that fired (delayed ACK, RTO, SYN/FIN retry, keep-alive)
/// and the latest any of them fired past its deadline, in ticks: how well the
/// stack is woken at its deadlines (QEMU rows read them with gdb).
static TIMER_FIRED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static TIMER_LATE_MAX: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn timer_fired(due: u64, now: u64) {
    use core::sync::atomic::Ordering;
    TIMER_FIRED.fetch_add(1, Ordering::Relaxed);
    TIMER_LATE_MAX.fetch_max(now.saturating_sub(due), Ordering::Relaxed);
}

/// `(timer events fired, latest past its deadline in ticks)`.
pub fn timer_lateness() -> (u64, u64) {
    use core::sync::atomic::Ordering;
    (TIMER_FIRED.load(Ordering::Relaxed), TIMER_LATE_MAX.load(Ordering::Relaxed))
}

/// Earliest tick at which [`tcp_tick`] has work for `c`. It does not lie later than the deadline `tcp_tick` acts on. 0 means at once: a persist cycle to start or reset.
fn conn_deadline(c: &TcpConn) -> Option<u64> {
    let mut d: Option<u64> = None;
    let mut at = |t: u64| d = Some(d.map_or(t, |x: u64| x.min(t)));
    // Only where `flush_held_acks` sends one. It drops the rest itself.
    if c.ack_pending && matches!(c.state, TcpState::Established | TcpState::CloseWait
                                 | TcpState::FinWait1 | TcpState::FinWait2) {
        at(c.ack_due);
    }
    let ms = |v: u64| v * TICKS_PER_MS;
    match c.state {
        TcpState::Closed | TcpState::Listen => {}
        TcpState::SynSent | TcpState::SynRcvd => at(c.retx_time + ms(SYN_RETRY_INTERVAL_MS)),
        TcpState::FinWait2 => at(c.retx_time + ms(FIN_WAIT2_TIMEOUT_MS)),
        TcpState::FinWait1 | TcpState::LastAck if c.flight() == 0 =>
            at(c.retx_time + ms(SYN_RETRY_INTERVAL_MS)),
        _ => {
            let est = matches!(c.state, TcpState::Established | TcpState::CloseWait);
            if est && c.remote_window == 0 {
                if c.persist_time == 0 {
                    at(0);
                } else {
                    let iv = if c.persist_ticks == 0 { ms(PERSIST_INITIAL_MS) } else { c.persist_ticks };
                    at(c.persist_time + iv);
                }
            } else {
                if c.persist_ticks != 0 { at(0); }
                if c.flight() != 0 { at(c.retx_time + c.rto_ticks); }
                if c.state == TcpState::TimeWait { at(c.time_wait_start + ms(TIME_WAIT_MS)); }
                if est && c.flight() == 0 { at(c.last_activity + KEEPALIVE_INTERVAL_TICKS); }
            }
        }
    }
    d
}

/// When the transmit rings must next be looked at (`net_queue::reap_tx` sets it). 0: no ring holds frames.
static TX_WATCH_DUE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The receive pass looked at the transmit rings. `due` is when to look again. `None`: no ring holds frames.
pub fn set_tx_watch_due(due: Option<u64>) {
    TX_WATCH_DUE.store(due.unwrap_or(0), core::sync::atomic::Ordering::Relaxed);
}

/// Earliest tick [`tcp_tick`] has work, or the transmit rings need a look, or IPv6 DAD ends. `None` when no clock can wake the poller. The poll task sleeps until this. There is no periodic tick.
pub fn next_deadline() -> Option<u64> {
    let tcp = {
        let t = TCP.lock();
        t.conns.iter().filter_map(conn_deadline).min()
    };
    let d = match (tcp, TX_WATCH_DUE.load(core::sync::atomic::Ordering::Relaxed)) {
        (d, 0) => d,
        (Some(a), b) => Some(a.min(b)),
        (None, b) => Some(b),
    };
    match (d, super::ipv6::next_deadline()) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// A frame was sent. If the poll task sleeps more than `look` ticks from now, kick it so `net_queue::reap_tx` sees the ring in time.
pub fn note_tx_sent(look: u64) {
    let w = POLL_WAKE_AT.load(core::sync::atomic::Ordering::SeqCst);
    if w != 0 && w > azos_time::now().saturating_add(look) {
        timer_kick();
    }
}

/// The net poll task is running: nothing armed now needs a kick.
pub fn poll_running() {
    POLL_WAKE_AT.store(0, core::sync::atomic::Ordering::SeqCst);
}

/// The poll task is about to sleep until `dl`. Publishes it, then looks again: a deadline armed after [`next_deadline`] and before this store is seen here. False means do not sleep.
/// One armed after the store kicks the task ([`set_timer_kick`]).
pub fn poll_sleep_until(dl: u64) -> bool {
    use core::sync::atomic::Ordering;
    POLL_WAKE_AT.store(dl.max(1), Ordering::SeqCst);
    match next_deadline() {
        Some(d) if d < dl => { POLL_WAKE_AT.store(0, Ordering::SeqCst); false }
        _ => true,
    }
}

/// Kick the poll task if `d` falls before its next wake. IPv6 does this when an advertisement starts DAD.
pub(super) fn note_deadline(d: Option<u64>) {
    let Some(d) = d else { return };
    let w = POLL_WAKE_AT.load(core::sync::atomic::Ordering::SeqCst);
    if w != 0 && d < w {
        timer_kick();
    }
}

/// [`note_deadline`] for connection `idx`, from outside the poll task. Nothing while the poll task runs.
fn note_conn(idx: usize) {
    if POLL_WAKE_AT.load(core::sync::atomic::Ordering::SeqCst) == 0
    {
        return;
    }
    let d = { let t = TCP.lock(); t.conns.get(idx).and_then(conn_deadline) };
    note_deadline(d);
}

/// [`note_deadline`] over every connection. The receive path does not say which one it touched. Nothing while the poll task runs.
fn note_all() {
    if POLL_WAKE_AT.load(core::sync::atomic::Ordering::SeqCst) == 0 { return; }
    note_deadline(next_deadline());
}

pub fn tcp_tick() {
    // Delayed ACKs whose deadline ran out, before the timers, so a retransmission this tick is not preceded by an ACK the peer has waited longer for.
    flush_held_acks(true);
    tcp_timers();
    // A handshake given up, or a connection timed out: its waiter learns now.
    crate::wait::TCP_WAITERS.notify();
}

fn tcp_timers() {
    let now = azos_time::now();
    let (mac, len) = { let t = TCP.lock(); (t.our_mac, t.conns.len()) };

    for idx in 0..len {
        let (gen, state, outstanding, retx_time, rto, last_act,
             conn_seq, ack_val, lp, rp, rip, lip, our_win,
             remote_win, persist_time, persist_ticks) = {
            let t = TCP.lock();
            let c = &t.conns[idx];
            (c.gen, c.state, c.flight() != 0, c.retx_time, c.rto_ticks,
             c.last_activity,
             c.seq, c.ack, c.local_port, c.remote_port, c.remote_ip, c.local_ip,
             c.adv_window(),
             c.remote_window, c.persist_time, c.persist_ticks)
        };
        // Taken only when a segment is sent. Building them records Last.ACK.sent (RFC 7323 §4.3).
        let opts = |c: &mut TcpConn| c.seg_opts(now, false);

        if state == TcpState::Closed || state == TcpState::Listen {
            continue;
        }

        // No data is in flight during the handshake, so the retransmission branch never sees these. `retx_count` is SYN retries. The count frees the slot.
        if state == TcpState::SynSent || state == TcpState::SynRcvd {
            let interval = SYN_RETRY_INTERVAL_MS * TICKS_PER_MS;
            if now.saturating_sub(retx_time) >= interval {
                timer_fired(retx_time + interval, now);
                // `conn_seq` is still the ISS. A SYN retry asks for no ECN. Options match the first send: dropping Window Scale would make the peer scale windows we read unscaled.
                // The retry is counted before it leaves: the reply can be handled inside the send, and the handshake's window depends on the count (RFC 5681 §3.1).
                let syn = {
                    let mut t = TCP.lock();
                    let Some(c) = t.still(idx, gen, state) else { continue };
                    if now.saturating_sub(c.retx_time) < interval { continue; }
                    if c.retx_count >= SYN_MAX_RETRIES {
                        c.state        = TcpState::Closed;
                        c.clear_send_queue();
                        c.retx_count   = 0;
                        c.was_accepted = false;
                        continue;
                    }
                    c.retx_count = c.retx_count.saturating_add(1);
                    c.retx_time  = now;
                    if state == TcpState::SynSent {
                        (TCP_SYN, 0, SynOffer::all(c.ts_val(now)))
                    } else {
                        (c.synack_flags(), ack_val, c.synack_offer(now))
                    }
                };
                let (syn_flags, syn_ack, offer) = syn;
                send_syn_segment(&mac, &lip, &rip, lp, rp, syn_flags, conn_seq, syn_ack, offer);
            }
            // Nothing below applies to a half-open connection.
            continue;
        }

        // Above the retransmission timer. An ACK can close the window with data in flight. Retransmitting that climbs `retx_count` and kills the connection. RFC 1122 §4.2.2.17: probe a zero window, and a probe carries no data.

        // FinWait2: the peer owes a FIN. Nothing of ours is left to retransmit. Our FIN was ACKed.
        if state == TcpState::FinWait2 {
            if now.saturating_sub(retx_time) >= FIN_WAIT2_TIMEOUT_MS * TICKS_PER_MS {
                if let Some(c) = TCP.lock().still(idx, gen, state) {
                    c.state = TcpState::Closed;
                    c.clear_send_queue();
                }
            }
            continue;
        }

        // A FIN is a sequence byte. `retx_time` and `retx_count` are free in FinWait1 and LastAck, on the SYN reaper's budget. Only while no data is in flight, or the peer cannot accept the FIN yet.
        if (state == TcpState::FinWait1 || state == TcpState::LastAck) && !outstanding {
            let interval = SYN_RETRY_INTERVAL_MS * TICKS_PER_MS;
            if now.saturating_sub(retx_time) >= interval {
                // Use `fin_seq`. It matches `seq` until SND.NXT moves over the FIN, which RFC 793 wants. Counted before it leaves, as the SYN retry.
                let fin = {
                    let mut t = TCP.lock();
                    let Some(c) = t.still(idx, gen, state) else { continue };
                    if now.saturating_sub(c.retx_time) < interval || c.flight() != 0 { continue; }
                    if c.retx_count >= SYN_MAX_RETRIES {
                        c.state      = TcpState::Closed;
                        c.clear_send_queue();
                        c.retx_count = 0;
                        continue;
                    }
                    c.retx_time  = now;
                    c.retx_count = c.retx_count.saturating_add(1);
                    (c.fin_seq, opts(c))
                };
                let (fin_seq, o) = fin;
                send_segment(&mac, &lip, &rip, lp, rp, TCP_FIN | TCP_ACK | o.flags,
                             fin_seq, ack_val, &[], our_win, o.get());
            }
            continue;
        }

        // RFC 1122 §4.2.2.17, before keepalive: a closed window is not idle. The probe is an ACK of `snd.nxt - 1`, already acknowledged, so the peer restates its window. Unbounded in count: giving up is the deadlock this timer exists to break. CloseWait too (RFC 1122 §4.2.2.13), or the timer below treats a full window as loss.
        if (state == TcpState::Established || state == TcpState::CloseWait)
            && remote_win == 0
        {
            let interval = if persist_ticks == 0 {
                PERSIST_INITIAL_MS * TICKS_PER_MS
            } else {
                persist_ticks
            };
            let started = if persist_time == 0 { now } else { persist_time };

            if persist_time == 0 {
                if let Some(c) = TCP.lock().still(idx, gen, state) {
                    c.persist_time  = now;
                    c.persist_ticks = interval;
                }
            } else if now.saturating_sub(started) >= interval {
                let probe = {
                    let mut t = TCP.lock();
                    let Some(c) = t.still(idx, gen, state) else { continue };
                    // Checked before sending. The peer has had PERSIST_MAX_UNANSWERED chances. One more probe into silence buys nothing.
                    if c.remote_window != 0 || c.persist_time != persist_time { continue; }
                    if c.persist_probes >= PERSIST_MAX_UNANSWERED {
                        c.state          = TcpState::Closed;
                        c.clear_send_queue();
                        c.persist_time   = 0;
                        c.persist_ticks  = 0;
                        c.persist_probes = 0;
                        continue;
                    }
                    c.persist_time   = now;
                    c.persist_ticks  = (interval * 2).min(PERSIST_MAX_MS * TICKS_PER_MS);
                    c.persist_probes = c.persist_probes.saturating_add(1);
                    (c.seq.wrapping_sub(1), opts(c))
                };
                let (seq_val, o) = probe;
                send_segment_with_window(&mac, &lip, &rip, lp, rp, TCP_ACK | o.flags,
                                         seq_val, ack_val, &[],
                                         our_win, o.get(), 0);
            }
            continue;
        }

        // Window reopened. Clear persist before the retransmission timer, which continues. A stall's backoff must not survive into the next close.
        if persist_ticks != 0 && remote_win != 0 {
            if let Some(c) = TCP.lock().still(idx, gen, state) {
                c.persist_time   = 0;
                c.persist_ticks  = 0;
                c.persist_probes = 0;
            }
        }

        // Retransmission timer (RFC 6298 §5.4 to §5.6). Also FinWait1 and LastAck while data is in flight.
        if outstanding && now.saturating_sub(retx_time) >= rto {
            timer_fired(retx_time + rto, now);
            let mut retx_copy = [0u8; TCP_MSS];
            let (retx_seq, retx_len, o) = {
                let mut t = TCP.lock();
                let Some(c) = t.still(idx, gen, state) else { continue };
                // An ACK since the look above can have emptied the flight or restarted the timer.
                if c.flight() == 0 || now.saturating_sub(c.retx_time) < c.rto_ticks { continue; }
                if c.retx_count >= RETX_MAX_ATTEMPTS {
                    c.state = TcpState::Closed;
                    c.clear_send_queue();
                    continue;
                }
                // The PMTU_BLACKHOLE_RTOS-th timeout in a row, of a resend one full SMSS long, halves the path MSS before this resend is cut. Every segment leaves with DF set, so a silent drop would otherwise time out the same segment until the connection dies.
                if c.retx_count.saturating_add(1) >= PMTU_BLACKHOLE_RTOS
                    && c.flight() >= c.smss()
                    && c.mss_limit() > PMTU_MSS_FLOOR as u32
                {
                    c.pmtu_mss = (c.mss_limit() / 2).max(PMTU_MSS_FLOOR as u32) as u16;
                    PMTU_STATS.blackhole.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                }
                let smss   = c.smss();
                let flight = c.flight();

                // RFC 5681 §3.1: ssthresh from the flight (eq. 4), window down to one segment. ssthresh only on the first timeout of an episode. A second timeout of the same flight is not a second signal.
                if c.recovery != Recovery::Loss {
                    c.ssthresh = (flight / 2).max(2 * smss);
                }
                c.cwnd          = smss;
                // RFC 6675 §5.1: a timeout during SACK recovery ends it, with RecoveryPoint = HighData. `Loss` is left only by an ACK at or past `recover`.
                c.recovery      = Recovery::Loss;
                c.recover       = c.seq;
                c.dup_ack_count = 0;
                // RFC 2018 §8: a timeout forgets what the peer reported holding. It may have reneged. Resending starts at SND.UNA.
                c.sacked_n = 0;
                // Karn: nothing acknowledged from here on times this flight.
                c.rtt_on = false;

                // The earliest unacknowledged bytes, one segment, from the ring. Later ACKs resend the rest (`Resend::Window`).
                let len = flight.min(smss) as usize;
                c.tx_read(0, &mut retx_copy[..len]);
                c.rtx_next = c.snd_una.wrapping_add(len as u32);

                // Exponential backoff (RFC 6298 §5.5)
                c.retx_count = c.retx_count.saturating_add(1);
                c.retx_time  = now;
                c.rto_ticks  = c.rto_ticks.saturating_mul(2).min(RTO_MAX_MS * TICKS_PER_MS);
                (c.snd_una, len, opts(c))
            };

            // Live window, as in `send_data`. Not-ECT: a retransmission is never marked (RFC 3168 §6.1.5).
            send_segment_with_window(&mac, &lip, &rip, lp, rp,
                         TCP_ACK | o.flags, retx_seq, ack_val, &retx_copy[..retx_len],
                         our_win, o.get(), 0);
            continue;
        }

        if state == TcpState::TimeWait {
            let mut t = TCP.lock();
            if let Some(c) = t.still(idx, gen, state) {
                if now.saturating_sub(c.time_wait_start) >= TIME_WAIT_MS * TICKS_PER_MS {
                    c.state = TcpState::Closed;
                    c.clear_send_queue();
                }
            }
            continue;
        }

        // CloseWait too: the peer's FIN is in, so FinWait2's reaper does not apply. An application that never closes would hold the slot if the peer vanished.
        if (state == TcpState::Established || state == TcpState::CloseWait) && !outstanding {
            if now.saturating_sub(last_act) >= KEEPALIVE_INTERVAL_TICKS {
                timer_fired(last_act + KEEPALIVE_INTERVAL_TICKS, now);
                // Keep-alive: ACK with seq = snd.nxt - 1.
                let probe = {
                    let mut t = TCP.lock();
                    let Some(c) = t.still(idx, gen, state) else { continue };
                    if c.flight() != 0 || now.saturating_sub(c.last_activity) < KEEPALIVE_INTERVAL_TICKS { continue; }
                    if c.keepalive_probes >= KEEPALIVE_MAX_PROBES {
                        c.state = TcpState::Closed;
                        c.clear_send_queue();
                        continue;
                    }
                    c.keepalive_probes = c.keepalive_probes.saturating_add(1);
                    c.last_activity    = now;
                    (c.seq.wrapping_sub(1), opts(c))
                };
                let (seq_val, o) = probe;
                send_segment(&mac, &lip, &rip, lp, rp, TCP_ACK | o.flags, seq_val, ack_val, &[],
                             our_win, o.get());
            }
        }
    }
}

pub(crate) fn conn_state(r: impl Into<Ref>) -> TcpState {
    let r = r.into();
    let t = TCP.lock();
    if !t.live(r) { return TcpState::Closed; }
    t.conns[r.idx].state
}

/// The MSS this connection negotiated with its peer. 0 if the slot is not live.
pub(crate) fn conn_remote_mss(r: impl Into<Ref>) -> u16 {
    let r = r.into();
    let t = TCP.lock();
    if !t.live(r) { return 0; }
    t.conns[r.idx].remote_mss
}

/// The remote address and port of a live connection.
pub(crate) fn conn_peer(r: impl Into<Ref>) -> Option<(IpAddr, u16)> {
    let r = r.into();
    let t = TCP.lock();
    if !t.live(r) { return None; }
    Some((t.conns[r.idx].remote_ip, t.conns[r.idx].remote_port))
}

/// What a connection's handshake negotiated.
#[derive(Clone, Copy, PartialEq)]
pub struct Negotiated {
    /// The Window Scale shifts `(send, receive)`, when both SYNs carried it.
    pub wscale: Option<(u8, u8)>,
    /// Both SYNs carried SACK-Permitted.
    pub sack:   bool,
    /// Both SYNs carried Timestamps.
    pub ts:     bool,
    /// The SYN asked for ECN and the SYN-ACK agreed (RFC 3168 §6.1.1).
    pub ecn:    bool,
}

/// What this connection's handshake negotiated.
pub(crate) fn conn_negotiated(r: impl Into<Ref>) -> Negotiated {
    let r = r.into();
    let t = TCP.lock();
    if !t.live(r) { return Negotiated { wscale: None, sack: false, ts: false, ecn: false }; }
    let c = &t.conns[r.idx];
    Negotiated {
        wscale: if c.wscale_ok { Some((c.snd_wscale, c.rcv_wscale)) } else { None },
        sack:   c.sack_ok,
        ts:     c.ts_ok,
        ecn:    c.ecn_ok,
    }
}

/// A connection's retransmission-timer estimate, as `update_rtt` left it.
#[derive(Clone, Copy, PartialEq)]
pub struct RttEstimate {
    /// Whether a sample has been taken. Before one, `srtt` and `rttvar` are 0.
    pub measured:  bool,
    /// SRTT, in ticks × `RTT_SCALE` (1000).
    pub srtt:      u64,
    /// RTTVAR, in ticks × `RTT_SCALE`.
    pub rttvar:    u64,
    /// The current RTO in ticks, exponential backoff included.
    pub rto_ticks: u64,
    /// Sequence whose ACK is the next RTT sample (RFC 6298 §3, one segment timed at a time). `None` when none is being timed.
    pub timed_seq: Option<u32>,
    /// When the retransmission timer was last (re)started (`retx_time`).
    pub timer_start: u64,
}

/// The RTT estimate `update_rtt` left. Nothing else in the stack reads it.
pub(crate) fn conn_rtt(r: impl Into<Ref>) -> Option<RttEstimate> {
    let r = r.into();
    let t = TCP.lock();
    if !t.live(r) { return None; }
    let c = &t.conns[r.idx];
    Some(RttEstimate {
        measured:  c.rtt_measured,
        srtt:      c.srtt,
        rttvar:    c.rttvar,
        rto_ticks: c.rto_ticks,
        timed_seq: if c.rtt_on { Some(c.rtt_seq) } else { None },
        timer_start: c.retx_time,
    })
}

impl TcpHandle {
    /// Open to `dst_ip:dst_port` from `src_port` (0 picks an ephemeral port). Sends the SYN and returns at once. Usable once [`TcpHandle::state`] is Established.
    /// `None`: no free slot, no free ephemeral port, or a live connection holds the 4-tuple.
    pub fn connect<A: Into<IpAddr>>(dst_ip: A, dst_port: u16, src_port: u16) -> Option<TcpHandle> {
        connect_h(dst_ip, dst_port, src_port)
    }

    /// [`TcpHandle::connect`] after resolving the peer's MAC. `yield_fn` runs between looks.
    pub fn connect_with_yield<A: Into<IpAddr>, F: FnMut()>(
        dst_ip: A, dst_port: u16, src_port: u16, yield_fn: F,
    ) -> Option<TcpHandle> {
        connect_with_yield_h(dst_ip, dst_port, src_port, yield_fn)
    }

    /// Listen on `port`. `None` when no slot is free.
    pub fn listen(port: u16) -> Option<TcpHandle> {
        listen_h(port, false, false, 0)
    }

    /// [`TcpHandle::listen`] for IPv6. Connections to any of our IPv6 addresses on `port`, and none over IPv4.
    pub fn listen6(port: u16) -> Option<TcpHandle> {
        listen_h(port, true, false, 0)
    }

    /// [`TcpHandle::listen`] or [`TcpHandle::listen6`] holding `backlog` unaccepted connections, as [`listen_backlog`] settles it.
    pub fn listen_with_backlog(port: u16, v6: bool, node_only: bool, backlog: usize) -> Option<TcpHandle> {
        listen_h(port, v6, node_only, backlog)
    }

    /// The next established or peer-half-closed connection this listener received and nobody has accepted.
    pub fn accept_next(self) -> Option<TcpHandle> { accept_from(self) }

    /// [`TcpHandle::accept_next`] would hand out a connection now.
    pub fn has_waiting(self) -> bool {
        let mut t = TCP.lock();
        let Some(id) = t.conn(self.into()).filter(|c| c.state == TcpState::Listen).map(|c| c.listener) else { return false };
        t.conns.iter().any(|c| c.waits_for(id)) || cfg!(feature = "tcp-accept-by-port-canary")
    }

    /// [`TcpHandle::accept_next`] of the IPv4 listener on `local_port`.
    #[cfg(test)]
    pub fn accept(local_port: u16) -> Option<TcpHandle> {
        listener_on(local_port, false)?.accept_next()
    }

    /// [`TcpHandle::accept_next`] of the IPv6 listener on `local_port`.
    #[cfg(test)]
    pub fn accept6(local_port: u16) -> Option<TcpHandle> {
        listener_on(local_port, true)?.accept_next()
    }

    /// The first connection on `local_port` in `state`. For a connection the stack opened itself, such as a listener's SynRcvd child.
    pub fn find(local_port: u16, state: TcpState) -> Option<TcpHandle> {
        let t = TCP.lock();
        (0..t.conns.len())
            .find(|&i| t.conns[i].state == state && t.conns[i].local_port == local_port)
            .map(|i| t.handle(i))
    }

    /// The slot index, for log lines. Not a way back to the connection.
    pub fn slot(self) -> usize { self.slot as usize }

    /// Local port of the connection; 0 when the handle is stale.
    pub fn local_port(self) -> u16 {
        let t = TCP.lock();
        if t.live(self.into()) { t.conns[self.slot as usize].local_port } else { 0 }
    }

    /// Connection state; `Closed` when the handle is stale.
    pub fn state(self) -> TcpState { conn_state(self) }
    /// See `recv`; -1 when the handle is stale.
    pub fn recv(self, buf: &mut [u8]) -> i32 { recv(self, buf) }
    /// See `send_data`; -1 when the handle is stale.
    pub fn send_data(self, data: &[u8]) -> i32 { send_data(self, data) }
    /// See `send_data_with_yield`; -1 when the handle is stale.
    pub fn send_data_with_yield<F: FnMut()>(self, data: &[u8], yield_fn: F) -> i32 {
        send_data_with_yield(self, data, yield_fn)
    }
    /// See `send_all_with_yield`; 0 when the handle is stale.
    pub fn send_all_with_yield<F: FnMut()>(self, data: &[u8], yield_fn: F) -> usize {
        send_all_with_yield(self, data, yield_fn)
    }
    /// See `send_all_until`; 0 when the handle is stale.
    pub fn send_all_until<F: FnMut()>(self, data: &[u8], budget_us: u64, wait_fn: F) -> usize {
        send_all_until(self, data, budget_us, wait_fn)
    }
    /// See `is_unacked`; false when the handle is stale.
    pub fn is_unacked(self) -> bool { is_unacked(self) }
    /// See `close`; a no-op when the handle is stale.
    pub fn close(self) { close(self) }
    /// See `abort`; a no-op when the handle is stale.
    pub fn abort(self) { abort(self) }
    /// See `conn_remote_mss`; 0 when the handle is stale.
    pub fn remote_mss(self) -> u16 { conn_remote_mss(self) }

    /// The peer's address and port.
    pub fn peer(self) -> Option<(IpAddr, u16)> { conn_peer(self) }
    /// See `conn_negotiated`; `(None, false)` when the handle is stale.
    pub fn negotiated(self) -> Negotiated { conn_negotiated(self) }
    /// See `conn_rtt`; `None` when the handle is stale.
    pub fn rtt(self) -> Option<RttEstimate> { conn_rtt(self) }
}

/// SYN or SYN-ACK. MSS always, plus `offer`. Linux order: MSS, then SACK-Permitted and Timestamps, then NOP and Window Scale. NOPs fill a dropped option. 20 octets with everything offered.
fn send_syn_segment(
    our_mac:  &[u8; 6],
    our_ip:   &IpAddr,
    dst_ip:   &IpAddr,
    src_port: u16,
    dst_port: u16,
    flags:    u8,
    seq:      u32,
    ack:      u32,
    offer:    SynOffer,
) -> i32 {
    let mut opts = [0u8; 20];
    let mss = (mss_for(dst_ip) as u16).to_be_bytes();
    opts[..4].copy_from_slice(&[TCP_OPT_MSS, TCP_OPT_MSS_LEN, mss[0], mss[1]]);
    let mut n = 4;
    match (offer.sack, offer.ts) {
        (true, Some((tsval, tsecr))) => {
            // SACK-Permitted takes the two octets Timestamps' NOPs would.
            n += put_ts(&mut opts[n..], tsval, tsecr);
            opts[4..6].copy_from_slice(&[TCP_OPT_SACK_PERM, TCP_OPT_SACK_PERM_LEN]);
        }
        (false, Some((tsval, tsecr))) => n += put_ts(&mut opts[n..], tsval, tsecr),
        (true, None) => {
            opts[n..n + 4].copy_from_slice(
                &[TCP_OPT_NOP, TCP_OPT_NOP, TCP_OPT_SACK_PERM, TCP_OPT_SACK_PERM_LEN]);
            n += 4;
        }
        (false, None) => {}
    }
    if offer.wscale {
        opts[n..n + 4].copy_from_slice(
            &[TCP_OPT_NOP, TCP_OPT_WSCALE, TCP_OPT_WSCALE_LEN, RCV_WSCALE]);
        n += 4;
    }
    // RFC 7323 §2.2: a SYN's window is never scaled, whatever shift this segment offers.
    send_segment_opts(our_mac, our_ip, dst_ip, src_port, dst_port,
                      flags, seq, ack, TCP_WINDOW_SIZE, &opts[..n], &[], 0)
}
/// RST for a segment that matches no connection (RFC 793 §3.4). ACK set means SEQ = SEG.ACK and no ACK bit. Otherwise SEQ = 0, ACK = SEG.SEQ + SEG.LEN, ACK set. `seg_len` counts SYN and FIN. Never answer a RST.
fn send_rst(
    our_mac:  &[u8; 6],
    our_ip:   &IpAddr,
    dst_ip:   &IpAddr,
    src_port: u16,
    dst_port: u16,
    in_flags: u8,
    in_seq:   u32,
    in_ack:   u32,
    seg_len:  u32,
) {
    if in_flags & TCP_RST != 0 { return; }
    if !rst_budget_allows(azos_time::now()) { return; }

    let (flags, seq, ack) = if in_flags & TCP_ACK != 0 {
        (TCP_RST, in_ack, 0)
    } else {
        (TCP_RST | TCP_ACK, 0, in_seq.wrapping_add(seg_len))
    };
    let _ = send_segment(our_mac, our_ip, dst_ip, src_port, dst_port, flags, seq, ack, &[],
                         TCP_WINDOW_SIZE, &[]);
}


/// Resets we will send per [`RST_WINDOW_TICKS`], at most.
const RST_BUDGET_PER_WINDOW: u32 = 10;
/// 100 ms: 100 resets a second, above a working peer and below a spoofed flood.
const RST_WINDOW_TICKS: u64 = azos_time::TIMER_FREQ / 10;

static RST_WINDOW_START: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static RST_SENT_IN_WINDOW: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Whether `send_rst` may answer one more segment. An unmetered RST is a reflector. Harts can run a window a few over.
fn rst_budget_allows(now: u64) -> bool {
    use core::sync::atomic::Ordering;
    let start = RST_WINDOW_START.load(Ordering::Relaxed);
    if now.wrapping_sub(start) >= RST_WINDOW_TICKS {
        RST_WINDOW_START.store(now, Ordering::Relaxed);
        RST_SENT_IN_WINDOW.store(1, Ordering::Relaxed);
        return true;
    }
    RST_SENT_IN_WINDOW.fetch_add(1, Ordering::Relaxed) < RST_BUDGET_PER_WINDOW
}

/// Cookie SYN-ACKs and checks per [`RST_WINDOW_TICKS`]. Each costs an HMAC-SHA256 for a packet nobody has authenticated, on the poller that also serves the companion link.
pub const COOKIE_BUDGET_PER_WINDOW: u32 = 20;

static COOKIE_WINDOW_START: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static COOKIE_DONE_IN_WINDOW: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Whether one more cookie operation fits the window `now` is in. Harts can race a few over.
fn cookie_budget_allows(now: u64) -> bool {
    use core::sync::atomic::Ordering;
    if cfg!(feature = "tcp-cookie-unbudgeted-canary") {
        return true;
    }
    let start = COOKIE_WINDOW_START.load(Ordering::Relaxed);
    if now.wrapping_sub(start) >= RST_WINDOW_TICKS {
        COOKIE_WINDOW_START.store(now, Ordering::Relaxed);
        COOKIE_DONE_IN_WINDOW.store(1, Ordering::Relaxed);
        return true;
    }
    COOKIE_DONE_IN_WINDOW.fetch_add(1, Ordering::Relaxed) < COOKIE_BUDGET_PER_WINDOW
}

/// Host tests: start a window with nothing spent.
#[doc(hidden)]
pub fn reset_cookie_budget() {
    use core::sync::atomic::Ordering;
    COOKIE_WINDOW_START.store(0, Ordering::Relaxed);
    COOKIE_DONE_IN_WINDOW.store(0, Ordering::Relaxed);
}

/// Host tests: start a window with nothing spent. The budget is global and the tests share one clock.
#[doc(hidden)]
pub fn reset_rst_budget() {
    use core::sync::atomic::Ordering;
    RST_WINDOW_START.store(0, Ordering::Relaxed);
    RST_SENT_IN_WINDOW.store(0, Ordering::Relaxed);
}

/// What became of the Fragmentation Needed messages `icmp_frag_needed` saw,
/// and of black-hole fallbacks, since boot.
#[derive(Clone, Copy)]
pub struct PmtuStats {
    /// Lowered a connection's MSS.
    pub accepted:      u32,
    /// Dropped unexamined, past `PMTU_ICMP_BUDGET_PER_WINDOW`.
    pub over_budget:   u32,
    /// Bad ICMP checksum, or a quote too short or not IPv4 carrying TCP.
    pub malformed:     u32,
    /// The quoted segment is not ours: its source is not our address, or no
    /// connection that can have data in flight has its 4-tuple.
    pub foreign:       u32,
    /// The quoted sequence number is outside [SND.UNA, SND.NXT).
    pub out_of_window: u32,
    /// The MTU lowers nothing: not below the quoted datagram's length, or an
    /// MSS not below the connection's current one.
    pub not_lower:     u32,
    /// The MTU is below `PMTU_FLOOR`.
    pub below_floor:   u32,
    /// Black-hole fallbacks taken by the retransmission timer.
    pub blackhole:     u32,
}

struct PmtuCounters {
    accepted:      core::sync::atomic::AtomicU32,
    over_budget:   core::sync::atomic::AtomicU32,
    malformed:     core::sync::atomic::AtomicU32,
    foreign:       core::sync::atomic::AtomicU32,
    out_of_window: core::sync::atomic::AtomicU32,
    not_lower:     core::sync::atomic::AtomicU32,
    below_floor:   core::sync::atomic::AtomicU32,
    blackhole:     core::sync::atomic::AtomicU32,
}

static PMTU_STATS: PmtuCounters = {
    use core::sync::atomic::AtomicU32;
    PmtuCounters {
        accepted:      AtomicU32::new(0),
        over_budget:   AtomicU32::new(0),
        malformed:     AtomicU32::new(0),
        foreign:       AtomicU32::new(0),
        out_of_window: AtomicU32::new(0),
        not_lower:     AtomicU32::new(0),
        below_floor:   AtomicU32::new(0),
        blackhole:     AtomicU32::new(0),
    }
};

/// The PMTU counters, read now.
pub fn pmtu_stats() -> PmtuStats {
    use core::sync::atomic::Ordering::Relaxed;
    let s = &PMTU_STATS;
    PmtuStats {
        accepted:      s.accepted.load(Relaxed),
        over_budget:   s.over_budget.load(Relaxed),
        malformed:     s.malformed.load(Relaxed),
        foreign:       s.foreign.load(Relaxed),
        out_of_window: s.out_of_window.load(Relaxed),
        not_lower:     s.not_lower.load(Relaxed),
        below_floor:   s.below_floor.load(Relaxed),
        blackhole:     s.blackhole.load(Relaxed),
    }
}

static PMTU_WINDOW_START: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static PMTU_IN_WINDOW: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Whether one more Fragmentation Needed message may be examined. Same shape as `rst_budget_allows`, including a few over under races.
fn pmtu_budget_allows(now: u64) -> bool {
    use core::sync::atomic::Ordering;
    let start = PMTU_WINDOW_START.load(Ordering::Relaxed);
    if now.wrapping_sub(start) >= PMTU_ICMP_WINDOW_TICKS {
        PMTU_WINDOW_START.store(now, Ordering::Relaxed);
        PMTU_IN_WINDOW.store(1, Ordering::Relaxed);
        return true;
    }
    PMTU_IN_WINDOW.fetch_add(1, Ordering::Relaxed) < PMTU_ICMP_BUDGET_PER_WINDOW
}

/// ICMP Fragmentation Needed, from `ip::handle_icmp`: lower the quoted connection's MSS and resend its flight.
/// Believed only as far as it proves itself (RFC 5927 §4): budget, checksum, an IPv4+TCP quote from us, a live 4-tuple with data in flight, sequence in [SND.UNA, SND.NXT), MTU at or above `PMTU_FLOOR` and below the quoted length, MSS below the current one. The worst pass lowers one MSS to 536.
pub fn icmp_frag_needed(msg: &[u8], our_ip: &[u8; 4]) {
    use core::sync::atomic::Ordering::Relaxed;
    let s = &PMTU_STATS;
    let now = azos_time::now();
    if !pmtu_budget_allows(now) {
        s.over_budget.fetch_add(1, Relaxed);
        return;
    }
    // Type, code, checksum, 2 unused octets, next-hop MTU (RFC 1191 §4), then the quoted IPv4 header and 8 octets (RFC 792): ports and sequence.
    if msg.len() < 8 + ip::IP_HDR_MIN + 8 || ip::checksum(msg) != 0 {
        s.malformed.fetch_add(1, Relaxed);
        return;
    }
    let quote = &msg[8..];
    let ihl = ((quote[0] & 0x0F) as usize) * 4;
    if quote[0] >> 4 != 4 || ihl < ip::IP_HDR_MIN || quote.len() < ihl + 8
        || quote[9] != ip::IP_PROTO_TCP
    {
        s.malformed.fetch_add(1, Relaxed);
        return;
    }
    if &quote[12..16] != our_ip {
        s.foreign.fetch_add(1, Relaxed);
        return;
    }
    let quoted_len  = u16::from_be_bytes([quote[2], quote[3]]);
    let remote_ip   = [quote[16], quote[17], quote[18], quote[19]];
    let local_port  = u16::from_be_bytes([quote[ihl], quote[ihl + 1]]);
    let remote_port = u16::from_be_bytes([quote[ihl + 2], quote[ihl + 3]]);
    let seq = u32::from_be_bytes([quote[ihl + 4], quote[ihl + 5], quote[ihl + 6], quote[ihl + 7]]);

    let mut mtu = u16::from_be_bytes([msg[6], msg[7]]);
    if mtu == 0 {
        mtu = PMTU_PLATEAUS.iter().copied().find(|&p| p < quoted_len).unwrap_or(0);
    }
    if mtu < PMTU_FLOOR {
        s.below_floor.fetch_add(1, Relaxed);
        return;
    }
    // A router reports the MTU a datagram did not fit. One that fitted was not refused.
    if mtu >= quoted_len {
        s.not_lower.fetch_add(1, Relaxed);
        return;
    }
    let mss = mtu - PMTU_HDR_OCTETS;

    let (mac, ip_addr, r) = {
        let mut t = TCP.lock();
        let (mac, ip_addr) = (t.our_mac, IpAddr::V4(*our_ip));
        let idx = match t.find_conn(&ip_addr, local_port, &IpAddr::V4(remote_ip), remote_port) {
            Some(i) => i,
            None => {
                s.foreign.fetch_add(1, Relaxed);
                return;
            }
        };
        let r = Ref::from(t.handle(idx));
        let c = &mut t.conns[idx];
        match c.state {
            TcpState::Established | TcpState::CloseWait
            | TcpState::FinWait1 | TcpState::LastAck => {}
            _ => {
                s.foreign.fetch_add(1, Relaxed);
                return;
            }
        }
        if seq.wrapping_sub(c.snd_una) >= c.flight() {
            s.out_of_window.fetch_add(1, Relaxed);
            return;
        }
        if mss as u32 >= c.mss_limit() {
            s.not_lower.fetch_add(1, Relaxed);
            return;
        }
        c.pmtu_mss = mss;
        s.accepted.fetch_add(1, Relaxed);
        // Resend from SND.UNA at the new size (RFC 1191 §6.5), skipping SACKed bytes, with no congestion response (RFC 5927 §4.1, Linux `tcp_simple_retransmit`). A SACK or NewReno recovery ends here without collapsing `cwnd`. A timeout's recovery keeps its state.
        if c.recovery == Recovery::Fast {
            c.cwnd = c.ssthresh;
        }
        if c.recovery != Recovery::Loss {
            c.recovery = Recovery::PathMtu;
        }
        c.recover       = c.seq;
        c.rtx_next      = c.snd_una;
        c.dup_ack_count = 0;
        (mac, ip_addr, r)
    };
    retransmit(r, &mac, &ip_addr, Resend::Window);
}

/// Build and send a TCP segment.  Returns 0 on success.
#[wcet(200_us)]
fn send_segment(
    our_mac:  &[u8; 6],
    our_ip:   &IpAddr,
    dst_ip:   &IpAddr,
    src_port: u16,
    dst_port: u16,
    flags:    u8,
    seq:      u32,
    ack:      u32,
    data:     &[u8],
    window:   u16,
    opts:     &[u8],
) -> i32 {
    let tcp_len = TCP_HDR_MIN + opts.len() + data.len();
    if tcp_len > TCP_SEGMENT_BUF_SIZE { return -1; }

    #[cfg(feature = "qemu")]
    trace_tx(src_port, dst_ip, dst_port, flags, seq, ack, data);

    send_segment_opts(our_mac, our_ip, dst_ip, src_port, dst_port,
                      flags, seq, ack, window, opts, data, 0)
}

/// Qemu trace of an outbound segment, beside the `[TCP-RX]` line.
#[cfg(feature = "qemu")]
fn trace_tx(src_port: u16, dst_ip: &IpAddr, dst_port: u16,
            flags: u8, seq: u32, ack: u32, data: &[u8]) {
    azos_records::kprintln!(
        "[TCP-TX] :{} -> {}:{} flags=0x{:02x} seq={} ack={} pl={}B",
        src_port,
        dst_ip, dst_port,
        flags, seq, ack, data.len()
    );
    if !data.is_empty() {
        let n = data.len().min(16);
        // kprintln has no slice formatter. Pre-format the hex.
        let mut hex = [0u8; 32];
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for i in 0..n {
            hex[2*i]   = HEX[(data[i] >> 4) as usize];
            hex[2*i+1] = HEX[(data[i] & 0x0f) as usize];
        }
        azos_records::kprintln!(
            "[TCP-TX]   first {}B: {}",
            n,
            core::str::from_utf8(&hex[..2*n]).unwrap_or("?")
        );
    }
}

/// Internet checksum over `data`, seeded with a pseudo-header sum. A valid segment yields 0. Shared with UDP.
pub(crate) fn tcp_checksum(pseudo_sum: u32, data: &[u8]) -> u16 {
    let mut sum = crate::checksum::sum_be16(pseudo_sum, data);
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}
