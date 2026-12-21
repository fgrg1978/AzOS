// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Client requests match RFC 5905 §7.3 and RFC 4330 §5: every field is 0 except Mode, VN, and the Transmit Timestamp.
//! The Transmit Timestamp is a per-attempt nonce. Replies cover the era rule and a zero timestamp (RFC 4330 §3, §5).

use crate::NET_SERIAL as SERIAL;
use crate::{arp, inbound, ntp, raw, wire};
use std::sync::Mutex;

const OUR_IP: [u8; 4] = [10, 0, 0, 2];
const SERVER_IP: [u8; 4] = [10, 0, 0, 124];
const SERVER_MAC: [u8; 6] = [0x02, 0x7C, 0x7C, 0x7C, 0x7C, 0x7C];

/// These are octets 0..40 of a v4 client request. 0x23 is LI 0, VN 4, Mode 3; the rest is 0 (RFC 4330 §5).
/// ```text
/// 0 LI|VN|Mode 23 (00 100 011) | 1 stratum 0 | 2 poll 0 | 3 precision 0 | 4..40 all 0
/// 40..48 Transmit Timestamp is the nonce, not stored here. Length 48: no extension fields, no MAC.
/// ```
const REQUEST_HEAD: [u8; 40] = {
    let mut h = [0u8; 40];
    h[0] = 0x23;
    h
};

pub(crate) fn begin() -> std::sync::MutexGuard<'static, ()> {
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    inbound::reset();
    raw::reset();
    azos_drv_irqchip::clint::set_test_time(1_000_000);
    arp::insert(SERVER_IP, SERVER_MAC);
    ntp::set_ntp_server(SERVER_IP);
    *REPLY_LEN.lock().unwrap() = None;
    *ANSWERED.lock().unwrap() = Vec::new();
    *TRANSMIT.lock().unwrap() = TS_2026_09_13;
    g
}

/// Every datagram sent to port 123, split into its UDP header and NTP packet.
fn requests_on_wire() -> Vec<(Vec<u8>, Vec<u8>)> {
    wire::sent()
        .into_iter()
        .filter(|s| s.proto == 17 && s.dst_ip == SERVER_IP && s.payload.len() >= 8)
        .filter(|s| s.payload[2..4] == [0x00, 0x7B])
        .map(|s| (s.payload[..8].to_vec(), s.payload[8..].to_vec()))
        .collect()
}

/// Unanswered, `ntp_sync_with_yield` sends `NTP_MAX_RETRIES` (3) requests of 48 octets, UDP length 56 (`00 38`).
/// Octets 0..40 match the derivation, and each attempt's Transmit Timestamp is non-zero and distinct.
#[test]
fn every_client_request_is_byte_exact_rfc_5905() {
    let _g = begin();
    assert_eq!(ntp::ntp_sync_with_yield(core::hint::spin_loop), 0, "nobody answers");

    let reqs = requests_on_wire();
    assert_eq!(reqs.len(), 3, "three attempts");
    let mut nonces = Vec::new();
    for (i, (udp, pkt)) in reqs.iter().enumerate() {
        assert_eq!(&udp[4..6], &[0x00, 0x38], "attempt {i}: UDP length 56");
        assert_eq!(pkt.len(), 48, "attempt {i}: 48 octets");
        assert_eq!(&pkt[..40], &REQUEST_HEAD[..], "attempt {i}: octets 0..40");
        assert_ne!(&pkt[40..48], &[0u8; 8], "attempt {i}: a zero Transmit Timestamp cannot be echoed");
        nonces.push(pkt[40..48].to_vec());
    }
    nonces.sort();
    nonces.dedup();
    assert_eq!(nonces.len(), 3, "each attempt carries its own Transmit Timestamp");
}

/// A server reply for 2026-09-13T00:00:00Z, laid out as RFC 5905 §7.3 specifies.
/// ```text
/// Unix 1789257600 + 2208988800 (1900-01-01 to 1970-01-01) = NTP 3998246400 = 0xEE506600
/// 0 LI|VN|Mode 24 (00 100 100: LI 0, VN 4, Mode 4) | 1 stratum 02 | 2 poll 06 (2^6 s) | 3 precision EC (-20)
/// 4 root delay 00000010 (16.16) | 8 root disp 00000020 | 12 refid C0A80101 (upstream IPv4, stratum >= 2)
/// 16 ref EE506500 (256 s earlier) | 24 origin = echoed transmit | 32 recv EE5065FF80000000 (0.5 s earlier)
/// 40 transmit EE50660000000000
/// ```
/// Receive and Transmit seconds differ, so reading the wrong one cannot yield this time.
fn server_reply(origin: &[u8]) -> Vec<u8> {
    let mut p = vec![
        0x24, 0x02, 0x06, 0xEC,
        0x00, 0x00, 0x00, 0x10,
        0x00, 0x00, 0x00, 0x20,
        0xC0, 0xA8, 0x01, 0x01,
        0xEE, 0x50, 0x65, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    p.extend_from_slice(origin);
    p.extend_from_slice(&[0xEE, 0x50, 0x65, 0xFF, 0x80, 0x00, 0x00, 0x00]);
    p.extend_from_slice(&TS_2026_09_13);
    assert_eq!(p.len(), 48, "derivation: a reply is 48 octets");
    p
}

pub(crate) const UNIX_2026_09_13: u32 = 1_789_257_600;

/// Transmit Timestamp of the reply above: seconds `EE 50 66 00`, fraction 0.
const TS_2026_09_13: [u8; 8] = [0xEE, 0x50, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00];

/// How many octets of the reply are sent; `None` answers nothing.
static REPLY_LEN: Mutex<Option<usize>> = Mutex::new(None);
/// The far end writes this Transmit Timestamp at offset 40.
/// Other fields stay the 2026 reply, and the time comes only from this field.
static TRANSMIT: Mutex<[u8; 8]> = Mutex::new([0; 8]);
/// Transmit Timestamps already answered, so each request draws one reply.
static ANSWERED: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

/// Answer the newest unanswered request once, from port 123 back to its source port.
fn answer_newest_request() {
    let len = match *REPLY_LEN.lock().unwrap() {
        Some(n) => n,
        None => return,
    };
    let (udp, pkt) = match requests_on_wire().pop() {
        Some(r) => r,
        None => return,
    };
    if pkt.len() < 48 { return; }
    let nonce = pkt[40..48].to_vec();
    {
        let mut done = ANSWERED.lock().unwrap();
        if done.contains(&nonce) { return; }
        done.push(nonce.clone());
    }

    let mut reply = server_reply(&nonce);
    reply[40..48].copy_from_slice(&*TRANSMIT.lock().unwrap());
    let body = &reply[..len];

    // UDP checksum 0 means none, which RFC 768 permits on IPv4.
    let mut u = vec![0x00, 0x7B, udp[0], udp[1]];
    u.extend_from_slice(&((8 + body.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0x00, 0x00]);
    u.extend_from_slice(body);

    let mut p = vec![0x45, 0x00];
    p.extend_from_slice(&((20 + u.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 64, 17, 0x00, 0x00]);
    p.extend_from_slice(&SERVER_IP);
    p.extend_from_slice(&OUR_IP);
    let mut acc: u32 = 0;
    for w in p.chunks(2) {
        acc += u32::from(u16::from_be_bytes([w[0], w[1]]));
    }
    while acc > 0xFFFF {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    p[10..12].copy_from_slice(&(!(acc as u16)).to_be_bytes());
    p.extend_from_slice(&u);
    inbound::push_ipv4(&p);
}

/// The time set is the Transmit Timestamp's seconds at offset 40, minus the 1900-to-1970 offset.
#[test]
fn a_hand_built_server_reply_sets_the_time_from_the_transmit_timestamp() {
    let _g = begin();
    *REPLY_LEN.lock().unwrap() = Some(48);
    inbound::on_poll(answer_newest_request);

    assert_eq!(ntp::ntp_sync_with_yield(core::hint::spin_loop), UNIX_2026_09_13);
    assert_eq!(requests_on_wire().len(), 1, "answered on the first attempt");
}

/// 47 octets is short of an NTP packet: every attempt is refused, and no octet past the reply is read.
#[test]
fn a_truncated_server_reply_is_refused() {
    let _g = begin();
    *REPLY_LEN.lock().unwrap() = Some(47);
    inbound::on_poll(answer_newest_request);

    assert_eq!(ntp::ntp_sync_with_yield(core::hint::spin_loop), 0);
    assert_eq!(requests_on_wire().len(), 3, "every attempt was answered short and refused");
}

/// Answer every request with a full reply whose Transmit Timestamp is `ts`.
pub(crate) fn reply_with(ts: [u8; 8]) {
    *REPLY_LEN.lock().unwrap() = Some(48);
    *TRANSMIT.lock().unwrap() = ts;
    inbound::on_poll(answer_newest_request);
}

/// Era 1 (RFC 4330 §3): bit 0 clear means 2036-2104, reckoned from 2036-02-07T06:28:16Z.
/// ```text
/// 2040-01-01 = Unix 25567 d * 86400 = 2208988800 (70 years, 17 leap years 1972..2036)
/// 2040-03-01 = + (31 d Jan + 29 d Feb, 2040 is leap) * 86400 = Unix 2214172800
/// + 2208988800 (1900 to 1970) - 4294967296 (2^32, era 0) = 128194304 = 0x07A41700
/// off 40: 07 A4 17 00 00 00 00 00 (bit 0 clear)
/// ```
/// Read as era 0 this is 1904, below the plausibility floor, so a client without the era rule refuses it.
#[test]
fn an_era_1_reply_sets_the_time_after_2036() {
    let _g = begin();
    reply_with([0x07, 0xA4, 0x17, 0x00, 0x00, 0x00, 0x00, 0x00]);
    assert_eq!(ntp::ntp_sync_with_yield(core::hint::spin_loop), 2_214_172_800, "2040-03-01T00:00:00Z");
    assert_eq!(requests_on_wire().len(), 1, "answered on the first attempt");
}

/// The first second of era 1 is a time. RFC 4330 §5 refuses a Transmit Timestamp of all eight octets zero.
/// ```text
/// off 40: 00 00 00 00 80 00 00 00 = seconds 0 of era 1, fraction 0.5 = 2036-02-07T06:28:16.5Z
/// Unix 4294967296 - 2208988800 = 2085978496 (fraction dropped)
/// ```
#[test]
fn the_first_second_of_era_1_is_not_a_zero_timestamp() {
    let _g = begin();
    reply_with([0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00]);
    assert_eq!(ntp::ntp_sync_with_yield(core::hint::spin_loop), 2_085_978_496, "2036-02-07T06:28:16Z");
}

/// Era 0 still sets the time through its last second, one second before era 1, with no gap and no overlap.
/// ```text
/// off 40: FF FF FF FF 00 00 00 00 = bit 0 set, era 0 = 4294967295 s since 1900 = 2036-02-07T06:28:15Z
/// Unix 4294967295 - 2208988800 = 2085978495
/// ```
#[test]
fn the_last_second_of_era_0_still_sets_the_time() {
    let _g = begin();
    reply_with([0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00]);
    assert_eq!(ntp::ntp_sync_with_yield(core::hint::spin_loop), 2_085_978_495, "2036-02-07T06:28:15Z");
}

/// An all-zero Transmit Timestamp is refused on every attempt (RFC 4330 §5).
/// Its seconds alone would be 2036-02-07T06:28:16Z, so only the zero check keeps it off the clock.
#[test]
fn an_all_zero_transmit_timestamp_is_refused() {
    let _g = begin();
    reply_with([0; 8]);
    assert_eq!(ntp::ntp_sync_with_yield(core::hint::spin_loop), 0);
    assert_eq!(requests_on_wire().len(), 3, "every attempt was answered with zero and refused");
}

/// These are the exchanges handed to the sink.
static PUBLISHED: Mutex<Vec<ntp::Exchange>> = Mutex::new(Vec::new());

fn record_exchange(e: &ntp::Exchange) {
    PUBLISHED.lock().unwrap().push(*e);
}

/// One exchange per success: T3 is Transmit plus its fraction, T2 is Receive one second earlier, T4 is monotonic.
/// A refused reply delivers nothing.
/// Canary: dropping the delivery fails the first row; seconds only (no fraction) fails `+ 500_000_000`.
/// Reading Receive as Transmit makes T2 equal T3.
#[test]
fn a_sync_delivers_its_exchange_to_the_sink() {
    let _g = begin();
    ntp::set_exchange_sink(record_exchange);
    PUBLISHED.lock().unwrap().clear();

    reply_with([0xEE, 0x50, 0x66, 0x00, 0x80, 0x00, 0x00, 0x00]);
    assert_eq!(ntp::ntp_sync_with_yield(core::hint::spin_loop), UNIX_2026_09_13);
    let mono = azos_abi::time::ticks_to_ns(
        azos_time::now(),
        azos_time::TIMER_FREQ,
    );
    let t3 = UNIX_2026_09_13 as u64 * 1_000_000_000 + 500_000_000;
    {
        let got = PUBLISHED.lock().unwrap();
        assert_eq!(got.len(), 1, "one exchange per sync");
        assert_eq!(got[0].t3_unix_ns, t3, "T3: the Transmit Timestamp with its fraction");
        assert_eq!(got[0].t2_unix_ns, t3 - 1_000_000_000, "T2: the Receive Timestamp, one second earlier");
        assert_eq!(got[0].t4_mono_ns, mono, "T4: the monotonic time the reply was taken");
        assert!(got[0].t1_mono_ns <= got[0].t4_mono_ns, "T1 precedes T4");
    }

    ANSWERED.lock().unwrap().clear();
    reply_with([0; 8]);
    assert_eq!(ntp::ntp_sync_with_yield(core::hint::spin_loop), 0);
    assert_eq!(PUBLISHED.lock().unwrap().len(), 1, "a refused reply delivers nothing");
}

/// With no server configured the client sends nothing and returns the same 0 as any failed sync.
/// Only a lease's option 42, or resolution of `NTP_SERVER`, can name a server.
#[test]
fn no_exchange_is_sent_before_a_server_is_configured() {
    let _g = begin();
    ntp::reset_for_tests();
    assert_eq!(ntp::get_ntp_server(), None);
    assert_eq!(ntp::ntp_sync_with_yield(core::hint::spin_loop), 0);
    assert!(requests_on_wire().is_empty(), "nothing to send it to");
    assert_eq!(ntp::status(), ntp::Status::default(), "and nothing counted");
}

/// `status` reports the server, whether the clock is synced, the reply's Unix second, and success and give-up counts.
/// Canary. Skip the `exchanges` increment in `ntp_sync_with_yield`: the success line fails.
/// Skip `failures`: the failure line fails.
#[test]
fn status_counts_syncs_that_succeeded_and_syncs_that_gave_up() {
    let _g = begin();
    ntp::reset_for_tests();
    ntp::set_ntp_server(SERVER_IP);
    assert_eq!(ntp::status().server, Some(SERVER_IP));
    assert!(!ntp::status().synced);

    assert_eq!(ntp::ntp_sync_with_yield(core::hint::spin_loop), 0);
    let st = ntp::status();
    assert_eq!((st.exchanges, st.failures, st.synced), (0, 1, false), "gave up");

    raw::reset();
    *REPLY_LEN.lock().unwrap() = Some(48);
    inbound::on_poll(answer_newest_request);
    assert_eq!(ntp::ntp_sync_with_yield(core::hint::spin_loop), UNIX_2026_09_13);
    let st = ntp::status();
    assert_eq!((st.exchanges, st.failures, st.synced), (1, 1, true), "succeeded");
    assert_eq!(st.last_unix_sec, UNIX_2026_09_13);
    assert_eq!(st.server, Some(SERVER_IP));
}

/// The configured server is an address or a name; `parse_ipv4` accepts only a dotted quad, never a name.
#[test]
fn a_dotted_quad_parses_and_nothing_else_does() {
    assert_eq!(ntp::parse_ipv4("162.159.200.1"), Some([162, 159, 200, 1]));
    assert_eq!(ntp::parse_ipv4("0.0.0.0"), Some([0, 0, 0, 0]));
    assert_eq!(ntp::parse_ipv4("255.255.255.255"), Some([255; 4]));
    for bad in [
        "", "1.2.3", "1.2.3.4.5", "256.1.1.1", "1.2.3.-4", "1.2.3.+4", "1..3.4", ".1.2.3", "1.2.3.", "a.b.c.d",
        "1.2.3.4 ", " 1.2.3.4", "1.2.3.4x", "0x7f.0.0.1", "1000.1.1.1", "time.cloudflare.com", "pool.ntp.org",
        "1.2.3.4/24", "::1",
    ] {
        assert_eq!(ntp::parse_ipv4(bad), None, "{bad:?}");
    }
}

/// Retries wait 16 s, then 32 s, and never past one poll period; a short period caps the first wait too.
#[test]
fn the_retry_wait_doubles_up_to_the_poll_period() {
    let mut w = ntp::RETRY_FIRST_S;
    let mut seen = vec![w];
    for _ in 0..8 {
        w = ntp::retry_after_s(w, 1024);
        seen.push(w);
    }
    assert_eq!(seen, [16, 32, 64, 128, 256, 512, 1024, 1024, 1024]);
    assert_eq!(ntp::retry_after_s(64, 64), 64);
    assert_eq!(ntp::retry_after_s(u64::MAX, 86_400), 86_400, "no overflow");
}
