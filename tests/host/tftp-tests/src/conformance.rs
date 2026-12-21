// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! RFC 1350 §5 packets are checked field by field, including length, an RFC 2347 OACK, and malformed input.
//! The client sends ERROR to a wrong TID (§4) and when ending a transfer early (§7), and sometimes must send none.

use azos_tftp::client::{tftp_fetch, Pacing, TftpFetchError, UdpTransport};
use azos_tftp::{
    build_ack, build_error, build_rrq, parse_packet, RxOutcome, TftpEncodeError,
    TFTP_ACK_BYTES, TFTP_ERR_DISK_FULL, TFTP_ERR_NOT_DEFINED, TFTP_ERR_UNKNOWN_TID,
    TFTP_PORT, TFTP_RRQ_MAX_BYTES,
};
use std::cell::RefCell;
use std::collections::VecDeque;

/// Output buffers are filled with this so an octet written past the packet shows up.
const UNTOUCHED: u8 = 0xAA;

/// This RRQ asks for `fw/robot-v2.img` in octet mode (RFC 1350 §5, Figure 5-1).
/// ```text
/// 0 opcode 0001 | 2 filename 66 77 2F 72 6F 62 6F 74 2D 76 32 2E 69 6D 67 (15, netascii) | 17 00
/// 18 mode 6F 63 74 65 74 ("octet") | 23 00 terminates Mode and the packet | length 24
/// ```
const RRQ_FW_IMG: [u8; 24] = [
    0x00, 0x01,
    0x66, 0x77, 0x2F, 0x72, 0x6F, 0x62, 0x6F, 0x74, 0x2D, 0x76, 0x32, 0x2E, 0x69, 0x6D, 0x67,
    0x00,
    0x6F, 0x63, 0x74, 0x65, 0x74,
    0x00,
];

/// The RRQ is byte-exact and nothing is written past the Mode terminator.
#[test]
fn an_rrq_is_byte_exact_and_ends_at_the_mode_terminator() {
    let mut out = [UNTOUCHED; TFTP_RRQ_MAX_BYTES];
    let n = build_rrq("fw/robot-v2.img", &mut out).expect("a legal filename");
    assert_eq!(n, RRQ_FW_IMG.len(), "the packet ends at the Mode terminator");
    assert_eq!(&out[..n], &RRQ_FW_IMG[..]);
    assert!(
        out[n..].iter().all(|&b| b == UNTOUCHED),
        "no octet may be written past the packet",
    );
}

/// ACK for block 258 (RFC 1350 §5, Figure 5-3). `0x0102` read little-endian is 513, so a byte-order slip cannot pass.
/// ```text
/// 0 opcode 0004 | 2 block 0102 (258, high octet first) | length 4
/// ```
const ACK_258: [u8; 4] = [0x00, 0x04, 0x01, 0x02];

/// The ACK is byte-exact and exactly four octets.
#[test]
fn an_ack_is_byte_exact_in_network_byte_order() {
    let mut out = [UNTOUCHED; TFTP_ACK_BYTES + 4];
    build_ack(258, &mut out);
    assert_eq!(&out[..TFTP_ACK_BYTES], &ACK_258[..]);
    assert_eq!(&out[TFTP_ACK_BYTES..], &[UNTOUCHED; 4], "an ACK is exactly 4 octets");
}

/// DATA (RFC 1350 §5 Figure 5-2): 512 octets is not the last block, and a shorter data field ends the transfer (§6).
/// ```text
/// full: 00 03 | 01 02 | 512 x 5A (block 258) | last: 00 03 | 01 03 | 74 61 69 6C ("tail", block 259)
/// ```
#[test]
fn hand_built_data_packets_decode_to_block_payload_and_eof() {
    let mut full = vec![0x00, 0x03, 0x01, 0x02];
    full.extend_from_slice(&[0x5A; 512]);
    match parse_packet(&full) {
        RxOutcome::Data { block, payload, is_last } => {
            assert_eq!(block, 258, "block # is big-endian at offset 2");
            assert_eq!(payload, &[0x5A; 512][..], "data starts at offset 4");
            assert!(!is_last, "512 octets is not the last block");
        }
        other => panic!("expected Data, got {other:?}"),
    }

    let last = [0x00, 0x03, 0x01, 0x03, 0x74, 0x61, 0x69, 0x6C];
    match parse_packet(&last) {
        RxOutcome::Data { block, payload, is_last } => {
            assert_eq!(block, 259);
            assert_eq!(payload, b"tail");
            assert!(is_last, "fewer than 512 octets ends the transfer");
        }
        other => panic!("expected Data, got {other:?}"),
    }
}

/// ERROR packets decode to their code (RFC 1350 §5, Figure 5-4): 1 is "File not found" and 5 is "Unknown transfer ID".
#[test]
fn hand_built_error_packets_decode_to_their_code() {
    let not_found = [
        0x00, 0x05, 0x00, 0x01,
        0x46, 0x69, 0x6C, 0x65, 0x20, 0x6E, 0x6F, 0x74, 0x20, 0x66, 0x6F, 0x75, 0x6E, 0x64,
        0x00,
    ];
    assert_eq!(parse_packet(&not_found), RxOutcome::Error(1));

    assert_eq!(parse_packet(&ERROR_UNKNOWN_TID), RxOutcome::Error(5));
}

/// ERROR code 5 is "Unknown transfer ID" (RFC 1350 §5, Figure 5-4).
/// ```text
/// 0 opcode 0005 | 2 code 0005 | 4 55 6E 6B 6E 6F 77 6E 20 74 72 61 6E 73 66 65 72 20 49 44 (19)
/// 23 00 terminates ErrMsg and the packet | length 24
/// ```
const ERROR_UNKNOWN_TID: [u8; 24] = [
    0x00, 0x05, 0x00, 0x05,
    0x55, 0x6E, 0x6B, 0x6E, 0x6F, 0x77, 0x6E, 0x20, 0x74, 0x72, 0x61, 0x6E, 0x73, 0x66,
    0x65, 0x72, 0x20, 0x49, 0x44,
    0x00,
];

/// ERROR code 3 is "Disk full or allocation exceeded".
/// ```text
/// 0 opcode 0005 | 2 code 0003 | 4 "Disk full or allocation exceeded" (32) | 36 00 | length 37
/// ```
const ERROR_DISK_FULL: [u8; 37] = [
    0x00, 0x05, 0x00, 0x03,
    0x44, 0x69, 0x73, 0x6B, 0x20, 0x66, 0x75, 0x6C, 0x6C, 0x20, 0x6F, 0x72, 0x20,
    0x61, 0x6C, 0x6C, 0x6F, 0x63, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x20, 0x65, 0x78, 0x63, 0x65,
    0x65, 0x64, 0x65, 0x64,
    0x00,
];

/// ERROR code 0 leaves the error to the message, here "Block out of order".
/// ```text
/// 0 opcode 0005 | 2 code 0000 | 4 "Block out of order" (18) | 22 00 | length 23
/// ```
const ERROR_OUT_OF_ORDER: [u8; 23] = [
    0x00, 0x05, 0x00, 0x00,
    0x42, 0x6C, 0x6F, 0x63, 0x6B, 0x20, 0x6F, 0x75, 0x74, 0x20, 0x6F, 0x66, 0x20, 0x6F, 0x72,
    0x64, 0x65, 0x72,
    0x00,
];

/// ERROR code 0 here carries the message "Timed out".
/// ```text
/// 0 opcode 0005 | 2 code 0000 | 4 "Timed out" (9) | 13 00 | length 14
/// ```
const ERROR_TIMED_OUT: [u8; 14] = [
    0x00, 0x05, 0x00, 0x00,
    0x54, 0x69, 0x6D, 0x65, 0x64, 0x20, 0x6F, 0x75, 0x74,
    0x00,
];

/// An ERROR is byte-exact through its terminator, and the empty message is the shortest: `00 05 | 00 00 | 00`.
#[test]
fn an_error_is_byte_exact_and_ends_at_its_terminator() {
    for (code, msg, expected) in [
        (TFTP_ERR_UNKNOWN_TID, "Unknown transfer ID", &ERROR_UNKNOWN_TID[..]),
        (TFTP_ERR_DISK_FULL, "Disk full or allocation exceeded", &ERROR_DISK_FULL[..]),
        (TFTP_ERR_NOT_DEFINED, "", &[0x00, 0x05, 0x00, 0x00, 0x00][..]),
    ] {
        let mut out = [UNTOUCHED; 64];
        let n = build_error(code, msg, &mut out).expect("fits in 64 octets");
        assert_eq!(n, expected.len(), "code {code}: length is 4 + message + 1");
        assert_eq!(&out[..n], expected, "code {code}");
        assert!(
            out[n..].iter().all(|&b| b == UNTOUCHED),
            "code {code}: no octet may be written past the terminator",
        );
    }
}

/// A message that does not fit is refused whole, and the buffer is left untouched.
/// 23 octets drops the terminator of the 24-octet "Unknown transfer ID" packet.
/// A NUL inside the message would end it early for the receiver.
#[test]
fn an_error_message_that_does_not_fit_is_refused_not_truncated() {
    let mut exact = [UNTOUCHED; 24];
    assert_eq!(build_error(TFTP_ERR_UNKNOWN_TID, "Unknown transfer ID", &mut exact), Ok(24));
    assert_eq!(exact, ERROR_UNKNOWN_TID);

    for len in [23usize, 22, 5, 4, 0] {
        let mut short = vec![UNTOUCHED; len];
        assert_eq!(
            build_error(TFTP_ERR_UNKNOWN_TID, "Unknown transfer ID", &mut short),
            Err(TftpEncodeError::BufferTooSmall),
            "{len} octets cannot hold 24",
        );
        assert!(short.iter().all(|&b| b == UNTOUCHED), "{len} octets: nothing written on refusal");
    }

    let mut none = [UNTOUCHED; 4];
    assert_eq!(
        build_error(TFTP_ERR_NOT_DEFINED, "", &mut none),
        Err(TftpEncodeError::BufferTooSmall),
        "even an empty message needs its terminator: 5 octets",
    );

    let mut out = [UNTOUCHED; 64];
    assert_eq!(
        build_error(TFTP_ERR_NOT_DEFINED, "Unknown\0ID", &mut out),
        Err(TftpEncodeError::MessageHasNul),
    );
    assert!(out.iter().all(|&b| b == UNTOUCHED), "nothing written on refusal");
}

/// A datagram carries the far endpoint (source on receive, destination on send) and the TFTP packet.
#[derive(Clone, Debug, PartialEq)]
struct Datagram {
    ip: [u8; 4],
    port: u16,
    bytes: Vec<u8>,
}

/// Scripted `recvfrom` returns in order, and every `sendto` is recorded.
/// Sends succeed, so no ARP retry hides a datagram.
struct FakeWire {
    inbound: RefCell<VecDeque<Datagram>>,
    sent: RefCell<Vec<Datagram>>,
}

impl FakeWire {
    fn new(script: Vec<Datagram>) -> Self {
        FakeWire { inbound: RefCell::new(script.into()), sent: RefCell::new(Vec::new()) }
    }

    /// These are the sent datagrams whose opcode is ERROR.
    fn errors(&self) -> Vec<Datagram> {
        self.sent.borrow().iter().filter(|d| d.bytes.starts_with(&[0x00, 0x05])).cloned().collect()
    }
}

impl UdpTransport for FakeWire {
    fn bind(&self) -> i32 { 0 }
    fn unbind(&self, _sock: usize) {}
    fn sendto(&self, _sock: i32, dst_ip: &[u8; 4], dst_port: u16, data: &[u8]) -> i32 {
        self.sent.borrow_mut().push(Datagram { ip: *dst_ip, port: dst_port, bytes: data.to_vec() });
        0
    }
    fn recvfrom(&self, _sock: i32, buf: &mut [u8], src_ip: &mut [u8; 4], src_port: &mut u16) -> i32 {
        match self.inbound.borrow_mut().pop_front() {
            // An empty payload is one poll of silence.
            Some(d) if d.bytes.is_empty() => 0,
            Some(d) => {
                buf[..d.bytes.len()].copy_from_slice(&d.bytes);
                *src_ip = d.ip;
                *src_port = d.port;
                d.bytes.len() as i32
            }
            None => 0,
        }
    }
    fn poll(&self) {}
}

const SERVER_IP: [u8; 4] = [10, 0, 0, 69];
const STRANGER_IP: [u8; 4] = [10, 0, 0, 66];
const SERVER_TID: u16 = 40069;
const ROGUE_TID: u16 = 40070;

/// A DATA packet (Figure 5-2) is `00 03`, then the block, then `len` octets of `fill`.
fn data(block: u16, fill: u8, len: usize) -> Vec<u8> {
    let mut d = vec![0x00, 0x03];
    d.extend_from_slice(&block.to_be_bytes());
    d.extend(std::iter::repeat(fill).take(len));
    d
}

fn from(ip: [u8; 4], port: u16, bytes: Vec<u8>) -> Datagram {
    Datagram { ip, port, bytes }
}

/// This datagram is one poll in which nothing arrives.
fn gap() -> Datagram {
    Datagram { ip: [0; 4], port: 0, bytes: Vec::new() }
}

/// This pacing never resends, so the poll budget is the only bound.
const NO_RESEND: Pacing = Pacing { max_polls: 100, resend_after: u32::MAX, max_resends: 0 };

/// Three polls of silence send the last datagram again, and at most twice.
const RESEND: Pacing = Pacing { max_polls: 100, resend_after: 3, max_resends: 2 };

/// After block 1 locks TID 40069, port 40070 draws one ERROR 5 to 10.0.0.69:40070, not the server TID (§4).
/// The file still lands whole and every ACK goes to 40069.
#[test]
fn a_wrong_tid_draws_one_error_5_to_its_source_and_the_transfer_completes() {
    let wire = FakeWire::new(vec![
        from(SERVER_IP, SERVER_TID, data(1, b'A', 512)),
        from(SERVER_IP, ROGUE_TID, data(2, b'X', 512)),
        from(SERVER_IP, SERVER_TID, data(2, b'B', 512)),
        from(SERVER_IP, SERVER_TID, data(3, b'C', 10)),
    ]);
    let mut dst = [0u8; 2048];
    assert_eq!(tftp_fetch(&wire, SERVER_IP, TFTP_PORT, "boot.bin", &mut dst, NO_RESEND), Ok(512 + 512 + 10));
    assert_eq!(&dst[512..1024], &[b'B'; 512][..], "block 2 is the server's, not the stray's");
    assert!(!dst.contains(&b'X'));

    assert_eq!(
        wire.errors(),
        vec![from(SERVER_IP, ROGUE_TID, ERROR_UNKNOWN_TID.to_vec())],
        "exactly one ERROR 5, to the source of the stray",
    );
    let acks: Vec<(u16, Vec<u8>)> = wire.sent.borrow().iter()
        .filter(|d| d.bytes.starts_with(&[0x00, 0x04]))
        .map(|d| (d.port, d.bytes.clone()))
        .collect();
    assert_eq!(acks, vec![
        (SERVER_TID, vec![0x00, 0x04, 0x00, 0x01]),
        (SERVER_TID, vec![0x00, 0x04, 0x00, 0x02]),
        (SERVER_TID, vec![0x00, 0x04, 0x00, 0x03]),
    ]);
}

/// A packet from 10.0.0.66 is outside this transfer, before the TID is locked and after (§4).
/// Its ERROR 5 goes to that host's source port, which equals the server TID here, so the address differs.
#[test]
fn a_packet_from_another_host_draws_error_5_to_that_host() {
    let wire = FakeWire::new(vec![
        from(STRANGER_IP, SERVER_TID, data(1, b'X', 512)),
        from(SERVER_IP, SERVER_TID, data(1, b'A', 512)),
        from(STRANGER_IP, SERVER_TID, data(2, b'X', 512)),
        from(SERVER_IP, SERVER_TID, data(2, b'C', 10)),
    ]);
    let mut dst = [0u8; 2048];
    assert_eq!(tftp_fetch(&wire, SERVER_IP, TFTP_PORT, "boot.bin", &mut dst, NO_RESEND), Ok(512 + 10));
    assert!(!dst.contains(&b'X'));
    assert_eq!(
        wire.errors(),
        vec![
            from(STRANGER_IP, SERVER_TID, ERROR_UNKNOWN_TID.to_vec()),
            from(STRANGER_IP, SERVER_TID, ERROR_UNKNOWN_TID.to_vec()),
        ],
        "one ERROR 5 per stray, both to the stranger",
    );
}

/// Overflow (§7) sends one ERROR 3 to the server TID, whether the extra data is a full block or a short one.
#[test]
fn an_overflow_abort_sends_error_3_to_the_server_tid() {
    for (dst_len, last_len) in [(1024usize, 512usize), (1024 + 50, 100)] {
        let wire = FakeWire::new(vec![
            from(SERVER_IP, SERVER_TID, data(1, b'A', 512)),
            from(SERVER_IP, SERVER_TID, data(2, b'B', 512)),
            from(SERVER_IP, SERVER_TID, data(3, b'C', last_len)),
        ]);
        let mut dst = vec![0u8; dst_len];
        assert_eq!(
            tftp_fetch(&wire, SERVER_IP, TFTP_PORT, "big.bin", &mut dst, NO_RESEND),
            Err(TftpFetchError::BufferOverflow),
            "dst {dst_len}, last block {last_len}",
        );
        assert_eq!(
            wire.errors(),
            vec![from(SERVER_IP, SERVER_TID, ERROR_DISK_FULL.to_vec())],
            "dst {dst_len}, last block {last_len}: one ERROR 3, to the server's TID",
        );
    }
}

/// Block 3 after block 1 aborts the transfer with one ERROR 0 to the server TID (§7).
#[test]
fn an_out_of_order_abort_sends_error_0_to_the_server_tid() {
    let wire = FakeWire::new(vec![
        from(SERVER_IP, SERVER_TID, data(1, b'A', 512)),
        from(SERVER_IP, SERVER_TID, data(3, b'C', 512)),
    ]);
    let mut dst = [0u8; 2048];
    assert_eq!(
        tftp_fetch(&wire, SERVER_IP, TFTP_PORT, "boot.bin", &mut dst, NO_RESEND),
        Err(TftpFetchError::OutOfOrderBlock { expected: 2, received: 3 }),
    );
    assert_eq!(wire.errors(), vec![from(SERVER_IP, SERVER_TID, ERROR_OUT_OF_ORDER.to_vec())]);
}

/// Silence after block 1 exhausts the poll budget and sends one ERROR 0 to the server TID (§7).
/// A server that never answered has no TID, so nothing but the RRQ is sent, and nothing goes to port 69.
#[test]
fn giving_up_on_a_locked_transfer_sends_error_0_and_on_no_reply_sends_nothing() {
    let wire = FakeWire::new(vec![from(SERVER_IP, SERVER_TID, data(1, b'A', 512))]);
    let mut dst = [0u8; 2048];
    assert_eq!(
        tftp_fetch(&wire, SERVER_IP, TFTP_PORT, "boot.bin", &mut dst, NO_RESEND),
        Err(TftpFetchError::PollBudgetExhausted),
    );
    assert_eq!(wire.errors(), vec![from(SERVER_IP, SERVER_TID, ERROR_TIMED_OUT.to_vec())]);

    let silent = FakeWire::new(vec![]);
    assert_eq!(tftp_fetch(&silent, SERVER_IP, TFTP_PORT, "boot.bin", &mut dst, NO_RESEND), Err(TftpFetchError::NoReply));
    let sent = silent.sent.borrow();
    assert_eq!(sent.len(), 1, "the RRQ and nothing else");
    assert!(sent[0].bytes.starts_with(&[0x00, 0x01]), "that one datagram is the RRQ");
}

/// Each datagram the client sent, as opcode and destination port.
fn sent_opcodes(wire: &FakeWire) -> Vec<(u16, u16)> {
    wire.sent.borrow().iter().map(|d| (u16::from_be_bytes([d.bytes[0], d.bytes[1]]), d.port)).collect()
}

/// Three silent polls resend the RRQ to the listener; with no transfer after that, nothing else is sent (§4).
#[test]
fn silence_after_the_request_sends_the_rrq_again_and_then_gives_up() {
    let silent = FakeWire::new(vec![]);
    let mut dst = [0u8; 2048];
    assert_eq!(tftp_fetch(&silent, SERVER_IP, TFTP_PORT, "boot.bin", &mut dst, RESEND), Err(TftpFetchError::NoReply));
    assert_eq!(sent_opcodes(&silent), vec![(1, TFTP_PORT); 3], "the RRQ, then two resends of it, all to the listener");
    let sent = silent.sent.borrow();
    assert!(sent.iter().all(|d| d.bytes == sent[0].bytes && d.ip == SERVER_IP));
}

/// Three silent polls after block 1 resend its ACK to the server TID; block 2 then continues the transfer (§4).
#[test]
fn silence_in_a_transfer_sends_the_last_ack_again() {
    let wire = FakeWire::new(vec![
        from(SERVER_IP, SERVER_TID, data(1, b'A', 512)),
        gap(), gap(), gap(),
        from(SERVER_IP, SERVER_TID, data(2, b'B', 10)),
    ]);
    let mut dst = [0u8; 2048];
    assert_eq!(tftp_fetch(&wire, SERVER_IP, TFTP_PORT, "boot.bin", &mut dst, RESEND), Ok(512 + 10));
    assert_eq!(
        sent_opcodes(&wire),
        vec![(1, TFTP_PORT), (4, SERVER_TID), (4, SERVER_TID), (4, SERVER_TID)],
        "RRQ, ACK 1, ACK 1 again, ACK 2",
    );
    let sent = wire.sent.borrow();
    assert_eq!(sent[1].bytes, sent[2].bytes, "the same ACK, block 1");
    assert_eq!(&sent[3].bytes[2..4], &[0, 2]);
}

/// A block that arrives forgives the resends before it, so losses in a row are bounded and losses apart are not.
/// Two resends are allowed in a row, and four losses with progress between them still finish.
#[test]
fn progress_forgives_the_resends_before_it() {
    let wire = FakeWire::new(vec![
        gap(), gap(), gap(), gap(), gap(), gap(), // request lost twice
        from(SERVER_IP, SERVER_TID, data(1, b'A', 512)),
        gap(), gap(), gap(), gap(), gap(), gap(), // ACK 1, or block 2, lost twice
        from(SERVER_IP, SERVER_TID, data(2, b'B', 10)),
    ]);
    let mut dst = [0u8; 2048];
    assert_eq!(tftp_fetch(&wire, SERVER_IP, TFTP_PORT, "boot.bin", &mut dst, RESEND), Ok(512 + 10));
}

/// Resends stay bounded in a transfer: after the ACK goes out three times the client sends ERROR to the TID (§7).
#[test]
fn a_transfer_that_stays_silent_is_given_up_after_its_resends() {
    let wire = FakeWire::new(vec![from(SERVER_IP, SERVER_TID, data(1, b'A', 512))]);
    let mut dst = [0u8; 2048];
    assert_eq!(
        tftp_fetch(&wire, SERVER_IP, TFTP_PORT, "boot.bin", &mut dst, RESEND),
        Err(TftpFetchError::PollBudgetExhausted),
    );
    assert_eq!(
        sent_opcodes(&wire),
        vec![(1, TFTP_PORT), (4, SERVER_TID), (4, SERVER_TID), (4, SERVER_TID), (5, SERVER_TID)],
    );
}

/// An ERROR is never answered with an ERROR (§7), or two endpoints that answer ERRORs would loop.
/// A stray ERROR draws no ERROR 5, and the server's own ERROR ends the fetch with none.
#[test]
fn an_error_is_never_answered_with_an_error() {
    let wire = FakeWire::new(vec![
        from(SERVER_IP, SERVER_TID, data(1, b'A', 512)),
        from(SERVER_IP, ROGUE_TID, ERROR_UNKNOWN_TID.to_vec()),
        // An unterminated ERROR is still an ERROR: no answer either.
        from(SERVER_IP, ROGUE_TID, vec![0x00, 0x05, 0x00, 0x05, 0x55]),
        from(SERVER_IP, SERVER_TID, ERROR_DISK_FULL.to_vec()),
    ]);
    let mut dst = [0u8; 2048];
    assert_eq!(
        tftp_fetch(&wire, SERVER_IP, TFTP_PORT, "boot.bin", &mut dst, NO_RESEND),
        Err(TftpFetchError::ServerError(3)),
    );
    assert_eq!(wire.errors(), vec![], "no ERROR in answer to any of them");
}

/// RFC 1350 §5 ends ErrMsg with a zero octet.
/// Without that octet, length alone cannot separate a truncated ERROR from a finished one.
/// ```text
/// 00 05 | 00 01 | 46 69 6C 65   "File" and no 00
/// ```
#[test]
fn an_error_without_its_terminating_zero_is_refused() {
    let unterminated = [0x00, 0x05, 0x00, 0x01, 0x46, 0x69, 0x6C, 0x65];
    assert_eq!(parse_packet(&unterminated), RxOutcome::Malformed);
}

/// Truncated headers, an oversized block, and opcodes a server must not send a reading client are refused.
#[test]
fn truncated_oversized_and_client_side_shapes_are_refused() {
    for n in 0..4 {
        assert_eq!(
            parse_packet(&[0x00, 0x03, 0x01, 0x02][..n]), RxOutcome::Malformed,
            "a {n}-octet DATA has no complete block number",
        );
    }
    for n in 0..5 {
        assert_eq!(
            parse_packet(&[0x00, 0x05, 0x00, 0x01, 0x00][..n]), RxOutcome::Malformed,
            "a {n}-octet ERROR is short of opcode, code and terminator",
        );
    }

    let mut oversized = vec![0x00, 0x03, 0x00, 0x01];
    oversized.extend_from_slice(&[0x00; 513]);
    assert_eq!(parse_packet(&oversized), RxOutcome::Malformed, "513 octets exceeds the block size");

    // RRQ, WRQ, and ACK are what a client sends, so none of them is a server's answer.
    for op in [0x01u8, 0x02, 0x04] {
        assert_eq!(parse_packet(&[0x00, op, 0x00, 0x01]), RxOutcome::Malformed, "opcode {op}");
    }

    // RFC 2347 OACK: 00 06 | 62 6C 6B 73 69 7A 65 00 ("blksize") | 31 34 36 38 00 ("1468").
    // This client requests no options, so an OACK answers nothing it asked.
    let oack = [
        0x00, 0x06, 0x62, 0x6C, 0x6B, 0x73, 0x69, 0x7A, 0x65, 0x00, 0x31, 0x34, 0x36, 0x38, 0x00,
    ];
    assert_eq!(parse_packet(&oack), RxOutcome::Malformed);
}
