// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The TFTP client over the recording wire.

use super::NET_SERIAL as SERIAL;
use super::{arp, inbound, ip, raw, tftp_client, wire};

/// The transport the fetch loop takes as an argument, backed by this
/// crate's own shimmed UDP and poll pump.
///
/// This seam is why the client lives outside `crates/net/stack` at all: the
/// suite supplies a fake wire here exactly as the package installer
/// supplies a ring-3 socket, and neither crate has to depend on the other.
struct TestUdp;
impl tftp_client::UdpTransport for TestUdp {
    fn bind(&self) -> i32 { super::udp::bind(CLIENT_PORT) }
    fn unbind(&self, sock: usize) { super::udp::unbind(sock) }
    fn sendto(&self, sock: i32, dst_ip: &[u8; 4], dst_port: u16, data: &[u8]) -> i32 {
        super::udp::sendto(sock, dst_ip, dst_port, data)
    }
    fn recvfrom(&self, sock: i32, buf: &mut [u8],
                src_ip: &mut [u8; 4], src_port: &mut u16) -> i32 {
        super::udp::recvfrom(sock, buf, src_ip, src_port)
    }
    fn poll(&self) { super::net_poll(); }
}

const OUR_IP: [u8; 4] = [10, 0, 0, 2];
const SERVER_IP: [u8; 4] = [10, 0, 0, 69];
const SERVER_MAC: [u8; 6] = [0x02, 0x69, 0x69, 0x69, 0x69, 0x69];
const ATTACKER_IP: [u8; 4] = [10, 0, 0, 66];

const PROTO_UDP: u8 = 17;
/// The local port the transport binds; the far end answers to it.
const CLIENT_PORT: u16 = 49152;
const SERVER_TID: u16 = 40069;
const ROGUE_TID: u16 = 40070;

/// The pacing of a busy-polling transport: one iteration is one pass of the
/// shimmed stack, so a silent server is given a great many of them.
const PACING: tftp_client::Pacing =
    tftp_client::Pacing { max_polls: 5_000_000, resend_after: 200_000, max_resends: 5 };

fn begin() -> std::sync::MutexGuard<'static, ()> {
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    inbound::reset();
    raw::reset();
    azos_drv_irqchip::clint::set_test_time(600_000);
    arp::insert(SERVER_IP, SERVER_MAC);
    arp::insert(ATTACKER_IP, SERVER_MAC);
    g
}

/// The client's own UDP port, read off the RRQ it just sent.
fn client_port() -> Option<u16> {
    wire::sent().iter().find_map(|s| {
        if s.proto != PROTO_UDP || s.payload.len() < 8 { return None; }
        Some(u16::from_be_bytes([s.payload[0], s.payload[1]]))
    })
}

/// One DATA block the far end will send.
#[derive(Clone)]
struct Block {
    src_ip: [u8; 4],
    src_port: u16,
    block: u16,
    payload: Vec<u8>,
}

static PLAN: std::sync::Mutex<Vec<Block>> = std::sync::Mutex::new(Vec::new());

fn plan(bs: Vec<Block>) {
    *PLAN.lock().unwrap() = bs.into_iter().rev().collect();
    inbound::on_poll(answer_from_plan);
}

/// The far end: once the RRQ is visible, send the next planned block.
/// One per poll, so the client ACKs between them as it would on a wire.
fn answer_from_plan() {
    let dst_port = match client_port() {
        Some(p) => p,
        None => return,
    };
    let b = match PLAN.lock().unwrap().pop() {
        Some(b) => b,
        None => return,
    };

    // TFTP DATA: opcode 3, block number, payload.
    let mut d = Vec::with_capacity(4 + b.payload.len());
    d.extend_from_slice(&3u16.to_be_bytes());
    d.extend_from_slice(&b.block.to_be_bytes());
    d.extend_from_slice(&b.payload);

    let mut u = Vec::new();
    u.extend_from_slice(&b.src_port.to_be_bytes());
    u.extend_from_slice(&dst_port.to_be_bytes());
    u.extend_from_slice(&((8 + d.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]); // RFC 768: no checksum on IPv4
    u.extend_from_slice(&d);

    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&((20 + u.len()) as u16).to_be_bytes());
    p[8] = 64;
    p[9] = PROTO_UDP;
    p[12..16].copy_from_slice(&b.src_ip);
    p[16..20].copy_from_slice(&OUR_IP);
    let ck = ip::checksum(&p[..20]);
    p[10..12].copy_from_slice(&ck.to_be_bytes());
    p.extend_from_slice(&u);
    inbound::push_ipv4(&p);
}

fn data(block: u16, payload: Vec<u8>) -> Block {
    Block { src_ip: SERVER_IP, src_port: SERVER_TID, block, payload }
}

/// The honest transfer: two full blocks and a short one to end it.
/// Without this every rejection below would pass on a client that never
/// accepts anything.
#[test]
fn a_complete_transfer_lands_in_the_destination_buffer() {
    let _g = begin();
    plan(vec![
        data(1, vec![b'A'; 512]),
        data(2, vec![b'B'; 512]),
        data(3, vec![b'C'; 100]), // short block ends the transfer
    ]);

    let mut dst = [0u8; 2048];
    let n = tftp_client::tftp_fetch(&TestUdp, SERVER_IP, azos_tftp::TFTP_PORT, "boot.bin", &mut dst, PACING)
        .expect("a well-formed transfer must succeed");
    assert_eq!(n, 512 + 512 + 100, "every byte of every block, got {n}");
    assert_eq!(&dst[..512], &[b'A'; 512]);
    assert_eq!(&dst[512..1024], &[b'B'; 512]);
    assert_eq!(&dst[1024..1124], &[b'C'; 100]);
}

/// **The transfer-ID lock.** After the first DATA the server's ephemeral
/// port is fixed; a block arriving from any other port is an injection and
/// must be dropped, not written into the file the robot is about to run.
#[test]
fn blocks_from_a_different_server_port_are_dropped_after_the_tid_locks() {
    let _g = begin();
    plan(vec![
        data(1, vec![b'A'; 512]),
        // Same host, different port: this is the injection.
        Block { src_ip: SERVER_IP, src_port: ROGUE_TID, block: 2, payload: vec![b'X'; 512] },
        data(2, vec![b'B'; 512]),
        data(3, vec![b'C'; 10]),
    ]);

    let mut dst = [0u8; 2048];
    let n = tftp_client::tftp_fetch(&TestUdp, SERVER_IP, azos_tftp::TFTP_PORT, "boot.bin", &mut dst, PACING).expect("transfer");
    assert_eq!(n, 512 + 512 + 10);
    assert_eq!(
        &dst[512..1024], &[b'B'; 512],
        "block 2 must be the one from the locked TID, not the injected one",
    );
    assert!(
        !dst[..n].contains(&b'X'),
        "not one injected byte may reach the destination buffer",
    );
}

/// A block from a different HOST is dropped before the TID is even
/// consulted.
#[test]
fn blocks_from_an_unrelated_host_are_dropped() {
    let _g = begin();
    plan(vec![
        Block { src_ip: ATTACKER_IP, src_port: SERVER_TID, block: 1, payload: vec![b'X'; 512] },
        data(1, vec![b'A'; 512]),
        data(2, vec![b'C'; 10]),
    ]);

    let mut dst = [0u8; 2048];
    let n = tftp_client::tftp_fetch(&TestUdp, SERVER_IP, azos_tftp::TFTP_PORT, "boot.bin", &mut dst, PACING).expect("transfer");
    assert_eq!(n, 512 + 10);
    assert!(
        !dst[..n].contains(&b'X'),
        "a block from {ATTACKER_IP:?} is not part of this transfer",
    );
}

/// **The destination bound.** The file size is the server's choice, and
/// the buffer is the caller's. A transfer larger than `dst` must be
/// refused, not written past the end of it.
#[test]
fn a_file_larger_than_the_destination_is_refused_not_overrun() {
    let _g = begin();
    plan(vec![
        data(1, vec![b'A'; 512]),
        data(2, vec![b'B'; 512]),
        data(3, vec![b'C'; 512]),
    ]);

    // Room for two blocks, not three.
    let mut dst = [0u8; 1024];
    let r = tftp_client::tftp_fetch(&TestUdp, SERVER_IP, azos_tftp::TFTP_PORT, "big.bin", &mut dst, PACING);
    assert!(
        r.is_err(),
        "a transfer that does not fit must report failure, not truncate silently",
    );
}

/// A duplicate block is re-ACKed but not consumed twice — otherwise a
/// retransmission (which RFC 1350 makes routine) would double every byte.
#[test]
fn a_duplicate_block_is_not_written_twice() {
    let _g = begin();
    plan(vec![
        data(1, vec![b'A'; 512]),
        data(1, vec![b'A'; 512]), // the server retransmits
        data(2, vec![b'B'; 10]),
    ]);

    let mut dst = [0u8; 2048];
    let n = tftp_client::tftp_fetch(&TestUdp, SERVER_IP, azos_tftp::TFTP_PORT, "dup.bin", &mut dst, PACING).expect("transfer");
    assert_eq!(
        n, 512 + 10,
        "the retransmitted block must be acknowledged, not appended, got {n}",
    );
}

/// A server that never answers must give up rather than spin forever.
#[test]
fn a_silent_server_reports_no_reply() {
    let _g = begin();
    plan(vec![]);
    let mut dst = [0u8; 512];
    assert!(
        tftp_client::tftp_fetch(&TestUdp, SERVER_IP, azos_tftp::TFTP_PORT, "gone.bin", &mut dst, PACING).is_err(),
        "no DATA ever arrived, so the fetch must fail",
    );
}
