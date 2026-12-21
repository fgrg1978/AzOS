// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Stop-and-wait TFTP over a caller-supplied [`UdpTransport`]. Nothing is authenticated, so the bytes are only a candidate to verify.
//! One 512-byte block in flight, no RFC 2347 options. [`Pacing`] bounds the iterations, the silence before a resend (RFC 1350 §4), and the resends. The server's TID is the source port of the first DATA.

use azos_tftp::{
    build_ack, build_error, build_rrq, parse_packet, ClientAction, RxOutcome, TftpClient,
    TftpEncodeError, TFTP_ACK_BYTES, TFTP_BLOCK_SIZE, TFTP_DATA_HEADER_BYTES,
    TFTP_ERR_DISK_FULL, TFTP_ERR_NOT_DEFINED, TFTP_ERR_UNKNOWN_TID, TFTP_OPCODE_ERROR,
    TFTP_RRQ_MAX_BYTES,
};

/// UDP the fetch loop needs, passed in so this crate does not link the stack.
/// `bind` picks the local port and returns a negative handle on failure. The socket stays unconnected: the server's TID is a fresh port, and a connected socket would drop every DATA.
pub trait UdpTransport {
    fn bind(&self) -> i32;
    fn unbind(&self, sock: usize);
    fn sendto(&self, sock: i32, dst_ip: &[u8; 4], dst_port: u16, data: &[u8]) -> i32;
    /// One datagram into `buf` and its source. `<= 0` means nothing arrived. A blocking wait here is one unit [`Pacing`] counts.
    fn recvfrom(&self, sock: i32, buf: &mut [u8],
                src_ip: &mut [u8; 4], src_port: &mut u16) -> i32;
    /// Pump the stack so a reply can arrive. Once per iteration, and between send retries.
    fn poll(&self);
}

/// How long the fetch waits, in poll iterations (one `recvfrom` each): the whole transfer, the silence before a resend, and resends with no progress.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Pacing {
    /// Iterations across the whole transfer, received datagrams included. A hung server, or one that repeats a block, still ends.
    pub max_polls: u32,
    /// Silent iterations before the last RRQ or ACK is sent again (RFC 1350 §4: the side that lost a block times out and asks again).
    pub resend_after: u32,
    pub max_resends: u32,
}

/// One byte past a full DATA block, so an oversize datagram is read whole and `parse_packet` refuses it. An exact-size buffer would truncate it into a block and accept it.
const TFTP_RX_BUF_BYTES: usize = TFTP_DATA_HEADER_BYTES + TFTP_BLOCK_SIZE + 1;

/// Opcode, code, message, and the NUL. Longer than any message below. `build_error` refuses a message that does not fit, rather than truncating it.
const TFTP_ERROR_TX_BYTES: usize = 64;

/// ERROR text this client sends (RFC 1350 §5, netascii, terminated by `build_error`). Codes 3 and 5 use the RFC's own wording.
const MSG_UNKNOWN_TID: &str = "Unknown transfer ID";
const MSG_DISK_FULL: &str = "Disk full or allocation exceeded";
const MSG_OUT_OF_ORDER: &str = "Block out of order";
const MSG_GAVE_UP: &str = "Timed out";

/// Retries of a `sendto` that returned nonzero, pumping the transport between tries. A queued ARP resolution returns 0 and does not land here.
pub const TFTP_SEND_RETRY_POLLS: u32 = 200_000;

/// Why [`tftp_fetch`] stopped.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TftpFetchError {
    Encode(TftpEncodeError),
    BufferOverflow,
    SocketBindFailed,
    /// `sendto` of the RRQ or an ACK returned a hardware error.
    SendFailed,
    /// The server never answered: nothing arrived before [`Pacing`] ran out.
    NoReply,
    /// The block number jumped. The server skipped one, and this client does not reorder.
    OutOfOrderBlock { expected: u16, received: u16 },
    /// The server sent an ERROR packet. `code` is the RFC 1350 error code.
    ServerError(u16),
    /// The transfer started, then stalled, or ran past [`Pacing::max_polls`].
    PollBudgetExhausted,
}

impl From<TftpEncodeError> for TftpFetchError {
    fn from(e: TftpEncodeError) -> Self {
        Self::Encode(e)
    }
}

/// Fetch `filename` from `server_ip:server_port` into `dst`. Returns the number of bytes written.
/// `server_port` is the server's listener (69 unless it runs unprivileged). Blocks for up to [`Pacing::max_polls`] iterations.
pub fn tftp_fetch(
    net: &dyn UdpTransport,
    server_ip: [u8; 4],
    server_port: u16,
    filename: &str,
    dst: &mut [u8],
    pacing: Pacing,
) -> Result<usize, TftpFetchError> {
    let sock = net.bind();
    if sock < 0 {
        return Err(TftpFetchError::SocketBindFailed);
    }

    let mut server_tid: Option<u16> = None;
    let result = fetch_inner(net, server_ip, server_port, filename, dst, sock, pacing, &mut server_tid);

    // RFC 1350 §7: end a transfer this client stops early with one ERROR, so the server stops retransmitting. Only once the TID is known. Before the first DATA there is nothing to end, and port 69 is the listener, not a TID.
    if let (Err(e), Some(tid)) = (result, server_tid) {
        if let Some((code, msg)) = abort_error(e) {
            send_error(net, sock, &server_ip, tid, code, msg);
        }
    }

    net.unbind(sock as usize);
    result
}

/// The ERROR owed for `e`, or `None` when none is. RFC 1350's table: 0 not defined, 3 disk full, 5 unknown transfer ID.
/// No wildcard arm: a new failure mode has to be decided here.
fn abort_error(e: TftpFetchError) -> Option<(u16, &'static str)> {
    match e {
        // Code 3, the table's own wording: the destination cannot hold the file.
        TftpFetchError::BufferOverflow => Some((TFTP_ERR_DISK_FULL, MSG_DISK_FULL)),
        // Not code 4. A block ahead is a server fault. One further behind is a late duplicate (RFC 1350 §2), which that section counts as delay or duplication, not an illegal operation.
        // The table has no entry for this client refusing to reorder.
        TftpFetchError::OutOfOrderBlock { .. } => Some((TFTP_ERR_NOT_DEFINED, MSG_OUT_OF_ORDER)),
        // The server may still be sending: an ACK that could not be sent, or the poll budget. The table has no entry for giving up.
        TftpFetchError::NoReply
        | TftpFetchError::SendFailed
        | TftpFetchError::PollBudgetExhausted => Some((TFTP_ERR_NOT_DEFINED, MSG_GAVE_UP)),
        // RFC 1350 §7: an ERROR is not acknowledged or retransmitted. Answering one with another is how two peers loop.
        TftpFetchError::ServerError(_) => None,
        // Nothing was sent, or there is no socket to send from.
        TftpFetchError::Encode(_) | TftpFetchError::SocketBindFailed => None,
    }
}

struct LastTx {
    buf: [u8; TFTP_RRQ_MAX_BYTES],
    len: usize,
    port: u16,
}

impl LastTx {
    fn set(&mut self, port: u16, data: &[u8]) {
        self.buf[..data.len()].copy_from_slice(data);
        self.len = data.len();
        self.port = port;
    }
}

#[expect(clippy::too_many_arguments, reason = "the download loop takes transfer policy and runtime hooks separately")]
fn fetch_inner(
    net: &dyn UdpTransport,
    server_ip: [u8; 4],
    server_port: u16,
    filename: &str,
    dst: &mut [u8],
    sock: i32,
    pacing: Pacing,
    server_tid: &mut Option<u16>,
) -> Result<usize, TftpFetchError> {
    let mut rrq_buf = [0u8; TFTP_RRQ_MAX_BYTES];
    let rrq_len = build_rrq(filename, &mut rrq_buf)?;
    let mut last = LastTx { buf: [0; TFTP_RRQ_MAX_BYTES], len: 0, port: server_port };
    last.set(server_port, &rrq_buf[..rrq_len]);
    sendto_with_arp_retry(net, sock, &server_ip, server_port, &rrq_buf[..rrq_len])?;

    let mut client = TftpClient::new();
    let mut written: usize = 0;
    // The server replies from a fresh port (RFC 1350's TID). Learned from the first DATA. ACKs go there, and `server_tid` stays `None` until then.
    let mut rx = [0u8; TFTP_RX_BUF_BYTES];
    let mut from_ip = [0u8; 4];
    let mut from_port: u16 = 0;

    let (mut idle, mut resends) = (0u32, 0u32);
    for _poll in 0..pacing.max_polls {
        net.poll();

        let n = net.recvfrom(sock, &mut rx, &mut from_ip, &mut from_port);
        if n <= 0 {
            idle += 1;
            if idle >= pacing.resend_after {
                if resends >= pacing.max_resends {
                    break;
                }
                resends += 1;
                idle = 0;
                let _ = net.sendto(sock, &server_ip, last.port, &last.buf[..last.len]);
            }
            continue;
        }
        let pkt = &rx[..n as usize];

        // Not our server. The first accepted DATA locks the TID for the rest of the transfer.
        let from_server = from_ip == server_ip
            && server_tid.map_or(true, |tid| from_port == tid);
        if !from_server {
            // RFC 1350 §4: send an ERROR to the source of the incorrect packet, and do not touch the transfer. Not when the stray is itself an ERROR (§7), or the two peers never stop.
            if !is_error_opcode(pkt) {
                send_error(net, sock, &from_ip, from_port, TFTP_ERR_UNKNOWN_TID, MSG_UNKNOWN_TID);
            }
            continue;
        }
        // Only the server's datagrams end a silence. A stranger's neither resets the wait nor counts toward it.
        idle = 0;

        match parse_packet(pkt) {
            RxOutcome::Data { block, payload, is_last } => {
                let server_tid = *server_tid.get_or_insert(from_port);
                match client.on_data(block, is_last) {
                    ClientAction::AckAndConsume => {
                        if written + payload.len() > dst.len() {
                            return Err(TftpFetchError::BufferOverflow);
                        }
                        dst[written..written + payload.len()]
                            .copy_from_slice(payload);
                        written += payload.len();
                        resends = 0;
                        send_ack(net, sock, &server_ip, server_tid, block, &mut last)?;
                    }
                    ClientAction::AckIgnore => {
                        send_ack(net, sock, &server_ip, server_tid, block, &mut last)?;
                    }
                    ClientAction::Complete => {
                        if written + payload.len() > dst.len() {
                            return Err(TftpFetchError::BufferOverflow);
                        }
                        dst[written..written + payload.len()]
                            .copy_from_slice(payload);
                        written += payload.len();
                        send_ack(net, sock, &server_ip, server_tid, block, &mut last)?;
                        return Ok(written);
                    }
                    ClientAction::OutOfOrder { expected, received } => {
                        return Err(TftpFetchError::OutOfOrderBlock {
                            expected,
                            received,
                        });
                    }
                }
            }
            RxOutcome::Error(code) => {
                return Err(TftpFetchError::ServerError(code));
            }
            RxOutcome::Malformed => {
                continue;
            }
        }
    }
    if server_tid.is_none() {
        Err(TftpFetchError::NoReply)
    } else {
        Err(TftpFetchError::PollBudgetExhausted)
    }
}

fn is_error_opcode(pkt: &[u8]) -> bool {
    pkt.len() >= 2 && u16::from_be_bytes([pkt[0], pkt[1]]) == TFTP_OPCODE_ERROR
}

/// One ERROR, best effort, and never through [`sendto_with_arp_retry`].
/// RFC 1350 §7 calls an ERROR a courtesy, never acknowledged. Retrying a stray would stall the socket on that host's ARP miss while the real server's blocks pile up (§4). An abort has already failed, and the send's result must not change what the fetch returns.
fn send_error(
    net: &dyn UdpTransport,
    sock: i32,
    dst_ip: &[u8; 4],
    dst_port: u16,
    code: u16,
    msg: &str,
) {
    let mut pkt = [0u8; TFTP_ERROR_TX_BYTES];
    if let Ok(len) = build_error(code, msg, &mut pkt) {
        let _ = net.sendto(sock, dst_ip, dst_port, &pkt[..len]);
    }
}

fn send_ack(
    net: &dyn UdpTransport,
    sock: i32,
    server_ip: &[u8; 4],
    server_tid: u16,
    block: u16,
    last: &mut LastTx,
) -> Result<(), TftpFetchError> {
    let mut ack = [0u8; TFTP_ACK_BYTES];
    build_ack(block, &mut ack);
    last.set(server_tid, &ack);
    sendto_with_arp_retry(net, sock, server_ip, server_tid, &ack)
}

/// Retry `sendto` until it returns 0, or [`TftpFetchError::NoReply`] after [`TFTP_SEND_RETRY_POLLS`].
fn sendto_with_arp_retry(
    net: &dyn UdpTransport,
    sock: i32,
    dst_ip: &[u8; 4],
    dst_port: u16,
    data: &[u8],
) -> Result<(), TftpFetchError> {
    let mut last_rc = net.sendto(sock, dst_ip, dst_port, data);
    if last_rc == 0 {
        return Ok(());
    }
    for _ in 0..TFTP_SEND_RETRY_POLLS {
        net.poll();
        last_rc = net.sendto(sock, dst_ip, dst_port, data);
        if last_rc == 0 {
            return Ok(());
        }
    }
    // `sendto` does not say why it failed, so the exhausted budget is one error.
    Err(TftpFetchError::NoReply)
}
