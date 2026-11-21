// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! TFTP client (RFC 1350): a `no_std` state machine. The socket is the caller's.
//!
//! Read-only (`octet` only): RRQ, DATA, ACK, and ERROR. No RFC 2347 options, so
//! the block size stays 512. Retransmit and timeout live in [`client`], not here.

#![no_std]
#![forbid(unsafe_code)]

// `client.rs` is also `#[path]`-included by host tests, where `crate::` is the
// test crate. Naming this crate works in both places.
extern crate self as azos_tftp;

/// The fetch loop, over a transport the caller supplies.
///
/// A trait, so this crate stays free of the stack: the installer passes a
/// socket, the host suite a fake wire.
pub mod client;

/// Well-known TFTP server port (RFC 1350 §1).
pub const TFTP_PORT: u16 = 69;

/// Data block size (RFC 1350 §3). Options are not negotiated, so this is the only one.
pub const TFTP_BLOCK_SIZE: usize = 512;

/// Longest filename [`build_rrq`] accepts.
pub const TFTP_MAX_FILENAME_BYTES: usize = 128;

/// Largest RRQ [`build_rrq`] can produce. Stack-allocate this and skip the arithmetic.
pub const TFTP_RRQ_MAX_BYTES: usize =
    TFTP_MAX_FILENAME_BYTES + RRQ_FIXED_OVERHEAD_BYTES;

/// Byte count of an ACK packet (`[opcode u16 BE][block u16 BE]`).
pub const TFTP_ACK_BYTES: usize = 4;

/// Header bytes preceding the data payload in a DATA packet
/// (`[opcode u16 BE][block u16 BE]`).
pub const TFTP_DATA_HEADER_BYTES: usize = 4;

/// Shortest parseable ERROR: opcode, code, and the terminating NUL (the message may be empty).
pub const TFTP_ERROR_MIN_BYTES: usize = 5;

/// RRQ bytes besides the filename: opcode, NUL, `"octet"`, NUL.
pub const RRQ_FIXED_OVERHEAD_BYTES: usize = 9;
const RRQ_MODE_BYTES: &[u8] = b"octet";

const OP_RRQ: u16 = 1;
#[allow(dead_code)]
const OP_WRQ: u16 = 2;
const OP_DATA: u16 = 3;
const OP_ACK: u16 = 4;
const OP_ERROR: u16 = 5;

/// The ERROR opcode, for a caller that must recognise an ERROR it
/// will not parse (see `client.rs`: an ERROR is never answered).
pub const TFTP_OPCODE_ERROR: u16 = OP_ERROR;

/// Not defined, see error message (if any).
pub const TFTP_ERR_NOT_DEFINED: u16 = 0;
/// File not found.
pub const TFTP_ERR_FILE_NOT_FOUND: u16 = 1;
/// Access violation.
pub const TFTP_ERR_ACCESS_VIOLATION: u16 = 2;
/// Disk full or allocation exceeded.
pub const TFTP_ERR_DISK_FULL: u16 = 3;
/// Illegal TFTP operation.
pub const TFTP_ERR_ILLEGAL_OPERATION: u16 = 4;
/// Unknown transfer ID.
pub const TFTP_ERR_UNKNOWN_TID: u16 = 5;
/// File already exists.
pub const TFTP_ERR_FILE_EXISTS: u16 = 6;
/// No such user.
pub const TFTP_ERR_NO_SUCH_USER: u16 = 7;

/// Encode-time failures from [`build_rrq`] and [`build_error`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TftpEncodeError {
    /// `filename` is empty.
    EmptyFilename,
    /// `filename.len() > TFTP_MAX_FILENAME_BYTES`.
    FilenameTooLong,
    /// `filename` contains a NUL, which would end the wire field early.
    FilenameHasNul,
    /// An ERROR message contains a NUL byte: the receiver would read
    /// the message as ending there.
    MessageHasNul,
    /// Output buffer too small for the encoded packet.
    BufferTooSmall,
}

/// What [`TftpClient`] can report.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TftpClientError {
    /// A DATA block jumped past the expected one. This client does not reorder.
    OutOfOrderBlock {
        expected: u16,
        received: u16,
    },
    /// An ERROR packet. `code` is the RFC 1350 code; the message is discarded.
    ServerError(u16),
    /// `is_last` after the transfer was already complete.
    DataAfterComplete,
}

/// Result of parsing one incoming datagram.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RxOutcome<'a> {
    /// A DATA packet. `is_last` when `payload` is shorter than [`TFTP_BLOCK_SIZE`] (RFC 1350 EOF).
    Data {
        block: u16,
        payload: &'a [u8],
        is_last: bool,
    },
    /// An ERROR packet; `code` is the RFC 1350 error code.
    Error(u16),
    /// Unknown opcode, truncated, or otherwise not a server-to-client frame. Drop it.
    Malformed,
}

/// Write an `octet` RRQ for `filename` into `out`. Returns bytes written.
///
/// `[opcode=1 u16 BE][filename][0]["octet"][0]`.
pub fn build_rrq(filename: &str, out: &mut [u8]) -> Result<usize, TftpEncodeError> {
    let bytes = filename.as_bytes();
    if bytes.is_empty() {
        return Err(TftpEncodeError::EmptyFilename);
    }
    if bytes.len() > TFTP_MAX_FILENAME_BYTES {
        return Err(TftpEncodeError::FilenameTooLong);
    }
    if bytes.contains(&0) {
        return Err(TftpEncodeError::FilenameHasNul);
    }
    let needed = bytes.len() + RRQ_FIXED_OVERHEAD_BYTES;
    if out.len() < needed {
        return Err(TftpEncodeError::BufferTooSmall);
    }
    out[0..2].copy_from_slice(&OP_RRQ.to_be_bytes());
    let mut cursor = 2;
    out[cursor..cursor + bytes.len()].copy_from_slice(bytes);
    cursor += bytes.len();
    out[cursor] = 0;
    cursor += 1;
    out[cursor..cursor + RRQ_MODE_BYTES.len()].copy_from_slice(RRQ_MODE_BYTES);
    cursor += RRQ_MODE_BYTES.len();
    out[cursor] = 0;
    cursor += 1;
    Ok(cursor)
}

/// Write an ACK for `block` into `out` (at least [`TFTP_ACK_BYTES`]).
///
/// `[opcode=4 u16 BE][block u16 BE]`.
pub fn build_ack(block: u16, out: &mut [u8]) {
    debug_assert!(out.len() >= TFTP_ACK_BYTES);
    out[0..2].copy_from_slice(&OP_ACK.to_be_bytes());
    out[2..4].copy_from_slice(&block.to_be_bytes());
}

/// Write an ERROR (RFC 1350 §5) into `out`. Returns bytes written.
///
/// `[opcode=5 u16 BE][code u16 BE][msg][0]`. A message that does not fit is
/// refused whole: cutting it would drop the terminator `parse_packet` requires,
/// or send less than the caller wrote. Nothing is written on refusal.
pub fn build_error(code: u16, msg: &str, out: &mut [u8]) -> Result<usize, TftpEncodeError> {
    let bytes = msg.as_bytes();
    if bytes.contains(&0) {
        return Err(TftpEncodeError::MessageHasNul);
    }
    let needed = TFTP_ERROR_MIN_BYTES + bytes.len();
    if out.len() < needed {
        return Err(TftpEncodeError::BufferTooSmall);
    }
    out[0..2].copy_from_slice(&OP_ERROR.to_be_bytes());
    out[2..4].copy_from_slice(&code.to_be_bytes());
    out[4..4 + bytes.len()].copy_from_slice(bytes);
    out[4 + bytes.len()] = 0;
    Ok(needed)
}

/// Parse one server-to-client packet. DATA and ERROR; anything else is [`RxOutcome::Malformed`].
pub fn parse_packet(pkt: &[u8]) -> RxOutcome<'_> {
    if pkt.len() < 2 {
        return RxOutcome::Malformed;
    }
    let opcode = u16::from_be_bytes([pkt[0], pkt[1]]);
    match opcode {
        OP_DATA => parse_data(pkt),
        OP_ERROR => parse_error(pkt),
        _ => RxOutcome::Malformed,
    }
}

fn parse_data(pkt: &[u8]) -> RxOutcome<'_> {
    if pkt.len() < TFTP_DATA_HEADER_BYTES {
        return RxOutcome::Malformed;
    }
    let block = u16::from_be_bytes([pkt[2], pkt[3]]);
    let payload = &pkt[TFTP_DATA_HEADER_BYTES..];
    if payload.len() > TFTP_BLOCK_SIZE {
        // No block-size option was negotiated, so a longer block is not a DATA.
        return RxOutcome::Malformed;
    }
    let is_last = payload.len() < TFTP_BLOCK_SIZE;
    RxOutcome::Data {
        block,
        payload,
        is_last,
    }
}

fn parse_error(pkt: &[u8]) -> RxOutcome<'_> {
    if pkt.len() < TFTP_ERROR_MIN_BYTES {
        return RxOutcome::Malformed;
    }
    // RFC 1350 §5: ErrMsg is closed by a zero octet, and that octet ends the
    // packet. Without it the length cannot tell a complete ERROR from one cut
    // short inside its message.
    if pkt[pkt.len() - 1] != 0 {
        return RxOutcome::Malformed;
    }
    let code = u16::from_be_bytes([pkt[2], pkt[3]]);
    RxOutcome::Error(code)
}

/// What the caller should do with a [`TftpClient::on_data`] result.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClientAction {
    /// This is the expected block: consume the payload and ACK it.
    AckAndConsume,
    /// The previous block again: re-ACK, do not consume (RFC 1350 §6, sorcerer's apprentice).
    AckIgnore,
    /// The short final block: consume it, send the last ACK, and stop.
    Complete,
    /// The block number jumped ahead. Nothing is buffered.
    OutOfOrder {
        expected: u16,
        received: u16,
    },
}

/// Minimal client state for one RRQ transfer.
#[derive(Clone, Copy, Debug)]
pub struct TftpClient {
    /// Next block. Starts at 1 (RFC 1350 §4) and wraps; RFC 7440's wider field is not negotiated.
    expected_block: u16,
    /// Set once the short final block has been accepted.
    complete: bool,
}

impl TftpClient {
    /// A client expecting block 1.
    pub const fn new() -> Self {
        Self {
            expected_block: 1,
            complete: false,
        }
    }

    /// The next block, or the last one consumed once the transfer is complete.
    pub const fn expected_block(&self) -> u16 {
        self.expected_block
    }

    /// `true` after the terminating short block has been consumed.
    pub const fn is_complete(&self) -> bool {
        self.complete
    }

    /// Feed a DATA block. `expected_block` advances on [`ClientAction::AckAndConsume`] and [`ClientAction::Complete`].
    pub fn on_data(&mut self, block: u16, is_last: bool) -> ClientAction {
        if self.complete {
            // A retransmit of the final block: re-ACK, do not error.
            return ClientAction::AckIgnore;
        }
        if block == self.expected_block {
            // Wraps, as servers do past 32 MiB.
            self.expected_block = self.expected_block.wrapping_add(1);
            if is_last {
                self.complete = true;
                ClientAction::Complete
            } else {
                ClientAction::AckAndConsume
            }
        } else if block == self.expected_block.wrapping_sub(1) {
            ClientAction::AckIgnore
        } else {
            ClientAction::OutOfOrder {
                expected: self.expected_block,
                received: block,
            }
        }
    }
}

impl Default for TftpClient {
    fn default() -> Self {
        Self::new()
    }
}
