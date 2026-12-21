// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! TFTP client (RFC 1350), `octet` only: no RFC 2347 options, so the block stays 512. The socket, retransmit and timeout live in [`client`].

#![no_std]
#![forbid(unsafe_code)]

// `client.rs` is also `#[path]`-included by host tests, where `crate::` is the test crate. Naming this crate works in both places.
extern crate self as azos_tftp;

/// Fetch loop over a transport the caller supplies, so this crate stays free of the stack.
pub mod client;

pub const TFTP_PORT: u16 = 69;

pub const TFTP_BLOCK_SIZE: usize = 512;

pub const TFTP_MAX_FILENAME_BYTES: usize = 128;

pub const TFTP_RRQ_MAX_BYTES: usize =
    TFTP_MAX_FILENAME_BYTES + RRQ_FIXED_OVERHEAD_BYTES;

pub const TFTP_ACK_BYTES: usize = 4;

pub const TFTP_DATA_HEADER_BYTES: usize = 4;

/// Shortest parseable ERROR: opcode, code, and the terminating NUL (the message may be empty).
pub const TFTP_ERROR_MIN_BYTES: usize = 5;

/// RRQ bytes besides the filename: opcode, NUL, `"octet"`, NUL.
pub const RRQ_FIXED_OVERHEAD_BYTES: usize = 9;
const RRQ_MODE_BYTES: &[u8] = b"octet";

const OP_RRQ: u16 = 1;
#[expect(dead_code, reason = "the opcode table reserves the write request in the read-only client")]
const OP_WRQ: u16 = 2;
const OP_DATA: u16 = 3;
const OP_ACK: u16 = 4;
const OP_ERROR: u16 = 5;

/// The ERROR opcode, for a caller that must recognise an ERROR it will not parse: an ERROR is never answered.
pub const TFTP_OPCODE_ERROR: u16 = OP_ERROR;

pub const TFTP_ERR_NOT_DEFINED: u16 = 0;
pub const TFTP_ERR_FILE_NOT_FOUND: u16 = 1;
pub const TFTP_ERR_ACCESS_VIOLATION: u16 = 2;
pub const TFTP_ERR_DISK_FULL: u16 = 3;
pub const TFTP_ERR_ILLEGAL_OPERATION: u16 = 4;
pub const TFTP_ERR_UNKNOWN_TID: u16 = 5;
pub const TFTP_ERR_FILE_EXISTS: u16 = 6;
pub const TFTP_ERR_NO_SUCH_USER: u16 = 7;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TftpEncodeError {
    EmptyFilename,
    FilenameTooLong,
    /// `filename` contains a NUL, which would end the wire field early.
    FilenameHasNul,
    /// An ERROR message contains a NUL: the receiver would read the message as ending there.
    MessageHasNul,
    BufferTooSmall,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TftpClientError {
    /// A DATA block jumped past the expected one. This client does not reorder.
    OutOfOrderBlock {
        expected: u16,
        received: u16,
    },
    /// An ERROR packet. `code` is the RFC 1350 code; the message is discarded.
    ServerError(u16),
    DataAfterComplete,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RxOutcome<'a> {
    /// A DATA packet. `is_last` when `payload` is shorter than [`TFTP_BLOCK_SIZE`] (RFC 1350 EOF).
    Data {
        block: u16,
        payload: &'a [u8],
        is_last: bool,
    },
    Error(u16),
    Malformed,
}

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

pub fn build_ack(block: u16, out: &mut [u8]) {
    debug_assert!(out.len() >= TFTP_ACK_BYTES);
    out[0..2].copy_from_slice(&OP_ACK.to_be_bytes());
    out[2..4].copy_from_slice(&block.to_be_bytes());
}

/// Write an ERROR (RFC 1350 §5). A message that does not fit is refused whole: cutting it would drop the NUL `parse_packet` requires, or send less than the caller wrote.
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
    // RFC 1350 §5: ErrMsg is closed by a zero octet, and that octet ends the packet. Without it the length cannot tell a complete ERROR from one cut short.
    if pkt[pkt.len() - 1] != 0 {
        return RxOutcome::Malformed;
    }
    let code = u16::from_be_bytes([pkt[2], pkt[3]]);
    RxOutcome::Error(code)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClientAction {
    AckAndConsume,
    /// The previous block again: re-ACK, do not consume (RFC 1350 §6, sorcerer's apprentice).
    AckIgnore,
    Complete,
    /// The block number jumped ahead. Nothing is buffered.
    OutOfOrder {
        expected: u16,
        received: u16,
    },
}

#[derive(Clone, Copy, Debug)]
pub struct TftpClient {
    /// Next block. Starts at 1 (RFC 1350 §4) and wraps; RFC 7440's wider field is not negotiated.
    expected_block: u16,
    complete: bool,
}

impl TftpClient {
    pub const fn new() -> Self {
        Self {
            expected_block: 1,
            complete: false,
        }
    }

    pub const fn expected_block(&self) -> u16 {
        self.expected_block
    }

    pub const fn is_complete(&self) -> bool {
        self.complete
    }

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
