// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! USB Attached SCSI information units (UAS 6.2): the command the host sends, and what comes back on the status pipe. Fields are big-endian.

use crate::initiator::{parse_sense, Cdb};
use crate::target::Sense;

pub const COMMAND_IU_LEN: usize = 32;
/// Bytes of a SENSE IU before its sense data.
pub const SENSE_IU_HEADER: usize = 16;
const RESPONSE_IU_LEN: usize = 8;

const ID_COMMAND: u8 = 0x01;
const ID_SENSE: u8 = 0x03;
const ID_RESPONSE: u8 = 0x04;

/// SCSI status codes (SAM-5, 5.3).
pub const GOOD: u8 = 0x00;
pub const CHECK_CONDITION: u8 = 0x02;
pub const BUSY: u8 = 0x08;
pub const TASK_SET_FULL: u8 = 0x28;

/// COMMAND IU of a simple task: the device may run it in any order with the others.
pub fn command_iu(tag: u16, lun: u8, cdb: &Cdb) -> [u8; COMMAND_IU_LEN] {
    let mut b = [0u8; COMMAND_IU_LEN];
    b[0] = ID_COMMAND;
    b[2..4].copy_from_slice(&tag.to_be_bytes());
    // Peripheral device addressing: bus 0, then the unit.
    b[9] = lun;
    b[16..32].copy_from_slice(&cdb.bytes);
    b
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The command ended with this SCSI status.
    Status { tag: u16, status: u8, sense: Option<Sense> },
    /// The device did not take the command, or answers a task management request.
    Response { tag: u16, code: u8 },
}

impl Answer {
    pub const fn tag(&self) -> u16 {
        match *self {
            Answer::Status { tag, .. } | Answer::Response { tag, .. } => tag,
        }
    }
}

/// `iu` is what the device sent, whole. Sense data past its end is not read, however long the unit says it is.
pub fn parse_answer(iu: &[u8]) -> Option<Answer> {
    let tag = u16::from_be_bytes([*iu.get(2)?, *iu.get(3)?]);
    match iu[0] {
        ID_SENSE if iu.len() >= SENSE_IU_HEADER => {
            let len = u16::from_be_bytes([iu[14], iu[15]]) as usize;
            let data = &iu[SENSE_IU_HEADER..];
            Some(Answer::Status { tag, status: iu[6], sense: parse_sense(&data[..len.min(data.len())]) })
        }
        ID_RESPONSE if iu.len() >= RESPONSE_IU_LEN => Some(Answer::Response { tag, code: iu[7] }),
        _ => None,
    }
}
