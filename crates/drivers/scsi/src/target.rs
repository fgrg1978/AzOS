// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SCSI target commands the USB MSC gadget answers (SBC-3, SPC-4).

use azos_drv_api::block::BlockDev;

pub const SCSI_OP_TEST_UNIT_READY:   u8 = 0x00;
pub const SCSI_OP_REQUEST_SENSE:     u8 = 0x03;
pub const SCSI_OP_INQUIRY:           u8 = 0x12;
pub const SCSI_OP_START_STOP_UNIT:  u8 = 0x1B;
pub const SCSI_OP_MODE_SENSE_6:      u8 = 0x1A;
pub const SCSI_OP_READ_CAPACITY_10:  u8 = 0x25;
pub const SCSI_OP_READ_10:           u8 = 0x28;
pub const SCSI_OP_WRITE_10:          u8 = 0x2A;
/// The initiator sends these for a disk of more than 2^32 blocks. The target does not decode them: it caps its capacity.
pub const SCSI_OP_READ_16:          u8 = 0x88;
pub const SCSI_OP_WRITE_16:         u8 = 0x8A;
pub const SCSI_OP_SERVICE_ACTION_IN_16: u8 = 0x9E;
/// SBC-3 SYNCHRONIZE CACHE(10). The 16-byte form (0x91) is not decoded: the target implements no 16-byte CDB (capacity is capped at 2^32 blocks).
pub const SCSI_OP_SYNCHRONIZE_CACHE_10: u8 = 0x35;

/// Sense key, ASC and ASCQ for the next REQUEST SENSE.
/// A command that fails with CSW status FAIL (BBB's CHECK CONDITION) leaves one here. REQUEST SENSE reports it and clears it. Any other command clears it on entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sense {
    pub key:  u8,
    pub asc:  u8,
    pub ascq: u8,
}

impl Sense {
    /// NO SENSE.
    pub const NONE: Sense = Sense { key: 0x00, asc: 0x00, ascq: 0x00 };
    /// MEDIUM ERROR / WRITE ERROR. A write, or the flush that makes writes durable, did not succeed.
    pub const WRITE_ERROR: Sense = Sense { key: 0x03, asc: 0x0C, ascq: 0x00 };
    /// MEDIUM ERROR / UNRECOVERED READ ERROR.
    pub const READ_ERROR: Sense = Sense { key: 0x03, asc: 0x11, ascq: 0x00 };
    /// ILLEGAL REQUEST / INVALID COMMAND OPERATION CODE.
    pub const INVALID_OPCODE: Sense = Sense { key: 0x05, asc: 0x20, ascq: 0x00 };
}

/// 512-byte block; the SBC standard size.
pub const BLOCK_SIZE: usize = 512;

/// SPC-4 inquiry strings: fixed 8/16/4 padded ASCII.
pub const INQUIRY_VENDOR_ID:   &[u8; 8]  = b"AZOS    ";
pub const INQUIRY_PRODUCT_ID:  &[u8; 16] = b"AzOS Recovery   ";
pub const INQUIRY_REVISION:    &[u8; 4]  = b"0001";

/// MODE SENSE(6) header length, with no block descriptor.
pub const MODE_HEADER6_LEN: usize = 4;
/// SBC-3 Caching mode page code, and its length in bytes including the header.
pub const MODE_PAGE_CACHING: u8 = 0x08;
pub const CACHING_PAGE_LEN: usize = 20;
/// Return all pages.
pub const MODE_PAGE_ALL: u8 = 0x3F;
/// Caching page byte 2, WCE. Writes complete before they are durable, so the bit is set.
/// Linux `sd` (v6.6 `sd_read_cache_type`) sets WCE from this bit. Otherwise it never sends SYNCHRONIZE CACHE. usb-storage asks for page 3Fh.
pub const CACHING_WCE: u8 = 0x04;
pub const MODE_SENSE6_MAX_LEN: usize = MODE_HEADER6_LEN + CACHING_PAGE_LEN;

pub fn mode_sense6_full_len(page_code: u8) -> usize {
    match page_code {
        MODE_PAGE_CACHING | MODE_PAGE_ALL => MODE_SENSE6_MAX_LEN,
        _ => MODE_HEADER6_LEN,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScsiCommand {
    TestUnitReady,
    RequestSense   { allocation_length: u8 },
    Inquiry        { allocation_length: u8 },
    /// `page_code` is CDB byte 2 bits 5:0, `page_control` bits 7:6 (0 current, 1 changeable, 2 default, 3 saved).
    ModeSense6     { allocation_length: u8, page_code: u8, page_control: u8 },
    ReadCapacity10,
    Read10  { lba: u32, blocks: u16 },
    Write10 { lba: u32, blocks: u16 },
    /// The CDB's LBA, block count and IMMED bit are not decoded.
    /// The whole device is flushed before status is returned, which satisfies every range and both IMMED settings.
    SynchronizeCache10,
}

/// `None` is an unknown opcode. The caller stalls the bulk endpoint and reports `STATUS_FAIL` in the CSW.
pub fn parse_scsi_command(cdb: &[u8]) -> Option<ScsiCommand> {
    if cdb.is_empty() {
        return None;
    }
    Some(match cdb[0] {
        SCSI_OP_TEST_UNIT_READY => ScsiCommand::TestUnitReady,
        SCSI_OP_REQUEST_SENSE if cdb.len() >= 6 =>
            ScsiCommand::RequestSense { allocation_length: cdb[4] },
        SCSI_OP_INQUIRY if cdb.len() >= 6 =>
            ScsiCommand::Inquiry { allocation_length: cdb[4] },
        SCSI_OP_MODE_SENSE_6 if cdb.len() >= 6 => ScsiCommand::ModeSense6 {
            allocation_length: cdb[4],
            page_code:    cdb[2] & 0x3F,
            page_control: cdb[2] >> 6,
        },
        SCSI_OP_READ_CAPACITY_10 if cdb.len() >= 10 =>
            ScsiCommand::ReadCapacity10,
        SCSI_OP_READ_10 if cdb.len() >= 10 => ScsiCommand::Read10 {
            lba:    u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]),
            blocks: u16::from_be_bytes([cdb[7], cdb[8]]),
        },
        SCSI_OP_WRITE_10 if cdb.len() >= 10 => ScsiCommand::Write10 {
            lba:    u32::from_be_bytes([cdb[2], cdb[3], cdb[4], cdb[5]]),
            blocks: u16::from_be_bytes([cdb[7], cdb[8]]),
        },
        SCSI_OP_SYNCHRONIZE_CACHE_10 if cdb.len() >= 10 => ScsiCommand::SynchronizeCache10,
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScsiResponse {
    /// Finished. CSW reports OK. The `data_in_len` bytes go out on bulk-IN before the CSW.
    Done { data_in_len: usize },
    /// Drain `expected_data_out` bytes from bulk-OUT into the backing store via `write_block`.
    WriteData { expected_data_out: u32 },
    /// Bulk-IN continues for `expected_data_in` more bytes.
    ReadData  { expected_data_in: u32 },
    /// CSW reports FAIL. The host will issue REQUEST SENSE next.
    Failed,
}

/// Writes an immediate IN response into `data_in_buf` and returns its length in `Done.data_in_len`.
/// REQUEST SENSE reports `sense` and clears it. Every other command clears it on entry and sets it when it fails.
pub fn execute_scsi(
    cmd: ScsiCommand,
    blk: &mut dyn BlockDev,
    data_in_buf: &mut [u8],
    sense: &mut Sense,
) -> ScsiResponse {
    if !matches!(cmd, ScsiCommand::RequestSense { .. }) {
        *sense = Sense::NONE;
    }
    match cmd {
        ScsiCommand::TestUnitReady => ScsiResponse::Done { data_in_len: 0 },

        ScsiCommand::RequestSense { allocation_length } => {
            let need = (allocation_length as usize).min(18);
            if data_in_buf.len() < need {
                return ScsiResponse::Failed;
            }
            for b in &mut data_in_buf[..need] {
                *b = 0;
            }
            // A host may request fewer than 8 bytes, and `need - 8` underflows.
            if need >= 1 { data_in_buf[0] = 0x70; }          // response code
            if need >= 3 { data_in_buf[2] = sense.key; }
            if need >= 8 { data_in_buf[7] = (need - 8) as u8; } // additional length
            if need >= 13 { data_in_buf[12] = sense.asc; }
            if need >= 14 { data_in_buf[13] = sense.ascq; }
            *sense = Sense::NONE;
            ScsiResponse::Done { data_in_len: need }
        }

        // Only a flush the device confirmed is `Done`.
        ScsiCommand::SynchronizeCache10 => match blk.flush() {
            Ok(()) => ScsiResponse::Done { data_in_len: 0 },
            Err(_) => {
                *sense = Sense::WRITE_ERROR;
                ScsiResponse::Failed
            }
        },

        ScsiCommand::Inquiry { allocation_length } => {
            let need = (allocation_length as usize).min(36);
            if data_in_buf.len() < need {
                return ScsiResponse::Failed;
            }
            for b in &mut data_in_buf[..need] {
                *b = 0;
            }
            // `allocation_length` can be 0, so `data_in_buf.len() < need` does not cover these stores, and an OOB index aborts the board.
            // `execute_scsi` is public, so the guard stays on the stores. `>= 16`, `>= 32` and `>= 36` only choose which strings to include.
            if need >= 1 { data_in_buf[0] = 0x00; } // peripheral type = direct access
            if need >= 2 { data_in_buf[1] = 0x80; } // RMB=1 (removable)
            if need >= 3 { data_in_buf[2] = 0x06; } // version = SPC-4
            if need >= 4 { data_in_buf[3] = 0x02; } // response data format
            if need >= 5 { data_in_buf[4] = 0x1F; } // additional length = 31
            if need >= 16 {
                let n = (need - 8).min(8);
                data_in_buf[8..8 + n].copy_from_slice(&INQUIRY_VENDOR_ID[..n]);
            }
            if need >= 32 {
                let n = (need - 16).min(16);
                data_in_buf[16..16 + n].copy_from_slice(&INQUIRY_PRODUCT_ID[..n]);
            }
            if need >= 36 {
                data_in_buf[32..36].copy_from_slice(INQUIRY_REVISION);
            }
            ScsiResponse::Done { data_in_len: need }
        }

        ScsiCommand::ModeSense6 { allocation_length, page_code, page_control } => {
            // 4-byte header: medium type 0, not write-protected, no DPOFUA, no block descriptor.
            // Then the Caching page for 08h or 3Fh. Any other page is the header alone.
            let full = mode_sense6_full_len(page_code);
            let need = (allocation_length as usize).min(full);
            if data_in_buf.len() < need {
                return ScsiResponse::Failed;
            }
            let mut out = [0u8; MODE_SENSE6_MAX_LEN];
            out[0] = (full - 1) as u8; // mode data length excludes itself
            if full > MODE_HEADER6_LEN {
                let page = &mut out[MODE_HEADER6_LEN..full];
                page[0] = MODE_PAGE_CACHING;
                page[1] = (CACHING_PAGE_LEN - 2) as u8;
                // Changeable values (PC=01): nothing is (no MODE SELECT).
                if page_control != 1 {
                    page[2] = CACHING_WCE; // WCE=1, RCD=0
                }
            }
            data_in_buf[..need].copy_from_slice(&out[..need]);
            ScsiResponse::Done { data_in_len: need }
        }

        ScsiCommand::ReadCapacity10 => {
            if data_in_buf.len() < 8 {
                return ScsiResponse::Failed;
            }
            // A 10-byte CDB addresses 2^32 blocks at most.
            let last_lba = blk.geometry().sectors.min(u32::MAX as u64 + 1).saturating_sub(1) as u32;
            data_in_buf[0..4].copy_from_slice(&last_lba.to_be_bytes());
            data_in_buf[4..8].copy_from_slice(&(BLOCK_SIZE as u32).to_be_bytes());
            ScsiResponse::Done { data_in_len: 8 }
        }

        ScsiCommand::Read10  { blocks, .. } => ScsiResponse::ReadData {
            expected_data_in: (blocks as u32) * (BLOCK_SIZE as u32),
        },

        ScsiCommand::Write10 { blocks, .. } => ScsiResponse::WriteData {
            expected_data_out: (blocks as u32) * (BLOCK_SIZE as u32),
        },
    }
}
