// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SCSI initiator commands a USB mass-storage host sends, and parsers for what comes back. Nothing here moves data or waits.
//! A medium over 2^32 blocks answers READ CAPACITY(10) with `0xFFFFFFFF` ([`CapacityError::TooLarge`]): only then is READ CAPACITY(16) asked, which some bridges do not survive, and never is such a medium driven as its first 2^32 blocks.

use crate::bbb::{Cbw, CBW_CDB_MAX_LEN, CBW_DIR_IN, CBW_DIR_OUT, MAX_LUN};
use crate::target::{
    Sense, SCSI_OP_INQUIRY, SCSI_OP_READ_10, SCSI_OP_READ_16, SCSI_OP_READ_CAPACITY_10, SCSI_OP_REQUEST_SENSE,
    SCSI_OP_SERVICE_ACTION_IN_16, SCSI_OP_START_STOP_UNIT, SCSI_OP_SYNCHRONIZE_CACHE_10, SCSI_OP_TEST_UNIT_READY,
    SCSI_OP_WRITE_10, SCSI_OP_WRITE_16,
};
use azos_drv_api::block::{sectors_per_block, SECTOR_SHIFT};

/// Bytes of the standard INQUIRY data this side reads.
pub const INQUIRY_LEN: usize = 36;
/// Bytes of the READ CAPACITY(10) parameter data.
pub const READ_CAPACITY_10_LEN: usize = 8;
/// Bytes of the READ CAPACITY(16) parameter data this side asks for, and the fewest it needs.
pub const READ_CAPACITY_16_LEN: usize = 32;
pub const READ_CAPACITY_16_MIN: usize = 12;
const SA_READ_CAPACITY_16: u8 = 0x10;
const REPORT_LUNS: u8 = 0xA0;
/// Bytes of fixed-format sense data this side asks for.
pub const SENSE_LEN: usize = 18;

/// A command descriptor block: up to [`CBW_CDB_MAX_LEN`] bytes, the rest zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cdb {
    pub bytes: [u8; CBW_CDB_MAX_LEN],
    pub len: u8,
}

impl Cdb {
    const fn of(len: u8, bytes: [u8; CBW_CDB_MAX_LEN]) -> Cdb {
        Cdb { bytes, len }
    }

    pub const fn test_unit_ready() -> Cdb {
        let mut b = [0u8; CBW_CDB_MAX_LEN];
        b[0] = SCSI_OP_TEST_UNIT_READY;
        Cdb::of(6, b)
    }

    /// REQUEST SENSE, asking for `alloc` bytes of fixed-format sense data.
    pub const fn request_sense(alloc: u8) -> Cdb {
        let mut b = [0u8; CBW_CDB_MAX_LEN];
        b[0] = SCSI_OP_REQUEST_SENSE;
        b[4] = alloc;
        Cdb::of(6, b)
    }

    /// Standard INQUIRY (no EVPD), asking for `alloc` bytes.
    pub const fn inquiry(alloc: u8) -> Cdb {
        let mut b = [0u8; CBW_CDB_MAX_LEN];
        b[0] = SCSI_OP_INQUIRY;
        b[4] = alloc;
        Cdb::of(6, b)
    }

    pub const fn read_capacity_10() -> Cdb {
        let mut b = [0u8; CBW_CDB_MAX_LEN];
        b[0] = SCSI_OP_READ_CAPACITY_10;
        Cdb::of(10, b)
    }

    pub const fn read_capacity_16() -> Cdb {
        let mut c = Cdb::run_16(SCSI_OP_SERVICE_ACTION_IN_16, 0, READ_CAPACITY_16_LEN as u32);
        c.bytes[1] = SA_READ_CAPACITY_16;
        c
    }

    /// REPORT LUNS, asking for `alloc` bytes of the list.
    pub const fn report_luns(alloc: u8) -> Cdb {
        let mut b = [0u8; CBW_CDB_MAX_LEN];
        b[0] = REPORT_LUNS;
        b[9] = alloc;
        Cdb::of(12, b)
    }

    /// READ(10), or READ(16) for a run that does not end within 32 bits.
    pub const fn read(lba: u64, blocks: u16) -> Cdb {
        if fits_10(lba, blocks) { Cdb::read_10(lba as u32, blocks) } else { Cdb::run_16(SCSI_OP_READ_16, lba, blocks as u32) }
    }

    /// WRITE(10) or WRITE(16), as [`Cdb::read`].
    pub const fn write(lba: u64, blocks: u16) -> Cdb {
        if fits_10(lba, blocks) { Cdb::write_10(lba as u32, blocks) } else { Cdb::run_16(SCSI_OP_WRITE_16, lba, blocks as u32) }
    }

    const fn run_16(op: u8, lba: u64, len: u32) -> Cdb {
        let mut b = [0u8; CBW_CDB_MAX_LEN];
        b[0] = op;
        let l = lba.to_be_bytes();
        let n = len.to_be_bytes();
        let mut i = 0;
        while i < 8 {
            b[2 + i] = l[i];
            if i < 4 {
                b[10 + i] = n[i];
            }
            i += 1;
        }
        Cdb::of(16, b)
    }

    pub const fn read_10(lba: u32, blocks: u16) -> Cdb {
        Cdb::rw_10(SCSI_OP_READ_10, lba, blocks)
    }

    pub const fn write_10(lba: u32, blocks: u16) -> Cdb {
        Cdb::rw_10(SCSI_OP_WRITE_10, lba, blocks)
    }

    const fn rw_10(op: u8, lba: u32, blocks: u16) -> Cdb {
        let mut b = [0u8; CBW_CDB_MAX_LEN];
        b[0] = op;
        let l = lba.to_be_bytes();
        b[2] = l[0];
        b[3] = l[1];
        b[4] = l[2];
        b[5] = l[3];
        let n = blocks.to_be_bytes();
        b[7] = n[0];
        b[8] = n[1];
        Cdb::of(10, b)
    }

    /// SYNCHRONIZE CACHE(10) of the whole medium (LBA 0, 0 blocks means to the end), with IMMED clear so the status comes when the cache is on the medium.
    pub const fn synchronize_cache_10() -> Cdb {
        let mut b = [0u8; CBW_CDB_MAX_LEN];
        b[0] = SCSI_OP_SYNCHRONIZE_CACHE_10;
        Cdb::of(10, b)
    }

    /// START STOP UNIT with START and IMMED set: spin up, and answer before it is done.
    pub const fn start_unit() -> Cdb {
        let mut b = [0u8; CBW_CDB_MAX_LEN];
        b[0] = SCSI_OP_START_STOP_UNIT;
        b[1] = 1;
        b[4] = 1;
        Cdb::of(6, b)
    }

    /// The CBW for this command: `data_len` bytes of data stage, from the device when `dir_in` and to it otherwise. `data_len` 0 means no data.
    pub fn cbw(&self, lun: u8, tag: u32, data_len: u32, dir_in: bool) -> Cbw {
        Cbw {
            tag,
            data_transfer_len: data_len,
            flags: if dir_in && data_len != 0 { CBW_DIR_IN } else { CBW_DIR_OUT },
            lun,
            cdb_len: self.len,
            cdb: self.bytes,
        }
    }
}

const fn fits_10(lba: u64, blocks: u16) -> bool {
    lba <= (1 << 32) - blocks as u64
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inquiry {
    /// Peripheral qualifier (0: a device is connected to the logical unit).
    pub qualifier: u8,
    /// Peripheral device type (0 direct access block, 5 CD/DVD, 0x0E RBC, ...).
    pub device_type: u8,
    pub removable: bool,
    pub vendor: [u8; 8],
    pub product: [u8; 16],
    pub revision: [u8; 4],
}

/// Peripheral device type: direct-access block device (SBC).
pub const DEVICE_TYPE_DIRECT_ACCESS: u8 = 0x00;
/// Peripheral device type: simplified direct-access device (RBC).
pub const DEVICE_TYPE_RBC: u8 = 0x0E;

impl Inquiry {
    /// A block device a file system can sit on: connected, SBC or RBC.
    pub fn is_block_device(&self) -> bool {
        self.qualifier == 0 && matches!(self.device_type, DEVICE_TYPE_DIRECT_ACCESS | DEVICE_TYPE_RBC)
    }
}

/// Parse standard INQUIRY data. `None` when it is shorter than the 36 bytes that carry the identification strings.
pub fn parse_inquiry(data: &[u8]) -> Option<Inquiry> {
    if data.len() < INQUIRY_LEN {
        return None;
    }
    let mut i = Inquiry {
        qualifier: data[0] >> 5,
        device_type: data[0] & 0x1F,
        removable: data[1] & 0x80 != 0,
        vendor: [0; 8],
        product: [0; 16],
        revision: [0; 4],
    };
    i.vendor.copy_from_slice(&data[8..16]);
    i.product.copy_from_slice(&data[16..32]);
    i.revision.copy_from_slice(&data[32..36]);
    Some(i)
}

/// A medium of `sectors` 512-byte sectors, addressed in blocks of `1 << block_shift` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capacity {
    pub sectors: u64,
    pub block_shift: u8,
}

/// Why READ CAPACITY data is not a medium this side drives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapacityError {
    /// Fewer bytes than the fields take.
    Short,
    /// From READ CAPACITY(10), the last LBA is `0xFFFFFFFF`: only READ CAPACITY(16) says how large the medium is. From (16), more bytes than 64 bits count.
    TooLarge,
    /// Not a block size the block layer takes (512 to 4096, a power of two).
    BlockLen(u32),
}

pub fn parse_read_capacity_10(data: &[u8]) -> Result<Capacity, CapacityError> {
    if data.len() < READ_CAPACITY_10_LEN {
        return Err(CapacityError::Short);
    }
    let last = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let block = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if last == u32::MAX {
        return Err(CapacityError::TooLarge);
    }
    capacity(last as u64, block)
}

pub fn parse_read_capacity_16(data: &[u8]) -> Result<Capacity, CapacityError> {
    let Some((last, rest)) = data.split_first_chunk::<8>() else { return Err(CapacityError::Short) };
    let Some(block) = rest.first_chunk::<4>() else { return Err(CapacityError::Short) };
    capacity(u64::from_be_bytes(*last), u32::from_be_bytes(*block))
}

fn capacity(last: u64, block: u32) -> Result<Capacity, CapacityError> {
    let block_shift = block.trailing_zeros() as u8;
    if !block.is_power_of_two() || sectors_per_block(block_shift).is_none() {
        return Err(CapacityError::BlockLen(block));
    }
    let blocks = last.checked_add(1).filter(|b| b.checked_mul(block as u64).is_some()).ok_or(CapacityError::TooLarge)?;
    Ok(Capacity { sectors: blocks << (block_shift - SECTOR_SHIFT), block_shift })
}

/// The logical units of REPORT LUNS data, as many as fit in `out`. How many. Only those Bulk-Only can name too ([`MAX_LUN`]): the commands held for one may have to go that way.
pub fn parse_luns(data: &[u8], out: &mut [u8]) -> usize {
    let Some((len, rest)) = data.split_first_chunk::<4>() else { return 0 };
    let list = rest.get(4..).unwrap_or(&[]);
    let list = &list[..list.len().min(u32::from_be_bytes(*len) as usize)];
    // Peripheral or flat addressing, on bus 0 and no level below.
    let units = list.as_chunks::<8>().0.iter().filter(|e| matches!(e[0], 0x00 | 0x40) && e[1] <= MAX_LUN && e[2..] == [0; 6]).map(|e| e[1]);
    out.iter_mut().zip(units).map(|(slot, u)| *slot = u).count()
}

/// Parse sense data, fixed format (response code 0x70 or 0x71) or descriptor format (0x72 or 0x73).
/// `None` for anything else, or when the data is too short to hold the key. Codes the device did not send are 0: no additional sense information.
pub fn parse_sense(data: &[u8]) -> Option<Sense> {
    let at = |i: usize| data.get(i).copied().unwrap_or(0);
    match *data.first()? & 0x7F {
        0x70 | 0x71 if data.len() >= 3 => Some(Sense { key: data[2] & 0x0F, asc: at(12), ascq: at(13) }),
        0x72 | 0x73 if data.len() >= 2 => Some(Sense { key: data[1] & 0x0F, asc: at(2), ascq: at(3) }),
        _ => None,
    }
}

impl Sense {
    /// NOT READY (the unit is becoming ready, or has no medium).
    pub const fn is_not_ready(&self) -> bool {
        self.key == 0x02
    }
    /// NOT READY 04h/02h: it stays so until START STOP UNIT.
    pub const fn needs_start(&self) -> bool {
        self.key == 0x02 && self.asc == 0x04 && self.ascq == 0x02
    }
    /// NOT READY 04h with a cause that passes on its own: 00h (not said), 01h (becoming ready), 07h (operation in progress).
    pub const fn is_becoming_ready(&self) -> bool {
        self.key == 0x02 && self.asc == 0x04 && matches!(self.ascq, 0x00 | 0x01 | 0x07)
    }
    /// MEDIUM ERROR: sectors that cannot be read or written.
    pub const fn is_medium_error(&self) -> bool {
        self.key == 0x03
    }
    /// ABORTED COMMAND: the device gave it up, and the initiator may send it again.
    pub const fn is_aborted(&self) -> bool {
        self.key == 0x0B
    }
    /// UNIT ATTENTION 2Ah/09h: READ CAPACITY would now answer something else.
    pub const fn is_capacity_change(&self) -> bool {
        self.key == 0x06 && self.asc == 0x2A && self.ascq == 0x09
    }
    /// UNIT ATTENTION (a reset, a medium change: reported once, then cleared).
    pub const fn is_unit_attention(&self) -> bool {
        self.key == 0x06
    }
    /// The medium is not the one the host last saw. UNIT ATTENTION 28h means not-ready to ready (the medium may have changed), and NOT READY 3Ah means the medium is not present.
    /// A reset (29h) is not a medium change.
    pub const fn is_medium_change(&self) -> bool {
        (self.key == 0x06 && self.asc == 0x28) || (self.key == 0x02 && self.asc == 0x3A)
    }
    /// NOT READY 3Ah: a slot without a card.
    pub const fn is_no_medium(&self) -> bool {
        self.key == 0x02 && self.asc == 0x3A
    }
    /// UNIT ATTENTION or NOT READY with no additional sense code: the cause may be a medium change, and the device did not say.
    pub const fn is_unnamed_change(&self) -> bool {
        (self.is_unit_attention() || self.is_not_ready()) && self.asc == 0
    }
    /// ILLEGAL REQUEST / INVALID COMMAND OPERATION CODE. The device does not implement the command.
    pub const fn is_invalid_opcode(&self) -> bool {
        self.key == 0x05 && self.asc == 0x20
    }
}
