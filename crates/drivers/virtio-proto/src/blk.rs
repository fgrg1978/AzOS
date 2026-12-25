// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub const SECTOR_SIZE: usize = 512;
pub const REQ_HDR_BYTES: usize = 16;

pub const T_IN: u32 = 0;
pub const T_OUT: u32 = 1;
pub const T_FLUSH: u32 = 4;
/// The device answers with [`ID_BYTES`] of serial number: ASCII, a zero after it when it is shorter.
pub const T_GET_ID: u32 = 8;
pub const ID_BYTES: usize = 20;
pub const T_DISCARD: u32 = 11;

pub const S_OK: u8 = 0;
pub const S_IOERR: u8 = 1;
pub const S_UNSUPP: u8 = 2;

pub const F_SEG_MAX: u64 = 1 << 2;
pub const F_RO: u64 = 1 << 5;
/// `blk_size` is valid.
pub const F_BLK_SIZE: u64 = 1 << 6;
pub const F_FLUSH: u64 = 1 << 9;
pub const F_MQ: u64 = 1 << 12;
/// `T_DISCARD` is implemented; the discard limits are valid.
pub const F_DISCARD: u64 = 1 << 13;

/// `le32 blk_size`, the logical block in bytes. Requests count in 512-byte sectors whatever it says.
pub const CFG_BLK_SIZE: u32 = 20;
/// `num_queues` is the `le16` at byte 34, the upper half of this word, then `le32 max_discard_sectors` and `le32 max_discard_seg`.
pub const CFG_NUM_QUEUES_WORD: u32 = 32;
pub const CFG_MAX_DISCARD_SECTORS: u32 = 36;
pub const CFG_MAX_DISCARD_SEG: u32 = 40;

pub const DISCARD_SEG_BYTES: usize = 16;

/// Flags stay 0: `unmap` is a WRITE_ZEROES flag, and section 5.2.6.2 makes the device answer `S_UNSUPP` to a DISCARD that sets it (QEMU does), which would switch the file system's discard off at its first use.
pub fn discard_segment(sector: u64, sectors: u32) -> [u8; DISCARD_SEG_BYTES] {
    let mut s = [0u8; DISCARD_SEG_BYTES];
    s[0..8].copy_from_slice(&sector.to_le_bytes());
    s[8..12].copy_from_slice(&sectors.to_le_bytes());
    s
}
