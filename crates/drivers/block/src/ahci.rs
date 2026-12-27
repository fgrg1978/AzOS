// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! AHCI 1.3 SATA host: one ATA disk. Caller memory never goes to the HBA (one PRDT per staging page, 4 GiB without `CAP.S64A`).
//! A non-queued command does not overlap queued ones, and its budget starts at issue (guest time, [`StallClock`]). A timeout reset must see the same IDENTIFY record, or the driver latches dead and never reuses the pages.

use azos_drv_api::block::{BlockError, DiskId, DiskName, DiskPath, EraseStep, OwnErase};
use crate::queue::{Claim, HwCaps, HwCmd, HwDone, HwOp, HwQueue, HwStatus, HW_TAGS_MAX};
use azos_dma::{Direction, DmaDomain};
use crate::dma_pages::{alloc_mapped, in_runs, DmaPages, FRAME_PAGES};
use azos_drvkit::Mmio;
use azos_drv_api::block::{DeviceWait, IrqWatch, StallClock, SECTOR_SHIFT, SILENT_DISK, STALL_GAP_US, STALL_SAY_EVERY_US};
use azos_drv_api::recovery::{Class, Latch, Recovery, Verdict};
use alloc::vec::Vec;
use azos_sync::kmutex::Mutex;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// HBA registers, AHCI 1.3.1 section 3.
const REG_CAP: usize = 0x00;
const REG_GHC: usize = 0x04;
const REG_IS: usize = 0x08;
const REG_PI: usize = 0x0C;
const REG_CAP2: usize = 0x24;
const REG_BOHC: usize = 0x28;
const PORT_BASE: usize = 0x100;
const PORT_STRIDE: usize = 0x80;

/// `CAP.NCS`: command slots minus one, bits 12:8.
const CAP_NCS_SHIFT: u32 = 8;
const CAP_NCS_MASK: u32 = 0x1F;
const CAP_SCLO: u32 = 1 << 24;
/// The HBA puts an idle link to sleep by itself.
const CAP_SALP: u32 = 1 << 26;
const CAP_SNCQ: u32 = 1 << 30;
const CAP_S64A: u32 = 1 << 31;
const CAP2_BOH: u32 = 1 << 0;

const GHC_HR: u32 = 1 << 0;
const GHC_IE: u32 = 1 << 1;
const GHC_AE: u32 = 1 << 31;

const BOHC_BOS: u32 = 1 << 0;
const BOHC_OOS: u32 = 1 << 1;
const BOHC_BB: u32 = 1 << 4;

const P_CLB: usize = 0x00;
const P_CLBU: usize = 0x04;
const P_FB: usize = 0x08;
const P_FBU: usize = 0x0C;
const P_IS: usize = 0x10;
const P_IE: usize = 0x14;
const P_CMD: usize = 0x18;
const P_TFD: usize = 0x20;
const P_SIG: usize = 0x24;
const P_SSTS: usize = 0x28;
const P_SCTL: usize = 0x2C;
const P_SERR: usize = 0x30;
const P_SACT: usize = 0x34;
const P_CI: usize = 0x38;

const CMD_ST: u32 = 1 << 0;
const CMD_SUD: u32 = 1 << 1;
const CMD_POD: u32 = 1 << 2;
const CMD_CLO: u32 = 1 << 3;
const CMD_FRE: u32 = 1 << 4;
const CMD_FR: u32 = 1 << 14;
const CMD_CR: u32 = 1 << 15;
const CMD_CPD: u32 = 1 << 20;
/// Sleep when the port has no command. With `ASP` (bit 27) clear the sleep is Partial, which ends within 10 us (SATA 3 §8.1).
const CMD_ALPE: u32 = 1 << 26;
const CMD_ASP: u32 = 1 << 27;

const IS_DHRS: u32 = 1 << 0;
const IS_PSS: u32 = 1 << 1;
const IS_SDBS: u32 = 1 << 3;
/// Port Connect Change: the device sent COMINIT, so it was put in, or lost its power. Reads as `PxSERR.DIAG.X` does, and is cleared there (AHCI 1.3 §3.3.5).
const IS_PCS: u32 = 1 << 6;
const IS_IFS: u32 = 1 << 27;
const IS_HBDS: u32 = 1 << 28;
const IS_HBFS: u32 = 1 << 29;
const IS_TFES: u32 = 1 << 30;
/// Errors that stop the command engine (AHCI 1.3 §6.2.2). Fail or reissue, then restart the port.
const IS_FATAL: u32 = IS_TFES | IS_HBFS | IS_HBDS | IS_IFS;
const IE_MASK: u32 = IS_DHRS | IS_PSS | IS_SDBS | IS_FATAL;

const TFD_ERR: u32 = 1 << 0;
const TFD_DRQ: u32 = 1 << 3;
const TFD_DF: u32 = 1 << 5;
const TFD_BSY: u32 = 1 << 7;
/// The ATA error register sits in `PxTFD` 15:8; bit 2 is ABRT.
const ATA_ERR_ABRT: u32 = 1 << 2;
/// Uncorrectable data: the medium, not the link.
const ATA_ERR_UNC: u32 = 1 << 6;
/// Interface CRC: the cable or the link, not the medium. The link is reset and the command may be sent again.
const ATA_ERR_ICRC: u32 = 1 << 7;

/// `PxSCTL.DET` 1 holds COMRESET (SATA 3 §11.2). `PxSERR.DIAG.X` means the device sent its signature.
const SCTL_DET_MASK: u32 = 0xF;
const SCTL_DET_RESET: u32 = 1;
/// Which sleeps the disk may not ask for either: 2 is Slumber.
const SCTL_IPM_MASK: u32 = 0xF << 8;
const SCTL_IPM_NO_SLUMBER: u32 = 2 << 8;
const SERR_DIAG_X: u32 = 1 << 26;
/// How long the link is held in COMRESET (the spec's minimum is 1 ms).
const COMRESET_HOLD_US: u64 = 1_000;

const SSTS_DET_MASK: u32 = 0xF;
const SSTS_DET_PRESENT: u32 = 3;
const SSTS_DET_DETECTED: u32 = 1;
const SSTS_IPM_ACTIVE: u32 = 1 << 8;
const SSTS_IPM_MASK: u32 = 0xF << 8;

/// ATA device signature, and the value before any signature FIS.
const SIG_ATA: u32 = 0x0000_0101;
const SIG_UNSET: u32 = 0xFFFF_FFFF;

const ATA_IDENTIFY: u8 = 0xEC;
const ATA_DATA_SET_MANAGEMENT: u8 = 0x06;
const DSM_TRIM: u8 = 0x01;
const ATA_READ_DMA_EXT: u8 = 0x25;
const ATA_READ_LOG_EXT: u8 = 0x2F;
const ATA_WRITE_DMA_EXT: u8 = 0x35;
const ATA_WRITE_DMA_FUA_EXT: u8 = 0x3D;
const ATA_READ_FPDMA_QUEUED: u8 = 0x60;
const ATA_WRITE_FPDMA_QUEUED: u8 = 0x61;
const ATA_FLUSH_CACHE: u8 = 0xE7;
const ATA_FLUSH_CACHE_EXT: u8 = 0xEA;
const ATA_SANITIZE_DEVICE: u8 = 0xB4;
/// Its Features: SANITIZE STATUS EXT, and the two that begin one.
const SANITIZE_STATUS: u8 = 0x00;
const SANITIZE_CRYPTO_SCRAMBLE: u8 = 0x11;
const SANITIZE_BLOCK_ERASE: u8 = 0x12;
/// What the LBA has to say for each of the two, "Cryp" and "BkEr", or the disk refuses it.
const KEY_CRYPTO_SCRAMBLE: u64 = 0x4372_7970;
const KEY_BLOCK_ERASE: u64 = 0x426B_4572;
/// Count of SANITIZE STATUS EXT: forget the failure of the last one.
const SANITIZE_CLEAR_FAILURE: u32 = 1;
/// Count of the other two: after a failure the disk may be used again.
const SANITIZE_MAY_CLEAR_FAILURE: u32 = 1 << 4;
/// Device register, LBA mode. Bit 7 is FUA on WRITE FPDMA QUEUED.
const ATA_DEVICE_LBA: u8 = 0x40;
const ATA_DEVICE_FUA: u8 = 0x80;
/// NCQ error log 10h. Byte 0: NQ in bit 7, tag in 4:0. Bytes 2 and 3 are status and error.
const LOG_NCQ_ERROR: u8 = 0x10;
const NCQ_LOG_NQ: u8 = 0x80;
const NCQ_LOG_TAG: u8 = 0x1F;

pub const SECTOR_SIZE: usize = 512;
const PAGE: usize = 4096;
const MAX_LBA_SECTORS: u64 = 1 << 48;

/// One DSM block: 8-byte entries (48-bit LBA, 16-bit count). Every disk with TRIM accepts one block.
pub const TRIM_RANGES: usize = SECTOR_SIZE / 8;
pub const TRIM_RANGE_SECTORS: u32 = 0xFFFF;
pub const TRIM_MAX_SECTORS: u32 = TRIM_RANGES as u32 * TRIM_RANGE_SECTORS;

/// Bounce pages one command moves (Kconfig `AHCI_XFER_KB`).
pub const XFER_PAGES: usize = azos_limits::AHCI_XFER_KB as usize * 1024 / PAGE;
pub const XFER_SECTORS: usize = XFER_PAGES * PAGE / SECTOR_SIZE;
const XFER_BYTES: usize = XFER_PAGES * PAGE;
/// Command slots the driver uses at most (Kconfig `AHCI_NCQ_DEPTH`).
pub const MAX_SLOTS: usize = azos_limits::AHCI_NCQ_DEPTH as usize;

/// Command list is 1 KiB aligned, the received FIS 256-byte aligned, command tables 128-byte aligned.
const CL_OFF: usize = 0;
const HDR_BYTES: usize = 32;
const FB_OFF: usize = 0x400;
/// Where the HBA puts a Device to Host register FIS (AHCI 1.3 §4.2.1).
const D2H: usize = FB_OFF + 0x40;
const IT_OFF: usize = 0x500;
const IB_OFF: usize = 0x600;
const CT0_OFF: usize = 0x800;
const CT_PRDT: usize = 0x80;
const PRD_BYTES: usize = 16;
/// The bytes one PRDT entry names at most (a 22-bit count minus one).
const PRD_MAX_BYTES: usize = 1 << 22;
const CT_BYTES: usize = (CT_PRDT + XFER_PAGES * PRD_BYTES).next_multiple_of(128);
const CT_FIRST: usize = (PAGE - CT0_OFF) / CT_BYTES;
const CT_PER_PAGE: usize = PAGE / CT_BYTES;
const CT_PAGES: usize = ct_pages(MAX_SLOTS);
/// Device pages of the first run. Command tables fill the rest of its kernel frame.
const HEAD_PAGES: usize = if FRAME_PAGES < 1 + CT_PAGES { FRAME_PAGES } else { 1 + CT_PAGES };
const HEAD_BYTES: usize = HEAD_PAGES * PAGE;
const _: () = assert!(XFER_PAGES >= 1 && CT_FIRST >= 1 && XFER_SECTORS <= 65536);
const _: () = assert!(IT_OFF + CT_PRDT + PRD_BYTES <= IB_OFF && IB_OFF + SECTOR_SIZE <= CT0_OFF);
const _: () = assert!(MAX_SLOTS >= 1 && MAX_SLOTS <= 32 && MAX_SLOTS <= HW_TAGS_MAX);
const _: () = assert!(1 + CT_PAGES + MAX_SLOTS + 1 <= azos_limits::DMA_MAP_ENTRIES as usize, "AHCI mappings exceed DMA_MAP_ENTRIES");

const fn ct_pages(slots: usize) -> usize {
    if slots > CT_FIRST {
        (slots - CT_FIRST).div_ceil(CT_PER_PAGE)
    } else {
        0
    }
}

/// H2D register FIS (AHCI 1.3 §10.3.4, SATA 3 §10.3.4). A count of 65536 is 0.
pub fn h2d_fis(command: u8, lba: u64, count: u32) -> [u8; 20] {
    let mut f = [0u8; 20];
    f[0] = 0x27;
    f[1] = 0x80;
    f[2] = command;
    f[4] = lba as u8;
    f[5] = (lba >> 8) as u8;
    f[6] = (lba >> 16) as u8;
    f[7] = ATA_DEVICE_LBA;
    f[8] = (lba >> 24) as u8;
    f[9] = (lba >> 32) as u8;
    f[10] = (lba >> 40) as u8;
    f[12] = count as u8;
    f[13] = (count >> 8) as u8;
    f
}

/// FPDMA QUEUED: count in Features (bytes 3 and 11, 65536 is 0), tag in Count 7:3. The HBA matches completions by that tag. `fua` is Device bit 7.
pub fn fpdma_fis(write: bool, lba: u64, count: u32, tag: u8, fua: bool) -> [u8; 20] {
    let mut f = h2d_fis(if write { ATA_WRITE_FPDMA_QUEUED } else { ATA_READ_FPDMA_QUEUED }, lba, 0);
    f[3] = count as u8;
    f[7] = ATA_DEVICE_LBA | if fua { ATA_DEVICE_FUA } else { 0 };
    f[11] = (count >> 8) as u8;
    f[12] = (tag & 0x1F) << 3;
    f[13] = 0;
    f
}

/// PRIO, bits 15:14 of the Count field of an FPDMA command: 10b is high.
const FPDMA_PRIO_HIGH: u8 = 0b10 << 6;

/// An [`fpdma_fis`] the disk is asked to serve before those without it ([`Ident::priority`]).
pub fn at_high_priority(mut fis: [u8; 20]) -> [u8; 20] {
    fis[13] |= FPDMA_PRIO_HIGH;
    fis
}

/// READ LOG EXT page 0: log address in LBA 7:0, page in LBA 15:8.
pub fn read_log_fis(log: u8, sectors: u32) -> [u8; 20] {
    h2d_fis(ATA_READ_LOG_EXT, log as u64, sectors)
}

/// DATA SET MANAGEMENT, TRIM bit in Features (byte 3), one block in Count, no LBA.
pub fn dsm_trim_fis() -> [u8; 20] {
    let mut f = h2d_fis(ATA_DATA_SET_MANAGEMENT, 0, 1);
    f[3] = DSM_TRIM;
    f
}

/// How a SATA disk erases all of itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sanitize {
    BlockErase,
    CryptoScramble,
}

/// Begin it. It ends at once, and the disk goes on by itself.
pub fn sanitize_fis(how: Sanitize) -> [u8; 20] {
    let (feature, key) = match how {
        Sanitize::BlockErase => (SANITIZE_BLOCK_ERASE, KEY_BLOCK_ERASE),
        Sanitize::CryptoScramble => (SANITIZE_CRYPTO_SCRAMBLE, KEY_CRYPTO_SCRAMBLE),
    };
    let mut f = h2d_fis(ATA_SANITIZE_DEVICE, key, SANITIZE_MAY_CLEAR_FAILURE);
    f[3] = feature;
    f
}

/// Ask how far the last one is. `clear`: and leave its failure behind.
pub fn sanitize_status_fis(clear: bool) -> [u8; 20] {
    let mut f = h2d_fis(ATA_SANITIZE_DEVICE, 0, if clear { SANITIZE_CLEAR_FAILURE } else { 0 });
    f[3] = SANITIZE_STATUS;
    f
}

/// What the answer to [`sanitize_status_fis`] says: a D2H register FIS, whose Count 15:8 holds the state and LBA 15:0 the parts of 65536.
/// After one that failed the command itself ends in an error, with 1 in LBA 7:0.
pub fn sanitize_step(d2h: &[u8; 20]) -> Option<EraseStep> {
    if d2h[0] != 0x34 {
        return None;
    }
    let state = d2h[13];
    Some(if d2h[2] & 1 != 0 {
        if d2h[4] == 1 { EraseStep::Failed } else { EraseStep::Idle }
    } else if state & 1 << 6 != 0 {
        EraseStep::Running(u16::from_le_bytes([d2h[4], d2h[5]]))
    } else if state & 1 << 7 != 0 {
        EraseStep::Done
    } else {
        EraseStep::Idle
    })
}

/// Range block from `lba` for `sectors` (`<= TRIM_MAX_SECTORS`), both in the disk's logical sectors. A 0-sector entry is ignored.
pub fn trim_ranges(lba: u64, sectors: u32, out: &mut [u8; SECTOR_SIZE]) {
    out.fill(0);
    let (mut at, mut left) = (lba, sectors);
    for e in out.chunks_exact_mut(8) {
        if left == 0 {
            break;
        }
        let n = left.min(TRIM_RANGE_SECTORS);
        e.copy_from_slice(&((at & 0xFFFF_FFFF_FFFF) | (n as u64) << 48).to_le_bytes());
        at += n as u64;
        left -= n;
    }
}

/// IDENTIFY DEVICE: no LBA, Device register 0.
fn identify_fis() -> [u8; 20] {
    let mut f = h2d_fis(ATA_IDENTIFY, 0, 0);
    f[7] = 0;
    f
}

/// Eight dwords: 5 FIS dwords, write bit, `prdtl`, table bus address. PRDBC (dword 1) starts at 0.
pub fn cmd_header(write: bool, prdtl: usize, ctba: u64) -> [u32; 8] {
    [5 | (write as u32) << 6 | (prdtl as u32) << 16, 0, ctba as u32, (ctba >> 32) as u32, 0, 0, 0, 0]
}

/// Data base, reserved dword, byte count minus one (22 bits, IOC clear). `None` for 0 or past 4 MiB.
pub fn prd_entry(pa: u64, len: usize) -> Option<[u32; 4]> {
    if !(1..=PRD_MAX_BYTES).contains(&len) && !cfg!(feature = "ahci-no-guards-canary") {
        return None;
    }
    Some([pa as u32, (pa >> 32) as u32, 0, (len as u32 - 1) & 0x3F_FFFF])
}

/// IDENTIFY DEVICE fields this driver uses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ident {
    /// In 512-byte sectors, whatever the logical sector.
    pub sectors: u64,
    /// The logical sector as a power of two of bytes.
    pub block_shift: u8,
    pub flush_ext: bool,
    /// FLUSH CACHE (E7h). A disk may have this without FLUSH CACHE EXT.
    pub flush: bool,
    /// Word 85 bit 5, or on if word 87 does not validate it. Not compared across a reset.
    pub write_cache: bool,
    /// Reported queue depth (1-32), or 0 without NCQ.
    pub ncq_depth: u8,
    /// Word 76 bit 12: a queued command may carry a priority.
    pub priority: bool,
    /// Word 76 bit 9: the disk takes a link sleep the HBA starts.
    pub link_sleep: bool,
    pub fua: bool,
    pub trim: bool,
    /// Word 59: how it erases itself.
    pub sanitize: Option<Sanitize>,
    /// Words 10-19, the high byte first. A reset that brings another disk back is seen by it.
    pub serial: [u8; 20],
    /// Words 108-111, when word 87 bit 8 says they hold a World Wide Name. Else zero.
    pub wwn: [u8; 8],
}

/// Why bring-up stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AhciError {
    NoMemory,
    /// Firmware held the HBA (BOHC) past the budget.
    Handoff,
    /// `GHC.HR` did not clear.
    Reset,
    NoDisk,
    Port(&'static str),
    Identify(&'static str),
    /// Not a disk this driver drives.
    Format(&'static str),
    /// Another controller is already the block device.
    Taken,
    /// Not the disk the loader booted from, or a copy of it (`crate::boot_part`).
    NotBootDisk,
    Dma,
    /// The ABAR is smaller than the global registers.
    RegistersOutsideBar,
}

/// The `PI` bits whose 128-byte port block lies wholly inside an ABAR of `abar_len` bytes.
pub fn ports_inside(pi: u32, abar_len: u64) -> u32 {
    if cfg!(feature = "ahci-port-past-bar-canary") {
        return pi;
    }
    (0..32u32)
        .filter(|&n| ((PORT_BASE + (n as usize + 1) * PORT_STRIDE) as u64) <= abar_len)
        .fold(0, |m, n| m | 1 << n)
        & pi
}

/// IDENTIFY DEVICE (ACS-3 table 45). Requires 48-bit LBA and a logical sector of 512 bytes to 4 KiB.
pub fn decode_identify(w: &[u16; 256]) -> Result<Ident, AhciError> {
    // Word 0 bit 15: not ATA (ATAPI answers IDENTIFY PACKET DEVICE).
    if w[0] & 0x8000 != 0 {
        return Err(AhciError::Format("not an ATA disk"));
    }
    // Word 83 is valid when bit 14 is set and bit 15 clear.
    let w83_valid = w[83] & 0xC000 == 0x4000;
    if !(w83_valid && w[83] & (1 << 10) != 0) {
        return Err(AhciError::Format("no 48-bit LBA"));
    }
    // Word 106, valid like word 83. Bit 12: words 117-118 are the logical sector size in words.
    let block_shift = if w[106] & 0xC000 == 0x4000 && w[106] & (1 << 12) != 0 {
        match w[117] as u32 | (w[118] as u32) << 16 {
            words @ (256 | 512 | 1024 | 2048) => words.trailing_zeros() as u8 + 1,
            _ => return Err(AhciError::Format("logical sector is not 512 bytes to 4 KiB")),
        }
    } else {
        SECTOR_SHIFT
    };
    let sectors = w[100] as u64 | (w[101] as u64) << 16 | (w[102] as u64) << 32 | (w[103] as u64) << 48;
    if sectors == 0 {
        return Err(AhciError::Format("empty disk"));
    }
    // Word 76 (0 or FFFFh: not implemented) bit 8: NCQ. Depth is word 75 bits 4:0 plus one.
    let w76_valid = w[76] != 0 && w[76] != 0xFFFF;
    let ncq_depth = if w76_valid && w[76] & (1 << 8) != 0 { (w[75] & 0x1F) as u8 + 1 } else { 0 };
    let link_sleep = w76_valid && w[76] & (1 << 9) != 0;
    let priority = ncq_depth != 0 && w[76] & (1 << 12) != 0;
    // Word 84 bit 6, valid like word 83: FUA for WRITE DMA FUA EXT and for the FPDMA bit.
    let fua = w[84] & 0xC000 == 0x4000 && w[84] & (1 << 6) != 0;
    // Word 169 bit 0: TRIM if word 80's highest set bit in 1..=14 is ATA8-ACS (7) or later. FFFFh means not reported.
    let major = if w[80] == 0xFFFF { 0 } else { (1..=14).rev().find(|b| w[80] >> b & 1 != 0).unwrap_or(0) };
    let trim = major >= 7 && w[169] & 1 != 0;
    let write_cache = w[87] & 0xC000 != 0x4000 || w[85] & (1 << 5) != 0;
    // A 48-bit LBA names 2^48 sectors; the FIS cannot address more.
    let sectors = if cfg!(feature = "ahci-no-guards-canary") { sectors } else { sectors.min(MAX_LBA_SECTORS) };
    // At most 2^48 blocks of 8 sectors.
    let sectors = sectors << (block_shift - SECTOR_SHIFT);
    // Word 59 bit 12: SANITIZE DEVICE; 15 and 13: how. An overwrite (14) takes a disk hours, and is not used.
    let sanitize = match w[59] {
        w if w == 0xFFFF || w & 1 << 12 == 0 => None,
        w if w & 1 << 15 != 0 => Some(Sanitize::BlockErase),
        w if w & 1 << 13 != 0 => Some(Sanitize::CryptoScramble),
        _ => None,
    };
    let text = |i: usize| w[10 + i / 2].to_be_bytes()[i % 2];
    let named = w[87] & 0xC000 == 0x4000 && w[87] & (1 << 8) != 0;
    let wwn = |i: usize| if named { w[108 + i / 2].to_be_bytes()[i % 2] } else { 0 };
    let (serial, wwn) = (core::array::from_fn(text), core::array::from_fn(wwn));
    Ok(Ident { serial, wwn, sectors, block_shift, flush_ext: w[83] & (1 << 13) != 0, flush: w[83] & (1 << 12) != 0, write_cache, ncq_depth, priority, link_sleep, fua, trim, sanitize })
}

/// Words 27-46, high byte first, trimmed into `out`. Returns the length.
pub fn model_string(w: &[u16; 256], out: &mut [u8; 40]) -> usize {
    for i in 0..20 {
        out[2 * i] = (w[27 + i] >> 8) as u8;
        out[2 * i + 1] = w[27 + i] as u8;
    }
    let mut n = 40;
    while n > 0 && (out[n - 1] == b' ' || out[n - 1] == 0) {
        n -= 1;
    }
    for b in out[..n].iter_mut() {
        if !(0x20..0x7F).contains(b) {
            *b = b'?';
        }
    }
    n
}

/// Min of disk depth, `CAP.NCS` and `AHCI_NCQ_DEPTH` when both sides queue (`CAP.SNCQ`, word 76 bit 8). Otherwise 1, not queued.
pub fn queue_depth(cap: u32, id: &Ident) -> usize {
    let hba = ((cap >> CAP_NCS_SHIFT) & CAP_NCS_MASK) as usize + 1;
    if cap & CAP_SNCQ == 0 || id.ncq_depth == 0 {
        return 1;
    }
    (id.ncq_depth as usize).min(hba).min(MAX_SLOTS)
}

struct Port<'a, R: Mmio> {
    r: &'a R,
    base: usize,
}

impl<R: Mmio> Port<'_, R> {
    #[inline(always)]
    fn rd(&self, off: usize) -> u32 {
        self.r.read32(self.base + off)
    }
    #[inline(always)]
    fn wr(&self, off: usize, val: u32) {
        self.r.write32(self.base + off, val)
    }

    /// Stop the command engine and FIS receiver (AHCI 1.3 §10.1.2). `false` if `CR` or `FR` stays up.
    fn stop(&self, b: &Budgets) -> bool {
        let cmd = self.rd(P_CMD);
        if cmd & (CMD_ST | CMD_CR | CMD_FRE | CMD_FR) == 0 {
            return true;
        }
        self.wr(P_CMD, cmd & !CMD_ST);
        if !wait_for(b.stop_us, || self.rd(P_CMD) & CMD_CR == 0) {
            return false;
        }
        let cmd = self.rd(P_CMD);
        if cmd & (CMD_FRE | CMD_FR) != 0 {
            self.wr(P_CMD, cmd & !CMD_FRE);
            return wait_for(b.stop_us, || self.rd(P_CMD) & CMD_FR == 0);
        }
        true
    }

    fn link_live(&self) -> bool {
        self.rd(P_SSTS) & (SSTS_DET_MASK | SSTS_IPM_MASK) == SSTS_DET_PRESENT | SSTS_IPM_ACTIVE
    }

    /// COMRESET. Stopping the engine only stops the HBA. `true` once the link is up, BSY and DRQ are clear, and `PxSIG` holds the signature.
    fn comreset(&self, b: &Budgets) -> bool {
        let sctl = self.rd(P_SCTL) & !SCTL_DET_MASK;
        // The signature arrives through the FIS receiver. A link that fell asleep after it would read as down.
        self.wr(P_CMD, self.rd(P_CMD) & !CMD_ALPE | CMD_FRE);
        self.wr(P_SERR, 0xFFFF_FFFF);
        self.wr(P_SCTL, sctl | SCTL_DET_RESET);
        let _ = wait_for(COMRESET_HOLD_US, || false);
        self.wr(P_SCTL, sctl);
        if !wait_for(b.link_us, || self.link_live()) {
            return false;
        }
        if !wait_for(b.link_us, || self.rd(P_SERR) & SERR_DIAG_X != 0) {
            azos_records::kprintln!("[AHCI] no COMINIT seen after the link reset (PxSERR {:#010x})", self.rd(P_SERR));
        }
        wait_for(b.ready_us, || self.rd(P_TFD) & (TFD_BSY | TFD_DRQ) == 0 && self.rd(P_SIG) == SIG_ATA)
    }

    /// The link sleeps (Partial) while the port has no command. Until the next link or HBA reset: a link that needed one stays awake from then on.
    fn let_link_sleep(&self) {
        self.wr(P_SCTL, self.rd(P_SCTL) & !SCTL_IPM_MASK | SCTL_IPM_NO_SLUMBER);
        self.wr(P_CMD, self.rd(P_CMD) & !CMD_ASP | CMD_ALPE);
    }

    /// FIS receiver, wait out BSY/DRQ (CLO if `CAP.SCLO`), then the command engine (AHCI 1.3 §10.3.1).
    fn start(&self, cap: u32, b: &Budgets) -> bool {
        self.wr(P_CMD, self.rd(P_CMD) | CMD_FRE);
        if !wait_for(b.ready_us, || self.rd(P_TFD) & (TFD_BSY | TFD_DRQ) == 0) {
            if cap & CAP_SCLO == 0 {
                return false;
            }
            self.wr(P_CMD, self.rd(P_CMD) | CMD_CLO);
            if !wait_for(b.stop_us, || self.rd(P_CMD) & CMD_CLO == 0)
                || self.rd(P_TFD) & (TFD_BSY | TFD_DRQ) != 0
            {
                return false;
            }
        }
        self.wr(P_CMD, self.rd(P_CMD) | CMD_ST);
        true
    }
}

fn now() -> u64 {
    azos_time::now()
}

fn deadline_after_us(us: u64) -> u64 {
    now().saturating_add(us.saturating_mul(azos_time::TIMER_FREQ) / 1_000_000)
}

fn ns_to_ticks(ns: u64) -> u64 {
    let f = azos_time::TIMER_FREQ;
    (ns / 1_000_000_000).saturating_mul(f).saturating_add((ns % 1_000_000_000) * f / 1_000_000_000)
}

/// Spin until `cond` or `us` elapses, checking once more at the deadline. Bring-up only.
fn wait_for(us: u64, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = deadline_after_us(us);
    loop {
        if cond() {
            return true;
        }
        if now() >= deadline {
            return cond();
        }
        core::hint::spin_loop();
    }
}

/// Bounds a dead or absent device, not a slow one. Command budgets are guest time ([`StallClock`]) from issue, not from arming.
#[derive(Clone, Copy, Debug)]
pub struct Budgets {
    /// Firmware BOHC release. The spec allows 2 s.
    pub handoff_us: u64,
    /// `GHC.HR` to clear. The spec says 1 s.
    pub reset_us: u64,
    /// Port stop (`CR`, `FR`). 500 ms in the spec.
    pub stop_us: u64,
    /// Link up after a device is seen.
    pub link_us: u64,
    /// How long `DET` 0 stays empty.
    pub absent_us: u64,
    /// Leave BSY and send the signature.
    pub ready_us: u64,
    /// IDENTIFY DEVICE, and the NCQ error log.
    pub identify_us: u64,
    /// The link may sleep while the disk has nothing to do (Kconfig `AHCI_LINK_SLEEP`).
    pub link_sleeps: bool,
    /// A read or a write (Kconfig `BLK_CMD_BUDGET_MS`). A spinning disk may retry a bad sector for seconds.
    pub io_us: u64,
    /// A flush writes the volatile cache back (Kconfig `BLK_FLUSH_BUDGET_MS`). TRIM gets the same.
    pub flush_us: u64,
    /// When timeouts latch the driver dead.
    pub latch: Latch,
}

impl Budgets {
    pub const DEFAULT: Budgets = Budgets {
        handoff_us: 2_000_000,
        reset_us: 1_000_000,
        stop_us: 500_000,
        link_us: 1_000_000,
        absent_us: 100_000,
        ready_us: 5_000_000,
        identify_us: 2_000_000,
        link_sleeps: azos_limits::AHCI_LINK_SLEEP,
        io_us: azos_limits::BLK_CMD_BUDGET_MS as u64 * 1000,
        flush_us: azos_limits::BLK_FLUSH_BUDGET_MS as u64 * 1000,
        latch: azos_drv_virtio::virtio::blk::BLOCK_LATCH,
    };
}

/// `len` zeroed bytes mapped through `dma` for `dir`, wholly at or below bus address `mask`: `(CPU, physical, bus)`.
fn alloc_dma(dma: &dyn DmaDomain, mask: u64, len: usize, dir: Direction) -> Option<(usize, u64, u64)> {
    let (pa, b) = alloc_mapped(dma, mask, len, |pa| dma.map(pa, len, dir)).ok()?;
    let fits = b.0.checked_add(len as u64 - 1).is_some_and(|end| end <= mask);
    if !fits && !cfg!(feature = "ahci-bus-limit-canary") {
        let _ = azos_dma::unmap_and_free(dma, &DmaPages, pa, b, len);
        return None;
    }
    let bus = if cfg!(feature = "ahci-raw-addr-canary") { pa } else { b.0 };
    let va = azos_mm::addr::phys_to_virt(pa as usize);
    // SAFETY: a run just returned by the allocator, mapped in the kernel direct map, with no other reference.
    unsafe { core::ptr::write_bytes(va as *mut u8, 0, len) };
    // Zeroes reach RAM and no dirty line remains, or a later eviction would overwrite what the HBA wrote.
    sync_for_device(dma, va, len, Direction::Bidirectional);
    Some((va, pa, bus))
}

fn free_dma(dma: &dyn DmaDomain, pa: u64, bus: u64, len: usize) {
    if cfg!(feature = "ahci-free-mapped-canary") {
        azos_dma::PageSource::free(&DmaPages, pa, len);
        return;
    }
    let _ = azos_dma::unmap_and_free(dma, &DmaPages, pa, azos_dma::DmaAddr(bus), len);
}

/// Hand `[va, va + len)` to the HBA. Clean, and drop lines the HBA will write. A coherent domain does nothing.
fn sync_for_device(dma: &dyn DmaDomain, va: usize, len: usize, dir: Direction) {
    if cfg!(feature = "ahci-no-sync-canary") {
        return;
    }
    // SAFETY: every caller passes a range of a run `alloc_dma` took, mapped in the direct map while the driver is up.
    unsafe { azos_dma::cache::sync_for_device(dma, va, len, dir) }
}

fn sync_for_cpu(dma: &dyn DmaDomain, va: usize, len: usize, dir: Direction) {
    if cfg!(feature = "ahci-no-sync-canary") {
        return;
    }
    // SAFETY: as `sync_for_device`.
    unsafe { azos_dma::cache::sync_for_cpu(dma, va, len, dir) }
}

#[inline(always)]
fn put32(va: usize, v: u32) {
    // SAFETY: `va` is a dword of a page of ours (command list or table).
    unsafe { core::ptr::write_volatile(va as *mut u32, v) }
}

#[inline(always)]
fn get32(va: usize) -> u32 {
    // SAFETY: as `put32`.
    unsafe { core::ptr::read_volatile(va as *const u32) }
}

fn bits(mut mask: u32) -> impl Iterator<Item = usize> {
    core::iter::from_fn(move || {
        (mask != 0).then(|| {
            let k = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            k
        })
    })
}

/// The task file blames the link (`ICRC`).
fn link_fault(tfd: u32) -> bool {
    tfd & TFD_ERR != 0 && (tfd >> 8) & ATA_ERR_ICRC != 0 && !cfg!(feature = "ahci-crc-as-disk-canary")
}

/// Why a command failed, from its task file (status 7:0, error 15:8; the error byte counts only with ERR set).
fn task_file_fault(tfd: u32) -> HwStatus {
    if tfd & TFD_ERR != 0 && (tfd >> 8) & ATA_ERR_UNC != 0 { HwStatus::Medium } else { HwStatus::Io }
}

/// A started command: how to issue it again, and how to read its end.
#[derive(Clone, Copy)]
struct Cmd {
    /// FPDMA: done when its `PxSACT` bit clears. Otherwise alone in the device, done when `PxCI` clears.
    queued: bool,
    write: bool,
    /// TRIM may be missing despite the advertise: an abort is [`HwStatus::Unsupported`]. A flush abort is `Io` (the cache was not written).
    optional: bool,
    fua: bool,
    prdtl: u16,
    /// `PRDBC` a non-queued command must report. The HBA does not count a queued command's bytes.
    bytes: u32,
    budget_us: u64,
    /// First sector, recorded on timeout.
    lba: u64,
    /// Start order, wrapping. Commands are issued in this order.
    seq: u32,
    /// Reissued after another command's NCQ error. A second failure ends it.
    retried: bool,
}

const NO_CMD: Cmd = Cmd { queued: false, write: false, optional: false, fua: false, prdtl: 0, bytes: 0, budget_us: 0, lba: 0, seq: 0, retried: false };

/// NCQ error recovery: READ LOG EXT page 10h is in flight on the internal command (header 0). These queued commands wait.
#[derive(Clone, Copy)]
struct LogRead {
    held: u32,
    deadline: u64,
    credit: u64,
}

/// Work [`HwQueue::reap`] does only after it drops [`Ahci::st`].
#[derive(Clone, Copy)]
enum After {
    Nothing,
    /// This caller resets ([`Ahci::reset_and_resume`]).
    Reset { late: u32, lba: u64, waited_ms: u64 },
    /// Resets spent. The policy says dead, so reset the HBA.
    Latch,
    /// Fatal port error. Restart with `st` not held (`link` COMRESETs first). [`Ahci::restarting`] is set.
    Restart { link: bool },
}

/// Per-slot state behind [`Ahci::st`]. Every per-slot row is a heap row of `MAX_SLOTS`: an attach, which may run on a task
/// after a rebind, does not carry them on its stack.
struct Slots {
    cmd: Vec<Cmd>,
    /// Started, not yet issued.
    armed: u32,
    /// In the device: queued commands (`PxSACT`), and the one non-queued (`PxCI`, at most one bit).
    queued: u32,
    single: u32,
    /// Finished, not yet reported by `reap`.
    done: u32,
    status: Vec<HwStatus>,
    /// Tick an issued command is due, and the stall credit at issue.
    deadline: Vec<u64>,
    credit: Vec<u64>,
    next_seq: u32,
    log: Option<LogRead>,
}

impl Slots {
    /// `mask` is finished with `status`, for `reap` to report.
    fn end(&mut self, mask: u32, status: HwStatus) {
        for k in bits(mask) {
            self.status[k] = status;
        }
        self.done |= mask;
        self.armed &= !mask;
    }

    /// Every held command (issued, armed, or held for the NCQ error log) ends as `status`.
    fn end_all(&mut self, status: HwStatus) {
        let all = self.queued | self.single | self.armed | self.log.map_or(0, |l| l.held);
        self.end(all, status);
        self.queued = 0;
        self.single = 0;
        self.log = None;
    }
}

/// `MAX_SLOTS` of `v`, or `NoMemory`.
fn slot_row<T: Clone>(v: T) -> Result<Vec<T>, (AhciError, Option<u8>)> {
    let mut row = Vec::new();
    row.try_reserve_exact(MAX_SLOTS).map_err(|_| (AhciError::NoMemory, None))?;
    row.resize(MAX_SLOTS, v);
    Ok(row)
}

/// The ports after `port`.
fn above(port: u8) -> u32 {
    !(u32::MAX >> (31 - port as u32))
}

/// `a` started before `b`, wrapping.
fn older(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// Which disks of an HBA are asked whether they are the one to drive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    /// The first with a disk that can be driven, and no other.
    First,
    /// All of them, those after the one taken too: a second one that would do is worth knowing of.
    Every,
    /// This port's.
    Port(u8),
}

/// One HBA, one ATA disk.
pub struct Ahci<R: Mmio> {
    r: R,
    abar_len: u64,
    pbase: usize,
    /// Requester id of the HBA, once [`attach`] keeps it.
    function: Option<u32>,
    port: u8,
    cap: u32,
    b: Budgets,
    sectors: u64,
    flush_ext: bool,
    /// IDENTIFY at bring-up. A timeout reset must see this disk again, every field.
    ident: Ident,
    fua: bool,
    trim: bool,
    /// Slots in use (1 without NCQ), and whether reads and writes are queued.
    slots: usize,
    ncq: bool,
    irq: bool,
    dma: &'static dyn DmaDomain,
    /// Top bus address the HBA reaches.
    mask: u64,
    /// First run ([`HEAD_BYTES`]): command list, received FIS, internal command, first command tables.
    cl_va: usize,
    cl_pa: u64,
    cl_bus: u64,
    /// The runs of command tables past the first: physical and bus address, and bytes.
    ct_runs: [(u64, u64, usize); CT_PAGES],
    ct_runs_n: usize,
    ct_va: Vec<usize>,
    ct_bus: Vec<u64>,
    bounce_va: Vec<usize>,
    bounce_pa: Vec<u64>,
    bounce_bus: Vec<u64>,
    /// Issue and completion state. Never held across the device wait.
    st: Mutex<Slots>,
    /// Slots claimed (`claim` sets, `release` clears).
    claimed: AtomicU32,
    /// Of those, the ones claimed for a command of the real-time class.
    urgent: AtomicU32,
    /// Lock-free copies of `queued`, `single` (bit 0 also during the NCQ log read) and `done`, for the waiter.
    in_queued: AtomicU32,
    in_single: AtomicU32,
    ready: AtomicU32,
    /// Live, resetting, or latched dead until reboot.
    recovery: Recovery,
    /// `PxIS` bits taken and cleared, not yet consumed by the reaper.
    events: AtomicU32,
    /// Port restart without `st` held: nothing is issued and nobody reads outcomes.
    restarting: AtomicBool,
    /// [`Ahci::count_arrival`].
    arrived: AtomicU32,
    stall: StallClock,
    waiter: DeviceWait,
    irq_watch: IrqWatch,
    /// Waiters may sleep ([`Ahci::enable_sleep`]).
    sleep: AtomicBool,
    taken: AtomicU32,
    slept: AtomicU32,
    deepest: AtomicU32,
    fua_writes: AtomicU32,
    trims: AtomicU32,
}

impl<R: Mmio> Ahci<R> {
    /// A command of the real-time class is marked for the disk.
    fn tells_urgent(&self) -> bool {
        azos_limits::BLK_DEVICE_PRIORITY && self.ncq && self.ident.priority
    }

    /// A free slot, unless no more than `leave` are.
    fn claim_leaving(&self, leave: u32) -> Claim {
        if self.recovery.dead() {
            return Claim::Dead;
        }
        if self.recovery.resetting() {
            return Claim::Busy;
        }
        let all = if self.slots >= 32 { u32::MAX } else { (1u32 << self.slots) - 1 };
        let mut c = self.claimed.load(Ordering::Acquire);
        loop {
            let free = !c & all;
            if free.count_ones() <= leave {
                return Claim::Busy;
            }
            let k = free.trailing_zeros();
            match self.claimed.compare_exchange_weak(c, c | 1 << k, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Claim::Tag(k as u8),
                Err(now) => c = now,
            }
        }
    }

    fn port_regs(&self) -> Port<'_, R> {
        Port { r: &self.r, base: self.pbase }
    }

    /// First ATA disk on `r`. `dma_mask` caps bus addresses (`u64::MAX`: none). `dma` is the controller's domain.
    /// `irq`: the MSI is routed, so HBA interrupts are enabled. `abar_len` is the ABAR's size: a port block past it is ignored.
    pub fn attach(r: R, abar_len: u64, dma_mask: u64, dma: &'static dyn DmaDomain, irq: bool, b: Budgets) -> Result<Self, AhciError> {
        Self::attach_on(r, abar_len, dma_mask, dma, irq, b, u32::MAX).map_err(|(e, _)| e)
    }

    /// The disk of `which` that `ask` takes, the only one left up. `ask(None)`: a port that may have a disk could not be asked.
    pub fn attach_asked(
        r: R,
        abar_len: u64,
        dma_mask: u64,
        dma: &'static dyn DmaDomain,
        irq: bool,
        b: Budgets,
        which: Which,
        mut ask: impl FnMut(Option<&Self>) -> bool,
    ) -> Result<Self, AhciError>
    where
        R: Clone,
    {
        let every = which == Which::Every;
        let ports = if let Which::Port(p) = which { 1u32.checked_shl(p as u32).unwrap_or(0) } else { u32::MAX };
        let (mut left, mut taken, mut why) = (ports, None, AhciError::NoDisk);
        // A look at the ports past the first disk said there is another in `left`.
        let mut seen = false;
        while left != 0 {
            match Self::attach_on(r.clone(), abar_len, dma_mask, dma, irq, b, left) {
                Ok(a) => {
                    let mine = ask(Some(&a));
                    left = if every && !cfg!(feature = "ahci-first-disk-only-canary") { a.other_disks(left & above(a.port)) } else { 0 };
                    seen = true;
                    if mine && left == 0 {
                        return Ok(a);
                    }
                    if mine {
                        taken = Some(a.port);
                    } else {
                        why = AhciError::NotBootDisk;
                    }
                    a.teardown();
                }
                Err((e, at)) => {
                    let last = e == AhciError::NoDisk;
                    if every && (seen || !last) {
                        ask(None);
                    }
                    if !last {
                        why = e;
                    }
                    let Some(port) = at.filter(|_| every) else { break };
                    left &= above(port);
                }
            }
        }
        match taken {
            Some(port) => Self::attach_on(r, abar_len, dma_mask, dma, irq, b, 1 << port).map_err(|(e, _)| e),
            None => Err(why),
        }
    }

    /// The first ATA disk among `ports`. A failure names the port whose disk could not be driven.
    fn attach_on(r: R, abar_len: u64, dma_mask: u64, dma: &'static dyn DmaDomain, irq: bool, b: Budgets, ports: u32) -> Result<Self, (AhciError, Option<u8>)> {
        if abar_len < PORT_BASE as u64 {
            return Err((AhciError::RegistersOutsideBar, None));
        }
        // Before the HBA is touched: a refusal leaves it as it was.
        let (ct_va, ct_bus, bounce_va, bounce_pa, bounce_bus) = (slot_row(0)?, slot_row(0)?, slot_row(0)?, slot_row(0)?, slot_row(0)?);
        let (cmd, status, deadline, credit) = (slot_row(NO_CMD)?, slot_row(HwStatus::Ok)?, slot_row(0)?, slot_row(0)?);
        // `GHC.AE`: AHCI mode, not the legacy register set.
        r.write32(REG_GHC, r.read32(REG_GHC) | GHC_AE);
        bios_handoff(&r, &b).map_err(|e| (e, None))?;
        r.write32(REG_GHC, GHC_AE | GHC_HR);
        if !wait_for(b.reset_us, || r.read32(REG_GHC) & GHC_HR == 0) {
            return Err((AhciError::Reset, None));
        }
        r.write32(REG_GHC, GHC_AE);
        let cap = r.read32(REG_CAP);
        let implemented = r.read32(REG_PI);
        let pi = ports_inside(implemented, abar_len);
        if pi != implemented {
            azos_records::kprintln!("[AHCI] ports {:#x} ignored: their registers lie past the {:#x}-byte ABAR", implemented & !pi, abar_len);
        }
        // Without `CAP.S64A` every address given to the HBA fits in 32 bits.
        let mask = if cap & CAP_S64A != 0 { dma_mask } else { dma_mask.min(0xFFFF_FFFF) };

        // Command structures first: a signature FIS lands only if the FIS area is installed and the receiver is on.
        let page = || alloc_dma(dma, mask, HEAD_BYTES, Direction::Bidirectional).ok_or((AhciError::NoMemory, None));
        let (mut cl_va, mut cl_pa, mut cl_bus) = page()?;
        if !cfg!(feature = "ahci-late-enable-canary") && dma.enable().is_err() {
            free_dma(dma, cl_pa, cl_bus, HEAD_BYTES);
            return Err((AhciError::Dma, None));
        }
        crate::dma_pages::log_confinement("AHCI", dma);

        // One port at a time. Each probe leaves the engine stopped, and the winner keeps the page.
        let mut found = None;
        let mut stopped = true;
        for n in (0..32u8).filter(|n| pi & ports & 1 << n != 0) {
            if !stopped && !cfg!(feature = "ahci-shared-fis-page-canary") {
                // The port that did not stop may still write its FIS there: this one gets a page of its own.
                (cl_va, cl_pa, cl_bus) = page()?;
                stopped = true;
            }
            let p = Port { r: &r, base: PORT_BASE + n as usize * PORT_STRIDE };
            match probe_port(&p, cl_bus, &b, false) {
                Probe::Disk => {
                    found = Some(n);
                    break;
                }
                Probe::Empty => {}
                Probe::Stuck => {
                    stopped = false;
                    azos_records::kerr!("[AHCI] port {} did not stop: its page is kept", n);
                }
            }
        }
        let Some(port) = found else {
            // A port that did not stop may still DMA to this page, so it is not freed.
            if stopped || cfg!(feature = "ahci-free-unstopped-canary") {
                free_dma(dma, cl_pa, cl_bus, HEAD_BYTES);
            }
            return Err((AhciError::NoDisk, None));
        };
        let mut me = Ahci {
            r,
            abar_len,
            pbase: PORT_BASE + port as usize * PORT_STRIDE,
            function: None,
            port,
            cap,
            b,
            sectors: 0,
            flush_ext: false,
            ident: Ident::default(),
            fua: false,
            trim: false,
            slots: 0,
            ncq: false,
            irq,
            dma,
            mask,
            cl_va,
            cl_pa,
            cl_bus,
            ct_runs: [(0, 0, 0); CT_PAGES],
            ct_runs_n: 0,
            ct_va,
            ct_bus,
            bounce_va,
            bounce_pa,
            bounce_bus,
            st: Mutex::new(Slots {
                cmd,
                armed: 0,
                queued: 0,
                single: 0,
                done: 0,
                status,
                deadline,
                credit,
                next_seq: 0,
                log: None,
            }),
            claimed: AtomicU32::new(0),
            urgent: AtomicU32::new(0),
            in_queued: AtomicU32::new(0),
            in_single: AtomicU32::new(0),
            ready: AtomicU32::new(0),
            recovery: Recovery::with_latch(Class::Block, "ahci", b.latch),
            events: AtomicU32::new(0),
            restarting: AtomicBool::new(false),
            arrived: AtomicU32::new(0),
            stall: StallClock::new(),
            waiter: DeviceWait::new(),
            irq_watch: IrqWatch::new(),
            sleep: AtomicBool::new(false),
            taken: AtomicU32::new(0),
            slept: AtomicU32::new(0),
            deepest: AtomicU32::new(0),
            fua_writes: AtomicU32::new(0),
            trims: AtomicU32::new(0),
        };
        let id = match me.start_port() {
            Ok(id) => id,
            Err(e) => {
                me.teardown();
                return Err((e, Some(port)));
            }
        };
        me.sectors = id.sectors;
        me.flush_ext = id.flush_ext;
        me.ident = id;
        me.fua = id.fua;
        me.trim = id.trim;
        let want = queue_depth(cap, &id);
        me.slots = me.alloc_slots(mask, want);
        if me.slots == 0 {
            me.teardown();
            return Err((AhciError::NoMemory, None));
        }
        if cfg!(feature = "ahci-late-enable-canary") && dma.enable().is_err() {
            me.teardown();
            return Err((AhciError::Dma, None));
        }
        me.ncq = me.slots > 1;
        azos_records::kprintln!(
            "[AHCI] port {}: {} command slot(s){} (disk queue depth {}, HBA {} slots{}, Kconfig {})",
            me.port,
            me.slots,
            if me.ncq { ", native command queuing" } else { "" },
            id.ncq_depth,
            ((cap >> CAP_NCS_SHIFT) & CAP_NCS_MASK) + 1,
            if cap & CAP_SNCQ != 0 { " with NCQ" } else { " without NCQ" },
            MAX_SLOTS
        );
        if me.slots < want {
            azos_records::kprintln!("[AHCI] port {}: memory for {} of {} slots only", me.port, me.slots, want);
        }
        if me.b.link_sleeps && cap & CAP_SALP != 0 && id.link_sleep {
            me.port_regs().let_link_sleep();
            azos_records::kprintln!("[AHCI] port {}: the link sleeps while the disk is idle", me.port);
        }
        Ok(me)
    }

    /// The ports among `ports` with an ATA disk, or that did not stop and so may have one. Each is left stopped. The driven disk keeps running.
    fn other_disks(&self, ports: u32) -> u32 {
        let mut page: Option<(u64, u64)> = None;
        let mut disks = 0;
        for n in bits(ports & ports_inside(self.r.read32(REG_PI), self.abar_len)) {
            page = page.or_else(|| alloc_dma(self.dma, self.mask, PAGE, Direction::Bidirectional).map(|(_, pa, bus)| (pa, bus)));
            let Some((_, bus)) = page else { return disks | 1 << n };
            let p = Port { r: &self.r, base: PORT_BASE + n * PORT_STRIDE };
            let probe = probe_port(&p, bus, &self.b, false);
            if probe != Probe::Empty {
                disks |= 1 << n;
            }
            if probe == Probe::Stuck || !p.stop(&self.b) {
                // It may still write its FIS there.
                page = None;
            }
        }
        if let Some((pa, bus)) = page {
            free_dma(self.dma, pa, bus, PAGE);
        }
        disks
    }

    /// Start the probed port, IDENTIFY, then enable interrupts. Also the path after a timeout reset.
    fn start_port(&self) -> Result<Ident, AhciError> {
        let p = self.port_regs();
        p.wr(P_SERR, 0xFFFF_FFFF);
        p.wr(P_IS, 0xFFFF_FFFF);
        self.r.write32(REG_IS, 1 << self.port);
        if !p.start(self.cap, &self.b) {
            return Err(AhciError::Port("start"));
        }

        self.exec_polled(&identify_fis(), self.b.identify_us)?;
        let mut words = [0u16; 256];
        // SAFETY: the HBA has finished the command, so the 512-byte internal buffer is idle.
        unsafe {
            for (i, w) in words.iter_mut().enumerate() {
                *w = core::ptr::read_volatile((self.cl_va + IB_OFF + 2 * i) as *const u16);
            }
        }
        let id = decode_identify(&words)?;

        let mut model = [0u8; 40];
        let n = model_string(&words, &mut model);
        azos_records::kprintln!(
            "[AHCI] port {} {}: {} sectors mode={} xfer={} KiB block={} flush={} wcache={} ncq={} fua={} trim={} sanitize={} (w75 {:#06x} w76 {:#06x} w84 {:#06x} w169 {:#06x})",
            self.port,
            core::str::from_utf8(&model[..n]).unwrap_or("?"),
            id.sectors,
            if self.irq { "irq" } else { "poll" },
            XFER_SECTORS * SECTOR_SIZE / 1024,
            1u32 << id.block_shift,
            if id.flush_ext { "ext" } else if id.flush { "e7" } else { "n" },
            if id.write_cache { "y" } else { "n" },
            id.ncq_depth,
            if id.fua { "y" } else { "n" },
            if id.trim { "y" } else { "n" },
            match id.sanitize { Some(Sanitize::BlockErase) => "blocks", Some(Sanitize::CryptoScramble) => "key", None => "n" },
            words[75],
            words[76],
            words[84],
            words[169]
        );

        // Interrupts last, after the polled commands have drained their causes.
        let p = self.port_regs();
        p.wr(P_IS, 0xFFFF_FFFF);
        self.r.write32(REG_IS, 1 << self.port);
        if self.irq {
            p.wr(P_IE, IE_MASK);
            self.r.write32(REG_GHC, GHC_AE | GHC_IE);
        }
        Ok(id)
    }

    /// Memory for up to `want` slots, command tables first. Returns how many have it.
    fn alloc_slots(&mut self, mask: u64, want: usize) -> usize {
        let want = want.min(MAX_SLOTS);
        // CPU and bus address of each page of tables past the first page of the head.
        let mut pages = [(0usize, 0u64); CT_PAGES];
        for (i, p) in pages.iter_mut().enumerate().take(HEAD_PAGES - 1) {
            *p = (self.cl_va + (i + 1) * PAGE, self.cl_bus + ((i + 1) * PAGE) as u64);
        }
        let got = in_runs(ct_pages(want).saturating_sub(HEAD_PAGES - 1), |first, n| {
            let Some((va, pa, bus)) = alloc_dma(self.dma, mask, n * PAGE, Direction::ToDevice) else { return false };
            self.ct_runs[self.ct_runs_n] = (pa, bus, n * PAGE);
            self.ct_runs_n += 1;
            for i in 0..n {
                pages[HEAD_PAGES - 1 + first + i] = (va + i * PAGE, bus + (i * PAGE) as u64);
            }
            true
        });
        let want = want.min(CT_FIRST + (HEAD_PAGES - 1 + got) * CT_PER_PAGE);
        for k in 0..want {
            let (ct_va, ct_bus) = if k < CT_FIRST {
                (self.cl_va + CT0_OFF + k * CT_BYTES, self.cl_bus + (CT0_OFF + k * CT_BYTES) as u64)
            } else {
                let (va, bus) = pages[(k - CT_FIRST) / CT_PER_PAGE];
                let off = (k - CT_FIRST) % CT_PER_PAGE * CT_BYTES;
                (va + off, bus + off as u64)
            };
            let Some((va, pa, bus)) = alloc_dma(self.dma, mask, XFER_BYTES, Direction::Bidirectional) else {
                return k;
            };
            (self.bounce_va[k], self.bounce_pa[k], self.bounce_bus[k]) = (va, pa, bus);
            self.ct_va[k] = ct_va;
            self.ct_bus[k] = ct_bus;
        }
        want
    }

    /// Failed bring-up: stop the port and HBA DMA, then free pages only if both stops completed.
    fn teardown(&self) {
        let p = self.port_regs();
        p.wr(P_IE, 0);
        let stopped = p.stop(&self.b);
        self.r.write32(REG_GHC, GHC_AE | GHC_HR);
        let reset = wait_for(self.b.reset_us, || self.r.read32(REG_GHC) & GHC_HR == 0);
        if !(stopped && reset) && !cfg!(feature = "ahci-free-unstopped-canary") {
            azos_records::kerr!("[AHCI] the HBA did not stop (port {}, reset {}): its pages are kept",
                if stopped { "stopped" } else { "running" }, if reset { "done" } else { "pending" });
            return;
        }
        free_dma(self.dma, self.cl_pa, self.cl_bus, HEAD_BYTES);
        for &(pa, bus, len) in &self.ct_runs[..self.ct_runs_n] {
            free_dma(self.dma, pa, bus, len);
        }
        for k in 0..self.slots {
            free_dma(self.dma, self.bounce_pa[k], self.bounce_bus[k], XFER_BYTES);
        }
    }

    /// One internal bring-up command, polled, 512 bytes into the internal buffer.
    fn exec_polled(&self, fis: &[u8; 20], timeout_us: u64) -> Result<(), AhciError> {
        self.build_internal(fis);
        let p = self.port_regs();
        self.issue_internal();
        let deadline = deadline_after_us(timeout_us);
        loop {
            if p.rd(P_IS) & IS_FATAL != 0 {
                return Err(AhciError::Identify("the port reported an error"));
            }
            if p.rd(P_CI) & 1 == 0 {
                azos_dma::order::io_rmb();
                self.internal_for_cpu();
                if p.rd(P_TFD) & (TFD_ERR | TFD_DF) != 0 {
                    return Err(AhciError::Identify("the disk refused the command"));
                }
                if get32(self.cl_va + CL_OFF + 4) as usize != SECTOR_SIZE {
                    return Err(AhciError::Identify("short transfer"));
                }
                return Ok(());
            }
            if now() >= deadline {
                return Err(AhciError::Identify("timed out"));
            }
            core::hint::spin_loop();
        }
    }

    /// Five dwords of the 20-byte FIS at `ct`. The rest of the 64-byte CFIS and the ATAPI area are zero.
    fn put_fis(ct: usize, fis: &[u8; 20]) {
        for i in 0..(CT_PRDT / 4) {
            let v = if i < 5 { u32::from_le_bytes([fis[4 * i], fis[4 * i + 1], fis[4 * i + 2], fis[4 * i + 3]]) } else { 0 };
            put32(ct + 4 * i, v);
        }
    }

    fn put_header(&self, slot: usize, h: [u32; 8]) {
        for (j, d) in h.iter().enumerate() {
            put32(self.cl_va + CL_OFF + slot * HDR_BYTES + 4 * j, *d);
        }
    }

    /// IDENTIFY or READ LOG EXT in header 0, one PRD over the internal buffer. Only while the device is empty. Slot 0's header is rewritten when that slot is issued.
    fn build_internal(&self, fis: &[u8; 20]) {
        let ct = self.cl_va + IT_OFF;
        Self::put_fis(ct, fis);
        let prd = prd_entry(self.cl_bus + IB_OFF as u64, SECTOR_SIZE).expect("a sector fits one PRD");
        for (j, d) in prd.iter().enumerate() {
            put32(ct + CT_PRDT + 4 * j, *d);
        }
        self.put_header(0, cmd_header(false, 1, self.cl_bus + IT_OFF as u64));
    }

    /// Write the internal command's header, table and buffer back, then set `PxCI`.
    fn issue_internal(&self) {
        let dma = self.dma;
        sync_for_device(dma, self.cl_va + CL_OFF, HDR_BYTES, Direction::ToDevice);
        sync_for_device(dma, self.cl_va + IT_OFF, CT_PRDT + PRD_BYTES, Direction::ToDevice);
        sync_for_device(dma, self.cl_va + IB_OFF, SECTOR_SIZE, Direction::FromDevice);
        azos_dma::order::io_wmb();
        self.port_regs().wr(P_CI, 1);
    }

    /// The internal command is over: take back the header (the byte count) and the buffer.
    fn internal_for_cpu(&self) {
        sync_for_cpu(self.dma, self.cl_va + CL_OFF, HDR_BYTES, Direction::FromDevice);
        sync_for_cpu(self.dma, self.cl_va + IB_OFF, SECTOR_SIZE, Direction::FromDevice);
    }

    /// Slot `k` to the HBA: header and table, write data cleaned, read pages dropped. A dirty line evicted later would undo the HBA's data.
    fn slot_for_device(&self, k: usize, c: &Cmd) {
        let dma = self.dma;
        sync_for_device(dma, self.cl_va + CL_OFF + k * HDR_BYTES, HDR_BYTES, Direction::ToDevice);
        sync_for_device(dma, self.ct_va[k], CT_PRDT + c.prdtl as usize * PRD_BYTES, Direction::ToDevice);
        let dir = if c.write { Direction::ToDevice } else { Direction::FromDevice };
        sync_for_device(dma, self.bounce_va[k], c.bytes as usize, dir);
    }

    /// Slot `k` is over: take back `PRDBC` (non-queued only) and, for a read, the data.
    fn slot_for_cpu(&self, k: usize, c: &Cmd) {
        let dma = self.dma;
        if !c.queued {
            sync_for_cpu(dma, self.cl_va + CL_OFF + k * HDR_BYTES, HDR_BYTES, Direction::FromDevice);
        }
        if !c.write {
            sync_for_cpu(dma, self.bounce_va[k], c.bytes as usize, Direction::FromDevice);
        }
    }

    /// FIS and a PRDT of `bytes` over slot `k`'s staging pages. `None` if it does not fit. The header is written at issue.
    fn build_slot(&self, k: usize, fis: &[u8; 20], bytes: usize) -> Option<u16> {
        let ct = self.ct_va[k];
        Self::put_fis(ct, fis);
        let n = bytes.div_ceil(PAGE);
        if n > XFER_PAGES {
            return None;
        }
        for i in 0..n {
            let len = (bytes - i * PAGE).min(PAGE);
            for (j, d) in prd_entry(self.bounce_bus[k] + (i * PAGE) as u64, len)?.iter().enumerate() {
                put32(ct + CT_PRDT + i * PRD_BYTES + 4 * j, *d);
            }
        }
        Some(n as u16)
    }

    /// Read and clear `PxIS` (write-1-to-clear, so a cause raised in between stays) and the HBA's bit for the port. No lock.
    fn harvest(&self) -> u32 {
        let p = self.port_regs();
        let is = p.rd(P_IS);
        if is != 0 {
            p.wr(P_IS, is);
            self.r.write32(REG_IS, 1 << self.port);
            self.events.fetch_or(is, Ordering::AcqRel);
        }
        is
    }

    fn take_events(&self) -> u32 {
        self.harvest();
        self.events.swap(0, Ordering::AcqRel)
    }

    /// Interrupt context, any CPU: record the causes and wake the sleeper. `true` when there was one.
    pub fn irq(&self) -> bool {
        // During reset or port restart the registers belong to that path. A cause read here is one it would miss.
        if (self.recovery.live() && !self.restarting.load(Ordering::Acquire)) || cfg!(feature = "ahci-irq-in-reset-canary") {
            self.harvest();
        }
        self.taken.fetch_add(1, Ordering::Relaxed);
        let tid = self.waiter.sleeper();
        if tid == 0 {
            return false;
        }
        if self.sleep.load(Ordering::Acquire) {
            azos_sync::wait_seam::wake(tid);
            true
        } else {
            false
        }
    }

    /// Let waiters sleep. Call once the scheduler exists. No MSI route means they still spin.
    pub fn enable_sleep(&self) {
        self.sleep.store(true, Ordering::Release);
    }

    /// Completions are taken by interrupt and waiters may sleep.
    pub fn irq_mode(&self) -> bool {
        self.irq && self.sleep.load(Ordering::Acquire)
    }

    /// `(interrupts taken, waits that slept)`.
    pub fn irq_counts(&self) -> (u32, u32) {
        (self.taken.load(Ordering::Relaxed), self.slept.load(Ordering::Relaxed))
    }

    /// Waits that ended before their interrupt ([`IrqWatch::late`]).
    pub fn irq_late(&self) -> u32 {
        self.irq_watch.late()
    }

    /// `(slots in use, most commands in the device at once, FUA writes, TRIMs)`.
    pub fn queue_counts(&self) -> (usize, u32, u32, u32) {
        let r = |a: &AtomicU32| a.load(Ordering::Relaxed);
        (self.slots, r(&self.deepest), r(&self.fua_writes), r(&self.trims))
    }

    /// `mask` completed `Ok`: count the FUA writes and TRIMs.
    fn count_ok(&self, st: &Slots, mask: u32) {
        self.recovery.answered();
        for k in bits(mask) {
            let c = &st.cmd[k];
            if c.fua {
                self.fua_writes.fetch_add(1, Ordering::Relaxed);
            }
            if c.optional && c.write {
                self.trims.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// 512-byte sectors one TRIM covers: [`TRIM_MAX_SECTORS`] logical ones.
    fn trim_max(&self) -> u32 {
        TRIM_MAX_SECTORS << (self.ident.block_shift - SECTOR_SHIFT)
    }

    pub fn port(&self) -> u8 {
        self.port
    }

    pub fn sectors(&self) -> u64 {
        self.sectors
    }

    /// The driver is latched dead.
    pub fn is_dead(&self) -> bool {
        self.recovery.dead()
    }

    /// Resets the timeout policy has done since bring-up.
    pub fn resets(&self) -> u8 {
        self.recovery.resets()
    }

    /// Tell [`StallClock`] the guest is looking now. A gap counts only while a command or the NCQ log is in the device, not while one is merely armed. Returns the tick.
    fn watch(&self, st: &Slots) -> u64 {
        let t = now();
        let ticks = |us: u64| us * azos_time::TIMER_FREQ / 1_000_000;
        let busy = st.queued | st.single != 0 || st.log.is_some();
        if let Some(n) = self.stall.look(t, ticks(STALL_GAP_US), ticks(STALL_SAY_EVERY_US), busy) {
            azos_records::kprintln!(
                "[AHCI] guest did not run for {} ms: command budgets extended by that time ({} more since the last line)",
                n.ticks * 1000 / azos_time::TIMER_FREQ, n.held
            );
        }
        t
    }

    fn publish(&self, st: &Slots) {
        self.in_queued.store(st.queued, Ordering::Release);
        self.in_single.store(st.single | st.log.map_or(0, |_| 1), Ordering::Release);
        self.ready.store(st.done, Ordering::Release);
    }

    /// Stop the port and set `GHC.HR`, which stops DMA on every port. `true` once `GHC.HR` clears.
    fn reset_hba(&self) -> bool {
        let p = self.port_regs();
        p.wr(P_CMD, p.rd(P_CMD) & !(CMD_ST | CMD_FRE));
        self.r.write32(REG_GHC, GHC_AE | GHC_HR);
        wait_for(self.b.reset_us, || self.r.read32(REG_GHC) & GHC_HR == 0)
    }

    /// Reset the HBA and latch dead: later claims answer `Dead`, and the staging pages are never reused. `latched`: the caller already moved the policy.
    fn latch_dead(&self, reason: &str, latched: bool) {
        if !latched && !self.recovery.latch() {
            return;
        }
        let _ = self.reset_hba();
        azos_records::kerr!("[AHCI] Error: {} - controller reset, block I/O disabled", reason);
    }

    /// Reset the HBA and bring the same port back on the same pages. Every IDENTIFY field must match (write cache aside). The caller ends the commands the reset stopped.
    fn reset_after_timeout(&self) -> bool {
        azos_records::kerr!("[AHCI] port {}: command timed out: resetting the HBA", self.port);
        if !self.reset_hba() {
            azos_records::kerr!("[AHCI] the HBA reset did not complete");
            return false;
        }
        self.r.write32(REG_GHC, GHC_AE);
        if probe_port(&self.port_regs(), self.cl_bus, &self.b, !cfg!(feature = "ahci-no-hr-comreset-canary")) != Probe::Disk {
            azos_records::kerr!("[AHCI] port {}: no disk after the reset", self.port);
            return false;
        }
        self.same_disk_started()
    }

    /// Before a reset of ours, after which the port looks the same: has a disk come to it, or gone from it?
    fn count_arrival(&self) {
        if self.port_regs().rd(P_SERR) & SERR_DIAG_X != 0 || self.port_regs().rd(P_SSTS) & SSTS_DET_MASK != SSTS_DET_PRESENT {
            self.arrived.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Start the port after a link or HBA reset, and look which disk is on it: another one does not get this one's commands.
    fn same_disk_started(&self) -> bool {
        match self.start_port() {
            Ok(id) if Ident { write_cache: false, ..id } == Ident { write_cache: false, ..self.ident } => {
                self.events.store(0, Ordering::Release);
                azos_records::kprintln!("[AHCI] port {}: reset done, the disk is back", self.port);
                true
            }
            Ok(id) => {
                azos_records::kerr!("[AHCI] port {}: a different disk after the reset ({:?}, was {:?})",
                    self.port, id, self.ident);
                false
            }
            Err(_) => false,
        }
    }

    /// Under `st` the policy only decides. `reap` resets after it drops `st`, and until then nobody issues or reads outcomes. Resets spent: late commands end `Timeout`, the others `Io`.
    fn on_timeout(&self, st: &mut Slots, late: u32, lba: u64, waited_ms: u64) -> After {
        match self.recovery.timed_out(lba, waited_ms, (now() / azos_time::TIMER_FREQ.max(1)) as u32) {
            Verdict::Reset => {
                self.count_arrival();
                After::Reset { late, lba, waited_ms }
            }
            Verdict::Latch => {
                st.end(late, HwStatus::Timeout);
                st.queued &= !late;
                st.single &= !late;
                st.end_all(HwStatus::Io);
                After::Latch
            }
            Verdict::Handled => After::Nothing,
        }
    }

    /// The reset from [`Ahci::on_timeout`], with `st` not held. Late commands end `Timeout`. Others the device held end `Reset` (a write may have landed). A disk that does not come back latches dead.
    fn reset_and_resume(&self, late: u32, lba: u64, waited_ms: u64) {
        let ok = self.reset_after_timeout();
        if !ok {
            // The engine is stopped or the HBA is held in reset. The pages stay quarantined either way.
            let _ = self.reset_hba();
            azos_records::kerr!("[AHCI] Error: reset did not bring the disk back - block I/O disabled");
        }
        let mut st = self.st.lock();
        st.end(late, HwStatus::Timeout);
        st.queued &= !late;
        st.single &= !late;
        if ok {
            let held = st.queued | st.single | st.log.map_or(0, |l| l.held);
            st.end(held, HwStatus::Reset);
            st.queued = 0;
            st.single = 0;
            st.log = None;
        } else {
            st.end_all(HwStatus::Io);
        }
        // Back in service (or dead) only once the slots say so. A reaper that sees the policy live finds no command of the old device.
        self.recovery.reset_done(ok, lba, waited_ms);
        self.kick(&mut st);
        self.publish(&st);
    }

    /// Milliseconds a command of `budget_us`, due at `deadline`, had waited when seen late at `t`.
    fn waited_ms(budget_us: u64, deadline: u64, t: u64) -> u64 {
        budget_us / 1000 + t.saturating_sub(deadline).saturating_mul(1000) / azos_time::TIMER_FREQ.max(1)
    }

    /// After a fatal port error (AHCI 1.3 §6.2.2.1): stop the engine (drops `PxSACT` and `PxCI`), clear status, start again. `false`: the caller latches dead.
    fn restart_port(&self) -> bool {
        let p = self.port_regs();
        if !p.stop(&self.b) {
            return false;
        }
        // That a disk was put in stays to be seen: only a link or HBA reset looks which one.
        p.wr(P_SERR, !SERR_DIAG_X);
        p.wr(P_IS, 0xFFFF_FFFF);
        self.r.write32(REG_IS, 1 << self.port);
        self.events.store(0, Ordering::Release);
        p.start(self.cap, &self.b)
    }

    /// Link or host error, not a task-file error: the disk may still hold commands the HBA forgot. COMRESET before those tags are reused. Also when a disk was put in.
    /// `false` if the port does not come back, or with another disk.
    fn relink(&self) -> bool {
        let p = self.port_regs();
        // IDENTIFY is polled.
        p.wr(P_IE, 0);
        p.stop(&self.b) && p.comreset(&self.b) && self.same_disk_started()
    }

    /// Issue armed commands in start order. Queued commands together. A non-queued one goes alone, and queued ones started after it wait. Caller holds `st`.
    fn kick(&self, st: &mut Slots) {
        if !self.recovery.live() || st.log.is_some() || self.restarting.load(Ordering::Acquire) {
            return;
        }
        while st.armed != 0 {
            let k = bits(st.armed).reduce(|a, b| if older(st.cmd[b].seq, st.cmd[a].seq) { b } else { a }).unwrap_or(0);
            let c = st.cmd[k];
            if st.single != 0 || (!c.queued && st.queued != 0) {
                break;
            }
            let ev = if st.queued == 0 { self.take_events() } else { 0 };
            if ev & IS_PCS != 0 || (st.queued != 0 && self.port_regs().rd(P_SERR) & SERR_DIAG_X != 0) {
                // It may be another disk. The next `reap` resets the link and looks, and the layer sends these again.
                let armed = st.armed;
                st.end(armed, HwStatus::Reset);
                return;
            }
            if st.queued == 0 {
                // An error that stopped the engine while the device was empty must be cleared, or this command is ignored.
                if ev & IS_FATAL != 0 && !cfg!(feature = "ahci-idle-error-canary") && !self.restart_port() {
                    self.latch_dead("port restart failed", false);
                    st.end_all(HwStatus::Io);
                    return;
                }
            }
            let bit = 1u32 << k;
            self.put_header(k, cmd_header(c.write, c.prdtl as usize, self.ct_bus[k]));
            // Look before reading the credit, so a stall that just ended is already in the baseline.
            self.watch(st);
            st.credit[k] = self.stall.credit();
            st.deadline[k] = deadline_after_us(c.budget_us);
            st.armed &= !bit;
            let p = self.port_regs();
            self.slot_for_device(k, &c);
            azos_dma::order::io_wmb();
            if c.queued {
                // `PxSACT` before `PxCI` (AHCI 1.3 §5.3.1), or the HBA does not take it as queued.
                p.wr(P_SACT, bit);
                st.queued |= bit;
            } else {
                st.single = bit;
            }
            p.wr(P_CI, bit);
            self.deepest.fetch_max((st.queued | st.single).count_ones(), Ordering::Relaxed);
        }
    }

    /// Outcomes for commands the device finished, and error recovery. Caller holds `st`. A budget overrun goes to [`Ahci::on_timeout`]. The answer is work done after `st` is dropped.
    fn outcome(&self, st: &mut Slots) -> After {
        if self.recovery.resetting() || self.restarting.load(Ordering::Acquire) {
            // Another reaper owns the reset or restart: it ends the commands, and the registers stay unread here.
            return After::Nothing;
        }
        let ev = self.take_events();
        let t = self.watch(st);
        if self.recovery.dead() {
            // The device died with these commands in it. Their data is not trusted.
            st.end_all(HwStatus::Io);
            return After::Nothing;
        }
        if st.log.is_some() {
            return self.ncq_log_step(st, ev, t);
        }
        if st.queued | st.single == 0 && ev & IS_PCS == 0 {
            return After::Nothing;
        }
        let p = self.port_regs();
        // A queued command is over when Set Device Bits clears its `PxSACT` bit. One that cleared before an error is good.
        if st.queued != 0 {
            let fin = st.queued & !p.rd(P_SACT);
            if fin != 0 {
                azos_dma::order::io_rmb();
                for k in bits(fin) {
                    self.slot_for_cpu(k, &st.cmd[k]);
                }
                self.count_ok(st, fin);
                st.end(fin, HwStatus::Ok);
                st.queued &= !fin;
            }
        }
        // `PxCI` before the task file, so an error between the two reads is not paired with the old task file.
        let (ci, tfd) = if cfg!(feature = "ahci-tfd-first-canary") {
            let tfd = p.rd(P_TFD);
            (if st.single != 0 { p.rd(P_CI) } else { 0 }, tfd)
        } else {
            let ci = if st.single != 0 { p.rd(P_CI) } else { 0 };
            (ci, p.rd(P_TFD))
        };
        if ev & (IS_FATAL | IS_PCS) != 0 {
            if ev & IS_PCS == 0 && ev & IS_TFES != 0 && st.queued != 0 && st.single == 0 {
                self.ncq_error(st);
                return After::Nothing;
            }
            let single = st.single;
            let optional = single != 0 && st.cmd[single.trailing_zeros() as usize].optional;
            let crc = ev & IS_TFES != 0 && link_fault(tfd);
            let aborted = optional && !crc && (tfd >> 8) & ATA_ERR_ABRT != 0 && ev & IS_TFES != 0;
            // A task-file error leaves the disk as it was, unless it blames the link. A link or host error leaves it holding what it was given.
            let link = (ev & (IS_IFS | IS_HBDS | IS_HBFS | IS_PCS) != 0 || crc) && !cfg!(feature = "ahci-no-link-reset-canary");
            let held = if link { HwStatus::Reset } else { HwStatus::Io };
            if !aborted {
                azos_records::kerr!("[AHCI] port {}: error interrupt {:#010x}, task file {:#06x}: {} command(s) failed, port {}",
                    self.port, ev & (IS_FATAL | IS_PCS), tfd & 0xFFFF, (st.queued | single).count_ones(),
                    if link { "restarted after a link reset" } else { "restarted" });
            }
            st.end(st.queued, held);
            let failed = if link || ev & IS_TFES == 0 { held } else { task_file_fault(tfd) };
            st.end(single, if aborted { HwStatus::Unsupported } else { failed });
            st.queued = 0;
            st.single = 0;
            if link {
                self.count_arrival();
            }
            if cfg!(feature = "ahci-restart-locked-canary") {
                let ok = if link { self.relink() } else { self.restart_port() };
                if !ok {
                    self.latch_dead("port restart failed", false);
                    st.end_all(HwStatus::Io);
                }
                return After::Nothing;
            }
            self.restarting.store(true, Ordering::Release);
            return After::Restart { link };
        }
        if st.single != 0 && ci & st.single == 0 {
            azos_dma::order::io_rmb();
            let k = st.single.trailing_zeros() as usize;
            let c = st.cmd[k];
            self.slot_for_cpu(k, &c);
            let status = if tfd & (TFD_ERR | TFD_DF) != 0 {
                azos_records::kerr!("[AHCI] port {}: command ended with task file {:#06x}", self.port, tfd & 0xFFFF);
                if c.optional && (tfd >> 8) & ATA_ERR_ABRT != 0 { HwStatus::Unsupported } else { task_file_fault(tfd) }
            } else {
                let moved = get32(self.cl_va + CL_OFF + k * HDR_BYTES + 4);
                if moved != c.bytes {
                    azos_records::kerr!("[AHCI] port {}: {} of {} bytes moved", self.port, moved, c.bytes);
                    HwStatus::Io
                } else {
                    self.count_ok(st, st.single);
                    HwStatus::Ok
                }
            };
            st.end(st.single, status);
            st.single = 0;
        }
        let late = bits(st.queued | st.single)
            .filter(|&k| self.stall.expired(t, st.deadline[k], st.credit[k]))
            .fold(0u32, |m, k| m | 1 << k);
        if late == 0 {
            return After::Nothing;
        }
        let k = late.trailing_zeros() as usize;
        let waited = Self::waited_ms(st.cmd[k].budget_us, st.deadline[k], t);
        self.on_timeout(st, late, st.cmd[k].lba, waited)
    }

    /// Queued task-file error: the disk answers only READ LOG EXT page 10h until that log is read. Restart and read it internally.
    fn ncq_error(&self, st: &mut Slots) {
        let held = st.queued;
        st.queued = 0;
        if !self.restart_port() {
            self.latch_dead("port restart failed", false);
            st.end(held, HwStatus::Io);
            return;
        }
        self.build_internal(&read_log_fis(LOG_NCQ_ERROR, 1));
        self.watch(st);
        st.log = Some(LogRead { held, deadline: deadline_after_us(self.b.identify_us), credit: self.stall.credit() });
        self.issue_internal();
    }

    /// On the NCQ error log: the named tag fails and the others are armed once. No name, or a failed read, fails them all. A late log is an ordinary timeout.
    fn ncq_log_step(&self, st: &mut Slots, ev: u32, t: u64) -> After {
        let Some(log) = st.log else { return After::Nothing };
        let p = self.port_regs();
        let ci = p.rd(P_CI);
        let tfd = p.rd(P_TFD);
        let over = ci & 1 == 0;
        if over {
            azos_dma::order::io_rmb();
            self.internal_for_cpu();
        }
        if ev & IS_FATAL != 0 || (over && (tfd & (TFD_ERR | TFD_DF) != 0 || get32(self.cl_va + CL_OFF + 4) as usize != SECTOR_SIZE)) {
            st.log = None;
            azos_records::kerr!("[AHCI] port {}: NCQ error, and its log could not be read (task file {:#06x}): {} command(s) failed",
                self.port, tfd & 0xFFFF, log.held.count_ones());
            st.end(log.held, HwStatus::Io);
            if !self.restart_port() {
                self.latch_dead("port restart failed", false);
                st.end_all(HwStatus::Io);
            }
            return After::Nothing;
        }
        if !over {
            if self.stall.expired(t, log.deadline, log.credit) {
                azos_records::kerr!("[AHCI] port {}: the NCQ error log was not read in time", self.port);
                let first = log.held.trailing_zeros() as usize;
                let lba = if log.held != 0 { st.cmd[first].lba } else { 0 };
                return self.on_timeout(st, 0, lba, Self::waited_ms(self.b.identify_us, log.deadline, t));
            }
            return After::Nothing;
        }
        azos_dma::order::io_rmb();
        st.log = None;
        // First dword: byte 0 (NQ, tag), byte 2 (status), byte 3 (error).
        let d0 = get32(self.cl_va + IB_OFF);
        let (b0, status, error) = (d0 as u8, (d0 >> 16) as u8, (d0 >> 24) as u8);
        let tag = (b0 & NCQ_LOG_TAG) as usize;
        let named = b0 & NCQ_LOG_NQ == 0 && log.held >> tag & 1 != 0;
        let culprit = if named { 1u32 << tag } else { log.held };
        let fault = (error as u32) << 8 | status as u32;
        let crc = named && link_fault(fault);
        st.end(culprit, if crc { HwStatus::Reset } else if named { task_file_fault(fault) } else { HwStatus::Io });
        let (mut again, mut lost) = (0u32, 0u32);
        for k in bits(log.held & !culprit) {
            if st.cmd[k].retried {
                lost |= 1 << k;
            } else {
                st.cmd[k].retried = true;
                again |= 1 << k;
            }
        }
        st.end(lost, HwStatus::Io);
        st.armed |= again;
        if named {
            azos_records::kerr!("[AHCI] port {}: NCQ error on tag {} (status {:#04x}, error {:#04x}): it failed, {} issued again, {} failed twice",
                self.port, tag, status, error, again.count_ones(), lost.count_ones());
        } else {
            azos_records::kerr!("[AHCI] port {}: NCQ error the log does not name (byte 0 {:#04x}): {} command(s) failed",
                self.port, b0, culprit.count_ones());
        }
        if crc {
            // Nothing is in the disk: what the error stopped is armed, and goes out once the link is back.
            self.restarting.store(true, Ordering::Release);
            return After::Restart { link: true };
        }
        After::Nothing
    }
}

/// BIOS/OS handoff (AHCI 1.3 §10.6.3): ask, and wait for the firmware to let go.
fn bios_handoff<R: Mmio>(r: &R, b: &Budgets) -> Result<(), AhciError> {
    if r.read32(REG_CAP2) & CAP2_BOH == 0 || r.read32(REG_BOHC) & BOHC_BOS == 0 {
        return Ok(());
    }
    r.write32(REG_BOHC, r.read32(REG_BOHC) | BOHC_OOS);
    if wait_for(b.handoff_us, || r.read32(REG_BOHC) & (BOHC_BOS | BOHC_BB) == 0) {
        Ok(())
    } else {
        Err(AhciError::Handoff)
    }
}

/// Stop, point at `cl_bus`, then the FIS receiver, then the device (AHCI 1.3 §10.1.2). Quiet for `absent_us` is empty. The receiver stays on if a disk answered.
fn probe_port<R: Mmio>(p: &Port<'_, R>, cl_bus: u64, b: &Budgets, hard: bool) -> Probe {
    if !p.stop(b) {
        return Probe::Stuck;
    }
    if probe_stopped_port(p, cl_bus, b, hard) {
        return Probe::Disk;
    }
    // Quiet again, so the FIS receiver is not writing memory that goes back.
    if p.stop(b) { Probe::Empty } else { Probe::Stuck }
}

/// A disk, nothing, or a port that would not stop (its DMA may still be running).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Probe {
    Disk,
    Empty,
    Stuck,
}

fn probe_stopped_port<R: Mmio>(p: &Port<'_, R>, cl_bus: u64, b: &Budgets, hard: bool) -> bool {
    let clb = cl_bus + CL_OFF as u64;
    let fb = cl_bus + FB_OFF as u64;
    p.wr(P_CLB, clb as u32);
    p.wr(P_CLBU, (clb >> 32) as u32);
    p.wr(P_FB, fb as u32);
    p.wr(P_FBU, (fb >> 32) as u32);
    p.wr(P_SERR, 0xFFFF_FFFF);
    let cmd = p.rd(P_CMD);
    // Power on where cold-presence says we own the slot, spin up, and receive FISes so the signature has somewhere to land.
    p.wr(P_CMD, cmd | CMD_SUD | CMD_FRE | if cmd & CMD_CPD != 0 { CMD_POD } else { 0 });
    // After an HBA reset the disk is reset too. Whether `GHC.HR` did that is the HBA's business, and a disk that kept old commands would meet the new tags.
    if hard && !p.comreset(b) {
        return false;
    }
    let live = || p.link_live();
    let start = now();
    let absent_ticks = b.absent_us.saturating_mul(azos_time::TIMER_FREQ) / 1_000_000;
    // Nothing, or an offline device, for `absent_us` is empty. A device seen without a link yet gets the whole `link_us`.
    if !wait_for(b.link_us, || {
        live() || (p.rd(P_SSTS) & SSTS_DET_MASK != SSTS_DET_DETECTED && now().saturating_sub(start) >= absent_ticks)
    }) || !live()
    {
        return false;
    }
    // Still in power-on reset: BSY, and no signature yet.
    wait_for(b.ready_us, || p.rd(P_TFD) & (TFD_BSY | TFD_DRQ) == 0 && p.rd(P_SIG) != SIG_UNSET)
        && p.rd(P_SIG) == SIG_ATA
}

impl<R: Mmio + Sync> HwQueue for Ahci<R> {
    fn caps(&self) -> HwCaps {
        HwCaps {
            sectors: self.sectors,
            block_shift: self.ident.block_shift,
            max_sectors: XFER_SECTORS as u32,
            // 0 without TRIM: the layer refuses a discard.
            max_discard_sectors: if self.trim { self.trim_max() } else { 0 },
            fua: self.fua,
        }
    }

    fn name(&self) -> Option<DiskName> {
        let id = DiskId::serial(&self.ident.serial).or_else(|| DiskId::wwn(&self.ident.wwn))?;
        Some(DiskName { path: DiskPath::Pci { function: self.function?, port: Some(self.port) }, id })
    }

    /// One no command has met yet counts too. The COMINIT of a reset of ours does not.
    fn arrivals(&self) -> u32 {
        let ours = self.recovery.resetting() || self.restarting.load(Ordering::Acquire);
        let unmet = !ours && self.port_regs().rd(P_SERR) & SERR_DIAG_X != 0;
        self.arrived.load(Ordering::Acquire).wrapping_add(unmet as u32)
    }

    fn own_erase(&self) -> Option<&dyn OwnErase> {
        self.ident.sanitize.map(|_| self as &dyn OwnErase)
    }

    fn cpu(&self) -> usize {
        azos_arch::Cpu::hart_id(&azos_arch::ARCH)
    }

    fn claim(&self) -> Claim {
        // One slot stays free for an urgent command, which the disk then takes before the ones it has.
        self.claim_leaving((self.tells_urgent() && self.slots > 1) as u32)
    }

    fn claim_urgent(&self) -> Claim {
        let c = self.claim_leaving(0);
        if let (Claim::Tag(k), true) = (c, self.tells_urgent()) {
            self.urgent.fetch_or(1 << k, Ordering::Relaxed);
        }
        c
    }

    fn start(&self, tag: u8, cmd: &HwCmd<'_>) -> Result<(), ()> {
        let k = tag as usize;
        if k >= self.slots || self.claimed.load(Ordering::Acquire) >> k & 1 == 0 || !self.recovery.live() {
            return Err(());
        }
        // FUA belongs to a write. A flush or discard that carries it is a layer bug.
        if cmd.fua && cmd.op != HwOp::Write && !cfg!(feature = "ahci-no-guards-canary") {
            return Err(());
        }
        let (fis, write, bytes, optional, budget_us, queued) = match cmd.op {
            HwOp::Read | HwOp::Write => {
                let (lba, blocks) = cmd.blocks(self.ident.block_shift).ok_or(())?;
                let bytes = cmd.sectors as usize * SECTOR_SIZE;
                let write = cmd.op == HwOp::Write;
                if cmd.sectors == 0
                    || cmd.sectors as usize > XFER_SECTORS
                    || cmd.lba.checked_add(cmd.sectors as u64).is_none_or(|end| end > self.sectors)
                    || (write && cmd.segs.iter().map(|s| s.len()).sum::<usize>() != bytes)
                    || (cmd.fua && !(write && self.fua))
                {
                    return Err(());
                }
                if write {
                    let mut off = 0;
                    for s in cmd.segs {
                        self.stage_in(k, off, s);
                        off += s.len();
                    }
                }
                let fis = if self.ncq {
                    let fis = fpdma_fis(write, lba, blocks, tag, cmd.fua);
                    if self.urgent.load(Ordering::Relaxed) >> k & 1 != 0 { at_high_priority(fis) } else { fis }
                } else {
                    let c = match (write, cmd.fua) {
                        (false, _) => ATA_READ_DMA_EXT,
                        (true, false) => ATA_WRITE_DMA_EXT,
                        (true, true) => ATA_WRITE_DMA_FUA_EXT,
                    };
                    h2d_fis(c, lba, blocks)
                };
                (fis, write, bytes, false, self.b.io_us, self.ncq)
            }
            HwOp::Flush if self.flush_ext => {
                (h2d_fis(ATA_FLUSH_CACHE_EXT, 0, 0), false, 0, cfg!(feature = "ahci-flush-lie-canary"), self.b.flush_us, false)
            }
            HwOp::Flush if self.ident.flush && !cfg!(feature = "ahci-flush-lie-canary") => {
                (h2d_fis(ATA_FLUSH_CACHE, 0, 0), false, 0, false, self.b.flush_us, false)
            }
            HwOp::Flush => {
                // No flush command: done without touching the HBA. Cache off is `Unsupported`. Cache on holds data that cannot be written back, so the sync fails.
                let mut st = self.st.lock();
                let cached = self.ident.write_cache && !cfg!(feature = "ahci-flush-lie-canary");
                if cached {
                    azos_records::kerr!("[AHCI] port {}: the disk has a write cache and no flush command", self.port);
                }
                st.end(1 << k, if cached { HwStatus::Io } else { HwStatus::Unsupported });
                self.publish(&st);
                return Ok(());
            }
            HwOp::Discard if self.trim => {
                let (lba, blocks) = cmd.blocks(self.ident.block_shift).ok_or(())?;
                if cmd.sectors == 0
                    || cmd.sectors > self.trim_max()
                    || cmd.lba.checked_add(cmd.sectors as u64).is_none_or(|end| end > self.sectors)
                {
                    return Err(());
                }
                let mut ranges = [0u8; SECTOR_SIZE];
                trim_ranges(lba, blocks, &mut ranges);
                self.stage_in(k, 0, &ranges);
                // TRIM may erase before it answers, so it gets the flush budget.
                (dsm_trim_fis(), true, SECTOR_SIZE, true, self.b.flush_us, false)
            }
            HwOp::Discard => return Err(()),
        };
        self.arm(k, &fis, Cmd { queued, write, optional, fua: cmd.fua, bytes: bytes as u32, budget_us, lba: cmd.lba, ..NO_CMD })
    }

    fn reap(&self, out: &mut [HwDone; HW_TAGS_MAX]) -> usize {
        if self.in_queued.load(Ordering::Acquire) | self.in_single.load(Ordering::Acquire) | self.ready.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let mut st = self.st.lock();
        match self.outcome(&mut st) {
            After::Nothing => {}
            After::Reset { late, lba, waited_ms } => {
                // Reset before the layer hears of commands the device held. Slots it is about to release must not be claimed during the reset (`claim` answers `Busy`).
                self.publish(&st);
                drop(st);
                self.reset_and_resume(late, lba, waited_ms);
                st = self.st.lock();
            }
            After::Latch => {
                // Reset the HBA, which stops its DMA, before the layer hears.
                self.publish(&st);
                drop(st);
                self.latch_dead("command timeout, resets spent", true);
                st = self.st.lock();
            }
            After::Restart { link } => {
                // The waits take milliseconds, so not under `st`. Every `start` and `reap` takes that lock.
                self.publish(&st);
                drop(st);
                let ok = if link { self.relink() } else { self.restart_port() };
                if !ok {
                    self.latch_dead("port restart failed", false);
                }
                // Under the lock: its release puts the restart's register writes ahead of the next command's.
                st = self.st.lock();
                self.restarting.store(false, Ordering::Release);
                if !ok {
                    st.end_all(HwStatus::Io);
                }
            }
        }
        self.kick(&mut st);
        let mut n = 0;
        for k in bits(st.done) {
            out[n] = HwDone { tag: k as u8, status: st.status[k], again: false };
            n += 1;
        }
        st.done = 0;
        self.publish(&st);
        n
    }

    fn copy_out(&self, tag: u8, off: usize, dst: &mut [u8]) {
        let k = tag as usize;
        let in_slot = off.checked_add(dst.len()).is_some_and(|end| end <= XFER_BYTES);
        if (k >= self.slots || !in_slot) && !cfg!(feature = "ahci-no-guards-canary") {
            return;
        }
        // SAFETY: the HBA has finished the command and the slot is the caller's until `release`.
        // `off + dst.len()` stays inside the slot's staging run.
        unsafe { core::ptr::copy_nonoverlapping((self.bounce_va[k] + off) as *const u8, dst.as_mut_ptr(), dst.len()) }
    }

    fn release(&self, tag: u8) {
        // A dead driver answers `Dead` to every claim, so the slot is not reused. A command the HBA could not recall may still write the pages. After a reset that brought the disk back, the engine was stopped.
        if (tag as usize) < self.slots || cfg!(feature = "ahci-no-guards-canary") {
            self.urgent.fetch_and(!(1u32 << tag), Ordering::Relaxed);
            self.claimed.fetch_and(!(1u32 << tag), Ordering::AcqRel);
        }
    }

    fn wait(&self, until_ns: u64) -> bool {
        if !self.irq {
            return false;
        }
        if !self.sleep.load(Ordering::Acquire) {
            return false;
        }
        let tid = azos_sync::wait_seam::current();
        if tid == 0 {
            return false;
        }
        let answered = || {
            let p = self.port_regs();
            let (q, s) = (self.in_queued.load(Ordering::Acquire), self.in_single.load(Ordering::Acquire));
            self.events.load(Ordering::Acquire) != 0
                || self.ready.load(Ordering::Acquire) != 0
                || p.rd(P_IS) != 0
                || (s != 0 && p.rd(P_CI) & s != s)
                || (q != 0 && p.rd(P_SACT) & q != q)
        };
        // Re-check after listing the waiter. A completion whose interrupt came first woke nobody.
        self.waiter.park(
            tid,
            || !self.recovery.live() || answered(),
            || {
                let s = azos_sync::wait_seam::block_until(ns_to_ticks(until_ns));
                if s {
                    self.slept.fetch_add(1, Ordering::Relaxed);
                    if self.irq_watch.silent(self.taken.load(Ordering::Relaxed), azos_time::now(), azos_time::TIMER_FREQ, || self.recovery.live() && answered()) {
                        azos_records::kwarn!("[AHCI] {}", SILENT_DISK);
                    }
                }
                s
            },
        )
    }
}

impl<R: Mmio + Sync> OwnErase for Ahci<R> {
    fn begin(&self) -> Result<(), BlockError> {
        let how = self.ident.sanitize.ok_or(BlockError::Unsupported)?;
        // Bit 0 of the status: the disk refused it.
        let taken = self.ask_disk(&sanitize_fis(how)).is_some_and(|d2h| d2h[0] == 0x34 && d2h[2] & 1 == 0);
        taken.then_some(()).ok_or(BlockError::Io)
    }

    fn look(&self) -> Option<EraseStep> {
        sanitize_step(&self.ask_disk(&sanitize_status_fis(false))?)
    }

    fn give_up(&self) {
        let _ = self.ask_disk(&sanitize_status_fis(true));
    }
}

impl<R: Mmio + Sync> Ahci<R> {
    /// Run a command without data and wait for it: the register FIS it ended with, an error's too. `None`: it did not end.
    /// Nobody else may have a command in the disk, for this takes what `reap` reports.
    fn ask_disk(&self, fis: &[u8; 20]) -> Option<[u8; 20]> {
        let Claim::Tag(tag) = self.claim_leaving(0) else { return None };
        let k = tag as usize;
        self.forget_d2h();
        // `optional`: a disk that aborts it is no fault worth a line.
        let sent = self.arm(k, fis, Cmd { optional: true, budget_us: self.b.flush_us, ..NO_CMD });
        let ended = sent.is_ok().then(|| loop {
            let mut out = [HwDone { tag: 0, status: HwStatus::Ok, again: false }; HW_TAGS_MAX];
            let n = self.reap(&mut out);
            if let Some(d) = out[..n].iter().find(|d| d.tag == tag) {
                break d.status;
            }
            if !self.wait(crate::queue::now_ns().saturating_add(1_000_000)) {
                core::hint::spin_loop();
            }
        });
        let d2h = ended.filter(|s| !matches!(s, HwStatus::Timeout | HwStatus::Reset)).map(|_| self.last_d2h());
        self.release(tag);
        d2h
    }
}

impl<R: Mmio> Ahci<R> {
    /// So that [`last_d2h`](Self::last_d2h) is no earlier command's.
    fn forget_d2h(&self) {
        put32(self.cl_va + D2H, 0);
        sync_for_device(self.dma, self.cl_va + D2H, 20, Direction::Bidirectional);
    }

    /// The last register FIS the disk sent; zeros since [`forget_d2h`](Self::forget_d2h).
    fn last_d2h(&self) -> [u8; 20] {
        sync_for_cpu(self.dma, self.cl_va + D2H, 20, Direction::FromDevice);
        let mut fis = [0; 20];
        for (i, d) in fis.chunks_exact_mut(4).enumerate() {
            d.copy_from_slice(&get32(self.cl_va + D2H + 4 * i).to_le_bytes());
        }
        fis
    }

    /// Give slot `k`'s command `c` to the port. The caller has the slot, and has staged what it writes.
    fn arm(&self, k: usize, fis: &[u8; 20], c: Cmd) -> Result<(), ()> {
        let prdtl = self.build_slot(k, fis, c.bytes as usize).ok_or(())?;
        let mut st = self.st.lock();
        if !self.recovery.live() {
            return Err(());
        }
        let seq = st.next_seq;
        st.next_seq = seq.wrapping_add(1);
        st.cmd[k] = Cmd { prdtl, seq, ..c };
        st.armed |= 1 << k;
        self.kick(&mut st);
        self.publish(&st);
        Ok(())
    }

    /// Copy `src` into slot `k`'s staging run from byte `off`.
    fn stage_in(&self, k: usize, off: usize, src: &[u8]) {
        // SAFETY: slot `k` is this caller's, holds nothing in the device, and `start` checked `off + src.len() <= XFER_BYTES`.
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), (self.bounce_va[k] + off) as *mut u8, src.len()) }
    }
}

// `cfg(feature = "ahci")`: the host test builds its own `Ahci` over a model.

/// The cell of the one controller: it holds a controller from the start of its bind, and keeps it only if the bind took it.
#[cfg(any(feature = "ahci", test))]
pub(crate) struct Slot<T> {
    cell: core::cell::UnsafeCell<core::mem::MaybeUninit<T>>,
    full: AtomicBool,
}

// SAFETY: one writer at a time (the one whose `put` found the cell empty), readers only of a value they saw published after its
// write; a value is shared between harts (`Sync`) and may be dropped on another one than wrote it (`Send`).
#[cfg(any(feature = "ahci", test))]
unsafe impl<T: Send + Sync> Sync for Slot<T> {}

#[cfg(any(feature = "ahci", test))]
impl<T> Slot<T> {
    pub(crate) const fn new() -> Self {
        Self { cell: core::cell::UnsafeCell::new(core::mem::MaybeUninit::uninit()), full: AtomicBool::new(false) }
    }

    /// Write `v` into the empty cell. A full one is never written over: `v` comes back.
    pub(crate) fn put(&'static self, v: T) -> Result<&'static T, T> {
        if self.full.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return Err(v);
        }
        // SAFETY: the exchange made this the cell's only writer, and an empty cell has no reference into it left (`bind_published`).
        let c: &'static T = unsafe { &mut *self.cell.get() }.write(v);
        Ok(c)
    }
}

/// The value in `slot` once `up` publishes it: what an interrupt arm reads.
#[cfg(any(feature = "ahci", test))]
pub(crate) fn published<T>(slot: &'static Slot<T>, up: &AtomicBool) -> Option<&'static T> {
    // SAFETY: `up` is set only after `put` wrote a value that a bind took, and such a value is never dropped.
    up.load(Ordering::Acquire).then(|| unsafe { (*slot.cell.get()).assume_init_ref() })
}

/// Put `v` in `slot` and offer it to `bind`; `up` publishes it only once `bind` took it. A refused one is torn down and dropped
/// before this answers: it was never published, so no interrupt arm can be inside it, and nothing waits for one to leave.
///
/// # Safety
/// The caller is the only writer of `up`, and `bind` keeps the reference only when it answers `true`.
#[cfg(any(feature = "ahci", test))]
pub(crate) unsafe fn bind_published<T>(
    slot: &'static Slot<T>,
    up: &AtomicBool,
    v: T,
    bind: impl FnOnce(&'static T) -> bool,
    teardown: impl Fn(&T),
) -> bool {
    let c = match slot.put(v) {
        Ok(c) => c,
        Err(v) => {
            teardown(&v);
            return false;
        }
    };
    // Canary `ahci-up-before-bind-canary`: published while the bind may still refuse it, so an arm can hold what is dropped.
    if cfg!(feature = "ahci-up-before-bind-canary") {
        up.store(true, Ordering::Release);
    }
    if bind(c) {
        up.store(true, Ordering::Release);
        return true;
    }
    up.store(false, Ordering::Release);
    teardown(c);
    // SAFETY: `put` wrote it and this call is its writer; it was never published and `bind` refused it, so no reference is left.
    unsafe { (*slot.cell.get()).assume_init_drop() };
    slot.full.store(false, Ordering::Release);
    false
}

/// The one controller, written by [`attach`], read by the interrupt arm.
#[cfg(feature = "ahci")]
static CONTROLLER: Slot<Ahci<azos_drvkit::Window>> = Slot::new();
#[cfg(feature = "ahci")]
static CLAIMED: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "ahci")]
static UP: AtomicBool = AtomicBool::new(false);
/// The vector [`msi_irq`] answers for. None: the controller is polled.
#[cfg(feature = "ahci")]
static VECTOR: azos_drv_base::kit_irq::OneVector = azos_drv_base::kit_irq::OneVector::new();

/// `token` goes back to the pool: the controller that answered for it, if any, no longer does.
#[cfg(feature = "ahci")]
pub fn disarm(token: u32) {
    VECTOR.give_back(token);
}

/// Bring the HBA at `abar` (mapped BAR 5) up as the boot block device, after PCI enumeration and before `blkdev::init`.
/// `dma_mask` is the top DMA address (`u64::MAX` for none). `msi_token` is what the interrupt path passes to [`msi_irq`], or `None` to poll. `requester_id` names the DMA domain.
///
/// # Safety
/// `abar` is the HBA's ABAR (BAR 5), mapped for the life of the kernel over its `abar_len` bytes.
#[cfg(feature = "ahci")]
pub unsafe fn attach(abar: usize, abar_len: u64, dma_mask: u64, requester_id: Option<u32>, msi_token: Option<u32>) -> Result<(), AhciError> {
    let taken = crate::queue::bound().is_some();
    let ask = crate::boot_part::worth_asking(requester_id, taken);
    // Beside a boot disk that is up, this HBA's first disk is a data disk.
    let spare = || crate::queue::bound().is_some() && crate::data_disks::room();
    if !ask && !spare() {
        return Err(if taken { AhciError::Taken } else { AhciError::NotBootDisk });
    }
    if CLAIMED.swap(true, Ordering::AcqRel) {
        crate::boot_part::note_unasked();
        return Err(AhciError::Taken);
    }
    // Before the HBA can interrupt: the arm that recognises its token.
    VECTOR.arm(msi_token);
    // SAFETY: the caller's contract: `abar` is the mapped ABAR.
    let window = unsafe { azos_drvkit::Window::new(abar) };
    let dma = azos_dma::registry::domain_for(requester_id);
    if !dma.coherent() {
        azos_records::kprintln!("[AHCI] DMA is not cache-coherent: the command structures and staging pages are synced around every command");
    }
    // A loader that named a partition but no port of this HBA: every disk on it is asked.
    let which = match crate::boot_part::expected() {
        None => Which::First,
        // The port counts only on the function the loader named.
        Some(b) => b.function.and(b.port).map_or(Which::Every, Which::Port),
    };
    let up = if ask {
        Ahci::attach_asked(window, abar_len, dma_mask, dma, msi_token.is_some(), Budgets::DEFAULT, which, |disk| match disk {
            Some(a) => crate::boot_part::ask_queue(requester_id, a),
            None => {
                crate::boot_part::note_unasked();
                false
            }
        })
    } else {
        Err(AhciError::NotBootDisk)
    };
    let (up, boot) = match up {
        Err(AhciError::NotBootDisk) if spare() => (Ahci::attach(window, abar_len, dma_mask, dma, msi_token.is_some(), Budgets::DEFAULT), false),
        up => (up, true),
    };
    let done = match up {
        Ok(mut a) => {
            a.function = requester_id;
            let bind = |c: &'static Ahci<azos_drvkit::Window>| {
                let dev = crate::queue::Bound::Ahci(c);
                if boot { crate::queue::bind(dev).is_ok() } else { crate::blkdev::data_disk(dev) }
            };
            // SAFETY: `CLAIMED` makes this the only writer of `CONTROLLER` and `UP`. `queue::bind` and `data_disk` keep the
            // device only when they answer that they took it.
            if unsafe { bind_published(&CONTROLLER, &UP, a, bind, |c: &Ahci<azos_drvkit::Window>| c.teardown()) } {
                return Ok(());
            }
            Err(AhciError::Taken)
        }
        Err(e) => Err(e),
    };
    VECTOR.arm(None);
    CLAIMED.store(false, Ordering::Release);
    done
}

#[cfg(feature = "ahci")]
fn controller() -> Option<&'static Ahci<azos_drvkit::Window>> {
    published(&CONTROLLER, &UP)
}

/// `true` once a disk is up and `blkdev` routes block I/O here.
#[cfg(feature = "ahci")]
pub fn active() -> bool {
    UP.load(Ordering::Acquire)
}

/// Let the waiters sleep. Call once the scheduler exists. No controller means nothing happens.
#[cfg(feature = "ahci")]
pub fn enable_irq_sleep() {
    if let Some(c) = controller() {
        c.enable_sleep();
    }
}

/// `true` once completions are taken by interrupt and waiters may sleep.
#[cfg(feature = "ahci")]
pub fn irq_mode() -> bool {
    controller().is_some_and(|c| c.irq_mode())
}

/// `(interrupts taken, waits that slept)`.
#[cfg(feature = "ahci")]
pub fn irq_counts() -> (u32, u32) {
    controller().map_or((0, 0), |c| c.irq_counts())
}

/// Waits that ended before their interrupt ([`IrqWatch::late`]).
#[cfg(feature = "ahci")]
pub fn irq_late() -> u32 {
    controller().map_or(0, |c| c.irq_late())
}

/// [`Ahci::queue_counts`]. Zeros without a controller.
#[cfg(feature = "ahci")]
pub fn queue_counts() -> (usize, u32, u32, u32) {
    controller().map_or((0, 0, 0, 0), |c| c.queue_counts())
}

/// The vector the controller armed: what [`msi_irq`] answers for.
#[cfg(feature = "ahci")]
pub fn msi_token() -> Option<u32> {
    VECTOR.token()
}

/// MSI arm for `token`, interrupt context, any CPU. `None` if it is not this controller. Otherwise [`Ahci::irq`], and an MSI needs no further acknowledge.
#[cfg(feature = "ahci")]
pub fn msi_irq(token: u32) -> Option<bool> {
    if !VECTOR.is(token) {
        return None;
    }
    // Before a disk is taken the bring-up polls: the causes stay in the port for it.
    Some(controller().is_some_and(|c| c.irq()))
}
