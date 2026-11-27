// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! GICv3 redistributor LPI tables and ITS command encodings. Numbers only.

pub const LPI_INTID_BASE: u32 = 8192;

/// `GICR_PROPBASER.IDbits`. 13 is the floor the LPI range needs.
pub const LPI_ID_BITS: u8 = 13;

/// `2^(id_bits+1)` bytes. 16 KiB when `id_bits` is 13.
pub const fn lpi_prop_table_size(id_bits: u8) -> usize {
    1usize << (id_bits as u32 + 1)
}

pub const GICR_CTLR_ENABLE_LPIS: u32 = 1 << 0;
/// `GICR_CTLR.RWP` (bit 3). PROPBASER/PENDBASER are not latched until this clears.
pub const GICR_CTLR_RWP: u32 = 1 << 3;

pub const GICR_PROPBASER_OFF: usize = 0x0070;
pub const GICR_PENDBASER_OFF: usize = 0x0078;

/// `GIC_BASER_CACHE_RaWaWb`: Normal, Read-allocate, Write-allocate, Write-Back.
pub const BASER_CACHE_RAWAWB: u64 = 0b111;

pub const BASER_SHAREABILITY_INNER: u64 = 0b01;

/// One LPI configuration table, written the same on every redistributor. Address is `[51:12]` (4 KiB).
pub const fn propbaser_value(phys_base: u64, id_bits: u8) -> u64 {
    (phys_base & 0x000f_ffff_ffff_f000)
        | (BASER_CACHE_RAWAWB << 7)
        | (BASER_SHAREABILITY_INNER << 10)
        | (id_bits as u64 & 0x1f)
}

/// One pending bitmap per redistributor. Sharing one aliases the other PE's deliveries.
/// Address `[51:16]` is 64 KiB, not PROPBASER's 4 KiB `[51:12]` — the canary for one shared mask.
/// `ptz`: this driver zeroes the table itself.
pub const fn pendbaser_value(phys_base: u64, ptz: bool) -> u64 {
    const PTZ_BIT: u64 = 1 << 62;
    (phys_base & 0x000f_ffff_ffff_0000)
        | (BASER_CACHE_RAWAWB << 7)
        | (BASER_SHAREABILITY_INNER << 10)
        | if ptz { PTZ_BIT } else { 0 }
}


/// Inclusive bit range. `hi == 63` avoids `1u64 << 64`, which panics in debug.
pub const fn genmask(hi: u32, lo: u32) -> u64 {
    debug_assert!(hi < 64 && lo <= hi);
    if hi == 63 {
        !0u64 << lo
    } else {
        ((1u64 << (hi + 1)) - 1) & !((1u64 << lo) - 1)
    }
}


pub const fn typer_plpis(typer: u64) -> bool {
    typer & 1 != 0
}
/// `GITS_TYPER.PTA` (bit 19). 0: Processor Number (`GICR_TYPER` `[23:8]`). 1: redistributor physical base.
pub const fn typer_pta(typer: u64) -> bool {
    typer & (1 << 19) != 0
}
/// `GITS_TYPER.HCC` `[31:24]`. 0: the Collections table has to be built.
pub const fn typer_hcc(typer: u64) -> u8 {
    ((typer >> 24) & 0xff) as u8
}

pub const GITS_CMD_MOVI: u8 = 0x01;
pub const GITS_CMD_INT: u8 = 0x03;
pub const GITS_CMD_CLEAR: u8 = 0x04;
pub const GITS_CMD_SYNC: u8 = 0x05;
pub const GITS_CMD_MAPD: u8 = 0x08;
pub const GITS_CMD_MAPC: u8 = 0x09;
pub const GITS_CMD_MAPTI: u8 = 0x0a;
pub const GITS_CMD_MAPI: u8 = 0x0b;
pub const GITS_CMD_INV: u8 = 0x0c;
pub const GITS_CMD_INVALL: u8 = 0x0d;
pub const GITS_CMD_MOVALL: u8 = 0x0e;
pub const GITS_CMD_DISCARD: u8 = 0x0f;


pub type ItsCommand = [u64; 4];

/// ITT address is `[51:8]` (256-byte). A low byte is dropped, not rejected.
pub const fn cmd_mapd(dev: u32, id_bits_minus1: u8, itt_addr: u64, valid: bool) -> ItsCommand {
    let dw0 = (GITS_CMD_MAPD as u64 & genmask(7, 0)) | (((dev as u64) << 32) & genmask(63, 32));
    let dw1 = (id_bits_minus1 as u64) & genmask(4, 0);
    let dw2 = (itt_addr & genmask(51, 8)) | if valid { genmask(63, 63) } else { 0 };
    [dw0, dw1, dw2, 0]
}

/// `target`'s low 16 bits must already be zero. Masking `[51:16]` does not shift them.
pub const fn cmd_mapc(col: u16, target: u64, valid: bool) -> ItsCommand {
    let dw0 = GITS_CMD_MAPC as u64 & genmask(7, 0);
    let dw2 = ((col as u64) & genmask(15, 0))
        | (target & genmask(51, 16))
        | if valid { genmask(63, 63) } else { 0 };
    [dw0, 0, dw2, 0]
}

/// `phys_id` is at least [`LPI_INTID_BASE`].
pub const fn cmd_mapti(dev: u32, event_id: u32, phys_id: u32, col: u16) -> ItsCommand {
    let dw0 = (GITS_CMD_MAPTI as u64 & genmask(7, 0)) | (((dev as u64) << 32) & genmask(63, 32));
    let dw1 = ((event_id as u64) & genmask(31, 0)) | (((phys_id as u64) << 32) & genmask(63, 32));
    let dw2 = (col as u64) & genmask(15, 0);
    [dw0, dw1, dw2, 0]
}


pub const fn cmd_invall(col: u16) -> ItsCommand {
    let dw0 = GITS_CMD_INVALL as u64 & genmask(7, 0);
    let dw2 = (col as u64) & genmask(15, 0);
    [dw0, 0, dw2, 0]
}


const fn cmd_dev_event(opcode: u8, dev: u32, event_id: u32) -> ItsCommand {
    let dw0 = (opcode as u64 & genmask(7, 0)) | (((dev as u64) << 32) & genmask(63, 32));
    let dw1 = (event_id as u64) & genmask(31, 0);
    [dw0, dw1, 0, 0]
}
pub const fn cmd_inv(dev: u32, event_id: u32) -> ItsCommand {
    cmd_dev_event(GITS_CMD_INV, dev, event_id)
}
pub const fn cmd_clear(dev: u32, event_id: u32) -> ItsCommand {
    cmd_dev_event(GITS_CMD_CLEAR, dev, event_id)
}
pub const fn cmd_discard(dev: u32, event_id: u32) -> ItsCommand {
    cmd_dev_event(GITS_CMD_DISCARD, dev, event_id)
}

/// Drain `target`'s redistributor. Completion is `GITS_CREADR` moving past this command.
pub const fn cmd_sync(target: u64) -> ItsCommand {
    let dw0 = GITS_CMD_SYNC as u64 & genmask(7, 0);
    let dw2 = target & genmask(51, 16);
    [dw0, 0, dw2, 0]
}

/// `PTA == 0`: Processor Number in `[51:16]`. Low 16 bits stay zero.
pub const fn collection_target_cpu_number(cpu_number: u16) -> u64 {
    (cpu_number as u64) << 16
}

/// `PTA == 1`: `RD_base` is already 64 KiB aligned, so bits `[15:0]` are zero.
pub const fn collection_target_rdbase(rd_phys_base: u64) -> u64 {
    rd_phys_base
}

/// Same `0b111` as `GICR_*BASER`, but `GITS_CBASER` / `GITS_BASERn` place it at bit 59, not bit 7.


/// GICv3 §5.1.1: priority `[7:2]`, bit 1 RES1 (written 0 here), bit 0 = Enable. A zero byte is disabled (the redistributor drops it). PMR is 0xFF, so 0xA0 is never masked.
pub const LPI_DEFAULT_PRIORITY: u8 = 0xA0;
pub const fn lpi_config_byte(priority: u8, enabled: bool) -> u8 {
    (priority & 0xFC) | if enabled { 1 } else { 0 }
}

pub const BASER_TYPE_DEVICE: u8 = 1;
pub const BASER_TYPE_COLLECTION: u8 = 4;

/// `GITS_BASERn.Type` `[58:56]`. The slot is hardware-fixed. Index 0 is not Devices.
pub const fn baser_type(reg: u64) -> u8 {
    ((reg >> 56) & 0x7) as u8
}
/// `EntrySize` `[52:48]` plus one. Read-only. Size the table from this.
pub const fn baser_entry_size(reg: u64) -> u32 {
    (((reg >> 48) & 0x1f) as u32) + 1
}

/// Keep `Type` / `EntrySize` / `Indirect` from the reset value. `phys_base` is 4 KiB aligned.
pub const fn baser_value(existing: u64, phys_base: u64, n_pages_minus1: u8, valid: bool) -> u64 {
    let preserved = existing & (genmask(62, 62) | genmask(58, 48)); // Indirect, Type, EntrySize
    preserved
        | (BASER_CACHE_RAWAWB << 59)
        | (BASER_SHAREABILITY_INNER << 10)
        | (phys_base & genmask(47, 12))
        | (n_pages_minus1 as u64 & genmask(7, 0))
        | if valid { genmask(63, 63) } else { 0 }
}


pub const fn cbaser_value(phys_base: u64, n_pages_minus1: u8, valid: bool) -> u64 {
    (BASER_CACHE_RAWAWB << 59)
        | (BASER_SHAREABILITY_INNER << 10)
        | (phys_base & genmask(51, 12))
        | (n_pages_minus1 as u64 & genmask(7, 0))
        | if valid { genmask(63, 63) } else { 0 }
}

/// Control frame is 64 KiB. The translator is `+0x40` in the next frame.
pub const fn translater_address(its_base: usize) -> usize {
    its_base + 0x1_0000 + 0x0040
}


pub const fn msi_target(its_base: usize, event_id: u32) -> (u64, u32) {
    (translater_address(its_base) as u64, event_id)
}


pub mod regs {
    pub const GITS_CTLR: usize = 0x0000;
    pub const GITS_TYPER: usize = 0x0008;
    pub const GITS_CBASER: usize = 0x0080;
    pub const GITS_CWRITER: usize = 0x0088;
    pub const GITS_CREADR: usize = 0x0090;
    pub const GITS_BASER0: usize = 0x0100;
    pub const GITS_CTLR_ENABLE: u32 = 1 << 0;
    pub const GITS_CTLR_QUIESCENT: u32 = 1 << 31;
}
