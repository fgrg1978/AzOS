// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! GICv3 redistributor LPI tables and ITS command encodings. Numbers only.

pub const LPI_INTID_BASE: u32 = 8192;

/// Priority of every line the kernel does not rank. Lower values are signalled first.
pub const LINE_PRIORITY: u8 = 0xA0;
/// The console's line. A UART that sends at once holds it for as long as there is text, and of two pending lines with one priority a GIC
/// may signal the lower INTID every time: the disk and the network would wait for the text to end.
pub const CONSOLE_PRIORITY: u8 = 0xB0;

/// `GICR_PROPBASER.IDbits`. 13 is the floor the LPI range needs.
pub const LPI_ID_BITS: u8 = 13;

/// LPIs the property table of `LPI_ID_BITS` covers: INTIDs `LPI_INTID_BASE` up to `2^(LPI_ID_BITS + 1)`.
pub const LPI_COUNT: u32 = (1u32 << (LPI_ID_BITS as u32 + 1)) - LPI_INTID_BASE;

/// `2^(id_bits+1)` bytes. 16 KiB when `id_bits` is 13.
pub const fn lpi_prop_table_size(id_bits: u8) -> usize {
    1usize << (id_bits as u32 + 1)
}

pub const GICR_CTLR_ENABLE_LPIS: u32 = 1 << 0;
/// PROPBASER and PENDBASER latch only after this clears.
pub const GICR_CTLR_RWP: u32 = 1 << 3;

pub const GICR_PROPBASER_OFF: usize = 0x0070;
pub const GICR_PENDBASER_OFF: usize = 0x0078;

/// `GIC_BASER_CACHE_RaWaWb`: Normal, Read-allocate, Write-allocate, Write-Back.
pub const BASER_CACHE_RAWAWB: u64 = 0b111;

pub const BASER_SHAREABILITY_INNER: u64 = 0b01;

/// One configuration table, same bytes on every redistributor. The address is 4 KiB aligned, bits `[51:12]`.
pub const fn propbaser_value(phys_base: u64, id_bits: u8) -> u64 {
    (phys_base & 0x000f_ffff_ffff_f000)
        | (BASER_CACHE_RAWAWB << 7)
        | (BASER_SHAREABILITY_INNER << 10)
        | (id_bits as u64 & 0x1f)
}

/// Each redistributor needs its own pending bitmap. Sharing one aliases the other PE's deliveries.
/// Address `[51:16]` is 64 KiB, not PROPBASER's 4 KiB `[51:12]` — the canary for one shared mask.
/// `ptz` set: software already zeroed the table.
pub const fn pendbaser_value(phys_base: u64, ptz: bool) -> u64 {
    const PTZ_BIT: u64 = 1 << 62;
    (phys_base & 0x000f_ffff_ffff_0000)
        | (BASER_CACHE_RAWAWB << 7)
        | (BASER_SHAREABILITY_INNER << 10)
        | if ptz { PTZ_BIT } else { 0 }
}

/// Whether a redistributor whose registers read `propbaser` and `pendbaser` uses the tables at these addresses. The other fields may read
/// back as the hardware chose, and `PTZ` reads as 0.
pub const fn tables_are_ours(propbaser: u64, pendbaser: u64, prop_pa: u64, pend_pa: u64) -> bool {
    (propbaser ^ propbaser_value(prop_pa, 0)) & 0x000f_ffff_ffff_f000 == 0
        && (pendbaser ^ pendbaser_value(pend_pa, false)) & 0x000f_ffff_ffff_0000 == 0
}

/// Inclusive on both ends. `hi == 63` skips `1u64 << 64`, which panics in debug.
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
/// 0: Processor Number from `GICR_TYPER` `[23:8]`. 1: the redistributor's physical base.
pub const fn typer_pta(typer: u64) -> bool {
    typer & (1 << 19) != 0
}
/// Hardware collection slots. Zero means software has to build the Collections table.
pub const fn typer_hcc(typer: u64) -> u8 {
    ((typer >> 24) & 0xff) as u8
}

/// Number of DeviceID bits advertised by the ITS.
pub const fn typer_devbits(typer: u64) -> u8 {
    ((typer >> 13) & 0x1f) as u8 + 1
}

pub const fn typer_itt_entry_size(typer: u64) -> usize {
    (((typer >> 4) & 0xf) + 1) as usize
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

/// ITT address, 256-byte aligned (`[51:8]`). A low byte is discarded and the command still runs.
pub const fn cmd_mapd(dev: u32, id_bits_minus1: u8, itt_addr: u64, valid: bool) -> ItsCommand {
    let dw0 = (GITS_CMD_MAPD as u64 & genmask(7, 0)) | (((dev as u64) << 32) & genmask(63, 32));
    let dw1 = (id_bits_minus1 as u64) & genmask(4, 0);
    let dw2 = (itt_addr & genmask(51, 8)) | if valid { genmask(63, 63) } else { 0 };
    [dw0, dw1, dw2, 0]
}

/// `target` must already have bits `[15:0]` clear. The `[51:16]` mask will not shift them up.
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


/// Event `event_id` of `dev` to collection `col`, a pending interrupt with it. The `SYNC` after it names the redistributor it leaves.
pub const fn cmd_movi(dev: u32, event_id: u32, col: u16) -> ItsCommand {
    let [dw0, dw1, _, dw3] = cmd_dev_event(GITS_CMD_MOVI, dev, event_id);
    [dw0, dw1, (col as u64) & genmask(15, 0), dw3]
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

/// Finish outstanding work for `target`'s redistributor. Done when `GITS_CREADR` passes this command.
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

// `GITS_CBASER` and `GITS_BASERn` put this cache mode at bit 59. `GICR_*BASER` puts the same `0b111` at bit 7.



/// Priority sits in `[7:2]`. Bit 0 enables. Bit 1 is RES1, and this driver writes 0.
/// A zero byte is disabled, and the redistributor drops it. PMR is 0xFF, so 0xA0 still delivers.
pub const LPI_DEFAULT_PRIORITY: u8 = 0xA0;
pub const fn lpi_config_byte(priority: u8, enabled: bool) -> u8 {
    (priority & 0xFC) | if enabled { 1 } else { 0 }
}

pub const BASER_TYPE_DEVICE: u8 = 1;
pub const BASER_TYPE_COLLECTION: u8 = 4;

/// Type of this `GITS_BASERn`. Hardware fixes the slot, and index 0 is not always the Device table.
pub const fn baser_type(reg: u64) -> u8 {
    ((reg >> 56) & 0x7) as u8
}
/// Entry size in bytes. The register stores size minus one, and the field is read-only.
pub const fn baser_entry_size(reg: u64) -> u32 {
    (((reg >> 48) & 0x1f) as u32) + 1
}

pub const BASER_PAGE_SIZE_4K: u64 = 0b00;

/// Only Type and EntrySize come from `existing`. Indirect, Page_Size and OuterCache reset to UNKNOWN values.
pub const fn baser_value(existing: u64, phys_base: u64, n_pages_minus1: u8, valid: bool) -> u64 {
    let preserved = existing & (genmask(58, 56) | genmask(52, 48));
    preserved
        | (BASER_CACHE_RAWAWB << 59)
        | (BASER_SHAREABILITY_INNER << 10)
        | (BASER_PAGE_SIZE_4K << 8)
        | (phys_base & genmask(47, 12))
        | (n_pages_minus1 as u64 & genmask(7, 0))
        | if valid { genmask(63, 63) } else { 0 }
}

/// Encode a table whose backing has the selected hardware page alignment.
pub fn baser_layout(existing: u64, pa: u64, pages: usize, page: usize, indirect: bool) -> Option<u64> {
    let (encoding, address) = match page {
        4096 => (0, pa),
        16384 => (1, pa),
        65536 => (2, (pa & genmask(47, 16)) | ((pa >> 36) & genmask(15, 12))),
        _ => return None,
    };
    if !(1..=256).contains(&pages) || pa % page as u64 != 0 { return None; }
    let last = pa.checked_add((page * pages - 1) as u64)?;
    if last >> (if page == 65536 { 52 } else { 48 }) != 0 { return None; }
    Some(baser_value(existing, address, (pages - 1) as u8, true)
        | (encoding << 8) | if indirect { 1 << 62 } else { 0 })
}

/// Refuse geometry or coherency different from the one used to allocate and publish the table.
pub const fn baser_took(written: u64, read: u64) -> bool {
    written == read
}

pub const fn cbaser_took(written: u64, read: u64) -> bool {
    let checked = genmask(63, 63) | genmask(61, 59) | genmask(55, 53) | genmask(51, 10) | genmask(7, 0);
    written & checked == read & checked
}

/// A flat table holds DeviceIDs `0..table_bytes / entry_size`.
pub const fn device_id_in_table(dev: u32, entry_size: u32, table_bytes: usize) -> bool {
    entry_size != 0 && (dev as u64 + 1) * entry_size as u64 <= table_bytes as u64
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
