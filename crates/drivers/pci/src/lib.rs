// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Native PCI/PCIe enumeration over ECAM.
//!
//! Pure logic against an injected [`ConfigSpace`]: no raw pointers, target asm or `unsafe`, so `azos_pci_tests` runs it on the
//! host against a fake config space (`crates/drivers/virtio-pci` is built the same way).
//!
//! Scope, stated once so it doesn't drift: one ECAM segment, no ARI, no SR-IOV, no hot-plug, no I/O-space BARs. Bus 0 and the
//! buses behind PCI-to-PCI bridges are walked ([`enumerate_tree`]), bridges the firmware left without bus numbers are numbered,
//! BARs are placed from the host bridge's windows ([`window`]), and the windows of the bridges in between are sized around what
//! sits behind them ([`bridge`]). It is explicitly NOT a general PCIe subsystem.
#![no_std]
#![forbid(unsafe_code)]

use core::fmt;

pub mod allow;
pub mod bridge;
pub mod groups;
pub mod host;
pub mod left_out;
pub mod master;
mod view;
pub mod aer;
pub mod hest;
pub mod rp1;
pub mod window;

pub use groups::{bridge_buses, dma_aliases, isolation_groups, walk_ext_capabilities, GroupTable, MAX_GROUPED};
pub use master::{
    close_all, close_master, master_off, needs_absent_unit, stop_function, stop_master, unconfined_masters, MasterGate,
    Standing, Stop,
};
pub use view::{config_view, live_page_ok, CONFIG_VIEW_BYTES};
pub use bridge::{bridge_forwards, place_behind_bridges, placed_now, BridgePlan, BridgeWindows, MAX_BRIDGES};
pub use window::{
    resolve_bar_window, BarWindow, FirmwareWindows, HostWindow, Pool, ResolvedWindow, WindowReport,
    WindowSource, MAX_RESERVED,
};


/// Bus/Device/Function address. `device` is 0..=31, `function` 0..=7 — callers passing a wider value get it masked, never a panic
/// (PCI config space is reachable from a fault handler; a panic there is a reset).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bdf {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl Bdf {
    pub const fn new(bus: u8, device: u8, function: u8) -> Self {
        Bdf { bus, device: device & 0x1f, function: function & 0x07 }
    }

    /// The requester id this function puts on the bus (`bus << 8 | device << 3 | function`): the key IOMMUs and the GICv3 ITS
    /// identify it by.
    pub const fn requester_id(self) -> u32 {
        ((self.bus as u32) << 8) | ((self.device as u32) << 3) | self.function as u32
    }
}

impl fmt::Display for Bdf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02x}:{:02x}.{:x}", self.bus, self.device, self.function)
    }
}


/// Byte offset of `bdf`'s 4 KiB config window within an ECAM region (`bus<<20 | dev<<15 | func<<12`). `offset` must be `< 4096`;
/// the caller bounds-checks the access width.
pub const fn ecam_function_offset(bdf: Bdf) -> usize {
    ((bdf.bus as usize) << 20) | ((bdf.device as usize) << 15) | ((bdf.function as usize) << 12)
}

pub const fn ecam_address(ecam_base: usize, bdf: Bdf, offset: u16) -> usize {
    ecam_base + ecam_function_offset(bdf) + offset as usize
}


pub use azos_drvkit::PciConfig;

pub struct Function<'a, C: ConfigSpace + ?Sized> {
    cfg: &'a mut C,
    bdf: Bdf,
}

impl<'a, C: ConfigSpace + ?Sized> Function<'a, C> {
    #[inline(always)]
    pub fn new(cfg: &'a mut C, bdf: Bdf) -> Self {
        let bdf = if cfg!(feature = "function-is-dev0-canary") { Bdf::new(bdf.bus, 0, bdf.function) } else { bdf };
        Function { cfg, bdf }
    }
}

impl<C: ConfigSpace + ?Sized> PciConfig for Function<'_, C> {
    #[inline(always)]
    fn read32(&self, off: u16) -> u32 {
        self.cfg.read32(self.bdf, off)
    }
    #[inline(always)]
    fn write32(&mut self, off: u16, val: u32) {
        self.cfg.write32(self.bdf, off, val)
    }
    #[inline(always)]
    fn update_command(&mut self, set: u16, clear: u16) {
        self.cfg.update_command(self.bdf, set, clear)
    }
}

/// Config-space access, 32-bit granularity (the only width this crate uses). The kernel implements it with volatile MMIO at
/// `ecam_address`; `azos_pci_tests` over a `[u32; N]`.
pub trait ConfigSpace {
    fn read32(&self, bdf: Bdf, offset: u16) -> u32;
    fn write32(&mut self, bdf: Bdf, offset: u16, val: u32);

    /// Set the Command bits `set` and clear `clear`, as one read-modify-write. A space that a thread and an interrupt handler both
    /// reach overrides it to exclude the other writers, so a clear of Bus Master Enable is never undone by a stale write-back;
    /// [`rmw_command`] is the plain body.
    fn update_command(&mut self, bdf: Bdf, set: u16, clear: u16) {
        rmw_command(self, bdf, set, clear)
    }

    fn read16(&self, bdf: Bdf, offset: u16) -> u16 {
        let shift = (offset & 2) * 8;
        ((self.read32(bdf, offset & !3) >> shift) & 0xffff) as u16
    }

    fn read8(&self, bdf: Bdf, offset: u16) -> u8 {
        let shift = (offset & 3) * 8;
        ((self.read32(bdf, offset & !3) >> shift) & 0xff) as u8
    }
}


pub const OFF_VENDOR_ID: u16 = 0x00;
pub const OFF_DEVICE_ID: u16 = 0x02;
pub const OFF_COMMAND: u16 = 0x04;
pub const OFF_STATUS: u16 = 0x06;
pub const OFF_CLASS_REV: u16 = 0x08;
pub const OFF_HEADER_TYPE: u16 = 0x0e;
/// A PCI-to-PCI bridge's (header type 1) primary bus number; the dword here also holds the secondary (`+1`) and subordinate
/// (`+2`) bus numbers and the secondary latency timer (`+3`).
pub const OFF_PRIMARY_BUS: u16 = 0x18;
pub const OFF_SECONDARY_BUS: u16 = 0x19;
pub const OFF_SUBORDINATE_BUS: u16 = 0x1a;
/// Header type 1 (the low seven bits of the header-type byte): a PCI-to-PCI bridge, which leads to a bus of its own.
pub const HEADER_TYPE_BRIDGE: u8 = 1;
pub const OFF_BAR0: u16 = 0x10;
pub const OFF_CAP_PTR: u16 = 0x34;
pub const OFF_INTERRUPT_PIN: u16 = 0x3d;

pub const STATUS_CAP_LIST: u16 = 1 << 4;
pub const HEADER_TYPE_MULTIFUNC: u8 = 1 << 7;
pub const HEADER_TYPE_MASK: u8 = 0x7f;

pub const VENDOR_ID_NONE: u16 = 0xffff;
/// Vendor id 0 is no vendor either: a mapping that reads zeros (an ECAM base nothing decodes) must not look like a full bus.
pub const VENDOR_ID_ZERO: u16 = 0x0000;

pub const CAP_ID_MSI: u8 = 0x05;
pub const CAP_ID_PCI_EXPRESS: u8 = 0x10;
pub const CAP_ID_MSIX: u8 = 0x11;
pub const CAP_ID_VENDOR: u8 = 0x09;

/// Present iff the vendor id is a vendor: an absent function reads all-ones, a window with nothing behind it may read zeros.
pub fn function_exists<C: ConfigSpace>(cfg: &C, bdf: Bdf) -> bool {
    !matches!(cfg.read16(bdf, OFF_VENDOR_ID), VENDOR_ID_NONE | VENDOR_ID_ZERO)
}


/// Upper bound on capability-list hops: the list lives in memory a device controls, and a `next` pointing at itself would spin
/// the walker forever (kernel context: a hang).
pub const CAP_WALK_MAX_HOPS: usize = 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capability {
    pub id: u8,
    /// Offset of this capability's own header (the `id` byte), so the caller can re-read type-specific fields at `offset + N`.
    pub offset: u16,
}

pub const MAX_CAPS_PER_FUNCTION: usize = 16;

#[derive(Clone, Copy, Debug, Default)]
pub struct CapabilityList {
    caps: [Option<Capability>; MAX_CAPS_PER_FUNCTION],
    len: usize,
    /// The walk stopped before the end of the list: what follows is not known.
    pub cut: bool,
}

impl CapabilityList {
    pub fn iter(&self) -> impl Iterator<Item = &Capability> {
        self.caps[..self.len].iter().filter_map(|c| c.as_ref())
    }

    pub fn find(&self, id: u8) -> Option<Capability> {
        self.iter().find(|c| c.id == id).copied()
    }

    pub fn len(&self) -> usize {
        self.len
    }
}

/// Walk `bdf`'s standard capability list from `OFF_CAP_PTR`. Ends on `next == 0`, [`CAP_WALK_MAX_HOPS`] hops (corrupt or hostile
/// device), an unaligned pointer, a pointer `< 0x40` (inside the fixed header) or a full list.
pub fn walk_capabilities<C: ConfigSpace>(cfg: &C, bdf: Bdf) -> CapabilityList {
    let mut out = CapabilityList::default();

    let status = cfg.read16(bdf, OFF_STATUS);
    if status & STATUS_CAP_LIST == 0 {
        return out;
    }

    let mut ptr = cfg.read8(bdf, OFF_CAP_PTR) as u16;
    let mut hops = 0usize;

    while ptr != 0 && hops < CAP_WALK_MAX_HOPS && out.len < MAX_CAPS_PER_FUNCTION {
        if ptr < 0x40 || ptr & 0x3 != 0 {
            break;
        }
        let id = cfg.read8(bdf, ptr);
        out.caps[out.len] = Some(Capability { id, offset: ptr });
        out.len += 1;

        let next = cfg.read8(bdf, ptr + 1) as u16;
        hops += 1;
        ptr = next;
    }

    out.cut = ptr != 0;
    out
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarKind {
    Io,
    Mem32,
    /// 64-bit memory BAR: two slots (this and the next, which holds the high 32 bits; `decode_bars` skips it).
    Mem64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bar {
    pub index: u8,
    pub kind: BarKind,
    pub prefetchable: bool,
    /// PCI bus address as programmed (0 if unassigned). The CPU reaches it at [`BarWindow::bar_cpu_addr`], which differs when the
    /// host bridge translates.
    pub address: u64,
    /// Size in bytes from the probe; never zero: [`decode_bars`] emits no entry for a slot that probes to zero (not implemented).
    pub size: u64,
}

const BAR_IO_FLAG: u32 = 0x1;
const BAR_MEM_TYPE_MASK: u32 = 0x6;
const BAR_MEM_TYPE_64: u32 = 0x4;
const BAR_PREFETCHABLE: u32 = 0x8;

pub const BAR_COUNT: usize = 6;

/// BAR slots of a type-1 (bridge) header: its registers from `0x18` are bus numbers and windows, not BARs.
pub const BRIDGE_BAR_COUNT: usize = 2;

const fn bar_slots(header_type: u8) -> usize {
    match header_type & HEADER_TYPE_MASK {
        0 => BAR_COUNT,
        HEADER_TYPE_BRIDGE => BRIDGE_BAR_COUNT,
        _ => 0,
    }
}

/// Decode all implemented BARs of a function (six slots on an endpoint, two on a bridge), sizing each with the standard probe:
/// save, write all-1s, read back the mask, **restore** (per BAR, not at the end, so a fault mid-walk cannot leave two BARs
/// disabled).
///
/// **Decode is off while the BARs are sized.** A BAR that reads all-1s is, for that instant, a window at the top of the address
/// space: with Memory or I/O Space decode on the function claims cycles meant for whatever lives there (the local APIC and the
/// flash below 4 GiB among them). The Command register's I/O and Memory Space bits are cleared for the walk and put back as found
/// (Linux `__pci_read_base` does the same). A host bridge (class 0x0600) keeps its decode: its Command bits can gate the whole
/// hierarchy, the ECAM window included (Linux `quirk_mmio_always_on`).
///
/// A 64-bit BAR yields one `Bar` for the pair of slots; a slot that probes to size 0 (not implemented) yields none.
pub fn decode_bars<C: ConfigSpace>(cfg: &mut C, bdf: Bdf) -> ([Option<Bar>; BAR_COUNT], usize) {
    let mut out: [Option<Bar>; BAR_COUNT] = [None; BAR_COUNT];
    let mut n = 0usize;
    let mut i = 0usize;
    let slots = bar_slots(cfg.read8(bdf, OFF_HEADER_TYPE));
    let host_bridge = cfg.read32(bdf, OFF_CLASS_REV) >> 16 == CLASS_BRIDGE_HOST;
    let decode = if host_bridge { 0 } else { cfg.read16(bdf, OFF_COMMAND) & (CMD_IO_SPACE | CMD_MEM_SPACE) };
    if slots != 0 && decode != 0 {
        clear_command_bits(cfg, bdf, decode);
    }

    while i < slots {
        let off = OFF_BAR0 + (i as u16) * 4;
        let orig = cfg.read32(bdf, off);

        if orig & BAR_IO_FLAG != 0 {
            let size = size_probe_32(cfg, bdf, off, orig, !0x3u32);
            if size != 0 {
                out[n] = Some(Bar {
                    index: i as u8,
                    kind: BarKind::Io,
                    prefetchable: false,
                    address: (orig & !0x3) as u64,
                    size,
                });
                n += 1;
            }
            i += 1;
            continue;
        }

        let is64 = orig & BAR_MEM_TYPE_MASK == BAR_MEM_TYPE_64;
        let prefetchable = orig & BAR_PREFETCHABLE != 0;

        if is64 && i + 1 < slots {
            let off_hi = off + 4;
            let orig_hi = cfg.read32(bdf, off_hi);

            let size_lo = size_probe_32(cfg, bdf, off, orig, !0xfu32);
            let size = if size_lo == 0 {
                // Low word claimed zero size: probe the high word too and combine (a >4 GiB BAR).
                let size_hi = size_probe_32(cfg, bdf, off_hi, orig_hi, !0u32);
                (size_hi as u64) << 32
            } else {
                size_lo as u64
            };

            let address = ((orig_hi as u64) << 32) | (orig & !0xf) as u64;

            if size != 0 {
                out[n] = Some(Bar { index: i as u8, kind: BarKind::Mem64, prefetchable, address, size });
                n += 1;
            }
            i += 2; // consume the high-half slot too, implemented or not
            continue;
        }

        let size = size_probe_32(cfg, bdf, off, orig, !0xfu32);
        if size != 0 {
            out[n] = Some(Bar {
                index: i as u8,
                kind: BarKind::Mem32,
                prefetchable,
                address: (orig & !0xf) as u64,
                size,
            });
            n += 1;
        }
        i += 1;
    }

    if slots != 0 && decode != 0 {
        set_command_bits(cfg, bdf, decode);
    }
    (out, n)
}

/// Save/probe/restore one 32-bit BAR register; `decode_mask` strips the decode-type bits (`!0x3` I/O, `!0xf` memory).
fn size_probe_32<C: ConfigSpace>(cfg: &mut C, bdf: Bdf, off: u16, orig: u32, decode_mask: u32) -> u64 {
    cfg.write32(bdf, off, 0xffff_ffff);
    let probed = cfg.read32(bdf, off);
    cfg.write32(bdf, off, orig); // restore before doing anything else

    let masked = probed & decode_mask;
    // The size is the lowest address bit the BAR decodes, not `!masked + 1`: an I/O BAR decoding 16 bits reads its upper half as
    // 0 (Linux `pci_size` takes the lowest set bit too).
    (masked & masked.wrapping_neg()) as u64
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiInfo {
    pub cap_offset: u16,
    pub addr64_capable: bool,
    pub per_vector_masking: bool,
    pub max_vectors: u16,
}

/// Parse the MSI capability at `cap.offset` (the caller found it with [`walk_capabilities`]). Enabling MSI and programming the
/// message is policy this crate does not make.
pub fn parse_msi<C: ConfigSpace>(cfg: &C, bdf: Bdf, cap: Capability) -> MsiInfo {
    let msg_ctrl = cfg.read16(bdf, cap.offset + 2);
    let mmc = (msg_ctrl >> 1) & 0x7;
    MsiInfo {
        cap_offset: cap.offset,
        addr64_capable: msg_ctrl & (1 << 7) != 0,
        per_vector_masking: msg_ctrl & (1 << 8) != 0,
        max_vectors: 1u16 << mmc,
    }
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixInfo {
    pub cap_offset: u16,
    pub table_size: u16,
    pub table_bar: u8,
    pub table_offset: u32,
    pub pba_bar: u8,
    pub pba_offset: u32,
}

impl MsixInfo {
    fn table_bytes(&self) -> u64 {
        self.table_size as u64 * MSIX_TABLE_ENTRY_SIZE as u64
    }

    fn pba_bytes(&self) -> u64 {
        (self.table_size as u64).div_ceil(32) * 4
    }
}

/// Parse the MSI-X capability at `cap.offset`. The table/PBA offset fields carry a BAR index in the low 3 bits: mask them off
/// before using the rest as a byte offset.
pub fn parse_msix<C: ConfigSpace>(cfg: &C, bdf: Bdf, cap: Capability) -> MsixInfo {
    let msg_ctrl = cfg.read16(bdf, cap.offset + 2);
    let table = cfg.read32(bdf, cap.offset + 4);
    let pba = cfg.read32(bdf, cap.offset + 8);

    MsixInfo {
        cap_offset: cap.offset,
        table_size: (msg_ctrl & 0x7ff) + 1,
        table_bar: (table & 0x7) as u8,
        table_offset: table & !0x7,
        pba_bar: (pba & 0x7) as u8,
        pba_offset: pba & !0x7,
    }
}

/// Do the MSI-X table and PBA lie inside the memory BARs they name? The BIR, offsets and sizes come from config space the device
/// controls: a bad one would send [`program_msix_entry`]'s writes outside the mapped window.
pub fn msix_fits(msix: &MsixInfo, bars: &[Option<Bar>]) -> bool {
    let fits = |bir: u8, off: u32, len: u64| {
        bars.iter().flatten().any(|b| {
            b.index == bir && b.kind != BarKind::Io && off as u64 + len <= b.size
        })
    };
    fits(msix.table_bar, msix.table_offset, msix.table_bytes()) && fits(msix.pba_bar, msix.pba_offset, msix.pba_bytes())
}


#[derive(Clone, Copy, Debug)]
pub struct FunctionInfo {
    pub bdf: Bdf,
    pub vendor: u16,
    pub device: u16,
    /// Class code: base class, sub class, programming interface (config 0x09..0x0b); `0x010802` for NVMe.
    pub class: u32,
    /// Packed: the implemented BARs in order, not by BAR number. [`FunctionInfo::bar`] looks one up.
    pub bars: [Option<Bar>; BAR_COUNT],
    pub bar_count: usize,
    pub msi: Option<MsiInfo>,
    /// `None` too when the capability is there but its table or PBA does not fit its BAR ([`msix_fits`]): the function is driven
    /// without it.
    pub msix: Option<MsixInfo>,
    /// The function has, or may have, MSI-X structures that `msix` does not place: a table outside its BAR, two capabilities, or a
    /// capability list that could not be read to its end.
    pub msix_unplaced: bool,
    pub vendor_cap: Option<Capability>,
}

impl FunctionInfo {
    /// BAR number `index`, if the function implements it.
    pub fn bar(&self, index: u8) -> Option<&Bar> {
        self.bars.iter().flatten().find(|b| b.index == index)
    }

    /// Bytes BAR number `index` decodes, 0 when there is none.
    pub fn bar_len(&self, index: u8) -> u64 {
        self.bar(index).map_or(0, |b| b.size)
    }

    /// Its assigned memory BARs.
    pub fn memory_bars(&self) -> impl Iterator<Item = &Bar> + Clone {
        self.bars.iter().flatten().filter(|b| b.kind != BarKind::Io && b.address != 0)
    }

    /// Bus address and length of each part of its memory that holds interrupt messages: the MSI-X table, whose words are the
    /// address and data the function writes to interrupt a CPU, and the pending bits. Every memory BAR when their place is not
    /// known. Plain MSI has none: its message is in configuration space.
    pub fn message_ranges(&self) -> [Option<(u64, u64)>; BAR_COUNT] {
        let mut out = [None; BAR_COUNT];
        if self.msix_unplaced {
            for (o, b) in out.iter_mut().zip(self.memory_bars()) {
                *o = Some((b.address, b.size));
            }
        } else if let Some(m) = &self.msix {
            let at = |bir: u8, off: u32, len: u64| {
                self.memory_bars().find(|b| b.index == bir).map(|b| (b.address + off as u64, len))
            };
            out[0] = at(m.table_bar, m.table_offset, m.table_bytes());
            out[1] = at(m.pba_bar, m.pba_offset, m.pba_bytes());
        }
        out
    }
}

pub fn probe_function<C: ConfigSpace>(cfg: &mut C, bdf: Bdf) -> Option<FunctionInfo> {
    if !function_exists(cfg, bdf) {
        return None;
    }
    let vendor = cfg.read16(bdf, OFF_VENDOR_ID);
    let device = cfg.read16(bdf, OFF_DEVICE_ID);
    let class = cfg.read32(bdf, OFF_CLASS_REV) >> 8;
    let (bars, bar_count) = decode_bars(cfg, bdf);
    let caps = walk_capabilities(cfg, bdf);

    let msi = caps.find(CAP_ID_MSI).map(|c| parse_msi(cfg, bdf, c));
    let msix = caps.find(CAP_ID_MSIX).map(|c| parse_msix(cfg, bdf, c)).filter(|m| msix_fits(m, &bars));
    let msix_caps = caps.iter().filter(|c| c.id == CAP_ID_MSIX).count();
    let msix_unplaced = caps.cut || msix_caps != usize::from(msix.is_some());
    let vendor_cap = caps.find(CAP_ID_VENDOR);

    Some(FunctionInfo { bdf, vendor, device, class, bars, bar_count, msi, msix, msix_unplaced, vendor_cap })
}

/// Buses [`enumerate_tree`] walks at most; a bridge pointing back is cut by the visited set, a long chain by this bound.
pub const TREE_MAX_BUSES: usize = 32;

const MAX_UNNUMBERED: usize = 8;

struct Reach<'a> {
    ensure: &'a mut dyn FnMut(u8) -> bool,
    asked: [bool; 256],
    ok: [bool; 256],
}

impl Reach<'_> {
    fn bus(&mut self, bus: u8) -> bool {
        if bus == 0 {
            return true;
        }
        let i = bus as usize;
        if !self.asked[i] {
            self.asked[i] = true;
            self.ok[i] = (self.ensure)(bus);
        }
        self.ok[i]
    }
}

/// The functions [`enumerate_tree`] found: the first `n` of `funcs`, and `dropped` more past the capacity (Kconfig
/// `PCI_MAX_FUNCTIONS`). A dropped function's bridge is still walked; no driver sees it.
pub struct Found<const N: usize> {
    pub funcs: [Option<FunctionInfo>; N],
    pub n: usize,
    pub dropped: usize,
}

impl<const N: usize> Found<N> {
    fn push(&mut self, info: FunctionInfo) {
        if self.n < N {
            self.funcs[self.n] = Some(info);
            self.n += 1;
        } else {
            self.dropped += 1;
        }
    }
}

/// Probe devices 0..32 of `bus` (function 0 gates functions 1..8, per spec), push every function found to `out` and call
/// `on_bridge` for each PCI-to-PCI bridge.
fn scan_bus<C: ConfigSpace, const N: usize>(
    cfg: &mut C,
    bus: u8,
    out: &mut Found<N>,
    on_bridge: &mut dyn FnMut(&mut C, Bdf),
) {
    for device in 0u8..32 {
        let bdf0 = Bdf::new(bus, device, 0);
        if !function_exists(cfg, bdf0) {
            continue;
        }
        let header_type = cfg.read8(bdf0, OFF_HEADER_TYPE);
        let multifunction = header_type & HEADER_TYPE_MULTIFUNC != 0;
        let max_func = if multifunction { 8 } else { 1 };

        for function in 0u8..max_func {
            let bdf = Bdf::new(bus, device, function);
            let Some(info) = probe_function(cfg, bdf) else { continue };
            out.push(info);
            if cfg.read8(bdf, OFF_HEADER_TYPE) & HEADER_TYPE_MASK == HEADER_TYPE_BRIDGE {
                on_bridge(cfg, bdf);
            }
        }
    }
}

/// Program bridge `bdf`'s bus numbers and return whether they stuck (a bridge that ignores the write is not worth walking). The
/// latency timer byte is left as it was.
pub fn set_bus_numbers<C: ConfigSpace>(cfg: &mut C, bdf: Bdf, primary: u8, secondary: u8, subordinate: u8) -> bool {
    let keep = cfg.read32(bdf, OFF_PRIMARY_BUS) & 0xff00_0000;
    cfg.write32(
        bdf,
        OFF_PRIMARY_BUS,
        keep | (subordinate as u32) << 16 | (secondary as u32) << 8 | primary as u32,
    );
    cfg.read8(bdf, OFF_SECONDARY_BUS) == secondary && cfg.read8(bdf, OFF_SUBORDINATE_BUS) == subordinate
}

/// The function a firmware's path leads to: `(device, function)` from bus 0 down, every step but the last a bridge. `None` when a step is not among `funcs`, the functions the bring-up found, or is no bridge.
pub fn function_at<C: ConfigSpace>(cfg: &C, funcs: &[Option<FunctionInfo>], path: &[(u8, u8)]) -> Option<Bdf> {
    let mut at = None;
    for &(device, function) in path {
        let bus = match at {
            None => 0,
            // A bridge that leads nowhere has secondary bus 0.
            Some(b) if cfg.read8(b, OFF_HEADER_TYPE) & HEADER_TYPE_MASK == HEADER_TYPE_BRIDGE => {
                Some(cfg.read8(b, OFF_SECONDARY_BUS)).filter(|&s| s != 0)?
            }
            Some(_) => return None,
        };
        let bdf = Bdf::new(bus, device, function);
        at = Some(funcs.iter().flatten().find(|f| f.bdf == bdf)?.bdf);
    }
    at
}

/// Longest [`PciPath`].
pub const PATH_MAX: usize = 8;

/// The way to a function from bus 0: what [`function_at`] reads. It holds no bus number, so a card added elsewhere leaves it as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciPath {
    steps: [(u8, u8); PATH_MAX],
    len: usize,
}

impl PciPath {
    pub fn steps(&self) -> &[(u8, u8)] {
        &self.steps[..self.len]
    }
}

/// `02.0/00.0`: device and function of each step, in hex.
impl core::fmt::Display for PciPath {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.steps().iter().enumerate().try_for_each(|(i, (device, function))| {
            write!(f, "{}{device:02x}.{function:x}", if i == 0 { "" } else { "/" })
        })
    }
}

/// The path to `to`. `None` when no bridge leads to its bus, or it is deeper than [`PATH_MAX`].
pub fn path_to<C: ConfigSpace>(cfg: &C, to: Bdf) -> Option<PciPath> {
    let mut path = PciPath { steps: [(0, 0); PATH_MAX], len: 0 };
    let mut bus = 0;
    while bus != to.bus {
        let bridges = (0..32).flat_map(|d| (0..8).map(move |f| (d, f))).map(|(d, f)| Bdf::new(bus, d, f));
        let (at, below) = bridges
            .filter(|&b| cfg.read16(b, 0) != 0xffff && cfg.read8(b, OFF_HEADER_TYPE) & HEADER_TYPE_MASK == HEADER_TYPE_BRIDGE)
            .map(|b| (b, cfg.read8(b, OFF_SECONDARY_BUS)))
            // Down only, or two bridges could send this round for ever.
            .find(|&(b, below)| below > bus && (below..=cfg.read8(b, OFF_SUBORDINATE_BUS)).contains(&to.bus))?;
        *path.steps.get_mut(path.len)? = (at.device, at.function);
        path.len += 1;
        bus = below;
    }
    *path.steps.get_mut(path.len)? = (to.device, to.function);
    path.len += 1;
    Some(path)
}

struct Numbering<'r, 'a> {
    reach: &'r mut Reach<'a>,
    next: u16,
    budget: usize,
}

/// Give bridge `bdf` (on `bus`) a secondary bus, walk it, number the bridges found there, and close the subordinate range around
/// all of them. Depth first, so each bridge's `[secondary, subordinate]` holds exactly the buses behind it; while the buses below
/// are walked the subordinate is 0xff, or config cycles would stop at the bridge.
fn number_below<C: ConfigSpace, const N: usize>(
    cfg: &mut C,
    st: &mut Numbering<'_, '_>,
    bdf: Bdf,
    out: &mut Found<N>,
) {
    // Narrowed once with the bound as the conversion: a `next` past 255 has no bus to give, and `as u8` would wrap to a bus
    // already numbered.
    let Ok(sec) = u8::try_from(st.next) else { return };
    if st.budget == 0 {
        return;
    }
    let before = cfg.read32(bdf, OFF_PRIMARY_BUS);
    if !set_bus_numbers(cfg, bdf, bdf.bus, sec, 0xff) {
        cfg.write32(bdf, OFF_PRIMARY_BUS, before);
        return;
    }
    st.next += 1;
    st.budget -= 1;
    if st.reach.bus(sec) {
        let mut below = [Bdf::new(0, 0, 0); MAX_UNNUMBERED];
        let mut n_below = 0usize;
        scan_bus(cfg, sec, out, &mut |_, b| {
            if n_below < MAX_UNNUMBERED {
                below[n_below] = b;
                n_below += 1;
            }
        });
        for b in &below[..n_below] {
            number_below(cfg, st, *b, out);
        }
    }
    set_bus_numbers(cfg, bdf, bdf.bus, sec, u8::try_from(st.next - 1).unwrap_or(0xff));
}

/// Enumerate the functions of bus 0 and every bus behind a PCI-to-PCI bridge, in bus order, into capacity `N` (Kconfig
/// `PCI_MAX_FUNCTIONS`); functions past it are counted in [`Found::dropped`], never silently lost.
///
/// `ensure_bus(b)` is called once before bus `b > 0` is read and answers whether its configuration space is reachable; `false`
/// skips the bus.
///
/// A bridge on bus 0 whose secondary bus is 0 or not above its own bus (firmware that never numbered it) is given buses of its
/// own after the walk, above every bus the firmware used; the buses behind it are walked and numbered the same way. A bridge on
/// any other firmware-numbered bus is left as found, as is one whose secondary bus another bridge claimed or whose registers
/// ignore the write.
pub fn enumerate_tree<C: ConfigSpace, const N: usize>(
    cfg: &mut C,
    ensure_bus: &mut dyn FnMut(u8) -> bool,
) -> Found<N> {
    let mut out = Found { funcs: [None; N], n: 0, dropped: 0 };
    let mut reach = Reach { ensure: ensure_bus, asked: [false; 256], ok: [false; 256] };
    let mut queue = [0u8; TREE_MAX_BUSES];
    let (mut head, mut tail) = (0usize, 1usize);
    let mut seen = [false; 256];
    seen[0] = true;
    let mut highest = 0u8;
    let mut unnumbered = [Bdf::new(0, 0, 0); MAX_UNNUMBERED];
    let mut n_unnumbered = 0usize;

    while head < tail {
        let bus = queue[head];
        head += 1;
        if !reach.bus(bus) {
            continue;
        }
        scan_bus(cfg, bus, &mut out, &mut |cfg, bdf| {
            let sec = cfg.read8(bdf, OFF_SECONDARY_BUS);
            let sub = cfg.read8(bdf, OFF_SUBORDINATE_BUS);
            if sec > bus {
                highest = highest.max(sec).max(sub);
                if !seen[sec as usize] && tail < TREE_MAX_BUSES {
                    seen[sec as usize] = true;
                    queue[tail] = sec;
                    tail += 1;
                }
            } else if bus == 0 && n_unnumbered < MAX_UNNUMBERED {
                unnumbered[n_unnumbered] = bdf;
                n_unnumbered += 1;
            }
        });
    }

    let mut st = Numbering { reach: &mut reach, next: highest as u16 + 1, budget: TREE_MAX_BUSES - tail };
    for bdf in &unnumbered[..n_unnumbered] {
        number_below(cfg, &mut st, *bdf, &mut out);
    }

    out
}

/// Format one function as the gate's one-line-per-function text, e.g. `pci 00:01.0 1af4:1041 bar0=mem64:0x40000000+0x4000
/// msix=y`.
pub fn format_function_line(info: &FunctionInfo, buf: &mut dyn fmt::Write) -> fmt::Result {
    write!(buf, "pci {} {:04x}:{:04x}", info.bdf, info.vendor, info.device)?;
    for bar in info.bars[..info.bar_count].iter().flatten() {
        let kind = match bar.kind {
            BarKind::Io => "io",
            BarKind::Mem32 => "mem32",
            BarKind::Mem64 => "mem64",
        };
        write!(buf, " bar{}={}:0x{:x}+0x{:x}", bar.index, kind, bar.address, bar.size)?;
    }
    write!(buf, " msi={} msix={}", if info.msi.is_some() { "y" } else { "n" }, if info.msix.is_some() { "y" } else { "n" })?;
    Ok(())
}


pub const CLASS_BRIDGE_HOST: u32 = 0x0600;

pub const CMD_IO_SPACE: u16 = 1 << 0;
pub const CMD_MEM_SPACE: u16 = 1 << 1;
pub const CMD_BUS_MASTER: u16 = 1 << 2;
/// Interrupt Disable: the function does not assert INTx. Set while MSI or MSI-X is on (PCI Local Bus 3.0 §6.8: it is prohibited
/// from using INTx then); cleared when MSI-X goes off.
pub const CMD_INTX_DISABLE: u16 = 1 << 10;

/// Set `bits` in the Command register (read-modify-write; never clears a bit the caller did not name). **`CMD_BUS_MASTER` is not
/// optional for MSI-X**: an MSI-X message is the device's own DMA write, and with Bus Master Enable clear QEMU (and real
/// hardware) silently drops it, so an MSI-X delivery canary's "count stays 0" bucket would pass for the wrong reason.
///
/// Command and Status share one dword; Status's upper bits are RW1C error flags, so writing back what Status reads could clear a
/// real pending error. Writing 0 for the Status half is always safe.
pub fn set_command_bits<C: ConfigSpace>(cfg: &mut C, bdf: Bdf, bits: u16) {
    if cfg!(feature = "command-rmw-direct-canary") {
        rmw_command(cfg, bdf, bits, 0)
    } else {
        cfg.update_command(bdf, bits, 0)
    }
}

/// The read-modify-write of [`ConfigSpace::update_command`]; Status's RW1C half is written 0.
pub fn rmw_command<C: ConfigSpace + ?Sized>(cfg: &mut C, bdf: Bdf, set: u16, clear: u16) {
    azos_drvkit::rmw_command(&mut Function::new(cfg, bdf), set, clear)
}

/// Clear `bits` in the Command register, writing 0 to Status (RW1C, see [`set_command_bits`]). Used before re-assigning the BARs
/// of a function whose Memory Space decode an earlier user left on: [`assign_bar`] requires decode off.
pub fn clear_command_bits<C: ConfigSpace>(cfg: &mut C, bdf: Bdf, bits: u16) {
    if cfg!(feature = "command-rmw-direct-canary") {
        rmw_command(cfg, bdf, 0, bits)
    } else {
        cfg.update_command(bdf, 0, bits)
    }
}


/// Byte size of one MSI-X table entry (spec §6.8.2.9): address_lo, address_hi, data, vector_control.
pub const MSIX_TABLE_ENTRY_SIZE: u32 = 16;

/// Byte offset of vector `index`'s table entry within the BAR window of `msix.table_bar` (the caller adds `msix.table_offset`).
pub const fn msix_table_entry_offset(index: u16) -> u32 {
    index as u32 * MSIX_TABLE_ENTRY_SIZE
}

/// `vector_control`'s Mask Bit (bit 0 of the 4th dword): 1 masks the vector even with MSI-X Enable set. [`MSGCTRL_FUNCTION_MASK`]
/// is the whole-function mask.
pub const MSIX_VECTOR_CTRL_MASK: u32 = 1 << 0;

/// Which PBA dword and bit hold vector `index`'s pending bit (spec §6.8.2.10: one bit per vector, 32 per dword).
pub const fn msix_pba_word_and_bit(index: u16) -> (u32, u32) {
    ((index as u32) / 32, (index as u32) % 32)
}

pub const MSGCTRL_MSIX_ENABLE: u16 = 1 << 15;
pub const MSGCTRL_FUNCTION_MASK: u16 = 1 << 14;

/// Set or clear MSI-X Enable at the capability level (Message Control bit 15), the bit the stage-1a canary flips ("disable the
/// MSI-X enable bit -> the per-vector count stays 0 and the row fails"). Function Mask (bit 14) is untouched. INTx goes off
/// before MSI-X goes on and back after it goes off ([`CMD_INTX_DISABLE`], Linux `pci_intx_for_msi`).
pub fn msix_set_enable<C: ConfigSpace>(cfg: &mut C, bdf: Bdf, msix: &MsixInfo, enable: bool) {
    let enable = enable && !cfg!(feature = "msix-enable-canary");
    if enable {
        set_command_bits(cfg, bdf, CMD_INTX_DISABLE);
    }
    let dword = cfg.read32(bdf, msix.cap_offset);
    let msg_ctrl = (dword >> 16) as u16;
    let new_ctrl = if enable { msg_ctrl | MSGCTRL_MSIX_ENABLE } else { msg_ctrl & !MSGCTRL_MSIX_ENABLE };
    let merged = ((new_ctrl as u32) << 16) | (dword & 0xffff);
    cfg.write32(bdf, msix.cap_offset, merged);
    if !enable {
        clear_command_bits(cfg, bdf, CMD_INTX_DISABLE);
    }
}

pub fn msix_is_enabled<C: ConfigSpace>(cfg: &C, bdf: Bdf, msix: &MsixInfo) -> bool {
    cfg.read16(bdf, msix.cap_offset + 2) & MSGCTRL_MSIX_ENABLE != 0
}


pub const MSGCTRL_MSI_ENABLE: u16 = 1 << 0;
pub const MSGCTRL_MSI_MME_MASK: u16 = 0x7 << 4;

/// Program the single vector of the MSI capability `msi` with the message (`addr`, `data`) and turn MSI on; for devices with one
/// interrupt cause and no MSI-X table (the Intel e1000e family).
///
/// Layout (PCI Local Bus 3.0 §6.8.1): Message Control at +2, Message Address at +4 (upper half at +8 on a 64-bit capable
/// function), Message Data (16 bits), then the mask bits when per-vector masking is implemented.
///
/// Returns `false` and writes nothing when the message does not fit: `data` wider than 16 bits, or an `addr` above 4 GiB on a
/// function with only the low half.
pub fn program_msi<C: ConfigSpace>(cfg: &mut C, bdf: Bdf, msi: &MsiInfo, addr: u64, data: u32) -> bool {
    program_msi_on(&mut Function::new(cfg, bdf), msi, addr, data)
}

pub fn program_msi_on<P: PciConfig>(f: &mut P, msi: &MsiInfo, addr: u64, data: u32) -> bool {
    if data > 0xffff || (!msi.addr64_capable && addr > u32::MAX as u64) {
        return false;
    }
    let base = msi.cap_offset;
    // Message Control is the upper half of the capability's first dword; the lower half is written back as read.
    let set_ctrl = |f: &mut P, g: &dyn Fn(u16) -> u16| {
        let dword = f.read32(base);
        let ctrl = g((dword >> 16) as u16);
        f.write32(base, (ctrl as u32) << 16 | (dword & 0xffff));
    };
    // Quiesce first: a half-written message must not be deliverable.
    set_ctrl(f, &|c| c & !MSGCTRL_MSI_ENABLE);
    f.write32(base + 4, addr as u32);
    let (data_off, mask_off) = if msi.addr64_capable {
        f.write32(base + 8, (addr >> 32) as u32);
        (base + 12, base + 16)
    } else {
        (base + 8, base + 12)
    };
    // The register is 16 bits; the half above it is reserved.
    f.write32(data_off, data);
    if msi.per_vector_masking {
        f.write32(mask_off, 0);
    }
    // INTx off before the message path is on ([`CMD_INTX_DISABLE`]).
    f.update_command(CMD_INTX_DISABLE, 0);
    // One vector: Multiple Message Enable (bits 6:4) = 0.
    set_ctrl(f, &|c| c & !MSGCTRL_MSI_MME_MASK | MSGCTRL_MSI_ENABLE);
    true
}

/// Clear MSI Enable (Message Control bit 0): the function sends no message until [`program_msi`] turns it on again.
pub fn msi_disable<C: ConfigSpace>(cfg: &mut C, bdf: Bdf, msi: &MsiInfo) {
    let dword = cfg.read32(bdf, msi.cap_offset);
    cfg.write32(bdf, msi.cap_offset, dword & !((MSGCTRL_MSI_ENABLE as u32) << 16));
}

pub fn msi_is_enabled<C: ConfigSpace>(cfg: &mut C, bdf: Bdf, msi: &MsiInfo) -> bool {
    msi_is_enabled_on(&Function::new(cfg, bdf), msi)
}

pub fn msi_is_enabled_on<P: PciConfig>(f: &P, msi: &MsiInfo) -> bool {
    f.read16(msi.cap_offset + 2) & MSGCTRL_MSI_ENABLE != 0
}

/// Program MSI-X table entry `index` of `msix`'s table: address `addr` (64-bit, e.g. an IMSIC hart file or an ITS translater; no
/// ISA content here), data `data` (the interrupt identity) and the mask bit. `false`, nothing written, for an `index` past the
/// table: what follows it in the BAR is not ours to write. That the table fits its BAR is [`msix_fits`]'s, checked at probe.
pub fn program_msix_entry<M: azos_drvkit::Mmio>(
    mem: &M,
    msix: &MsixInfo,
    index: u16,
    addr: u64,
    data: u32,
    masked: bool,
) -> bool {
    if index >= msix.table_size {
        return false;
    }
    let base = msix.table_offset as usize + msix_table_entry_offset(index) as usize;
    mem.write32(base, addr as u32);
    mem.write32(base + 4, (addr >> 32) as u32);
    mem.write32(base + 8, data);
    mem.write32(base + 12, if masked { MSIX_VECTOR_CTRL_MASK } else { 0 });
    true
}

/// Write the messages of entries `0..n`, unmasked, for a kernel driver about to turn MSI-X on. `false`: `message` refuses one, or
/// the table is shorter. What was written is masked again, and the driver leaves MSI-X off and polls.
pub fn program_msix_entries<M: azos_drvkit::Mmio>(mem: &M, msix: &MsixInfo, n: u16, mut message: impl FnMut(u16) -> Option<(u64, u32)>) -> bool {
    for vec in 0..n {
        if !message(vec).is_some_and(|(addr, data)| program_msix_entry(mem, msix, vec, addr, data, false)) {
            for written in 0..vec {
                mask_msix_entry(mem, msix, written, true);
            }
            return false;
        }
    }
    true
}

/// Write the message in entry `index` and let it through, MSI-X on. The first entry of a function whose MSI-X is off (as a reset
/// leaves it) masks all the others first, whatever the firmware left there. `false`: past the table, or the function did not
/// turn MSI-X on.
pub fn arm_msix<C: ConfigSpace, M: azos_drvkit::Mmio>(cfg: &mut C, mem: &M, bdf: Bdf, msix: &MsixInfo, index: u16, addr: u64, data: u32) -> bool {
    if !msix_is_enabled(cfg, bdf, msix) {
        for i in 0..msix.table_size {
            mask_msix_entry(mem, msix, i, true);
        }
        msix_set_enable(cfg, bdf, msix, true);
    }
    // An entry changes only while it is masked (PCI Local Bus 3.0 §6.8.3.5).
    msix_is_enabled(cfg, bdf, msix)
        && program_msix_entry(mem, msix, index, addr, data, true)
        && program_msix_entry(mem, msix, index, addr, data, cfg!(feature = "msix-armed-masked-canary"))
}

/// Hold vector `index` masked in `msix`'s table, or open it: a message the function raises meanwhile waits in the PBA and goes out when
/// it is opened. The read back pushes the write to the device. `false` past the table.
pub fn mask_msix_entry<M: azos_drvkit::Mmio>(mem: &M, msix: &MsixInfo, index: u16, masked: bool) -> bool {
    if index >= msix.table_size {
        return false;
    }
    let ctrl = msix.table_offset as usize + msix_table_entry_offset(index) as usize + 12;
    mem.write32(ctrl, if masked { MSIX_VECTOR_CTRL_MASK } else { 0 });
    let _ = mem.read32(ctrl);
    true
}

/// Read back pending bit `index` from `msix`'s PBA (`None` past the table); for tests and diagnostics, not the hot path.
pub fn msix_pba_pending<M: azos_drvkit::Mmio>(mem: &M, msix: &MsixInfo, index: u16) -> Option<bool> {
    if index >= msix.table_size {
        return None;
    }
    let (word, bit) = msix_pba_word_and_bit(index);
    let val = mem.read32(msix.pba_offset as usize + word as usize * 4);
    Some((val >> bit) & 1 != 0)
}

// Nothing ahead of this kernel assigns BARs on QEMU `virt`: the addresses come from [`BarWindow`] (`window.rs`).

/// Program memory BAR `bar` with BUS address `addr` and return it updated. A 64-bit BAR gets both halves; a 32-bit BAR refuses an
/// address above 4 GiB; an I/O BAR is refused (this crate assigns memory BARs only). Memory Space decode must be off (it is after
/// reset) or enabled only after this, so the device never decodes a half-written address.
pub fn assign_bar<C: ConfigSpace>(cfg: &mut C, bdf: Bdf, bar: &Bar, addr: u64) -> Option<Bar> {
    let off = OFF_BAR0 + (bar.index as u16) * 4;
    match bar.kind {
        BarKind::Io => return None,
        BarKind::Mem32 => {
            if addr > u32::MAX as u64 {
                return None;
            }
            let flags = cfg.read32(bdf, off) & 0xf;
            cfg.write32(bdf, off, (addr as u32 & !0xf) | flags);
        }
        BarKind::Mem64 => {
            let flags = cfg.read32(bdf, off) & 0xf;
            cfg.write32(bdf, off, (addr as u32 & !0xf) | flags);
            cfg.write32(bdf, off + 4, (addr >> 32) as u32);
        }
    }
    Some(Bar { address: addr, ..*bar })
}

/// Memory BAR `index` of `f` where the firmware left it, when the function decodes it now. `None`: nobody can be using its registers.
pub fn live_bar<C: ConfigSpace>(cfg: &C, f: &FunctionInfo, index: u8) -> Option<Bar> {
    let bar = f.bars.iter().flatten().find(|b| b.index == index && b.kind != BarKind::Io && b.address != 0)?;
    (cfg.read16(f.bdf, OFF_COMMAND) & CMD_MEM_SPACE != 0 || cfg!(feature = "live-bar-undecoded-canary")).then_some(*bar)
}
