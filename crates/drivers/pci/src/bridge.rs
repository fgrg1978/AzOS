// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PCI-to-PCI bridge windows. Non-prefetchable memory stays below 4 GiB. Prefetchable memory may be 64-bit. A BAR behind a bridge is unreachable until that window covers it.
//! Firmware that already opened a window is left as found, and so is everything behind it. Endpoints on bus 0 are placed later from what those windows leave.

use core::fmt;

use crate::window::{BarWindow, Pool};
use crate::{
    set_command_bits, Bar, BarKind, Bdf, ConfigSpace, FunctionInfo, CMD_BUS_MASTER, CMD_MEM_SPACE,
    HEADER_TYPE_BRIDGE, HEADER_TYPE_MASK, OFF_BAR0, OFF_COMMAND, OFF_HEADER_TYPE, OFF_SECONDARY_BUS, OFF_SUBORDINATE_BUS,
};

/// Bridges one plan covers. More and the rest are left as found.
pub const MAX_BRIDGES: usize = 16;

/// A bridge window's base and size are multiples of 1 MiB.
const GRANULE: u64 = 1 << 20;
/// Items (BARs and child-bridge windows) placed on one bus.
const MAX_ITEMS: usize = 64;

/// Non-prefetchable memory base (`+0`) and limit (`+2`).
const OFF_MEM_BASE: u16 = 0x20;
/// Prefetchable memory base (`+0`) and limit (`+2`). Bit 0 of each is 1 when the bridge decodes 64 bits.
const OFF_PREF_BASE: u16 = 0x24;
const OFF_PREF_BASE_HI: u16 = 0x28;
const OFF_PREF_LIMIT_HI: u16 = 0x2c;

/// `MEM` is non-prefetchable, and anything that must sit below 4 GiB. `PREF` is 64-bit prefetchable.
const MEM: usize = 0;
const PREF: usize = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BridgeWindows {
    pub bdf: Bdf,
    pub secondary: u8,
    pub subordinate: u8,
    /// Non-prefetchable window `(base, size)`.
    pub mem: Option<(u64, u64)>,
    /// Prefetchable window `(base, size)`.
    pub pref: Option<(u64, u64)>,
}

#[derive(Clone, Debug)]
pub struct BridgePlan {
    bridges: [Option<BridgeWindows>; MAX_BRIDGES],
    len: usize,
    /// Bridges left as found: firmware-opened windows (and the bridges below them), bridges without buses, bridges past [`MAX_BRIDGES`].
    pub left_alone: usize,
    /// BARs and windows that did not fit; their devices stay unreachable.
    pub unplaced: usize,
}

impl BridgePlan {
    pub fn iter(&self) -> impl Iterator<Item = &BridgeWindows> {
        self.bridges[..self.len].iter().flatten()
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0 && self.left_alone == 0 && self.unplaced == 0
    }
}

impl fmt::Display for BridgePlan {
    /// `bridge 00:02.0 buses 1-1 mem 0x40000000+0x100000 pref 0x400000000+0x100000; ...`
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for b in self.iter() {
            if !first {
                f.write_str("; ")?;
            }
            first = false;
            write!(f, "bridge {} buses {}-{}", b.bdf, b.secondary, b.subordinate)?;
            if let Some((base, size)) = b.mem {
                write!(f, " mem {:#x}+{:#x}", base, size)?;
            }
            if let Some((base, size)) = b.pref {
                write!(f, " pref {:#x}+{:#x}", base, size)?;
            }
        }
        if self.left_alone != 0 {
            write!(f, "{}{} left as found", if first { "" } else { "; " }, self.left_alone)?;
            first = false;
        }
        if self.unplaced != 0 {
            write!(f, "{}{} BAR(s) unplaced", if first { "" } else { "; " }, self.unplaced)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Br {
    bdf: Bdf,
    sec: u8,
    sub: u8,
    /// Firmware opened a window here (or on a bridge above): leave alone.
    skip: bool,
    /// Pow2 size of each window class, 0 when nothing sits behind.
    ext: [u64; 2],
    /// Where the parent carved each class (`None`: not placed).
    base: [Option<u64>; 2],
    /// Prefetchable space above 4 GiB reaches this bus when a 64-bit pool exists, this bridge decodes 64 bits (prefetchable base low nibble is 1), and every bridge above does too.
    /// Otherwise those BARs take the memory window.
    pref64: bool,
}

#[derive(Clone, Copy)]
enum Who {
    Bar(Bdf, u8),
    Bridge(usize),
}

#[derive(Clone, Copy)]
struct Item {
    size: u64,
    who: Who,
}

/// Power-of-two window that holds `sum` bytes. A sum no window can hold (device-controlled sizes overflowed `u64`, or it rounds past 2^63) is `u64::MAX`.
/// That value is not a power of two. It is never carved, it is counted unplaced, and it is never silently dropped.
const fn pow2_window(sum: u64) -> u64 {
    if sum == 0 {
        0
    } else if sum <= GRANULE {
        GRANULE
    } else {
        match sum.checked_next_power_of_two() {
            Some(w) => w,
            None => u64::MAX,
        }
    }
}

/// Which window class `bar` needs; `None` for an I/O BAR (not assigned).
fn class_of(bar: &Bar, have_pref64: bool) -> Option<usize> {
    match bar.kind {
        BarKind::Io => None,
        BarKind::Mem64 if bar.prefetchable && have_pref64 => Some(PREF),
        _ => Some(MEM),
    }
}

/// A window is programmed when base and limit are not both zero (the reset state) and base is not above limit.
fn window_open(base: u64, limit: u64) -> bool {
    !(base == 0 && limit == 0) && base <= limit
}

fn firmware_opened_a_window<C: ConfigSpace>(cfg: &C, bdf: Bdf) -> bool {
    let m = cfg.read32(bdf, OFF_MEM_BASE);
    let mem_base = ((m & 0xfff0) as u64) << 16;
    let mem_limit = (((m >> 16) & 0xfff0) as u64) << 16 | 0xf_ffff;
    let p = cfg.read32(bdf, OFF_PREF_BASE);
    let hi_base = cfg.read32(bdf, OFF_PREF_BASE_HI) as u64;
    let hi_limit = cfg.read32(bdf, OFF_PREF_LIMIT_HI) as u64;
    let pref_base = hi_base << 32 | ((p & 0xfff0) as u64) << 16;
    let pref_limit = hi_limit << 32 | (((p >> 16) & 0xfff0) as u64) << 16 | 0xf_ffff;
    // The "all zero" reset state is judged on the registers, not on the
    // limits above (a zero limit register still decodes up to the granule).
    (m & 0xfff0_fff0 != 0 && window_open(mem_base, mem_limit))
        || ((p & 0xfff0_fff0 != 0 || hi_base != 0 || hi_limit != 0) && window_open(pref_base, pref_limit))
}

fn insertion_sort_desc(items: &mut [Item]) {
    for i in 1..items.len() {
        let mut j = i;
        while j > 0 && items[j - 1].size < items[j].size {
            items.swap(j - 1, j);
            j -= 1;
        }
    }
}

/// Place `bus`'s BARs (when `with_bars`) and the windows of bridges whose parent bus it is, class `class`, into `pool`, largest first.
/// Each item is then aligned to its size, and the total equals the sum of the sizes.
fn place_bus(
    funcs: &[Option<FunctionInfo>],
    bs: &mut [Option<Br>],
    bus: u8,
    with_bars: bool,
    class: usize,
    bus_pref64: bool,
    pool: &mut Pool,
    window: &mut BarWindow,
    unplaced: &mut usize,
) {
    let mut items = [Item { size: 0, who: Who::Bridge(0) }; MAX_ITEMS];
    let mut n = 0usize;
    let mut push = |it: Item, unplaced: &mut usize| {
        if n < MAX_ITEMS {
            items[n] = it;
            n += 1;
        } else {
            *unplaced += 1;
        }
    };
    if with_bars {
        for f in funcs.iter().flatten().filter(|f| f.bdf.bus == bus) {
            for bar in f.bars[..f.bar_count].iter().flatten() {
                if class_of(bar, bus_pref64) == Some(class) {
                    push(Item { size: bar.size, who: Who::Bar(f.bdf, bar.index) }, unplaced);
                }
            }
        }
    }
    for (j, b) in bs.iter().enumerate() {
        if let Some(b) = b {
            if !b.skip && b.bdf.bus == bus && b.ext[class] != 0 {
                push(Item { size: b.ext[class], who: Who::Bridge(j) }, unplaced);
            }
        }
    }
    insertion_sort_desc(&mut items[..n]);
    for it in &items[..n] {
        let Some(addr) = pool.alloc(it.size) else {
            *unplaced += 1;
            continue;
        };
        match it.who {
            Who::Bar(bdf, index) => {
                if !window.reserve(bdf, index, addr) {
                    *unplaced += 1;
                }
            }
            Who::Bridge(j) => {
                if let Some(b) = bs[j].as_mut() {
                    b.base[class] = Some(addr);
                }
            }
        }
    }
}

fn program_mem<C: ConfigSpace>(cfg: &mut C, bdf: Bdf, base: u64, size: u64) -> bool {
    let limit = base + size - 1;
    if limit > u32::MAX as u64 {
        return false;
    }
    let v = (((limit >> 16) & 0xfff0) << 16) | ((base >> 16) & 0xfff0);
    cfg.write32(bdf, OFF_MEM_BASE, v as u32);
    true
}

/// Program the prefetchable window `[base, base + size)` of `bdf`. The low nibble of each half says whether the bridge decodes 64 bits, and is kept.
/// A window above 4 GiB needs that.
fn program_pref<C: ConfigSpace>(cfg: &mut C, bdf: Bdf, base: u64, size: u64) -> bool {
    let limit = base + size - 1;
    let old = cfg.read32(bdf, OFF_PREF_BASE);
    if limit > u32::MAX as u64 && old & 0xf != 1 {
        return false;
    }
    let v = (old & 0x000f_000f) | (((limit >> 16) & 0xfff0) << 16) as u32 | ((base >> 16) & 0xfff0) as u32;
    cfg.write32(bdf, OFF_PREF_BASE, v);
    cfg.write32(bdf, OFF_PREF_BASE_HI, (base >> 32) as u32);
    cfg.write32(bdf, OFF_PREF_LIMIT_HI, (limit >> 32) as u32);
    true
}

/// Size, carve and program the windows of every bridge in `funcs` (as [`crate::enumerate_tree`] returned them) and fix every BAR address behind one.
/// Memory decode and bus mastering are turned on for each bridge that gets a window.
pub fn place_behind_bridges<C: ConfigSpace>(
    cfg: &mut C,
    funcs: &[Option<FunctionInfo>],
    window: &mut BarWindow,
) -> BridgePlan {
    let mut plan = BridgePlan { bridges: [None; MAX_BRIDGES], len: 0, left_alone: 0, unplaced: 0 };
    let have_pref64 = window.has_pref64();

    // The bridges that lead somewhere, by secondary bus.
    let mut bs: [Option<Br>; MAX_BRIDGES] = [None; MAX_BRIDGES];
    let mut n = 0usize;
    for f in funcs.iter().flatten() {
        if cfg.read8(f.bdf, OFF_HEADER_TYPE) & HEADER_TYPE_MASK != HEADER_TYPE_BRIDGE {
            continue;
        }
        let sec = cfg.read8(f.bdf, OFF_SECONDARY_BUS);
        let sub = cfg.read8(f.bdf, OFF_SUBORDINATE_BUS);
        if sec == 0 || sec <= f.bdf.bus || bs[..n].iter().flatten().any(|b| b.sec == sec) {
            plan.left_alone += 1;
            continue;
        }
        if n == MAX_BRIDGES {
            plan.left_alone += 1;
            continue;
        }
        let skip = firmware_opened_a_window(cfg, f.bdf);
        let decodes64 = cfg.read32(f.bdf, OFF_PREF_BASE) & 0xf == 1;
        bs[n] = Some(Br { bdf: f.bdf, sec, sub, skip, ext: [0; 2], base: [None; 2], pref64: decodes64 });
        n += 1;
    }
    // Parents before children: a child's bus number is above its parent's.
    for i in 1..n {
        let mut j = i;
        while j > 0 && bs[j - 1].map(|b| b.sec) > bs[j].map(|b| b.sec) {
            bs.swap(j - 1, j);
            j -= 1;
        }
    }
    // A bridge on a bus nobody numbered, or below a bridge left as found,
    // is left as found.
    for i in 0..n {
        let b = bs[i].unwrap();
        if b.bdf.bus != 0 {
            let parent_ok = bs[..i].iter().flatten().any(|p| p.sec == b.bdf.bus && !p.skip);
            if !parent_ok && !bs[i].unwrap().skip {
                bs[i].as_mut().unwrap().skip = true;
            }
        }
    }
    plan.left_alone += bs[..n].iter().flatten().filter(|b| b.skip).count();
    // 64-bit prefetchable reach needs the pool and every bridge on the way decoding 64 bits. Parents come first.
    for i in 0..n {
        let b = bs[i].unwrap();
        let above = b.bdf.bus == 0 || bs[..i].iter().flatten().any(|p| p.sec == b.bdf.bus && p.pref64);
        bs[i].as_mut().unwrap().pref64 = have_pref64 && b.pref64 && above;
    }

    // Sizes, children first (the highest bus number first).
    for class in [MEM, PREF] {
        for i in (0..n).rev() {
            let b = bs[i].unwrap();
            if b.skip {
                continue;
            }
            let mut sum = 0u64;
            for f in funcs.iter().flatten().filter(|f| f.bdf.bus == b.sec) {
                for bar in f.bars[..f.bar_count].iter().flatten() {
                    if class_of(bar, b.pref64) == Some(class) {
                        sum = sum.saturating_add(bar.size);
                    }
                }
            }
            for c in bs[..n].iter().flatten().filter(|c| !c.skip && c.bdf.bus == b.sec) {
                sum = sum.saturating_add(c.ext[class]);
            }
            bs[i].as_mut().unwrap().ext[class] = pow2_window(sum);
        }
    }

    // Carving goes parents first. Root pools hand out the windows of the bridges on bus 0. Each of those windows hands out its own bus.
    let mut pool = window.mem32;
    place_bus(funcs, &mut bs[..n], 0, false, MEM, false, &mut pool, window, &mut plan.unplaced);
    window.mem32 = pool;
    let mut pool = window.pref64;
    place_bus(funcs, &mut bs[..n], 0, false, PREF, false, &mut pool, window, &mut plan.unplaced);
    window.pref64 = pool;
    for i in 0..n {
        let b = bs[i].unwrap();
        if b.skip {
            continue;
        }
        for class in [MEM, PREF] {
            if let Some(base) = b.base[class] {
                let mut pool = Pool::new(base, b.ext[class]);
                place_bus(funcs, &mut bs[..n], b.sec, true, class, b.pref64, &mut pool, window, &mut plan.unplaced);
            }
        }
    }

    for b in bs[..n].iter().flatten().filter(|b| !b.skip) {
        let mut done = BridgeWindows { bdf: b.bdf, secondary: b.sec, subordinate: b.sub, mem: None, pref: None };
        if let Some(base) = b.base[MEM] {
            if program_mem(cfg, b.bdf, base, b.ext[MEM]) {
                done.mem = Some((base, b.ext[MEM]));
            } else {
                plan.unplaced += 1;
                window.release(b.sec, b.sub, base, b.ext[MEM]);
            }
        }
        if let Some(base) = b.base[PREF] {
            if program_pref(cfg, b.bdf, base, b.ext[PREF]) {
                done.pref = Some((base, b.ext[PREF]));
            } else {
                plan.unplaced += 1;
                window.release(b.sec, b.sub, base, b.ext[PREF]);
            }
        }
        if done.mem.is_some() || done.pref.is_some() {
            set_command_bits(cfg, b.bdf, CMD_MEM_SPACE | CMD_BUS_MASTER);
            if plan.len < MAX_BRIDGES {
                plan.bridges[plan.len] = Some(done);
                plan.len += 1;
            }
        }
    }
    plan
}

/// Does every bridge from the function `bdf` up to bus 0 send accesses to `bar`? A function answers its own BARs, and a bridge
/// its own window: one on a hostile card names any, and only what the bridges above it forward too is the card's. Bus 0 has no
/// bridge above, and `true`.
pub fn bridge_forwards<C: ConfigSpace>(cfg: &C, funcs: &[Option<FunctionInfo>], bdf: Bdf, bar: &Bar) -> bool {
    let mut bus = bdf.bus;
    while bus != 0 {
        // A bridge leads down: to a bus above its own number, so the walk ends.
        let leads = |f: &&FunctionInfo| {
            f.bdf.bus < bus && cfg.read8(f.bdf, OFF_HEADER_TYPE) & HEADER_TYPE_MASK == HEADER_TYPE_BRIDGE
                && cfg.read8(f.bdf, OFF_SECONDARY_BUS) == bus
        };
        let Some(above) = funcs.iter().flatten().find(leads).map(|f| f.bdf) else { return false };
        if !window_holds(cfg, above, bar) {
            return false;
        }
        bus = if cfg!(feature = "bridge-nearest-canary") { 0 } else { above.bus };
    }
    true
}

/// Is `bar` whole inside the memory or the prefetchable window of `bridge`?
fn window_holds<C: ConfigSpace>(cfg: &C, bridge: Bdf, bar: &Bar) -> bool {
    let window = |reg: u16, high: (u64, u64)| {
        let v = cfg.read32(bridge, reg) as u64;
        ((v & 0xfff0) << 16 | high.0 << 32, (v >> 16 & 0xfff0) << 16 | 0xf_ffff | high.1 << 32)
    };
    let wide = cfg.read32(bridge, OFF_PREF_BASE) & 0xf == 1;
    let high = |reg: u16| if wide { cfg.read32(bridge, reg) as u64 } else { 0 };
    let windows = [window(OFF_MEM_BASE, (0, 0)), window(OFF_PREF_BASE, (high(OFF_PREF_BASE_HI), high(OFF_PREF_LIMIT_HI)))];
    let last = bar.address.saturating_add(bar.size - 1);
    windows.iter().any(|&(base, limit)| base <= bar.address && last <= limit)
}

/// `f` with its memory BARs where its registers are now, 0 for all while it does not decode them.
pub fn placed_now<C: ConfigSpace>(cfg: &C, f: &FunctionInfo) -> FunctionInfo {
    let mut f = *f;
    let decodes = cfg.read16(f.bdf, OFF_COMMAND) & CMD_MEM_SPACE != 0;
    for bar in f.bars.iter_mut().flatten().filter(|b| b.kind != BarKind::Io) {
        let reg = OFF_BAR0 + 4 * bar.index as u16;
        let high = if bar.kind == BarKind::Mem64 { cfg.read32(f.bdf, reg + 4) as u64 } else { 0 };
        bar.address = if decodes { (cfg.read32(f.bdf, reg) & !0xf) as u64 | high << 32 } else { 0 };
    }
    f
}
