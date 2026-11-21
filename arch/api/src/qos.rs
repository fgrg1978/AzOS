// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The resource-partition and time-protection contract every ISA answers
//! through [`crate::Cpu`]: which partition id a hart may tag its memory
//! requests with, which controller apportions cache by that tag, and which
//! timing-carrying state a hart can flush on a Domain switch.
//!
//! | ISA     | tag (`set_qos_tag`)              | allocation controller (`qos_controller`)      | flush (`time_protect`)       | Kconfig                          |
//! |---------|----------------------------------|-----------------------------------------------|------------------------------|----------------------------------|
//! | riscv64 | Ssqosid `srmcfg` RCID            | CBQRI capacity controller (MMIO, device tree) | none is architected          | RV_SSQOSID, RV_CBQRI             |
//! | aarch64 | MPAM `MPAM0_EL1`/`MPAM1_EL1` PARTID | MPAM MSC cache portions (MMIO, device tree) | FEAT_SPECRES `CFP/DVP/CPP RCTX` | A64_MPAM, A64_SPECRES         |
//! | x86_64  | RDT `IA32_PQR_ASSOC` CLOS        | RDT CAT L3 masks and MBA (MSRs)               | IBPB, `IA32_FLUSH_CMD` L1D   | X86_RDT, X86_IBPB, X86_L1D_FLUSH |
//!
//! A tag is not isolation: a hart can tag with no controller behind it
//! (Ssqosid alone, MPAM system registers with no MSC). [`isolation`] says
//! whether a partition id is apportioned a share no other partition holds,
//! and why not. An id that does not fit is refused, never masked: a masked
//! id would alias another partition.
//!
//! The shares are the [`Plan`]: the partition ids the topology uses, each
//! given an equal, disjoint, contiguous slice of the capacity bitmask, and
//! the default partition 0 the first slice ([`cbm`]). The arch crates
//! program their controllers from [`PLAN`].

use core::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};

/// Kconfig `QOS_PARTITIONS_MAX`: how many non-default partition ids the plan holds.
pub const MAX_PARTITIONS: usize = azos_limits::QOS_PARTITIONS_MAX as usize;

/// Kconfig `QOS_BW_MAX_PCT`: the memory-bandwidth cap of each non-default
/// partition, in percent; 0 leaves bandwidth as the hardware reset it.
pub const BW_MAX_PCT: u32 = azos_limits::QOS_BW_MAX_PCT as u32;

/// Which controller stands behind the tag (a record's number).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Kind {
    None = 0,
    Cbqri = 1,
    Mpam = 2,
    Rdt = 3,
}

/// What a hart's partitioning hardware is, as its boot probe found it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Controller {
    pub kind: Kind,
    /// The highest id the hart can tag a request with; 0: it cannot tag.
    pub tag_max: u16,
    /// The highest id the allocation controller holds a share for; 0: no
    /// controller behind the tag.
    pub alloc_max: u16,
    /// Width of the capacity bitmask (cache ways or portions), at most 64.
    pub cbm_width: u8,
}

impl Controller {
    pub const NONE: Self = Self { kind: Kind::None, tag_max: 0, alloc_max: 0, cbm_width: 0 };

    /// Can a partition be isolated at all here?
    pub const fn isolates(&self) -> bool {
        self.tag_max != 0 && self.alloc_max != 0 && self.cbm_width != 0
    }
}

/// Why a partition id is not isolated (a record's number).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Refusal {
    /// The hart cannot tag at all.
    NoController = 1,
    /// The hart tags, but no allocation controller apportions by the tag.
    TagOnly = 2,
    /// The id is above what the tag field or the controller holds.
    AboveMax = 3,
    /// The plan has no slice for it: more partitions than [`MAX_PARTITIONS`]
    /// or than the bitmask has bits for, or an id the boot did not plan.
    PlanFull = 4,
}

impl Refusal {
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// The tag a Domain that asks for `want` runs under on a hart that tags up
/// to `tag_max`: `want` when it fits (0 always does), else refused.
pub const fn tag(want: u16, tag_max: u16) -> Result<u16, Refusal> {
    if want == 0 {
        Ok(0)
    } else if tag_max == 0 {
        Err(Refusal::NoController)
    } else if want > tag_max && cfg!(feature = "qos-tag-masked-canary") {
        Ok(want & tag_max)
    } else if want > tag_max {
        Err(Refusal::AboveMax)
    } else {
        Ok(want)
    }
}

/// Is partition `want` isolated on `c`, given its place in the plan
/// (`rank`: [`Plan::rank`])? The default partition 0 needs nothing.
pub const fn isolation(want: u16, c: Controller, rank: Option<(usize, usize)>) -> Result<(), Refusal> {
    if want == 0 {
        return Ok(());
    }
    if let Err(e) = tag(want, c.tag_max) {
        return Err(e);
    }
    if c.alloc_max == 0 || c.cbm_width == 0 {
        return Err(Refusal::TagOnly);
    }
    if want > c.alloc_max {
        return Err(Refusal::AboveMax);
    }
    match rank {
        Some((r, n)) if cbm(c.cbm_width, r, n).is_some() => Ok(()),
        _ => Err(Refusal::PlanFull),
    }
}

/// The capacity bitmask of slice `rank` of `count` on a `width`-bit
/// controller: equal contiguous slices from bit 0, the last one taking the
/// remainder. `None` when the bitmask has fewer bits than slices, or `rank`
/// is not one of them.
pub const fn cbm(width: u8, rank: usize, count: usize) -> Option<u64> {
    let w = if width > 64 { 64 } else { width as usize };
    if count == 0 || rank >= count || w < count {
        return None;
    }
    let slice = w / count;
    let lo = rank * slice;
    let len = if rank + 1 == count { w - lo } else { slice };
    let ones = if len == 64 { u64::MAX } else { (1u64 << len) - 1 };
    Some(ones << lo)
}

/// `pct` percent of `full` units, rounded down, at least 1 and at most
/// `full` (a cap of 0 units would starve the partition).
pub const fn share_of(pct: u32, full: u32) -> u32 {
    let v = (pct as u64 * full as u64 / 100) as u32;
    if v == 0 { if full == 0 { 0 } else { 1 } } else if v > full { full } else { v }
}

/// The partition ids the topology uses, sorted, and a generation that moves
/// on every publish so a controller programmed per hart (x86 MSRs) knows to
/// program again.
pub struct Plan {
    ids: [AtomicU16; MAX_PARTITIONS],
    len: AtomicUsize,
    gen: AtomicU32,
}

impl Plan {
    pub const fn new() -> Self {
        Self { ids: [const { AtomicU16::new(0) }; MAX_PARTITIONS], len: AtomicUsize::new(0), gen: AtomicU32::new(0) }
    }

    /// Make `ids` the plan: 0 and duplicates dropped, sorted, the lowest
    /// [`MAX_PARTITIONS`] kept. How many it holds. Boot admission only,
    /// before a partitioned task runs.
    pub fn publish(&self, ids: impl IntoIterator<Item = u16>) -> usize {
        let mut held = [0u16; MAX_PARTITIONS];
        let mut n = 0;
        for id in ids {
            if id == 0 || held[..n].contains(&id) {
                continue;
            }
            let at = held[..n].iter().position(|&h| h > id).unwrap_or(n);
            if at >= MAX_PARTITIONS {
                continue;
            }
            let end = if n < MAX_PARTITIONS { n } else { MAX_PARTITIONS - 1 };
            let mut i = end;
            while i > at {
                held[i] = held[i - 1];
                i -= 1;
            }
            held[at] = id;
            if n < MAX_PARTITIONS {
                n += 1;
            }
        }
        for (slot, &id) in self.ids.iter().zip(held.iter()) {
            slot.store(id, Ordering::Relaxed);
        }
        self.len.store(n, Ordering::Relaxed);
        self.gen.fetch_add(1, Ordering::Release);
        n
    }

    /// How many partition ids the plan holds.
    pub fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Moves on every [`Self::publish`].
    pub fn gen(&self) -> u32 {
        self.gen.load(Ordering::Acquire)
    }

    /// The `i`th partition id, by rank minus one.
    pub fn id(&self, i: usize) -> u16 {
        self.ids.get(i).map_or(0, |s| s.load(Ordering::Relaxed))
    }

    /// The slice of partition `id`: `(rank, count)` for [`cbm`], the default
    /// partition at rank 0. `None` for an id the plan does not hold.
    pub fn rank(&self, id: u16) -> Option<(usize, usize)> {
        let n = self.len();
        if id == 0 {
            return Some((0, n + 1));
        }
        (0..n).find(|&i| self.id(i) == id).map(|i| (i + 1, n + 1))
    }

    /// Every partition of the plan with its slice, the default first.
    pub fn for_each(&self, mut f: impl FnMut(u16, usize, usize)) {
        let n = self.len();
        f(0, 0, n + 1);
        for i in 0..n {
            f(self.id(i), i + 1, n + 1);
        }
    }
}

impl Default for Plan {
    fn default() -> Self {
        Self::new()
    }
}

/// The plan the boot admission published.
pub static PLAN: Plan = Plan::new();

/// Time protection: the timing-carrying state a Domain switch cleared or kept
/// apart, as bits of the record's `mechanism` (0: none).
pub mod mech {
    /// The L1 data cache was flushed (x86_64 `IA32_FLUSH_CMD`).
    pub const L1D: u8 = 1 << 0;
    /// Branch predictions were invalidated (x86_64 IBPB, aarch64 FEAT_SPECRES).
    pub const BRANCH: u8 = 1 << 1;
    /// The two Domains run in distinct isolated cache partitions.
    pub const LLC: u8 = 1 << 2;
    /// The switch was padded to its fixed time (Kconfig `TIME_PROTECTION_PAD_NS`).
    pub const PAD: u8 = 1 << 3;
    /// What a hart's flush can run (`Cpu::time_protect`).
    pub const FLUSH: u8 = L1D | BRANCH;
}

/// Kconfig `QOS_CONTROLLERS_MAX`.
pub const MAX_CONTROLLERS: usize = azos_limits::QOS_CONTROLLERS_MAX as usize;

/// The memory-mapped cache controllers the boot found (riscv64 CBQRI,
/// aarch64 MPAM MSC): mapped base, capacity-bitmask width and the highest
/// partition id each holds. One that did not fit is counted in `dropped`,
/// and then no partition is isolated: a controller left unprogrammed keeps
/// sharing its whole cache.
pub struct MmioControllers {
    base: [AtomicUsize; MAX_CONTROLLERS],
    width: [AtomicU16; MAX_CONTROLLERS],
    ids: [AtomicU16; MAX_CONTROLLERS],
    len: AtomicUsize,
    dropped: AtomicUsize,
}

impl MmioControllers {
    pub const fn new() -> Self {
        Self {
            base: [const { AtomicUsize::new(0) }; MAX_CONTROLLERS],
            width: [const { AtomicU16::new(0) }; MAX_CONTROLLERS],
            ids: [const { AtomicU16::new(0) }; MAX_CONTROLLERS],
            len: AtomicUsize::new(0),
            dropped: AtomicUsize::new(0),
        }
    }

    /// Record a controller at mapped `base`. `false` (and counted) when the
    /// table is full. Boot only, one CPU.
    pub fn add(&self, base: usize, width: u16, max_id: u16) -> bool {
        let n = self.len.load(Ordering::Relaxed);
        if n >= MAX_CONTROLLERS {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        self.base[n].store(base, Ordering::Relaxed);
        self.width[n].store(width, Ordering::Relaxed);
        self.ids[n].store(max_id, Ordering::Relaxed);
        self.len.store(n + 1, Ordering::Release);
        true
    }

    pub fn len(&self) -> usize {
        self.len.load(Ordering::Acquire)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// A controller refused the plan: from now on none counts as isolating.
    pub fn invalidate(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dropped(&self) -> usize {
        self.dropped.load(Ordering::Relaxed)
    }

    /// `(base, width, max_id)` of each controller.
    pub fn for_each(&self, mut f: impl FnMut(usize, u16, u16)) {
        for i in 0..self.len() {
            f(self.base[i].load(Ordering::Relaxed), self.width[i].load(Ordering::Relaxed), self.ids[i].load(Ordering::Relaxed));
        }
    }

    /// What every controller can give, `(cbm_width, alloc_max)`: the
    /// smallest of each, capped at 64 bits; `(0, 0)` with none, or with one
    /// the table dropped.
    pub fn common(&self) -> (u8, u16) {
        if self.is_empty() || self.dropped() != 0 {
            return (0, 0);
        }
        let (mut w, mut ids) = (64u16, u16::MAX);
        self.for_each(|_, cw, ci| {
            w = w.min(cw);
            ids = ids.min(ci);
        });
        (w as u8, ids)
    }
}

impl Default for MmioControllers {
    fn default() -> Self {
        Self::new()
    }
}

/// One ISA's device-tree cache controllers (`Cpu::qos_dt_controllers`), which
/// the kernel's boot maps and records before the plan is published.
#[derive(Clone, Copy)]
pub struct DtSpec {
    /// The nodes' `compatible`.
    pub compat: &'static str,
    /// Where they are recorded.
    pub into: &'static MmioControllers,
    /// `(capacity width, highest id)` of the node mapped at the address,
    /// from its registers and its `riscv,cbqri-rcid` count; `None`: it
    /// partitions no cache.
    pub read: fn(usize, Option<u32>) -> Option<(u16, u16)>,
    /// The hart can tag for them; without it nothing is read.
    pub tags: bool,
    /// The Kconfig choice is `require`: a boot with none usable is refused.
    pub require: bool,
}

/// A controller's registers, so the programming sequences are host-tested
/// against a model and run on hardware through [`Mapped`].
pub trait Regs {
    fn read32(&self, off: usize) -> u32;
    fn write32(&self, off: usize, v: u32);
    fn read64(&self, off: usize) -> u64;
    fn write64(&self, off: usize, v: u64);
}

/// A controller mapped at a kernel virtual address.
pub struct Mapped(usize);

impl Mapped {
    /// # Safety
    /// `base` is the kernel mapping of a controller window, mapped as device
    /// memory for as long as the value is used.
    pub const unsafe fn new(base: usize) -> Self {
        Self(base)
    }
}

impl Regs for Mapped {
    fn read32(&self, off: usize) -> u32 {
        // SAFETY: `Mapped` is built only over a controller window the boot mapped.
        unsafe { crate::mmio::read32(self.0 + off) }
    }
    fn write32(&self, off: usize, v: u32) {
        // SAFETY: as `read32`.
        unsafe { crate::mmio::write32(self.0 + off, v) }
    }
    fn read64(&self, off: usize) -> u64 {
        // SAFETY: as `read32`.
        unsafe { crate::mmio::read64(self.0 + off) }
    }
    fn write64(&self, off: usize, v: u64) {
        // SAFETY: as `read32`.
        unsafe { crate::mmio::write64(self.0 + off, v) }
    }
}
