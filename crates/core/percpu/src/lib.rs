// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The CPU register holds the id, which indexes the area table. A missing area is [`POISON`] (non-canonical on Sv39 and aarch64).
//! [`online`] is its own mask: a CPU can be taken offline without a hotplug path.
#![no_std]

use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub mod place;

mod current;
pub use current::CurrentTask;

/// Build ceiling (Kconfig `NR_CPUS`). Logical 0 is the boot CPU; [`hw_id`] is the firmware number.
pub const NR_CPUS: usize = azos_limits::NR_CPUS;
const _: () = assert!(NR_CPUS >= 1, "NR_CPUS must be at least 1");

pub const MASK_WORDS: usize = NR_CPUS.div_ceil(64);

/// Not a sign extension of bit 38 (Sv39) and bits 55..48 are not all equal (aarch64), so any access within 2^32 bytes of it faults on both.
pub const POISON: usize = 0xDEAD_C0DE_0000_0000;

/// A page: areas come from the frame allocator.
pub const AREA_ALIGN: usize = 4096;

#[inline(always)]
const fn align_up(x: usize, a: usize) -> usize {
    (x + a - 1) & !(a - 1)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CpuMask([u64; MASK_WORDS]);

impl CpuMask {
    pub const EMPTY: Self = Self([0; MASK_WORDS]);

    /// `n` is cut to [`NR_CPUS`].
    pub const fn first_n(n: usize) -> Self {
        let n = if n > NR_CPUS { NR_CPUS } else { n };
        let mut w = [0u64; MASK_WORDS];
        let mut i = 0;
        while i < MASK_WORDS {
            let lo = i * 64;
            w[i] = if n >= lo + 64 {
                u64::MAX
            } else if n > lo {
                (1u64 << (n - lo)) - 1
            } else {
                0
            };
            i += 1;
        }
        Self(w)
    }

    pub fn set(&mut self, cpu: usize) -> bool {
        if cpu >= NR_CPUS {
            return false;
        }
        self.0[cpu / 64] |= 1 << (cpu % 64);
        true
    }

    pub fn clear(&mut self, cpu: usize) {
        if cpu < NR_CPUS {
            self.0[cpu / 64] &= !(1 << (cpu % 64));
        }
    }

    #[inline]
    pub fn test(&self, cpu: usize) -> bool {
        cpu < NR_CPUS && self.0[cpu / 64] & (1 << (cpu % 64)) != 0
    }

    pub fn weight(&self) -> usize {
        self.0.iter().map(|w| w.count_ones() as usize).sum()
    }

    pub fn first(&self) -> Option<usize> {
        self.0
            .iter()
            .enumerate()
            .find(|(_, w)| **w != 0)
            .map(|(i, w)| i * 64 + w.trailing_zeros() as usize)
    }

    pub fn last(&self) -> Option<usize> {
        self.0
            .iter()
            .enumerate()
            .rev()
            .find(|(_, w)| **w != 0)
            .map(|(i, w)| i * 64 + 63 - w.leading_zeros() as usize)
    }

    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        (0..NR_CPUS).filter(move |&c| self.test(c))
    }

    pub fn words(&self) -> &[u64; MASK_WORDS] {
        &self.0
    }
}

pub struct AtomicCpuMask([AtomicU64; MASK_WORDS]);

impl AtomicCpuMask {
    pub const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; MASK_WORDS])
    }

    pub fn set(&self, cpu: usize) -> bool {
        if cpu >= NR_CPUS {
            return false;
        }
        self.0[cpu / 64].fetch_or(1 << (cpu % 64), Ordering::AcqRel);
        true
    }

    pub fn clear(&self, cpu: usize) {
        if cpu < NR_CPUS {
            self.0[cpu / 64].fetch_and(!(1 << (cpu % 64)), Ordering::AcqRel);
        }
    }

    #[inline]
    pub fn test(&self, cpu: usize) -> bool {
        cpu < NR_CPUS && self.0[cpu / 64].load(Ordering::Acquire) & (1 << (cpu % 64)) != 0
    }

    /// Word by word: not atomic across words.
    pub fn load(&self) -> CpuMask {
        let mut m = CpuMask::EMPTY;
        for (d, s) in m.0.iter_mut().zip(self.0.iter()) {
            *d = s.load(Ordering::Acquire);
        }
        m
    }

    pub fn store(&self, m: &CpuMask) {
        for (d, s) in self.0.iter().zip(m.0.iter()) {
            d.store(*s, Ordering::Release);
        }
    }
}

impl Default for AtomicCpuMask {
    fn default() -> Self {
        Self::new()
    }
}

static POSSIBLE: AtomicCpuMask = AtomicCpuMask::new();
static ONLINE: AtomicCpuMask = AtomicCpuMask::new();
/// One past the highest possible CPU. 1 until [`set_possible`] runs: the boot CPU is the only one that exists before the DTB is read.
static NR_CPU_IDS: AtomicUsize = AtomicUsize::new(1);

pub fn possible() -> CpuMask {
    POSSIBLE.load()
}

pub fn online() -> CpuMask {
    ONLINE.load()
}

#[inline]
pub fn cpu_possible(cpu: usize) -> bool {
    POSSIBLE.test(cpu)
}

#[inline]
pub fn cpu_online(cpu: usize) -> bool {
    ONLINE.test(cpu)
}

/// `false` when `cpu` is not possible: it has no area.
pub fn set_cpu_online(cpu: usize, on: bool) -> bool {
    if !cpu_possible(cpu) {
        return false;
    }
    if on {
        ONLINE.set(cpu);
    } else {
        ONLINE.clear(cpu);
    }
    true
}

/// One past the highest possible CPU. Walks use this, not [`NR_CPUS`].
#[inline]
pub fn nr_cpu_ids() -> usize {
    NR_CPU_IDS.load(Ordering::Relaxed)
}

/// Fix the possible set once, before any area exists and before a secondary CPU starts. `nr_cpu_ids` becomes one past its highest member (1 if empty).
pub fn set_possible(m: &CpuMask) {
    POSSIBLE.store(m);
    NR_CPU_IDS.store(m.last().map_or(1, |l| l + 1), Ordering::Relaxed);
}

/// Firmware id (`mhartid`, MPIDR affinity, APIC ID). Need not start at 0 and may have holes (JH7110: hart 0 is the S7).
pub type HwId = usize;

/// Logical id (`tp` / `TPIDR_EL1` / `%gs`) to hardware id. CPU 0 is the boot CPU. Only the hardware boundary translates.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CpuMap {
    hw: [HwId; NR_CPUS],
    n: usize,
    boot_listed: bool,
}

impl CpuMap {
    pub const EMPTY: Self = Self { hw: [0; NR_CPUS], n: 0, boot_listed: false };

    /// Boot CPU as logical 0, then `listed` minus the boot CPU and repeats, up to [`NR_CPUS`].
    pub fn build(boot: HwId, listed: &[HwId]) -> Self {
        let mut m = Self::EMPTY;
        m.hw[0] = boot;
        m.n = 1;
        for &h in listed {
            if h == boot {
                m.boot_listed = true;
            } else if m.hw[..m.n].contains(&h) {
                // Named twice: one CPU.
            } else if m.n < NR_CPUS {
                m.hw[m.n] = h;
                m.n += 1;
            }
        }
        m
    }

    pub const fn len(&self) -> usize {
        self.n
    }

    /// The map has the boot CPU as CPU 0 either way.
    pub const fn boot_listed(&self) -> bool {
        self.boot_listed
    }

    pub fn hw_id(&self, cpu: usize) -> Option<HwId> {
        (cpu < self.n).then(|| self.hw[cpu])
    }
}

static HW_IDS: [AtomicUsize; NR_CPUS] = [const { AtomicUsize::new(0) }; NR_CPUS];
/// CPUs in the installed map; the release store that publishes `HW_IDS`.
static HW_N: AtomicUsize = AtomicUsize::new(0);

/// Once, before a secondary CPU starts and before anything translates. The boot hook is the only writer.
pub fn install_map(m: &CpuMap) {
    for (d, s) in HW_IDS.iter().zip(m.hw[..m.n].iter()) {
        d.store(*s, Ordering::Relaxed);
    }
    HW_N.store(m.n, Ordering::Release);
}

#[inline]
pub fn hw_id(cpu: usize) -> Option<HwId> {
    (cpu < HW_N.load(Ordering::Acquire)).then(|| HW_IDS[cpu].load(Ordering::Relaxed))
}

pub fn cpu_of_hw(hw: HwId) -> Option<usize> {
    let n = HW_N.load(Ordering::Acquire);
    HW_IDS[..n].iter().position(|h| h.load(Ordering::Relaxed) == hw)
}

/// `(mask, base)` as SBI IPI and RFENCE want them: bit `i` is hart `base + i`. A sparse set wider than a word is several groups.
pub fn hw_groups(hw: &[HwId], mut f: impl FnMut(usize, usize)) {
    let mut left = [0usize; usize::BITS as usize];
    let n = hw.len().min(left.len());
    left[..n].copy_from_slice(&hw[..n]);
    let mut left = &mut left[..n];
    while let Some(&base) = left.iter().min() {
        let mut mask = 0usize;
        let mut kept = 0;
        for i in 0..left.len() {
            let h = left[i];
            if h - base < usize::BITS as usize {
                mask |= 1 << (h - base);
            } else {
                left[kept] = h;
                kept += 1;
            }
        }
        f(mask, base);
        left = &mut left[..kept];
    }
}

/// [`hw_groups`] over logical CPUs. A CPU the map lacks is skipped.
pub fn for_each_hw_group(cpus: usize, f: impl FnMut(usize, usize)) {
    let mut hw = [0usize; usize::BITS as usize];
    let mut n = 0;
    let mut rest = cpus;
    while rest != 0 {
        let cpu = rest.trailing_zeros() as usize;
        rest &= rest - 1;
        if let Some(h) = hw_id(cpu) {
            hw[n] = h;
            n += 1;
        }
    }
    hw_groups(&hw[..n], f);
}

/// Filled by the boot hooks. This crate does not parse firmware tables.
#[derive(Clone, Copy, Debug)]
pub struct FirmwareCpus {
    /// Boot CPU first.
    pub map: CpuMap,
    /// Disabled CPUs excluded. 0 if firmware said nothing.
    pub found: usize,
    pub source: &'static str,
}

/// [`PerCpuRemote::get`] calls that found no area. Stays zero on a correct kernel.
static OOR: AtomicU32 = AtomicU32::new(0);

pub fn oor_count() -> u32 {
    OOR.load(Ordering::Relaxed)
}

/// One `T` per CPU. The static holds no `T`; a slot stays [`POISON`] until [`attach_area`].
pub struct PerCpuRemote<T> {
    ptrs: [AtomicPtr<T>; NR_CPUS],
    init: Option<unsafe fn(*mut T)>,
}

// SAFETY: the table is atomics. What a `T` allows across CPUs is the owner's contract, as for the static array this replaces.
unsafe impl<T> Sync for PerCpuRemote<T> {}

impl<T> PerCpuRemote<T> {
    const UNSET: AtomicPtr<T> = AtomicPtr::new(core::ptr::without_provenance_mut(POISON));

    /// # Safety
    /// All-zero bytes must be a valid `T`.
    pub const unsafe fn zeroed() -> Self {
        Self { ptrs: [Self::UNSET; NR_CPUS], init: None }
    }

    /// `init` runs on zeroed memory at attach and must write a valid `T`.
    pub const fn with_init(init: unsafe fn(*mut T)) -> Self {
        Self { ptrs: [Self::UNSET; NR_CPUS], init: Some(init) }
    }

    /// Panics if `cpu >= NR_CPUS`. [`POISON`] when that CPU has no area.
    #[inline(always)]
    pub fn ptr(&self, cpu: usize) -> *mut T {
        self.ptrs[cpu].load(Ordering::Relaxed)
    }

    /// `None` is counted in [`oor_count`].
    #[inline]
    pub fn get(&self, cpu: usize) -> Option<*mut T> {
        match self.ptrs.get(cpu).map(|p| p.load(Ordering::Relaxed)) {
            Some(p) if p as usize != POISON => Some(p),
            _ => {
                OOR.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    #[inline]
    pub fn attached(&self, cpu: usize) -> bool {
        cpu < NR_CPUS && self.ptr(cpu) as usize != POISON
    }
}

pub trait PerCpuVar: Sync {
    fn size(&self) -> usize;
    /// At most [`AREA_ALIGN`].
    fn align(&self) -> usize;
    fn attached(&self, cpu: usize) -> bool;
    /// # Safety
    /// `p` is zeroed, aligned to [`Self::align`], [`Self::size`] bytes long, owned by `cpu`'s area, and nothing reads `cpu`'s slot concurrently.
    unsafe fn attach(&self, cpu: usize, p: *mut u8);
}

impl<T> PerCpuVar for PerCpuRemote<T> {
    fn size(&self) -> usize {
        core::mem::size_of::<T>()
    }
    fn align(&self) -> usize {
        core::mem::align_of::<T>()
    }
    fn attached(&self, cpu: usize) -> bool {
        PerCpuRemote::attached(self, cpu)
    }
    unsafe fn attach(&self, cpu: usize, p: *mut u8) {
        let t = p as *mut T;
        if let Some(f) = self.init {
            // SAFETY: the caller's contract.
            unsafe { f(t) };
        }
        self.ptrs[cpu].store(t, Ordering::Relaxed);
    }
}

pub fn area_bytes(vars: &[&dyn PerCpuVar]) -> usize {
    let mut off = 0;
    for v in vars {
        assert!(v.align() <= AREA_ALIGN, "per-CPU variable aligned past AREA_ALIGN");
        off = align_up(off, v.align()) + v.size();
    }
    align_up(off, AREA_ALIGN)
}

/// # Safety
/// `base` is [`AREA_ALIGN`]-aligned, `area_bytes(vars)` zeroed bytes used by nothing else, `cpu < NR_CPUS`, and no CPU is using any of `vars` for `cpu`.
pub unsafe fn attach_area(vars: &[&dyn PerCpuVar], cpu: usize, base: *mut u8) {
    assert!(cpu < NR_CPUS && base as usize % AREA_ALIGN == 0);
    AREA_BASE[cpu].store(base as usize, Ordering::Relaxed);
    let mut off = 0;
    for v in vars {
        off = align_up(off, v.align());
        // SAFETY: inside the area, aligned (the caller's contract for `base`).
        unsafe { v.attach(cpu, base.add(off)) };
        off += v.size();
    }
}

static AREA_BASE: [AtomicUsize; NR_CPUS] = [const { AtomicUsize::new(0) }; NR_CPUS];

/// Kernel address, or 0 if `cpu` has no area.
pub fn area_base(cpu: usize) -> usize {
    AREA_BASE.get(cpu).map_or(0, |a| a.load(Ordering::Relaxed))
}

/// `None` is counted in [`oor_count`].
pub fn checked_area(cpu: usize) -> Option<usize> {
    match area_base(cpu) {
        0 => {
            OOR.fetch_add(1, Ordering::Relaxed);
            None
        }
        b => Some(b),
    }
}
