// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-CPU areas, CPU masks and `nr_cpu_ids`. [`NR_CPUS`] sizes the masks and each pointer table, not the state: areas are allocated at boot only for the CPUs the firmware names.
//!
//! The CPU register (`tp`, `TPIDR_EL1`) holds the CPU id, not a pointer, and stays that way (`current_cpu_id`, trap entry, `AZOS_HART_SATP`); the id indexes the pointer table. An id with no area holds [`POISON`], non-canonical on Sv39 and on aarch64, so a stray load faults instead of reading another CPU. [`PerCpuRemote`] is storage any CPU may name; `azos_sync::scope` wraps it, and a bare variable is one whose access pattern is none of those yet. No hotplug: [`online`] is a separate mask so a later offline is one bit.
#![no_std]

use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};

// The kernel tasks' placement classes (Kconfig `TASK_*_PLACE`).
pub mod place;

// The running task as a per-CPU read.
mod current;
pub use current::CurrentTask;

/// Largest logical CPU id plus one this build can run (Kconfig `NR_CPUS`). Boot CPU is 0; [`hw_id`] is the hardware's number.
pub const NR_CPUS: usize = azos_limits::NR_CPUS;
const _: () = assert!(NR_CPUS >= 1, "NR_CPUS must be at least 1");

/// Words in a [`CpuMask`].
pub const MASK_WORDS: usize = NR_CPUS.div_ceil(64);

/// Slot value for a CPU with no area. Not a sign extension of bit 38 (Sv39) and bits 55..48 are not all equal (aarch64), so any access within 2^32 bytes of it faults on both.
pub const POISON: usize = 0xDEAD_C0DE_0000_0000;

/// Alignment of a per-CPU area, and the most a [`PerCpuRemote`] variable may ask for. A page: areas come from the frame allocator.
pub const AREA_ALIGN: usize = 4096;

#[inline(always)]
const fn align_up(x: usize, a: usize) -> usize {
    (x + a - 1) & !(a - 1)
}

/// A set of CPU ids below [`NR_CPUS`]: one bit each.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CpuMask([u64; MASK_WORDS]);

impl CpuMask {
    /// No CPU.
    pub const EMPTY: Self = Self([0; MASK_WORDS]);

    /// CPUs `0..n`, `n` cut to [`NR_CPUS`].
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

    /// Add `cpu`. `false`, and no change, when `cpu >= NR_CPUS`.
    pub fn set(&mut self, cpu: usize) -> bool {
        if cpu >= NR_CPUS {
            return false;
        }
        self.0[cpu / 64] |= 1 << (cpu % 64);
        true
    }

    /// Remove `cpu` (no-op past [`NR_CPUS`]).
    pub fn clear(&mut self, cpu: usize) {
        if cpu < NR_CPUS {
            self.0[cpu / 64] &= !(1 << (cpu % 64));
        }
    }

    /// Is `cpu` in the set? `false` past [`NR_CPUS`].
    #[inline]
    pub fn test(&self, cpu: usize) -> bool {
        cpu < NR_CPUS && self.0[cpu / 64] & (1 << (cpu % 64)) != 0
    }

    /// Number of CPUs in the set.
    pub fn weight(&self) -> usize {
        self.0.iter().map(|w| w.count_ones() as usize).sum()
    }

    /// Lowest CPU in the set.
    pub fn first(&self) -> Option<usize> {
        self.0
            .iter()
            .enumerate()
            .find(|(_, w)| **w != 0)
            .map(|(i, w)| i * 64 + w.trailing_zeros() as usize)
    }

    /// Highest CPU in the set.
    pub fn last(&self) -> Option<usize> {
        self.0
            .iter()
            .enumerate()
            .rev()
            .find(|(_, w)| **w != 0)
            .map(|(i, w)| i * 64 + 63 - w.leading_zeros() as usize)
    }

    /// The CPUs in the set, ascending.
    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        (0..NR_CPUS).filter(move |&c| self.test(c))
    }

    /// The raw words, lowest CPU first.
    pub fn words(&self) -> &[u64; MASK_WORDS] {
        &self.0
    }
}

/// A [`CpuMask`] several CPUs update at once.
pub struct AtomicCpuMask([AtomicU64; MASK_WORDS]);

impl AtomicCpuMask {
    pub const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; MASK_WORDS])
    }

    /// Add `cpu`. `false` past [`NR_CPUS`].
    pub fn set(&self, cpu: usize) -> bool {
        if cpu >= NR_CPUS {
            return false;
        }
        self.0[cpu / 64].fetch_or(1 << (cpu % 64), Ordering::AcqRel);
        true
    }

    /// Remove `cpu`.
    pub fn clear(&self, cpu: usize) {
        if cpu < NR_CPUS {
            self.0[cpu / 64].fetch_and(!(1 << (cpu % 64)), Ordering::AcqRel);
        }
    }

    /// Is `cpu` in the set?
    #[inline]
    pub fn test(&self, cpu: usize) -> bool {
        cpu < NR_CPUS && self.0[cpu / 64].load(Ordering::Acquire) & (1 << (cpu % 64)) != 0
    }

    /// A snapshot (word by word: not atomic across words).
    pub fn load(&self) -> CpuMask {
        let mut m = CpuMask::EMPTY;
        for (d, s) in m.0.iter_mut().zip(self.0.iter()) {
            *d = s.load(Ordering::Acquire);
        }
        m
    }

    /// Replace the whole set (word by word).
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

/// The CPUs this boot can ever run (the DTB's, cut to [`NR_CPUS`]).
pub fn possible() -> CpuMask {
    POSSIBLE.load()
}

/// The CPUs running now. A subset of [`possible`].
pub fn online() -> CpuMask {
    ONLINE.load()
}

/// Is `cpu` possible?
#[inline]
pub fn cpu_possible(cpu: usize) -> bool {
    POSSIBLE.test(cpu)
}

/// Is `cpu` online?
#[inline]
pub fn cpu_online(cpu: usize) -> bool {
    ONLINE.test(cpu)
}

/// Mark `cpu` online or offline. `false` if it is not possible: no area, so it cannot run.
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

/// The firmware's name for a CPU (`mhartid`, MPIDR affinity, APIC ID). It need not start at 0 and may have holes (JH7110: hart 0 is the S7).
pub type HwId = usize;

/// Logical CPU id (what `tp` / `TPIDR_EL1` / `%gs` hold) to hardware id. CPU 0 is the boot CPU; the rest follow the firmware's order. Only the hardware boundary translates (SBI, PLIC, IMSIC, PSCI, SGI, APIC).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CpuMap {
    hw: [HwId; NR_CPUS],
    n: usize,
    boot_listed: bool,
}

impl CpuMap {
    /// No CPU: what is installed before the boot hook has run.
    pub const EMPTY: Self = Self { hw: [0; NR_CPUS], n: 0, boot_listed: false };

    /// Boot CPU as logical 0, then `listed` minus the boot CPU and repeats, up to [`NR_CPUS`]. CPUs past that are not started.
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

    /// CPUs in the map (at least 1 once built).
    pub const fn len(&self) -> usize {
        self.n
    }

    /// Did the firmware list the boot CPU? The map has it as CPU 0 either way.
    pub const fn boot_listed(&self) -> bool {
        self.boot_listed
    }

    /// The hardware id of logical CPU `cpu`.
    pub fn hw_id(&self, cpu: usize) -> Option<HwId> {
        (cpu < self.n).then(|| self.hw[cpu])
    }
}

static HW_IDS: [AtomicUsize; NR_CPUS] = [const { AtomicUsize::new(0) }; NR_CPUS];
/// CPUs in the installed map; the release store that publishes `HW_IDS`.
static HW_N: AtomicUsize = AtomicUsize::new(0);

/// Install the map once, before a secondary CPU starts and before anything translates. The boot hook is the only writer.
pub fn install_map(m: &CpuMap) {
    for (d, s) in HW_IDS.iter().zip(m.hw[..m.n].iter()) {
        d.store(*s, Ordering::Relaxed);
    }
    HW_N.store(m.n, Ordering::Release);
}

/// Hardware id of logical CPU `cpu`, or `None` before [`install_map`] or past the map.
#[inline]
pub fn hw_id(cpu: usize) -> Option<HwId> {
    (cpu < HW_N.load(Ordering::Acquire)).then(|| HW_IDS[cpu].load(Ordering::Relaxed))
}

/// The logical CPU with hardware id `hw`, from the installed map.
pub fn cpu_of_hw(hw: HwId) -> Option<usize> {
    let n = HW_N.load(Ordering::Acquire);
    HW_IDS[..n].iter().position(|h| h.load(Ordering::Relaxed) == hw)
}

/// Hardware ids as SBI IPI and RFENCE want them: `(mask, base)`, bit `i` naming hart `base + i`. A sparse set that spans more than a word is several groups, so no id falls off the end of one mask.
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

/// [`hw_groups`] of logical CPUs (bit `i` = CPU `i`). A CPU the map lacks is skipped.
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

/// What firmware says about CPUs. The boot hooks fill it; this crate does not parse firmware tables.
#[derive(Clone, Copy, Debug)]
pub struct FirmwareCpus {
    /// The logical map of the CPUs the firmware names, boot CPU first.
    pub map: CpuMap,
    /// CPUs the firmware named, disabled ones excluded. 0 if it said nothing.
    pub found: usize,
    /// Where `found` came from, for the boot log ("DTB", "none").
    pub source: &'static str,
}

/// [`PerCpuRemote::get`] calls that found no area. Stays zero on a correct kernel.
static OOR: AtomicU32 = AtomicU32::new(0);

/// See [`OOR`].
pub fn oor_count() -> u32 {
    OOR.load(Ordering::Relaxed)
}

/// One `T` per CPU, reached by CPU id (any CPU's, from any CPU). A `static` holds no `T`; a slot is [`POISON`] until [`attach_area`]. Scope types in `azos_sync::scope` wrap it.
pub struct PerCpuRemote<T> {
    ptrs: [AtomicPtr<T>; NR_CPUS],
    init: Option<unsafe fn(*mut T)>,
}

// SAFETY: the table is atomics. What a `T` allows across CPUs is the owner's contract, as for the static array this replaces.
unsafe impl<T> Sync for PerCpuRemote<T> {}

impl<T> PerCpuRemote<T> {
    const UNSET: AtomicPtr<T> = AtomicPtr::new(core::ptr::without_provenance_mut(POISON));

    /// A variable whose initial value is all zero bytes (the area is zeroed).
    ///
    /// # Safety
    /// All-zero bytes must be a valid `T`.
    pub const unsafe fn zeroed() -> Self {
        Self { ptrs: [Self::UNSET; NR_CPUS], init: None }
    }

    /// A variable that `init` initialises in place, on zeroed memory, when its CPU's area is attached. `init` must write a valid `T` at the pointer.
    pub const fn with_init(init: unsafe fn(*mut T)) -> Self {
        Self { ptrs: [Self::UNSET; NR_CPUS], init: Some(init) }
    }

    /// `cpu`'s instance, or [`POISON`]. Panics if `cpu >= NR_CPUS`.
    #[inline(always)]
    pub fn ptr(&self, cpu: usize) -> *mut T {
        self.ptrs[cpu].load(Ordering::Relaxed)
    }

    /// `cpu`'s instance, or `None` (counted in [`oor_count`]) when it has no area.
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

    /// Has `cpu` got an instance?
    #[inline]
    pub fn attached(&self, cpu: usize) -> bool {
        cpu < NR_CPUS && self.ptr(cpu) as usize != POISON
    }
}

/// A per-CPU variable, type-erased so one list can name several types.
pub trait PerCpuVar: Sync {
    /// Bytes of one instance.
    fn size(&self) -> usize;
    /// Alignment of one instance (at most [`AREA_ALIGN`]).
    fn align(&self) -> usize;
    /// Has `cpu` got an instance?
    fn attached(&self, cpu: usize) -> bool;
    /// Point `cpu`'s slot at `p` and initialise the instance there.
    ///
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

/// Bytes of one area holding `vars` in order, each at its alignment, rounded up to [`AREA_ALIGN`]. 0 for no variables.
pub fn area_bytes(vars: &[&dyn PerCpuVar]) -> usize {
    let mut off = 0;
    for v in vars {
        assert!(v.align() <= AREA_ALIGN, "per-CPU variable aligned past AREA_ALIGN");
        off = align_up(off, v.align()) + v.size();
    }
    align_up(off, AREA_ALIGN)
}

/// Lay `vars` out at `base` (the layout [`area_bytes`] measured) and attach each.
///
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

/// Where `cpu`'s area starts (kernel address), or 0 if it has none.
pub fn area_base(cpu: usize) -> usize {
    AREA_BASE.get(cpu).map_or(0, |a| a.load(Ordering::Relaxed))
}

/// [`area_base`], or `None` (counted in [`oor_count`]) when `cpu` has none.
pub fn checked_area(cpu: usize) -> Option<usize> {
    match area_base(cpu) {
        0 => {
            OOR.fetch_add(1, Ordering::Relaxed);
            None
        }
        b => Some(b),
    }
}
