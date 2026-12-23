// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-hart TLB generation (Kconfig `TLB_RETAIN`). A switch flushes unless the hart's generation is the space's.
//!
//! The table resets before the generation advances. A miss after overflow marks every hart, and so does any answer during a reset.
//! Shooter: store PTE, store STALE, fence, load published roots. Switcher: publish root, fence, swap [`HART_TLB_GEN`], then the root register.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use azos_percpu::{AtomicCpuMask, AtomicCpuSet, CpuMask, CpuSet, MASK_WORDS};

pub const HARTS: usize = azos_percpu::NR_CPUS;

/// Shootdown skipped this hart. Generations start at 1, so no space carries 0.
pub const STALE: u32 = 0;

/// A root installed outside the scheme. The next switch flushes, and an ASID-scoped broadcast must not count on it.
pub const UNTRACKED: u32 = u32::MAX;

pub static HART_TLB_GEN: [AtomicU32; HARTS] = [const { AtomicU32::new(STALE) }; HARTS];

/// Nonzero: flush after the new user root. Written on this hart just before the switch, so the assembly can use a plain load.
#[no_mangle]
pub static AZOS_TLB_SWITCH_FLUSH: [AtomicU64; HARTS] = [const { AtomicU64::new(1) }; HARTS];

#[inline]
pub fn mark_stale(h: usize) {
    if azos_limits::TLB_RETAIN && h < HARTS {
        HART_TLB_GEN[h].store(STALE, Ordering::Release);
    }
}

/// This CPU leaves a root whose tables end, interrupts off. A shooter skips a CPU that publishes another root and then frees
/// the page, so the register is written first. Entering a root is the other way round.
#[inline(always)]
pub fn leave_root(load: impl FnOnce(), publish: impl FnOnce()) {
    load();
    publish();
}

#[inline]
pub fn mark_untracked(h: usize) {
    if azos_limits::TLB_RETAIN && h < HARTS {
        HART_TLB_GEN[h].store(UNTRACKED, Ordering::Release);
    }
}

/// Every hart but `except` (`usize::MAX`: all). After the PTE store, before the fence.
#[inline]
pub fn mark_all_stale(except: usize) {
    if !azos_limits::TLB_RETAIN {
        return;
    }
    for (h, g) in HART_TLB_GEN.iter().enumerate() {
        if h != except {
            g.store(STALE, Ordering::Release);
        }
    }
}

/// Records `gen` and returns the previous value. Flush unless it equals `gen`. Caller has published the root and fenced.
#[inline]
pub fn enter(h: usize, gen: u32) -> u32 {
    if h >= HARTS {
        return STALE;
    }
    HART_TLB_GEN[h].swap(gen, Ordering::AcqRel)
}

/// After exec's install and fence. True when the caller must still flush every context (x86_64's other PCIDs).
#[inline]
pub fn enter_installed(h: usize, gen: u32) -> bool {
    if !azos_limits::TLB_RETAIN || h >= HARTS || gen == STALE || gen == UNTRACKED {
        return false;
    }
    enter(h, gen) != gen
}

/// 0 keep the TLB, 1 flush when the root changes, 2 flush even when it does not.
#[inline]
pub fn set_switch_flush_word(h: usize, w: u64) {
    if h < HARTS {
        AZOS_TLB_SWITCH_FLUSH[h].store(w, Ordering::Relaxed);
    }
}

pub const SPACE_MASK: bool = azos_limits::TLB_RETAIN && azos_limits::TLB_SPACE_MASK;

/// [`SPACES`] holds each space's ASID for this generation whenever `TLB_RETAIN` is on.
pub const SPACE_RECORD: bool = azos_limits::TLB_RETAIN;

pub const SPACE_SLOTS: usize = if SPACE_RECORD { 1usize << azos_limits::TLB_SPACE_SLOTS_BITS } else { 1 };

pub const SPACE_PROBE: usize = azos_limits::TLB_SPACE_PROBE as usize;

/// Open addressing, no deletion. One ASID per space per generation; `assign` fails only when the table is full, and the allocator rolls over rather than leave a space unrecorded.
pub struct SpaceTable<const N: usize, const W: usize = MASK_WORDS> {
    key: [AtomicUsize; N],
    ran: [AtomicCpuSet<W>; N],
    /// 0: none recorded. ASID 0 is the kernel's.
    asid: [AtomicU32; N],
    gen: AtomicU32,
    overflow: AtomicBool,
    unrepresentable: AtomicBool,
}

impl<const N: usize, const W: usize> SpaceTable<N, W> {
    pub const fn new() -> Self {
        Self {
            key: [const { AtomicUsize::new(0) }; N],
            ran: [const { AtomicCpuSet::new() }; N],
            asid: [const { AtomicU32::new(0) }; N],
            gen: AtomicU32::new(1),
            overflow: AtomicBool::new(false),
            unrepresentable: AtomicBool::new(false),
        }
    }

    #[inline]
    fn start(key: usize) -> usize {
        // Fibonacci hash: frame numbers are sequential-ish.
        ((key as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32) as usize & (N - 1)
    }

    /// False when the hart cannot be represented or no slot fits within `probe`.
    pub fn note(&self, key: usize, h: usize, probe: usize) -> bool {
        self.note_bounded(key, h, probe, CpuSet::<W>::CAPACITY)
    }

    fn note_bounded(&self, key: usize, h: usize, probe: usize, bound: usize) -> bool {
        if h >= bound {
            self.unrepresentable.store(true, Ordering::Release);
            self.overflow.store(true, Ordering::Release);
            return false;
        }
        if key == 0 {
            return true;
        }
        let mut i = Self::start(key);
        for _ in 0..probe.min(N) {
            let mut k = self.key[i].load(Ordering::Acquire);
            if k == 0 {
                k = match self.key[i].compare_exchange(0, key, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => key,
                    Err(cur) => cur,
                };
            }
            if k == key {
                if self.ran[i].set(h) {
                    return true;
                }
                self.unrepresentable.store(true, Ordering::Release);
                break;
            }
            i = (i + 1) & (N - 1);
        }
        self.overflow.store(true, Ordering::Release);
        false
    }

    /// Empty if nobody ran it. `None` if overflow makes a miss unknown, or
    /// an unrepresentable hart invalidates even a recorded key.
    /// Word-by-word acquire loads are safe: bits only accumulate until the
    /// rollover reset, which flushes every hart.
    pub fn lookup(&self, key: usize, probe: usize) -> Option<CpuSet<W>> {
        let mut i = Self::start(key);
        for _ in 0..probe.min(N) {
            let k = self.key[i].load(Ordering::Acquire);
            if k == key {
                let ran = self.ran[i].load();
                return if self.unrepresentable.load(Ordering::Acquire) { None } else { Some(ran) };
            }
            if k == 0 {
                break;
            }
            i = (i + 1) & (N - 1);
        }
        if self.overflow.load(Ordering::Acquire) { None } else { Some(CpuSet::EMPTY) }
    }

    fn slot(&self, key: usize, probe: usize, claim: bool) -> Option<usize> {
        let mut i = Self::start(key);
        for _ in 0..probe.min(N) {
            let mut k = self.key[i].load(Ordering::Acquire);
            if k == 0 {
                if !claim {
                    return None;
                }
                k = match self.key[i].compare_exchange(0, key, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => key,
                    Err(cur) => cur,
                };
            }
            if k == key {
                return Some(i);
            }
            i = (i + 1) & (N - 1);
        }
        None
    }

    /// Replaces any earlier ASID. A reused root frame is a new space. False only when the table is full.
    pub fn assign(&self, key: usize, asid: u16) -> bool {
        if key == 0 {
            return false;
        }
        match self.slot(key, N, true) {
            Some(i) => {
                self.asid[i].store(asid as u32, Ordering::Release);
                true
            }
            None => false,
        }
    }

    pub fn asid_of(&self, key: usize) -> u16 {
        if key == 0 {
            return 0;
        }
        match self.slot(key, N, false) {
            Some(i) => self.asid[i].load(Ordering::Acquire) as u16,
            None => 0,
        }
    }

    /// [`Self::lookup`] by a caller that read `gen` first. `None` also when a reset ended in between: the empty table is then the
    /// new generation's, and the harts still on `gen` are in no table.
    pub fn lookup_in(&self, gen: u32, key: usize, probe: usize) -> Option<CpuSet<W>> {
        let ran = self.lookup(key, probe);
        // Canary: a reset that has already lowered its flags goes unseen.
        if self.generation() == gen || cfg!(feature = "tlb-reset-unseen-canary") { ran } else { None }
    }

    /// Under the ASID lock, before the generation advances.
    pub fn reset(&self, gen: u32) {
        self.reset_with(gen, |_| {});
    }

    /// [`Self::reset`], calling `at` between any two of its stores that a shootdown can see apart. The argument counts the calls.
    ///
    /// Both flags are up while the table is neither generation's: `overflow` for a miss, `unrepresentable` for a key whose harts are
    /// already gone. The fence puts them before the first cleared word, the Release stores put the generation before their fall.
    #[doc(hidden)]
    pub fn reset_with(&self, gen: u32, mut at: impl FnMut(usize)) {
        let mut step = 0;
        let mut at = || {
            at(step);
            step += 1;
        };
        // Canary: the table empties while it still answers for the old generation.
        let open = cfg!(feature = "tlb-reset-open-canary");
        if !open {
            self.overflow.store(true, Ordering::Relaxed);
            self.unrepresentable.store(true, Ordering::Relaxed);
            core::sync::atomic::fence(Ordering::Release);
        }
        at();
        for ((k, r), a) in self.key.iter().zip(self.ran.iter()).zip(self.asid.iter()) {
            r.store_relaxed(&CpuSet::EMPTY);
            at();
            k.store(0, Ordering::Relaxed);
            a.store(0, Ordering::Relaxed);
            at();
        }
        self.gen.store(gen, Ordering::Release);
        at();
        self.overflow.store(false, Ordering::Release);
        at();
        self.unrepresentable.store(false, Ordering::Release);
        at();
    }

    pub fn generation(&self) -> u32 {
        self.gen.load(Ordering::Acquire)
    }
}

impl<const N: usize, const W: usize> Default for SpaceTable<N, W> {
    fn default() -> Self {
        Self::new()
    }
}

/// Until [`Spaces::install`], answers as an empty overflowed table: every miss is unknown.
pub struct Spaces {
    p: core::sync::atomic::AtomicPtr<SpaceTable<SPACE_SLOTS>>,
}

#[cfg(not(target_os = "none"))]
static HOST_SPACES: SpaceTable<SPACE_SLOTS> = SpaceTable::new();
#[cfg(not(target_os = "none"))]
fn unset() -> Option<&'static SpaceTable<SPACE_SLOTS>> { Some(&HOST_SPACES) }
#[cfg(target_os = "none")]
fn unset() -> Option<&'static SpaceTable<SPACE_SLOTS>> { None }

impl Spaces {
    const fn new() -> Self { Self { p: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()) } }

    pub fn install(&self, t: &'static SpaceTable<SPACE_SLOTS>) {
        self.p.store(t as *const _ as *mut _, Ordering::Release);
    }

    #[inline]
    fn table(&self) -> Option<&'static SpaceTable<SPACE_SLOTS>> {
        let p = self.p.load(Ordering::Acquire);
        // SAFETY: `install` stores a `'static` table.
        if p.is_null() { unset() } else { Some(unsafe { &*p }) }
    }

    pub fn note(&self, key: usize, h: usize, probe: usize) -> bool {
        self.table().is_some_and(|t| t.note_bounded(key, h, probe, HARTS))
    }
    pub fn lookup(&self, key: usize, probe: usize) -> Option<CpuMask> {
        self.table().and_then(|t| t.lookup(key, probe)).map(|m| CpuMask::from_words(*m.words()))
    }
    pub fn lookup_in(&self, gen: u32, key: usize, probe: usize) -> Option<CpuMask> {
        self.table().and_then(|t| t.lookup_in(gen, key, probe)).map(|m| CpuMask::from_words(*m.words()))
    }
    pub fn assign(&self, key: usize, asid: u16) -> bool {
        self.table().is_some_and(|t| t.assign(key, asid))
    }
    pub fn asid_of(&self, key: usize) -> u16 {
        self.table().map_or(0, |t| t.asid_of(key))
    }
    pub fn reset(&self, gen: u32) {
        if let Some(t) = self.table() { t.reset(gen) }
    }
    pub fn generation(&self) -> u32 {
        self.table().map_or(1, |t| t.generation())
    }
}

pub static SPACES: Spaces = Spaces::new();

/// Runtime canary `tlb-space-mask-drop`: switch-ins record nothing.
pub static CANARY_SPACE_MASK_DROP: AtomicBool = AtomicBool::new(false);

pub static LAST_MARKED: [AtomicCpuMask; HARTS] = [const { AtomicCpuMask::new() }; HARTS];

/// False on overflow or the `tlb-space-mask-drop` canary. The switch path memoises only a true answer.
#[inline]
pub fn note_ran(key: usize, h: usize) -> bool {
    if !SPACE_MASK || key == 0 {
        return true;
    }
    if CANARY_SPACE_MASK_DROP.load(Ordering::Relaxed) {
        return false;
    }
    SPACES.note(key, h, SPACE_PROBE)
}

/// Harts that ran the space, or whose TLB is not `table_gen`. `None` means every hart. `except` == `usize::MAX` excludes none.
pub fn space_targets<const W: usize, const N: usize>(
    ran: Option<CpuSet<W, N>>,
    hart_gen: impl Fn(usize) -> u32,
    table_gen: u32,
    harts: usize,
    except: usize,
) -> CpuSet<W, N> {
    let n = harts.min(CpuSet::<W, N>::CAPACITY);
    let mut m = CpuSet::EMPTY;
    for h in 0..n {
        if h == except {
            continue;
        }
        let ran_it = match ran {
            None => true,
            Some(r) => r.test(h),
        };
        if ran_it || hart_gen(h) != table_gen {
            m.set(h);
        }
    }
    m
}

/// After the PTE store, before the fence. `include_me` for x86_64, where `invlpg` reaches only the current PCID.
#[inline]
pub fn mark_space_stale(root_phys: usize, me: usize, include_me: bool) -> CpuMask {
    if !azos_limits::TLB_RETAIN {
        return CpuMask::EMPTY;
    }
    let harts = azos_percpu::nr_cpu_ids().min(HARTS);
    let except = if include_me { usize::MAX } else { me };
    let key = root_phys >> 12;
    let m = if SPACE_MASK && key != 0 {
        // Orders the caller's PTE store before these loads. Otherwise a hart can enter, walk the old PTE and leave unmarked.
        core::sync::atomic::fence(Ordering::SeqCst);
        let tg = SPACES.generation();
        let ran = SPACES.lookup_in(tg, key, SPACE_PROBE);
        space_targets(ran, |h| HART_TLB_GEN[h].load(Ordering::Acquire), tg, harts, except)
    } else {
        let mut m = CpuMask::first_n(harts);
        m.clear(except);
        m
    };
    for h in m.iter() {
        HART_TLB_GEN[h].store(STALE, Ordering::Release);
    }
    if me < HARTS {
        LAST_MARKED[me].store_relaxed(&m);
    }
    m
}

pub const ASID_SCOPED: bool = azos_limits::TLB_RETAIN && azos_limits::TLB_ASID_SCOPED;

/// Every hart is `gen` or [`STALE`]. An older generation may hold the space under an older ASID, and [`UNTRACKED`] under any.
pub fn harts_scopable(hart_gen: impl Fn(usize) -> u32, gen: u32, harts: usize) -> bool {
    if gen == STALE || gen == UNTRACKED {
        return false;
    }
    (0..harts.min(HARTS)).all(|h| {
        let g = hart_gen(h);
        g == gen || g == STALE
    })
}

/// ASID for `TLBI ASIDE1IS` / `VAE1IS`, or 0 for the all-ASID form. The fence orders the PTE store before the generation loads.
pub fn broadcast_scope_asid(key: usize) -> u16 {
    if !SPACE_RECORD || key == 0 {
        return 0;
    }
    core::sync::atomic::fence(Ordering::SeqCst);
    let g = SPACES.generation();
    let a = SPACES.asid_of(key);
    if a == 0 || SPACES.generation() != g {
        return 0;
    }
    if harts_scopable(|h| HART_TLB_GEN[h].load(Ordering::Acquire), g, HARTS) { a } else { 0 }
}

/// ASID for this hart's `INVPCID`, or 0. The generation must be unchanged around the lookup and equal `mine`.
pub fn self_scope(asid: u16, g_before: u32, g_after: u32, mine: u32) -> u16 {
    if asid == 0 || g_before != g_after || mine != g_before || mine == STALE || mine == UNTRACKED {
        0
    } else {
        asid
    }
}

pub fn self_scope_asid(key: usize, h: usize) -> u16 {
    if !SPACE_RECORD || key == 0 || h >= HARTS {
        return 0;
    }
    let g = SPACES.generation();
    let a = SPACES.asid_of(key);
    self_scope(a, g, SPACES.generation(), HART_TLB_GEN[h].load(Ordering::Acquire))
}
