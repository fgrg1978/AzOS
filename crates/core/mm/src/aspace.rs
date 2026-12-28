// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The object and the root are reused LIFO. [`destroy`] bumps the generation [`SpaceRef::lock`] checks.

use core::num::NonZeroUsize;
use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use azos_sync::{IrqSaveGuard, SpinLock};

use crate::addr::KERNEL_PHYS_TO_VIRT_OFFSET;
use crate::cache::Cache;
use crate::anon_obj::{AnonObj, Owned};
use crate::mapping::{MapError, MapSet, Mapping, SealSet};
use crate::pager::MAPPINGS_PER_SPACE;
use crate::space_bill::SpaceBill;

/// A space has as many ready ranges as it can have mapping records. `PROT_NONE` maps have no record, so holes between those can need more.
pub type Returned = crate::va_reuse::Returned<{ azos_limits::MM_VA_QUARANTINE_RANGES as usize }, MAPPINGS_PER_SPACE>;

/// The records of a space. Only the space's lock lends one, inside this crate.
pub struct Space {
    pub(crate) recorded: bool,
    pub(crate) committed: usize,
    /// While non-zero, no block may be promoted: the walk would pass the leaf and the child would get a hole.
    /// Counts with or without records, so opening them does not clear it.
    pub(crate) forking: u32,
    /// A fork waits for these. The reclaimer starts none while a fork walks.
    pub(crate) reclaiming: u32,
    pub(crate) set: MapSet<MAPPINGS_PER_SPACE>,
    pub(crate) seals: SealSet,
    /// Outlives the records: a space with none may still have addresses to hand out again.
    returned: Returned,
}

/// A cache entry lent by the locked record or the counted reference that names it.
#[derive(Clone, Copy)]
pub(crate) struct Live<'a>(NonZeroUsize, core::marker::PhantomData<&'a Owned>);

impl<'a> Live<'a> {
    fn record(m: &'a Mapping) -> Option<Self> {
        Some(Self(NonZeroUsize::new(m.anon_obj()?)?, core::marker::PhantomData))
    }

    pub(crate) fn held(o: &'a Owned) -> Self {
        Self(o.name(), core::marker::PhantomData)
    }

    pub(crate) fn address(self) -> NonZeroUsize {
        self.0
    }
}

/// A removed mapping's object, after its last name left the locked set.
pub(crate) struct LastAnon(NonZeroUsize);

impl LastAnon {
    pub(crate) fn into_id(self) -> NonZeroUsize {
        self.0
    }
}

impl Space {
    const fn new() -> Self {
        Space { recorded: false, committed: 0, forking: 0, reclaiming: 0, set: MapSet::new(), seals: SealSet::new(), returned: Returned::new() }
    }

    pub(crate) fn open(&mut self) {
        if !self.recorded {
            self.recorded = true;
            self.committed = 0;
            self.reclaiming = 0;
            self.set.clear();
            self.seals.clear();
        }
    }

    pub(crate) fn close(&mut self) {
        self.recorded = false;
        self.set.clear();
        self.seals.clear();
    }

    /// A space with no record and no seal has nothing to keep open.
    pub(crate) fn close_unused(&mut self) {
        if self.set.is_empty() && self.seals.is_empty() {
            self.close();
        }
    }

    /// Takes the last record out, and the object it alone named with it.
    pub(crate) fn pop_record(&mut self) -> Option<(Mapping, Option<Owned>)> {
        let m = self.set.pop_last()?;
        Some((m, m.anon_obj().and_then(|obj| self.orphan(obj))))
    }

    /// Cut the records and pin each distinct anonymous object until the caller finishes its sweep.
    /// A refusal leaves the set untouched.
    pub(crate) fn cut<const N: usize>(
        &mut self,
        s: usize,
        e: usize,
        pins: &mut [Option<Owned>; N],
        mut piece: impl FnMut(usize, usize, &Mapping),
    ) -> Result<usize, MapError> {
        let (mut n, mut pieces) = (0, 0);
        let mut refused = false;
        self.set.for_each_overlap(s, e, |a, b, m| {
            if pieces == N {
                refused = true;
                return;
            }
            if let Some(obj) = m.anon_obj() {
                if !pins[..n].iter().flatten().any(|o| o.id() == obj) {
                    let Some(pin) = Live::record(m).and_then(Live::pin) else {
                        refused = true;
                        return;
                    };
                    pins[n] = Some(pin);
                    n += 1;
                }
            }
            piece(a, b, m);
            pieces += 1;
        });
        if refused {
            return Err(MapError::Full);
        }
        if pieces != 0 {
            self.set.remove_range(s, e)?;
            for pin in pins[..n].iter().flatten() {
                // A pin remains, so releasing the set's reference cannot free pages under this lock.
                drop(self.orphan(pin.id()));
            }
        }
        Ok(pieces)
    }

    /// `obj` was named by a record this call chain just took out. Private: asked twice, it would hand the object out twice.
    fn orphan(&mut self, obj: usize) -> Option<Owned> {
        if self.set.naming(obj) != 0 {
            return None;
        }
        Some(Owned::reclaim(LastAnon(NonZeroUsize::new(obj)?)))
    }

    #[inline]
    pub fn anon_at(&self, va: usize) -> Option<(&Mapping, &AnonObj)> {
        let m = self.set.find(va)?;
        Some((m, Live::record(m)?.get()))
    }
}

/// A group's address-space lock (sched `group::mm_lock`): while its guard lives no other task of the group cuts, maps or
/// forks the group's space.
///
/// # Safety
/// The lock is held for as long as a value of the type lives, whatever other guards of it are dropped before.
pub unsafe trait MmLock {}

#[repr(C)]
pub struct AddressSpace {
    /// The cache's link. Nothing here reads it.
    _link: usize,
    /// Written whole once, so the lock is live from then on.
    born: AtomicBool,
    gen: AtomicU32,
    stale_seen: AtomicU64,
    root: AtomicUsize,
    /// Where the space has the vDSO data page (`azos_abi::vdso::is_vdso_base`).
    vdso: AtomicUsize,
    /// `[HIGH_FLOOR, high_end)` is the space's high area, and nothing is placed in it below `high_low`. Both 0: none.
    /// Written before the space runs and under the thread group's layout lock after.
    high_end: AtomicUsize,
    high_low: AtomicUsize,
    /// `[lo, hi)` of the program's stack still reserved (`pager::reserve_stack`). Both 0: none.
    lazy_stack: [AtomicUsize; 2],
    bill: SpaceBill,
    st: SpinLock<Space>,
}

/// Where the area above the board's user ceiling begins: past every such ceiling, so an address says by itself which
/// area it is in.
pub const HIGH_FLOOR: usize = 1 << 32;

/// The end of a new space's high area: `half_end`, the end of what the machine leaves ring 3, and no address of more than
/// [`azos_abi::USER_VA_BITS`] bits unless `wide`. 0 (none) when nothing is left above [`HIGH_FLOOR`].
pub const fn high_end(half_end: usize, wide: bool) -> usize {
    let narrow = 1 << azos_abi::USER_VA_BITS;
    let end = if !wide && half_end > narrow { narrow } else { half_end };
    if end > HIGH_FLOOR { end } else { 0 }
}

static SPACES: Cache<AddressSpace> = Cache::retained();

/// The lock and records a new object starts with, copied into it whole. Built in [`create`] it went through that task's
/// stack, and with `MM_REGIONS_PER_SPACE` records it is about as large as the room a kernel task stack has. Never locked.
static NEW_SPACE: SpinLock<Space> = SpinLock::new(Space::new());

// A space's key (`SpaceRef::key`) has bit 0 clear, so it never equals the name
// the pool gives a shared object (`memobj::pool_container`).
const _: () = assert!(core::mem::align_of::<AddressSpace>() >= 2);

/// Objects sit below 2^48. [`create`] refuses one above.
const TAG_ADDR_BITS: u32 = 48;
const TAG_ADDR_MASK: usize = (1 << TAG_ADDR_BITS) - 1;

#[inline(always)]
fn tag_of(obj: usize, gen: u32) -> usize {
    obj.wrapping_sub(KERNEL_PHYS_TO_VIRT_OFFSET) | ((gen as usize & 0xffff) << TAG_ADDR_BITS)
}

#[inline(always)]
fn tag_gen(tag: usize) -> u32 {
    (tag >> TAG_ADDR_BITS) as u32
}

#[inline(always)]
fn tag_obj(tag: usize) -> &'static AddressSpace {
    // SAFETY: a tag names an object of the retained cache (`SpaceRef` doc).
    unsafe { &*((tag & TAG_ADDR_MASK).wrapping_add(KERNEL_PHYS_TO_VIRT_OFFSET) as *const AddressSpace) }
}

/// Canary `as-stale-ref-canary`: nothing is compared; `as-gen-unchecked-canary`:
/// the generation is not.
#[inline(always)]
fn holds(a: &AddressSpace, root: usize, gen: u32) -> bool {
    cfg!(feature = "as-stale-ref-canary")
        || (a.root.load(Ordering::Relaxed) == root
            && (cfg!(feature = "as-gen-unchecked-canary") || a.gen.load(Ordering::Relaxed) & 0xffff == gen))
}

/// Runtime canary `as-stale-root` (`kernel/src/canary_rt.rs`): [`destroy`] leaves
/// the records in the object (ktest `aspace_made_again_starts_with_no_records`).
pub static CANARY_STALE_ROOT: AtomicBool = AtomicBool::new(false);

azos_common::ro_hook! {
    static CURRENT_HOOK: fn() -> Option<SpaceRef>;
}

pub fn set_current_hook(f: fn() -> Option<SpaceRef>) {
    CURRENT_HOOK.set(f);
}

azos_common::ro_hook! {
    static ROOT_HOOK: fn(usize) -> Option<SpaceRef>;
}

pub fn set_root_hook(f: fn(usize) -> Option<SpaceRef>) {
    ROOT_HOOK.set(f);
}

pub fn with_root(root: usize) -> Option<SpaceRef> {
    current_with_root(root).or_else(|| ROOT_HOOK.get().and_then(|f| f(root)))
}

pub fn current_with_root(root: usize) -> Option<SpaceRef> {
    CURRENT_HOOK.get().and_then(|f| f()).filter(|r| r.root() == root)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SpaceRef {
    root: NonZeroUsize,
    tag: usize,
}

impl SpaceRef {
    pub(crate) fn pin_anon(self, at: usize) -> Option<Owned> {
        let sp = self.lock()?;
        Live::record(sp.set.find(at)?)?.pin()
    }

    #[inline(always)]
    pub fn root(self) -> usize {
        self.root.get()
    }

    /// Canary `as-key-no-gen-canary`: the object alone.
    #[inline(always)]
    pub fn key(self) -> usize {
        if cfg!(feature = "as-key-no-gen-canary") { self.tag & TAG_ADDR_MASK } else { self.tag }
    }

    /// Under the layout lock. A stale reference reads a lower bound at worst.
    #[inline(always)]
    pub(crate) fn stale_seen(self) -> &'static AtomicU64 {
        &tag_obj(self.tag).stale_seen
    }

    /// What the space holds of its Domain's ledgers. The caller runs in the space, holds its lock, or has it before any task runs in it.
    #[inline]
    pub fn bill(self) -> &'static SpaceBill {
        &tag_obj(self.tag).bill
    }

    /// A page of the space came back from the pool and was charged again. A space that ended meanwhile is told nothing.
    pub(crate) fn bill_restored(self) {
        if let Some(_held) = self.lock() {
            self.bill().add(1);
        }
    }

    /// Give the space a high area up to `end` ([`high_end`]), before its first thread runs.
    pub fn open_high(self, end: usize) {
        let a = tag_obj(self.tag);
        a.high_end.store(end, Ordering::Relaxed);
        a.high_low.store(end, Ordering::Relaxed);
    }

    /// A fork's child: the parent's high area with what is placed in it.
    pub fn inherit_high(self, parent: SpaceRef) {
        let (a, p) = (tag_obj(self.tag), tag_obj(parent.tag));
        a.high_end.store(p.high_end.load(Ordering::Relaxed), Ordering::Relaxed);
        a.high_low.store(p.high_low.load(Ordering::Relaxed), Ordering::Relaxed);
    }

    #[inline]
    pub fn high_end(self) -> usize {
        tag_obj(self.tag).high_end.load(Ordering::Relaxed)
    }

    /// The lowest address handed out in the high area; its end while nothing is.
    #[inline]
    pub fn high_low(self) -> usize {
        tag_obj(self.tag).high_low.load(Ordering::Relaxed)
    }

    pub fn set_high_low(self, low: usize) {
        tag_obj(self.tag).high_low.store(low, Ordering::Relaxed);
    }

    /// Before the space runs, or by its own program.
    pub fn set_lazy_stack(self, lo: usize, hi: usize) {
        let [l, h] = &tag_obj(self.tag).lazy_stack;
        l.store(lo, Ordering::Relaxed);
        h.store(hi, Ordering::Relaxed);
    }

    #[inline]
    pub fn lazy_stack(self) -> (usize, usize) {
        let [l, h] = &tag_obj(self.tag).lazy_stack;
        (l.load(Ordering::Relaxed), h.load(Ordering::Relaxed))
    }

    /// Does `[start, end)` lie in the high area?
    #[inline]
    pub fn in_high(self, start: usize, end: usize) -> bool {
        start >= HIGH_FLOOR && start <= end && end <= self.high_end()
    }

    #[inline]
    pub fn live(self) -> bool {
        self.lock().is_some()
    }

    /// Where this space has the vDSO data page: the fixed base until
    /// [`Self::set_vdso_base`] moves it.
    #[inline(always)]
    pub fn vdso_base(self) -> usize {
        tag_obj(self.tag).vdso.load(Ordering::Relaxed)
    }

    /// Before any task runs in the space (exec, spawn, fork). A base that is
    /// not a vDSO base leaves the fixed one.
    pub fn set_vdso_base(self, base: usize) {
        let base = if azos_abi::vdso::is_vdso_base(base) { base } else { azos_abi::vdso::VDSO_USER_BASE };
        tag_obj(self.tag).vdso.store(base, Ordering::Relaxed);
    }

    /// Run `f` on the addresses the space gave back. `None`: the space is gone. The caller holds the layout lock.
    pub fn returned<T>(self, f: impl FnOnce(&mut Returned) -> T) -> Option<T> {
        self.lock().map(|mut sp| f(&mut sp.returned))
    }

    /// A fork's child has its parent's break and mmap cursor, so what the parent gave back is the child's to use too. One entry at a
    /// time: no path holds two spaces' locks.
    pub fn inherit_returned(self, parent: SpaceRef) {
        for i in 0.. {
            let Some(e) = parent.returned(|r| r.entry(i)).flatten() else { return };
            self.returned(|r| r.copy_entry(e));
        }
    }

    #[inline]
    pub(crate) fn lock(self) -> Option<IrqSaveGuard<'static, Space>> {
        let a = tag_obj(self.tag);
        if !a.born.load(Ordering::Acquire) {
            return None;
        }
        let g = a.st.lock_irqsave();
        holds(a, self.root.get(), tag_gen(self.tag)).then_some(g)
    }

    /// The space a pool key names, with its records, if it is still that space.
    ///
    /// # Safety
    /// `key` is a [`Self::key`] of some reference.
    pub(crate) unsafe fn of_key(key: usize) -> Option<(SpaceRef, IrqSaveGuard<'static, Space>)> {
        let a = tag_obj(key);
        if !a.born.load(Ordering::Acquire) {
            return None;
        }
        let g = a.st.lock_irqsave();
        let root = NonZeroUsize::new(a.root.load(Ordering::Relaxed))?;
        let gen = a.gen.load(Ordering::Relaxed);
        if !cfg!(feature = "as-key-no-gen-canary") && !holds(a, root.get(), tag_gen(key)) {
            return None;
        }
        Some((SpaceRef { root, tag: tag_of(a as *const AddressSpace as usize, gen) }, g))
    }
}

/// Plain words, so the switch assembly can take the task struct. Another hart may read a slot while it is written.
#[repr(C)]
pub struct SpaceSlot {
    root: AtomicUsize,
    tag: AtomicUsize,
}

impl SpaceSlot {
    /// A torn pair with a zero word reads as none. A mixed old/new pair fails [`SpaceRef::lock`].
    #[inline]
    pub fn get(&self) -> Option<SpaceRef> {
        let tag = self.tag.load(Ordering::Relaxed);
        let root = NonZeroUsize::new(self.root.load(Ordering::Relaxed))?;
        (tag != 0).then_some(SpaceRef { root, tag })
    }

    #[inline(always)]
    pub fn get_own(&self) -> Option<SpaceRef> {
        let root = NonZeroUsize::new(self.root.load(Ordering::Relaxed))?;
        Some(SpaceRef { root, tag: self.tag.load(Ordering::Relaxed) })
    }

    #[inline(always)]
    pub fn root(&self) -> usize {
        self.root.load(Ordering::Relaxed)
    }

    #[inline(always)]
    pub fn is_some(&self) -> bool {
        self.root() != 0
    }

    #[inline(always)]
    pub fn is_none(&self) -> bool {
        self.root() == 0
    }

    pub fn set(&self, r: Option<SpaceRef>) {
        let (root, tag) = r.map_or((0, 0), |r| (r.root.get(), r.tag));
        self.root.store(root, Ordering::Relaxed);
        self.tag.store(tag, Ordering::Relaxed);
    }

    pub fn take(&self) -> Option<SpaceRef> {
        let r = self.get();
        self.set(None);
        r
    }
}

pub fn create(root: usize) -> Option<SpaceRef> {
    let root = NonZeroUsize::new(root)?;
    let p = SPACES.alloc();
    if p.is_null() {
        return None;
    }
    // SAFETY: `p` is a whole object of the cache, ours until `destroy`. Its
    // bytes are a block's zeros or what `destroy` left; only `born` is read
    // before it is written. `NEW_SPACE` is never locked or borrowed mutably, so
    // its bytes are an unlocked empty lock, and nothing else holds `st` yet.
    let gen = unsafe {
        if (p as usize).wrapping_sub(KERNEL_PHYS_TO_VIRT_OFFSET) & !TAG_ADDR_MASK != 0 {
            SPACES.free(p);
            return None;
        }
        if !(*p).born.load(Ordering::Acquire) {
            addr_of_mut!((*p).gen).write(AtomicU32::new(0));
            addr_of_mut!((*p).root).write(AtomicUsize::new(0));
            addr_of_mut!((*p).stale_seen).write(AtomicU64::new(0));
            addr_of_mut!((*p).vdso).write(AtomicUsize::new(azos_abi::vdso::VDSO_USER_BASE));
            addr_of_mut!((*p).high_end).write(AtomicUsize::new(0));
            addr_of_mut!((*p).high_low).write(AtomicUsize::new(0));
            addr_of_mut!((*p).lazy_stack).write([AtomicUsize::new(0), AtomicUsize::new(0)]);
            addr_of_mut!((*p).bill).write(SpaceBill::new());
            core::ptr::copy_nonoverlapping(&NEW_SPACE, addr_of_mut!((*p).st), 1);
            (*p).born.store(true, Ordering::Release);
        }
        // Under the lock: a stale reader that holds it reads the old answer
        // (0) or this one.
        let mut g = (*p).st.lock_irqsave();
        g.returned.clear();
        g.forking = 0;
        (*p).vdso.store(azos_abi::vdso::VDSO_USER_BASE, Ordering::Relaxed);
        (*p).root.store(root.get(), Ordering::Relaxed);
        (*p).high_end.store(0, Ordering::Relaxed);
        (*p).high_low.store(0, Ordering::Relaxed);
        (*p).lazy_stack.iter().for_each(|w| w.store(0, Ordering::Relaxed));
        (*p).bill.reset();
        (*p).gen.load(Ordering::Relaxed)
    };
    Some(SpaceRef { root, tag: tag_of(p as usize, gen) })
}

/// Canary `as-stale-root-canary` (host suites), runtime canary `as-stale-root`
/// ([`CANARY_STALE_ROOT`]): the records are not dropped, so the next space made
/// from the object starts with them.
/// For a space no program ran in: a refused free is the kernel's.
pub fn destroy(r: SpaceRef) -> crate::vmm::CpuMask {
    destroy_of(r, crate::pmm::Books::Kernel)
}

/// [`destroy`] of a space the program of `books` ran in.
pub fn destroy_of(r: SpaceRef, books: crate::pmm::Books) -> crate::vmm::CpuMask {
    if !cfg!(feature = "as-stale-root-canary") && !CANARY_STALE_ROOT.load(Ordering::Relaxed) {
        crate::pager::forget(r);
    }
    let a = tag_obj(r.tag);
    {
        let _g = a.st.lock_irqsave();
        a.root.store(0, Ordering::Relaxed);
        a.gen.store(a.gen.load(Ordering::Relaxed).wrapping_add(1), Ordering::Relaxed);
    }
    // SAFETY: the object came from this cache and is no space any more.
    unsafe { SPACES.free(a as *const AddressSpace as *mut AddressSpace) };
    crate::vmm::destroy_user_pagetable_of(r.root(), books)
}
