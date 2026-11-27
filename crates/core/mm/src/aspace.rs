// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The object and the root are reused LIFO. [`destroy`] bumps the generation [`SpaceRef::lock`] checks.

use core::num::NonZeroUsize;
use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use azos_sync::{IrqSaveGuard, SpinLock};

use crate::addr::KERNEL_PHYS_TO_VIRT_OFFSET;
use crate::cache::Cache;
use crate::anon_obj::{self, AnonObj};
use crate::mapping::{MapSet, Mapping};
use crate::pager::MAPPINGS_PER_SPACE;

pub(crate) struct Space {
    pub(crate) recorded: bool,
    pub(crate) committed: usize,
    /// While non-zero, no block may be promoted: the walk would pass the leaf and the child would get a hole.
    pub(crate) forking: u32,
    /// A fork waits for these. The reclaimer starts none while a fork walks.
    pub(crate) reclaiming: u32,
    pub(crate) set: MapSet<MAPPINGS_PER_SPACE>,
}

impl Space {
    const fn new() -> Self {
        Space { recorded: false, committed: 0, forking: 0, reclaiming: 0, set: MapSet::new() }
    }

    pub(crate) fn open(&mut self) {
        if !self.recorded {
            self.recorded = true;
            self.committed = 0;
            self.forking = 0;
            self.reclaiming = 0;
            self.set.clear();
        }
    }

    pub(crate) fn close(&mut self) {
        self.recorded = false;
        self.set.clear();
    }

    #[inline]
    pub(crate) fn anon_at(&self, va: usize) -> Option<(&Mapping, &AnonObj)> {
        let m = self.set.find(va)?;
        // SAFETY: a mapping of this set names a live object (above).
        Some((m, unsafe { anon_obj::get(m.anon_obj()?) }))
    }
}

#[repr(C)]
pub struct AddressSpace {
    /// The cache's link. Nothing here reads it.
    _link: usize,
    /// Written whole once, so the lock is live from then on.
    born: AtomicBool,
    gen: AtomicU32,
    stale_seen: AtomicU64,
    root: AtomicUsize,
    st: SpinLock<Space>,
}

static SPACES: Cache<AddressSpace> = Cache::retained();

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

    #[inline]
    pub fn live(self) -> bool {
        self.lock().is_some()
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
    if (p as usize).wrapping_sub(KERNEL_PHYS_TO_VIRT_OFFSET) & !TAG_ADDR_MASK != 0 {
        // SAFETY: just taken from this cache, unused.
        unsafe { SPACES.free(p) };
        return None;
    }
    // SAFETY: `p` is a whole object of the cache, ours until `destroy`. Its
    // bytes are a block's zeros or what `destroy` left; only `born` is read
    // before it is written.
    let gen = unsafe {
        if !(*p).born.load(Ordering::Acquire) {
            addr_of_mut!((*p).gen).write(AtomicU32::new(0));
            addr_of_mut!((*p).root).write(AtomicUsize::new(0));
            addr_of_mut!((*p).stale_seen).write(AtomicU64::new(0));
            addr_of_mut!((*p).st).write(SpinLock::new(Space::new()));
            (*p).born.store(true, Ordering::Release);
        }
        // Under the lock: a stale reader that holds it reads the old answer
        // (0) or this one.
        let _g = (*p).st.lock_irqsave();
        (*p).root.store(root.get(), Ordering::Relaxed);
        (*p).gen.load(Ordering::Relaxed)
    };
    Some(SpaceRef { root, tag: tag_of(p as usize, gen) })
}

/// Canary `as-stale-root-canary` (host suites), runtime canary `as-stale-root`
/// ([`CANARY_STALE_ROOT`]): the records are not dropped, so the next space made
/// from the object starts with them.
pub fn destroy(r: SpaceRef) -> usize {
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
    crate::vmm::destroy_user_pagetable(r.root())
}
