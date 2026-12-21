// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

fn resolve_file_fault(space: SpaceRef, page: usize, r: &Mapping, obj: u32, shared: bool) -> KResult<()> {
    let idx = r.page_index(page);
    let mut _pin = InstallHold(None);
    let mut write = r.write;
    let frame = if shared {
        let (f, grant) = memobj::memobj_paged_frame_mapped_ref(obj, space.root(), idx, r.write).map_err(file_err)?;
        _pin = InstallHold(Some((obj, idx)));
        write = grant;
        PhysAddr::new(f)
    } else {
        if !lease_alive(r.lease) {
            return Err(KernelError::NotMapped);
        }
        // SAFETY: filled right below, before the entry that exposes it exists.
        let f = unsafe { pmm::alloc_page_uninit()? };
        // SAFETY: a frame this call owns, mapped by the direct map.
        let bytes = unsafe { core::slice::from_raw_parts_mut(addr::phys_to_virt(f.as_usize()) as *mut u8, PAGE_SIZE) };
        match memobj::memobj_paged_read_ref(obj, idx * PAGE_SIZE, bytes).map_err(file_err) {
            Ok(n) => bytes[n.min(PAGE_SIZE)..].fill(0),
            Err(e) => {
                pmm::free_page(f);
                return Err(e);
            }
        }
        f
    };
    // A private mapping was charged when it was made. A shared one is the cache's.
    let kind = if shared { Leaf::Cache { obj, idx } } else { Leaf::Owned };
    install_leaf(space, page, r, frame, write, kind)
}

struct InstallHold(Option<(u32, usize)>);

impl Drop for InstallHold {
    fn drop(&mut self) {
        if let Some((obj, idx)) = self.0 {
            memobj::memobj_install_done_ref(obj, idx);
        }
    }
}

#[derive(Clone, Copy)]
enum Leaf {
    Owned,
    /// The cache must still name the frame once the leaf is written, or the leaf goes.
    Cache { obj: u32, idx: usize },
    /// A shared object's pages are not the space's commitment.
    Shared { obj: u32, idx: usize },
}

fn install_leaf(space: SpaceRef, page: usize, r: &Mapping, frame: PhysAddr, write: bool, kind: Leaf) -> KResult<()> {
    let root = space.root();
    let owned = matches!(kind, Leaf::Owned);
    let give_back = |f: PhysAddr| {
        if owned {
            pmm::free_page(f);
        }
    };
    let pte_ptr = match walk_installing(root, page, owned) {
        Ok(Some(Leaf0(p))) => p,
        Ok(None) => {
            give_back(frame);
            return Ok(());
        }
        Err(e) => {
            give_back(frame);
            return Err(e);
        }
    };
    let perms = PagePerms { user: true, read: true, write, exec: false, accessed: true, dirty: write, ..PagePerms::USER_RW };
    let new = match ARCH.pte_make_leaf(frame.as_usize(), perms, 0) {
        Ok(w) => w,
        Err(_) => {
            give_back(frame);
            return Err(KernelError::InvalidArg);
        }
    };

    #[cfg(not(target_os = "none"))]
    {
        let h = INSTALL_HOOK.lock().take();
        if let Some(h) = h {
            h();
        }
    }
    let same = space.lock().filter(|sp| {
        sp.recorded && sp.set.find(page).is_some_and(|now| now.write == r.write && now.backing == r.backing)
    });
    let Some(mut t) = same else {
        give_back(frame);
        return Ok(());
    };
    // Read after the cache: a revoke that ended the lease first is not followed by a copy.
    if owned && !lease_alive(r.lease) {
        drop(t);
        give_back(frame);
        return Err(KernelError::NotMapped);
    }
    // SAFETY: `pte_ptr` is an aligned entry of a live table page (the mapping still exists, so `munmap` has not swept it).
    let old = unsafe { core::ptr::read_volatile(pte_ptr) };
    if old != ARCH.pte_empty() {
        drop(t);
        give_back(frame);
        return if ARCH.pte_is_valid(old) { Ok(()) } else { Err(KernelError::AlreadyMapped) };
    }
    // SAFETY: as above.
    let slot = unsafe { &*(pte_ptr as *const AtomicU64) };
    let cas = || crate::pt::pt_cas(slot, old, new).is_ok();
    // Canary `shm-leaf-unchecked-canary`: a shared object's leaf is published with no look at the holder.
    let published = match kind {
        Leaf::Cache { obj, idx } => memobj::memobj_publish_leaf_ref(obj, root, idx, frame.as_usize(), r.write, write, cas),
        Leaf::Shared { obj, idx } if !cfg!(feature = "shm-leaf-unchecked-canary") => {
            memobj::memobj_publish_leaf_ref(obj, root, idx, frame.as_usize(), write, write, cas)
        }
        _ => Some(cas()),
    };
    if published != Some(true) {
        drop(t);
        give_back(frame);
        return published.map_or(Err(KernelError::NotMapped), |_| Ok(()));
    }
    if !matches!(kind, Leaf::Shared { .. }) {
        t.committed += 1;
    }
    drop(t);
    #[cfg(not(target_os = "none"))]
    {
        let hook = *PUBLISHED_HOOK.lock();
        if let Some(h) = hook {
            h();
        }
    }
    ARCH.flush_tlb_page(page);
    Ok(())
}

struct RestoreClaim {
    obj: u32,
    idx: usize,
    installed: bool,
}

impl Drop for RestoreClaim {
    fn drop(&mut self) {
        // Canary `swap-abort-leaves-claim-canary`: a restore that failed keeps its claim.
        if !self.installed && !cfg!(feature = "swap-abort-leaves-claim-canary") {
            memobj::memobj_restore_abort(self.obj, self.idx);
        }
        store_ended();
    }
}

/// No lock is held across the decompression or the swap device.
fn restore_claimed(obj: u32, idx: usize) -> KResult<()> {
    let mut claim = RestoreClaim { obj, idx, installed: false };
    let container = memobj::pool_container(obj);
    // The page is out, so a missing pool entry is a lost page.
    let (frame, gen, owner) =
        zpool_restore_at(container, idx as u64, PageMarker::Compressed, None)?.ok_or(KernelError::InvalidArg)?;
    if !memobj::memobj_restore_install(obj, idx, frame.as_usize()) {
        pmm::free_page(frame);
        return Err(KernelError::NotMapped);
    }
    claim.installed = true;
    with_pool(|p| p.remove_if(container, idx as u64, gen));
    restore_wait(owner);
    Ok(())
}

/// `Err` leaves the pages already restored.
pub fn restore_object(obj: u32, pages: usize) -> KResult<()> {
    for idx in 0..pages {
        let mut tries = 0;
        loop {
            let seq = MARKER_SEQ.load(Ordering::Acquire);
            match memobj::memobj_claim_restore(obj, idx) {
                memobj::RestoreClaim::Claimed => {
                    restore_claimed(obj, idx)?;
                    break;
                }
                memobj::RestoreClaim::Resident | memobj::RestoreClaim::Gone => break,
                memobj::RestoreClaim::Moving => {
                    tries += 1;
                    if tries > FAULT_TRIES {
                        return Err(KernelError::CapacityFull);
                    }
                    MARKER_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerStore, || MARKER_SEQ.load(Ordering::Acquire) == seq);
                }
            }
        }
    }
    Ok(())
}

pub fn restore_objects_of(tid: u32) -> KResult<()> {
    restore_each(|from| memobj::memobj_out_object_of(tid, from))
}

/// Canary `pin-late-canary`: nothing comes back at the lock; the pages stay out until a mapper touches them.
pub fn restore_domain_objects(key: u32) -> KResult<()> {
    if cfg!(feature = "pin-late-canary") {
        return Ok(());
    }
    restore_each(|from| memobj::memobj_out_object_in_domain(key, from))
}

/// `lock(true)` first, so a storm takes no more pages.
/// `domain-restore-before-lock-canary`: the pages come back before the lock lands.
/// `domain-lock-kept-canary`: a refusal leaves the Domain locked.
/// `domain-lock-unrecorded-canary`: a refusal writes no record.
pub fn admit_domain_lock(key: u32, tid: u32, lock: &dyn Fn(bool)) -> KResult<()> {
    let restored = if cfg!(feature = "domain-restore-before-lock-canary") {
        let r = restore_domain_objects(key);
        between_lock_and_restore();
        lock(true);
        r
    } else {
        lock(true);
        between_lock_and_restore();
        restore_domain_objects(key)
    };
    let Err(e) = restored else { return Ok(()) };
    if !cfg!(feature = "domain-lock-kept-canary") {
        lock(false);
    }
    if !cfg!(feature = "domain-lock-unrecorded-canary") {
        let errno = if e == KernelError::OutOfMemory { azos_abi::error::Status::NoMemory } else { azos_abi::error::Status::Busy };
        azos_decision::record(azos_decision::Rule::PinRestore, azos_decision::Verdict::Refuse, tid, [0, 4, errno.to_syscall_ret().unsigned_abs()]);
    }
    Err(e)
}

#[cfg(not(target_os = "none"))]
static ADMIT_HOOK: SpinLock<Option<fn()>> = SpinLock::new(None);

#[cfg(not(target_os = "none"))]
pub fn shim_set_admit_hook(hook: Option<fn()>) {
    *ADMIT_HOOK.lock() = hook;
}

#[inline(always)]
fn between_lock_and_restore() {
    #[cfg(not(target_os = "none"))]
    if let Some(f) = *ADMIT_HOOK.lock() {
        f();
    }
}

fn restore_each(next: impl Fn(usize) -> Option<(usize, u32, usize)>) -> KResult<()> {
    let mut from = 0;
    while let Some((after, obj, pages)) = next(from) {
        restore_object(obj, pages)?;
        from = after;
    }
    Ok(())
}

fn resolve_obj_fault(space: SpaceRef, page: usize, m: &Mapping, obj: u32, seq: u32) -> KResult<Step> {
    let idx = m.page_index(page);
    match memobj::memobj_fault_look(obj, space.root(), idx) {
        ObjLook::Gone => Err(KernelError::NotMapped),
        ObjLook::Wait => {
            MARKER_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerStore, || MARKER_SEQ.load(Ordering::Acquire) == seq);
            Ok(Step::Again)
        }
        ObjLook::Frame { frame, write } => {
            let _hold = InstallHold(Some((obj, idx)));
            install_leaf(space, page, m, PhysAddr::new(frame), write, Leaf::Shared { obj, idx })?;
            Ok(Step::Done)
        }
        ObjLook::Restore => {
            restore_claimed(obj, idx)?;
            Ok(Step::Again)
        }
    }
}

/// The slot word is copied under the lock. The install re-finds the mapping, so a commit cannot land after `release_range`.
pub fn resolve_fault(r: SpaceRef, va: usize) -> KResult<()> {
    let page = va & !(PAGE_SIZE - 1);
    let mut tries = 0;
    let mut first = true;
    while tries < FAULT_TRIES {
        let step = fault_once(r, page)?;
        if matches!(step, Step::Mapped) && first {
            return Err(KernelError::AlreadyMapped);
        }
        first = false;
        match step {
            Step::Done | Step::Mapped => return Ok(()),
            // Canary `fork-wait-counted-canary`: the wait counts as a try.
            Step::Held if !cfg!(feature = "fork-wait-counted-canary") => {}
            Step::Held | Step::Again => tries += 1,
        }
    }
    Ok(())
}

const FAULT_TRIES: usize = 8;

enum Step {
    Done,
    Mapped,
    Again,
    Held,
}

fn peek(root: usize, page: usize) -> (u64, usize) {
    match vmm::walk_level(root, page, false, false) {
        // SAFETY: `walk_level` answers an aligned entry of a live table page.
        Ok((p, level)) => (unsafe { core::ptr::read_volatile(p) }, level),
        Err(_) => (ARCH.pte_empty(), 0),
    }
}

#[derive(Clone, Copy)]
struct Leaf0(*mut u64);

/// Canary `fault-block-leaf-canary`: a block leaf's word is taken for the page's own 4 KiB leaf.
const BLOCK_LEAF_CHECKED: bool = !cfg!(feature = "fault-block-leaf-canary");

/// `None` when a block leaf maps the page: its word is no 4 KiB leaf to replace.
fn walk_installing(root: usize, page: usize, promised: bool) -> KResult<Option<Leaf0>> {
    // Canary `table-refusable-canary`: the table is refusable like any other.
    let promised = promised && !cfg!(feature = "table-refusable-canary");
    let (p, level) = vmm::walk_level(root, page, true, promised)?;
    Ok((level == 0 || !BLOCK_LEAF_CHECKED).then_some(Leaf0(p)))
}

fn fault_once(space: SpaceRef, page: usize) -> KResult<Step> {
    let root = space.root();
    // The store counter first, then the slot: a store that ends between them must not be slept.
    let seq = MARKER_SEQ.load(Ordering::Acquire);
    let (m, word, missing, forking) = {
        let sp = space.lock().filter(|sp| sp.recorded).ok_or(KernelError::NotMapped)?;
        match sp.anon_at(page) {
            Some((m, o)) => {
                let (word, missing) = o.look(m.page_index(page));
                (*m, word, missing, sp.forking != 0)
            }
            None => (*sp.set.find(page).ok_or(KernelError::NotMapped)?, slot::EMPTY, 0, false),
        }
    };
    // The walk allocates tables: never into a table the kernel shares.
    if vmm::write_would_enter_kernel_table(root, page) {
        return Err(KernelError::InvalidArg);
    }
    let (seen, level) = peek(root, page);
    let h = match m.backing {
        Backing::File { .. } if ARCH.pte_is_valid(seen) => return Ok(Step::Mapped),
        Backing::File { obj, shared } => {
            resolve_file_fault(space, page, &m, obj, shared)?;
            return Ok(Step::Done);
        }
        Backing::Obj { .. } | Backing::Phys { .. } if ARCH.pte_is_valid(seen) => return Ok(Step::Mapped),
        // A missing leaf is a page the reclaimer took or another mapper restored.
        Backing::Obj { obj } => return resolve_obj_fault(space, page, &m, obj, seq),
        Backing::Phys { .. } => return Err(KernelError::NotMapped),
        Backing::Anon { obj } => obj,
    };
    let idx = m.page_index(page);
    // A promoted block is resident. Its word is not a 4 KiB leaf to replace.
    if level != 0 && ARCH.pte_is_valid(seen) && BLOCK_LEAF_CHECKED {
        return Ok(Step::Mapped);
    }
    // A run break's parked entry is not replaced.
    if seen != ARCH.pte_empty() && !ARCH.pte_is_valid(seen) {
        return Err(KernelError::AlreadyMapped);
    }
    let leaf = ARCH.pte_is_valid(seen).then(|| ARCH.pte_phys(seen));
    let res = slot::resolve(word, leaf).ok_or(KernelError::InvalidArg)?;
    let stored = match res {
        Resolve::Present => return Ok(Step::Mapped),
        // Canary `fault-foreign-retry-canary`: it is looked at again, and a refusing leaf faults for ever.
        Resolve::Foreign if cfg!(feature = "fault-foreign-retry-canary") => return Ok(Step::Again),
        Resolve::Foreign => return Ok(Step::Mapped),
        Resolve::Wait => {
            MARKER_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerStore, || MARKER_SEQ.load(Ordering::Acquire) == seq);
            return Ok(Step::Again);
        }
        // A fork is copying the markers: the page stays out until that ends.
        Resolve::Restore(..) if forking => {
            MARKER_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerStore, || MARKER_SEQ.load(Ordering::Acquire) == seq);
            return Ok(Step::Held);
        }
        Resolve::Restore(kind, gen) => Some((kind, gen)),
        Resolve::Supply | Resolve::Install(_) => None,
    };
    let block = resv::block_of(page);
    let mut restored = None;
    // A pool page is not a reservation's to zero.
    let run = if resv::ENABLED && res == Resolve::Supply { run_frame(root, page, &m) } else { None };
    let src = match (res, run) {
        (Resolve::Install(f), _) => Source::Held(PhysAddr::new(f)),
        (_, Some(s)) => s,
        _ => {
            let req = PageRequest { obj: h, page: idx, write: m.write, space: space.key(), va: page, stored };
            match AnonPager.supply(&req)? {
                Supply::Frame(f) => Source::Plain(f),
                Supply::Restored(f, gen, owner) => {
                    restored = Some((gen, owner));
                    Source::Plain(f)
                }
                Supply::Raced => {
                    let same = space
                        .lock()
                        .is_some_and(|sp| anon_slot(&sp, page).is_some_and(|s| s.load(Ordering::Acquire) == word));
                    // The slot still names a page the pool no longer holds.
                    return if same { Err(KernelError::InvalidArg) } else { Ok(Step::Again) };
                }
                Supply::Pending => return Err(KernelError::NotMapped),
            }
        }
    };
    let (Source::Plain(frame) | Source::Held(frame) | Source::Run { frame, .. }) = src;
    // Spare storage is taken now, never under the lock.
    let mut spare = match missing {
        0 => None,
        n => match Spare::take(root, n) {
            Ok(s) => Some(s),
            Err(e) => {
                src.give_back(root, block);
                return Err(e);
            }
        },
    };
    let pte_ptr = match walk_installing(root, page, true) {
        Ok(Some(p)) => p,
        Ok(None) => {
            src.give_back(root, block);
            return Ok(Step::Done);
        }
        Err(e) => {
            src.give_back(root, block);
            return Err(e);
        }
    };
    let perms = PagePerms {
        user: true,
        read: true,
        write: m.write,
        exec: false,
        accessed: true,
        dirty: m.write,
        ..PagePerms::USER_RW
    };
    let new = match ARCH.pte_make_leaf(frame.as_usize(), perms, 0) {
        Ok(w) => w,
        Err(_) => {
            src.give_back(root, block);
            return Err(KernelError::InvalidArg);
        }
    };

    #[cfg(not(target_os = "none"))]
    {
        let h = INSTALL_HOOK.lock().take();
        if let Some(h) = h {
            h();
        }
    }
    let mut held = false;
    let installed = space.lock().filter(|sp| sp.recorded).is_some_and(|mut t| {
        // A fork's clone must see the page out. Canary `fork-install-recheck-canary`.
        if stored.is_some() && t.forking != 0 && !cfg!(feature = "fork-install-recheck-canary") {
            held = true;
            return false;
        }
        // Canary `mm-install-after-release-canary`: the mapping of the lookup
        // is believed, so a page `munmap` released is installed after it.
        let found = match t.anon_at(page) {
            // SAFETY (canary only): the object of the lookup's mapping, which the row keeps alive through the pages it still maps.
            None if cfg!(feature = "mm-install-after-release-canary") => Some((&m, unsafe { anon_obj::get(h) })),
            f => f,
        };
        let Some((n, o)) = found else { return false };
        if n.write != m.write || n.backing != m.backing || n.page_index(page) != idx {
            return false;
        }
        let slot = match spare.as_mut() {
            None => o.slot(idx),
            Some(sp) => o.slot_fill(idx, sp),
        };
        let Some(slot) = slot else { return false };
        // A promotion takes the level-0 table, so the level alone does not tell. Canary `fault-entry-rewalk-canary`.
        if !cfg!(feature = "fault-entry-rewalk-canary")
            && !vmm::walk_level(root, page, false, false).is_ok_and(|(p, level)| p == pte_ptr.0 && level == 0)
        {
            return false;
        }
        // SAFETY: `pte_ptr` is the page's level-0 entry in its live table, found again under the lock every promotion holds.
        let leaf_word = unsafe { &*(pte_ptr.0 as *const AtomicU64) };
        // The leaf is shared with walkers that do not take the space lock (a fork, `munmap`'s sweep).
        if slot.load(Ordering::Relaxed) != word
            || crate::pt::pt_cas(leaf_word, seen, new).is_err()
        {
            return false;
        }
        slot.store(slot::frame(frame.as_usize()), Ordering::Relaxed);
        if !matches!(src, Source::Held(_)) {
            t.committed += 1;
        }
        true
    });
    drop(spare);
    if held {
        held_hook();
    }
    if !installed {
        src.give_back(root, block);
        return Ok(Step::Again);
    }
    ARCH.flush_tlb_page(page);
    if let Some((gen, owner)) = restored {
        zpool_release(space.key(), page, gen);
        restore_hook(owner);
    }
    if let Source::Run { run, idx, .. } = src {
        after_install(space, block, run, idx, m.write);
    }
    Ok(Step::Done)
}

/// A reserved writable page is committed by the copy itself (`vmm::translate_user`).
pub fn reserved_writable(r: SpaceRef, va: usize) -> Option<bool> {
    let sp = r.lock().filter(|sp| sp.recorded)?;
    sp.set.find(va & !(PAGE_SIZE - 1)).map(|m| m.write)
}

pub fn contains(r: SpaceRef, va: usize) -> bool {
    reserved_writable(r, va).is_some()
}
