// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

fn resolve_file_fault(space: SpaceRef, page: usize, r: &Mapping, obj: u32, shared: bool) -> KResult<()> {
    let idx = r.page_index(page);
    let mut _pin = InstallHold(None);
    let mut write = r.write;
    let frame = if shared {
        let (f, grant) = memobj::memobj_paged_frame_mapped_ref(obj, space.root(), idx, page, r.write).map_err(file_err)?;
        _pin = InstallHold(Some((obj, idx)));
        write = grant;
        PhysAddr::new(f)
    } else {
        if !lease_alive(r.lease) {
            return Err(KernelError::NotMapped);
        }
        let mut f = NewFrames::one()?;
        let n = memobj::memobj_paged_read_ref(obj, idx * PAGE_SIZE, f.bytes()).map_err(file_err)?;
        f.bytes()[n.min(PAGE_SIZE)..].fill(0);
        f.hand_over()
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
    /// The page of a loan whose object is gone. The record owns it.
    Scratch,
}

fn install_leaf(space: SpaceRef, page: usize, r: &Mapping, frame: PhysAddr, write: bool, kind: Leaf) -> KResult<()> {
    let root = space.root();
    let owned = matches!(kind, Leaf::Owned);
    let give_back = |f: PhysAddr| {
        if owned {
            pmm::free_page(f);
        }
    };
    let pte_ptr = match walk_installing(root, page, owned || matches!(kind, Leaf::Scratch)) {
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

    before_install();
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
    // The same record may be a second one at the address, over a table that a promotion took in between. The access retries.
    let Some(slot) = vmm::leaf0_again(root, page, pte_ptr) else {
        drop(t);
        give_back(frame);
        return Ok(());
    };
    let old = slot.load(Ordering::Acquire);
    if old != ARCH.pte_empty() {
        drop(t);
        give_back(frame);
        return if ARCH.pte_is_valid(old) { Ok(()) } else { Err(KernelError::AlreadyMapped) };
    }
    let cas = || crate::pt::pt_cas(slot, old, new).is_ok();
    // Canary `shm-leaf-unchecked-canary`: a shared object's leaf is published with no look at the holder.
    let published = match kind {
        Leaf::Cache { obj, idx } => memobj::memobj_publish_leaf_ref(obj, root, idx, page, frame.as_usize(), r.write, write, cas),
        Leaf::Shared { obj, idx } if !cfg!(feature = "shm-leaf-unchecked-canary") => {
            memobj::memobj_publish_shared_leaf_ref(obj, root, idx, page, frame.as_usize(), write, cas)
        }
        _ => Some(cas()),
    };
    if published != Some(true) {
        drop(t);
        give_back(frame);
        return published.map_or(Err(KernelError::NotMapped), |_| Ok(()));
    }
    if !matches!(kind, Leaf::Shared { .. } | Leaf::Scratch) {
        t.committed += 1;
    }
    drop(t);
    leaf_published();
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
        azos_decision::numbers::record_pin_restore(tid, 0, azos_decision::numbers::PinSite::DomainLock, errno.to_syscall_ret().unsigned_abs());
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

/// A loan whose lender took the object back reads its own zeroed page: the holder did nothing wrong and does not die.
/// So does a page whose copy in the pool or swap is lost: that page of the loan reads zeros until the reclaimer next
/// takes the object's page, and the object's other holders fault as before. A page with no frame to come back to now is
/// not lost: the fault answers `OutOfMemory`, and who asked decides how long to wait.
/// Canary `loan-lost-kills-canary`: it is a bad address, as for a mapping that is no loan.
/// Canary `loan-restore-kills-canary`: a page that cannot come back is.
fn resolve_obj_fault(space: SpaceRef, page: usize, m: &Mapping, (obj, scratch): (u32, usize), seq: u32) -> KResult<Step> {
    let idx = m.page_index(page);
    let from_scratch = || -> KResult<Step> {
        install_leaf(space, page, m, PhysAddr::new(addr::virt_to_phys(scratch)), true, Leaf::Scratch)?;
        Ok(Step::Done)
    };
    match memobj::memobj_fault_look(obj, space.root(), idx, page) {
        ObjLook::Gone if scratch != 0 && !cfg!(feature = "loan-lost-kills-canary") => from_scratch(),
        ObjLook::Gone => Err(KernelError::NotMapped),
        ObjLook::Wait => {
            MARKER_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerStore, || MARKER_SEQ.load(Ordering::Acquire) == seq);
            Ok(Step::Again)
        }
        ObjLook::Frame { frame, write } => {
            let _hold = InstallHold(Some((obj, idx)));
            match install_leaf(space, page, m, PhysAddr::new(frame), write, Leaf::Shared { obj, idx }) {
                // Taken back between the look and the leaf: the next look finds it gone.
                // Canary `loan-taken-at-install-kills-canary`: that is a bad address.
                Err(KernelError::NotMapped) if scratch != 0 && !cfg!(feature = "loan-taken-at-install-kills-canary") => Ok(Step::Again),
                r => r.map(|()| Step::Done),
            }
        }
        ObjLook::Restore => match restore_claimed(obj, idx) {
            Ok(()) => Ok(Step::Again),
            Err(e @ (KernelError::OutOfMemory | KernelError::Quota | KernelError::Busy)) => Err(e),
            Err(_) if scratch != 0 && !cfg!(feature = "loan-restore-kills-canary") => from_scratch(),
            Err(e) => Err(e),
        },
    }
}

/// The slot word is copied under the lock. The install re-finds the mapping, so a commit cannot land after `release_range`.
pub fn resolve_fault(r: SpaceRef, va: usize) -> KResult<()> {
    let page = va & !(PAGE_SIZE - 1);
    let mut tries = 0;
    let mut first = true;
    let mut patience = crate::assist::Patience::new();
    while tries < FAULT_TRIES {
        let step = match fault_once(r, page) {
            Err(KernelError::OutOfMemory) if patience.retry(1) => continue,
            Err(KernelError::Busy) if tries + 1 < FAULT_TRIES => {
                tries += 1;
                crate::assist::nap();
                continue;
            }
            other => other?,
        };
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

/// The page's word and its level. A parked word is answered as it is: the fault finds it is no page to install, and the access retries.
fn peek(root: usize, page: usize) -> (u64, usize) {
    crate::uaccess::walking(|| vmm::look(root, page)).map_or_else(|w| (w, 0), |l| (l.pte, l.level))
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

/// A run is not placed while memory is tight: this many runs must be free.
const RUN_MIN_FREE: usize = 4;

/// Pages of the run a fault maps whole; 0 when this build or CPU has none.
fn anon_run_pages() -> usize {
    if !azos_limits::MM_ANON_RUNS || cfg!(feature = "anon-run-off-canary") {
        return 0;
    }
    ARCH.contig_run_pages()
}

/// The frames of a run not yet installed go back whole.
struct RunFrames {
    base: usize,
    pages: usize,
    mapped: bool,
}

impl Drop for RunFrames {
    fn drop(&mut self) {
        if !self.mapped {
            for i in 0..self.pages {
                pmm::free_page(PhysAddr::new(self.base + i * PAGE_SIZE));
            }
        }
    }
}

/// Slot pages a [`Spare`] must bring before the run's words can be written; `None` when a word of the run is not empty or has no place.
fn run_missing(o: &anon_obj::AnonObj, first: usize, pages: usize) -> Option<usize> {
    let (_, missing) = o.look(first);
    if missing != 0 {
        return Some(missing);
    }
    o.run(first, pages)?.iter().all(|s| s.load(Ordering::Relaxed) == slot::EMPTY).then_some(0)
}

/// A first touch in a region that holds the page's whole aligned run, every page of it untouched, maps the run: one zeroed contiguous block and one translation. `None`: the page goes alone, and nothing is held.
fn anon_run_fault(space: SpaceRef, page: usize, m: &Mapping) -> KResult<Option<Step>> {
    let pages = anon_run_pages();
    if pages == 0 {
        return Ok(None);
    }
    let bytes = pages * PAGE_SIZE;
    let base = page & !(bytes - 1);
    if base < m.start || base + bytes > m.end || pmm::free_pages_hint() < RUN_MIN_FREE * pages {
        return Ok(None);
    }
    let root = space.root();
    let first = m.page_index(base);
    let missing = {
        let Some(sp) = space.lock().filter(|sp| sp.recorded && sp.forking == 0) else { return Ok(None) };
        let Some((_, o)) = sp.anon_at(page).filter(|(n, _)| n.backing == m.backing && n.write == m.write) else {
            return Ok(None);
        };
        let Some(missing) = run_missing(o, first, pages) else { return Ok(None) };
        missing
    };
    // Zeroed by the allocator: no task sees what the frames held.
    let Ok(run) = pmm::alloc_contiguous_aligned(pages, bytes) else { return Ok(None) };
    let mut frames = RunFrames { base: run.as_usize(), pages, mapped: false };
    let mut spare = match missing {
        0 => None,
        n => match Spare::take(root, n) {
            Ok(s) => Some(s),
            Err(_) => return Ok(None),
        },
    };
    // The leaf table is made outside the lock; the install fills it.
    if !matches!(walk_installing(root, base, true), Ok(Some(_))) {
        return Ok(None);
    }
    let perms = PagePerms { user: true, read: true, write: m.write, exec: false, accessed: true, dirty: m.write, ..PagePerms::USER_RW };

    before_install();
    let installed = space.lock().filter(|sp| sp.recorded && sp.forking == 0).is_some_and(|mut t| {
        let Some((n, o)) = t.anon_at(page) else { return false };
        if n.backing != m.backing || n.write != m.write || n.start > base || n.end < base + bytes || n.page_index(base) != first {
            return false;
        }
        let slots = match spare.as_mut() {
            None => o.run(first, pages),
            Some(sp) => o.slot_fill(first, sp).and_then(|_| o.run(first, pages)),
        };
        let Some(slots) = slots else { return false };
        if slots.iter().any(|s| s.load(Ordering::Relaxed) != slot::EMPTY) {
            return false;
        }
        if !matches!(vmm::map_empty_run(root, base, frames.base, perms), Ok(true)) {
            return false;
        }
        for (k, s) in slots.iter().enumerate() {
            s.store(slot::frame(frames.base + k * PAGE_SIZE), Ordering::Relaxed);
        }
        t.committed += pages;
        true
    });
    drop(spare);
    if !installed {
        return Ok(None);
    }
    frames.mapped = true;
    leaf_published();
    for i in 0..pages {
        ARCH.flush_tlb_page(base + i * PAGE_SIZE);
    }
    Ok(Some(Step::Done))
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
        Backing::Obj { obj, scratch } => return resolve_obj_fault(space, page, &m, (obj, scratch), seq),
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
    if run.is_none() && res == Resolve::Supply {
        if let Some(step) = anon_run_fault(space, page, &m)? {
            return Ok(step);
        }
    }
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

    before_install();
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
            // SAFETY: a name the lookup read from this space. The canary believes that its record is still there.
            None if cfg!(feature = "mm-install-after-release-canary") => Some((&m, unsafe { anon_obj::get(&*t, h) })),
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
            && vmm::leaf0_again(root, page, pte_ptr.0).is_none()
        {
            return false;
        }
        // Found again under the lock every promotion holds.
        let leaf_word = vmm::pt_slot(pte_ptr.0);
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
    leaf_published();
    ARCH.flush_tlb_page(page);
    if let Some((gen, owner)) = restored {
        zpool_release(space, page, gen, owner);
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
