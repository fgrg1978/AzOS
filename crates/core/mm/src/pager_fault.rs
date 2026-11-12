// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

/// Resolve a fault in a file mapping (`r`, copied out of the set, of the
/// object `obj`; `page` the faulting page). The same two phases as
/// [`resolve_fault`]: the page is supplied with no lock held, then the mapping
/// is found again and the entry installed under the lock.
///
/// * **Shared**: the cache's frame ([`memobj::memobj_paged_frame_pinned_ref`]) is installed with the
///   mapping's permissions. The mapper's record in the object (made by the
///   syscall layer when it mapped) is what lets the cache drop the page from
///   this space, so after the install the cache is asked again: the same frame
///   means the install is covered, anything else means the page was dropped
///   between the lookup and the install, and the install is undone (the retry
///   faults again).
/// * **Private**: a frame of the task's own, the page's bytes copied in from the
///   cache and zeros after them. It is owned (munmap and the space's end free
///   it) and was charged when the mapping was reserved.
fn resolve_file_fault(space: SpaceRef, page: usize, r: &Mapping, obj: u32, shared: bool) -> KResult<()> {
    let idx = r.page_index(page);
    let mut _pin = InstallHold(None);
    let frame = if shared {
        let f = memobj::memobj_paged_frame_pinned_ref(obj, idx, r.write).map(PhysAddr::new).map_err(file_err)?;
        _pin = InstallHold(Some((obj, idx)));
        f
    } else {
        // SAFETY: filled right below, before the entry that exposes it exists.
        let f = unsafe { pmm::alloc_page_uninit()? };
        // SAFETY: a frame this call owns, mapped by the direct map.
        let bytes = unsafe { core::slice::from_raw_parts_mut(addr::phys_to_virt(f.as_usize()) as *mut u8, PAGE_SIZE) };
        match memobj::memobj_paged_read_ref(obj, idx * PAGE_SIZE, bytes).map_err(file_err) {
            Ok(n) => bytes[n.min(PAGE_SIZE)..].fill(0),
            Err(e) => {
                let _ = pmm::free_page(f);
                return Err(e);
            }
        }
        f
    };
    // A private mapping was charged whole when it was made; a shared one is the
    // cache's memory and promised nothing.
    let kind = if shared { Leaf::Cache { obj, idx } } else { Leaf::Owned };
    install_leaf(space, page, r, frame, r.write, kind)
}

/// The object's hold on a frame a fault is about to put in a leaf, until the
/// install is over (`memobj_fault_look`, `memobj_paged_frame_pinned_ref`).
struct InstallHold(Option<(u32, usize)>);

impl Drop for InstallHold {
    fn drop(&mut self) {
        if let Some((obj, idx)) = self.0 {
            memobj::memobj_install_done_ref(obj, idx);
        }
    }
}

/// Whose frame an [`install_leaf`] puts in a leaf.
#[derive(Clone, Copy)]
enum Leaf {
    /// A private copy of a file page: the space owns it and frees it if the
    /// install does not happen.
    Owned,
    /// A frame the file cache keeps: page `idx` of `obj`, which must still
    /// name the frame once the leaf is written, or the leaf goes. The space
    /// counts the page as committed.
    Cache { obj: u32, idx: usize },
    /// A frame a shared object keeps: page `idx` of `obj`, which must still
    /// map it into this space and name the frame once the leaf is written, or
    /// the leaf goes (an unmap or a revoke ran before the leaf existed). A
    /// shared object's pages are not the space's commitment: its teardown
    /// counts no leaf of one.
    Shared { obj: u32, idx: usize },
}

/// Write the leaf of `page` for `frame` into the space, if the mapping the fault
/// found is still the page's and nothing is mapped there, and settle what the
/// kind of page asks after it ([`Leaf`]). `Ok` also when the install did not
/// happen for a reason the retry decides (the mapping changed, a sibling won).
fn install_leaf(space: SpaceRef, page: usize, r: &Mapping, frame: PhysAddr, write: bool, kind: Leaf) -> KResult<()> {
    let root = space.root();
    let owned = matches!(kind, Leaf::Owned);
    let give_back = |f: PhysAddr| {
        if owned {
            let _ = pmm::free_page(f);
        }
    };
    let pte_ptr = match walk_installing(root, page, owned) {
        Ok(Some(Leaf0(p))) => p,
        // A block leaf maps the page: the access retries on it.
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
        // Unmapped or re-protected since the lookup: retry on the new layout.
        give_back(frame);
        return Ok(());
    };
    // SAFETY: `pte_ptr` is an aligned entry of a live table page (the mapping
    // still exists, so `munmap` has not swept it).
    let old = unsafe { core::ptr::read_volatile(pte_ptr) };
    if old != ARCH.pte_empty() {
        drop(t);
        give_back(frame);
        return if ARCH.pte_is_valid(old) { Ok(()) } else { Err(KernelError::AlreadyMapped) };
    }
    // SAFETY: as above.
    let slot = unsafe { &*(pte_ptr as *const AtomicU64) };
    if crate::pt::pt_cas(slot, old, new).is_err() {
        drop(t);
        give_back(frame);
        return Ok(());
    }
    let counted = !matches!(kind, Leaf::Shared { .. });
    if counted {
        t.committed += 1;
    }
    drop(t);
    ARCH.flush_tlb_page(page);
    let covered = match kind {
        Leaf::Owned => return Ok(()),
        Leaf::Cache { obj, idx } => memobj::memobj_page_phys_ref(obj, idx).ok().flatten().map(PhysAddr::new) == Some(frame),
        Leaf::Shared { obj, idx } => memobj::memobj_maps_frame(obj, root, idx, frame.as_usize(), write),
    };
    if !covered {
        // The object let the page go before the install could be covered.
        vmm::unmap(root, page);
        if counted {
            if let Some(mut sp) = space.lock().filter(|sp| sp.recorded) {
                sp.committed = sp.committed.saturating_sub(1);
            }
        }
    }
    Ok(())
}

/// A restore claimed on a shared object's page (`ObjLook::Restore`): given up,
/// and the faults that wait for it woken, unless the restore was installed.
struct RestoreClaim {
    obj: u32,
    idx: usize,
    installed: bool,
}

impl Drop for RestoreClaim {
    fn drop(&mut self) {
        // Canary `swap-abort-leaves-claim-canary`: a restore that failed keeps
        // its claim, and the page cannot be asked for again.
        if !self.installed && !cfg!(feature = "swap-abort-leaves-claim-canary") {
            memobj::memobj_restore_abort(self.obj, self.idx);
        }
        store_ended();
    }
}

/// Bring back page `idx` of the object `obj`, whose restore the caller claimed
/// ([`memobj::ObjLook::Restore`], [`memobj::RestoreClaim::Claimed`]): the claim ends
/// here, installed or given up, and the faults waiting for it are woken. No lock
/// is held across the decompression or the swap device (rule F1).
fn restore_claimed(obj: u32, idx: usize) -> KResult<()> {
    let mut claim = RestoreClaim { obj, idx, installed: false };
    let container = memobj::pool_container(obj);
    // The page is out, so the pool has it; an entry that is gone is a page
    // lost, and the task that touched it dies.
    let (frame, gen, owner) =
        zpool_restore_at(container, idx as u64, PageMarker::Compressed, None)?.ok_or(KernelError::InvalidArg)?;
    // The charge is made in the hold that installs the page.
    if !memobj::memobj_restore_install(obj, idx, frame.as_usize()) {
        // The object ended while the page was fetched.
        let _ = pmm::free_page(frame);
        return Err(KernelError::NotMapped);
    }
    claim.installed = true;
    with_pool(|p| p.remove_if(container, idx as u64, gen));
    restore_wait(owner);
    Ok(())
}

/// Bring back every page of the object `obj` that is out, for a process that
/// is admitted to pinning its memory (a real-time class, a locked Domain): it
/// has none out from then on. A page a store is moving is waited for. `Err` when a page cannot be brought back; nothing is half done
/// that matters, the pages restored stay in memory.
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

/// [`restore_object`] for every swappable object the process `tid` holds.
pub fn restore_objects_of(tid: u32) -> KResult<()> {
    restore_each(|from| memobj::memobj_out_object_of(tid, from))
}

/// [`restore_object`] for every swappable object a process of the Domain `key`
/// holds: the Domain is being locked (an exec into a `mem = "locked"` row) with
/// live tasks, and the lock is already in force, so no storm takes another.
///
/// Canary `pin-late-canary`: nothing comes back at the lock; the pages stay out
/// until a mapper touches them, on its real-time path.
pub fn restore_domain_objects(key: u32) -> KResult<()> {
    if cfg!(feature = "pin-late-canary") {
        return Ok(());
    }
    restore_each(|from| memobj::memobj_out_object_in_domain(key, from))
}

/// The admission of a Domain lock with live processes (an exec into a `mem =
/// "locked"` row, `azos_sched::process`): `lock(true)` puts the lock in force
/// first, so a storm takes no more of their objects' pages, then every page they
/// have out comes back ([`restore_domain_objects`]). When one cannot,
/// `lock(false)` takes the lock back and the refusal is a `pin-restore` record
/// of site 4 with `tid`, the task that asked, its subject.
///
/// Canaries: `domain-restore-before-lock-canary` (the pages come back before the
/// lock lands, so a storm in between takes one again), `domain-lock-kept-canary`
/// (a refusal leaves the Domain locked), `domain-lock-unrecorded-canary` (a
/// refusal writes no record).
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

/// Host suites only: what runs between a Domain lock and the restore of
/// [`admit_domain_lock`] (a storm, in the row that checks the order).
#[cfg(not(target_os = "none"))]
static ADMIT_HOOK: SpinLock<Option<fn()>> = SpinLock::new(None);

/// Host suites only: install or remove [`ADMIT_HOOK`].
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

/// Resolve a fault in a mapping of a shared object (`m`, of the object `obj`),
/// from the object's state ([`memobj::memobj_fault_look`]): a resident page is
/// installed, a page being stored is waited for, and a page that is out is
/// restored from the pool, with no lock held across the decompression or the
/// swap device, then installed by the next attempt. A page with neither frame
/// nor copy is not the pager's.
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

/// Resolve a fault at `va` of the space `r` from its mapping's pager.
///
/// `NotMapped` when no mapping holds `va` (the caller kills the task, as
/// before demand paging). `Ok` when the access should retry: the page is now
/// present (installed here or by another thread first), or the mapping changed
/// under the fault (`mprotect`, `munmap`) and the retry decides afresh.
///
/// Two phases, so interrupts are never off across the pager or the walk: the
/// mapping and the page's slot word are copied out under the lock, the page
/// supplied (4 KiB zeroed) and the tables walked without it, then the lock is
/// retaken, the mapping and the slot found again and the entry installed. The
/// install is the only step under the lock besides the lookups, which is what
/// keeps `release_range`'s promise: no commit lands after a removal, because
/// every install re-finds its mapping. The same shape is what an IPC pager
/// needs: its `Pending` answer is a supply that finishes later.
///
/// **The slot decides.** What an anonymous page is, a zero page, a resident
/// page whose leaf is missing, a page in transit, a page in the pool, is read
/// from its object's slot ([`slot::resolve`]), never from its leaf, before
/// anything is supplied, and the install replaces exactly that slot word and
/// the leaf word read with it: whatever changed either in between (the
/// reclaimer, a fork, another fault) makes the install fail and the fault
/// start again, bounded by [`FAULT_TRIES`]. A page in transit is waited for.
/// The same two steps are why the kernel's own access to a user page
/// ([`vmm::translate_user`]) can rely on this: it does not return before the
/// page is resident or the access is hopeless.
///
/// A wait for a fork's hold on the space is no try: the fault waits as long as
/// the fork runs, so a kernel copy (which does not fault again) does not give
/// up on a page a long fork keeps out.
///
/// `AlreadyMapped` when a leaf maps the page at the first look: the fault was
/// not the pager's (a store to a read-only page, or a sibling's install the
/// caller tells apart, `vmm::handle_user_fault`). A page found mapped after an
/// attempt of this call raced is resolved.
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
    // Still racing after every try: the access retries, and faults again.
    Ok(())
}

/// Attempts [`resolve_fault`] makes before it hands the retry back to the
/// access.
const FAULT_TRIES: usize = 8;

/// How one attempt ended.
enum Step {
    /// Resolved, or nothing left to resolve here: the access retries.
    Done,
    /// A leaf maps the page (its frame's, or a promoted block's).
    Mapped,
    /// The slot or the mapping changed under the attempt: look again.
    Again,
    /// A fork holds the space (its clone of the objects runs): waited, look again.
    Held,
}

/// The word that maps `page` under `root` and the level of its entry (0: the
/// page's own 4 KiB leaf slot); empty when its table is not there yet.
fn peek(root: usize, page: usize) -> (u64, usize) {
    match vmm::walk_level(root, page, false, false) {
        // SAFETY: `walk_level` answers an aligned entry of a live table page.
        Ok((p, level)) => (unsafe { core::ptr::read_volatile(p) }, level),
        Err(_) => (ARCH.pte_empty(), 0),
    }
}

/// A page's 4 KiB leaf entry: the only entry a fault installs into.
#[derive(Clone, Copy)]
struct Leaf0(*mut u64);

/// Canary `fault-block-leaf-canary`: a block leaf's word (a promoted block's)
/// is taken for the page's own 4 KiB leaf, by the fault's decision and by its
/// install.
const BLOCK_LEAF_CHECKED: bool = !cfg!(feature = "fault-block-leaf-canary");

/// The walk of a fault that is about to install a page, building the tables it
/// needs. `promised`: the page was charged with its reservation, so a table is
/// taken from the Domain whatever the limit says ([`vmm::TableCharge::Promised`]).
/// `None` when a block leaf maps the page (a promoted block): it is resident,
/// and its word is no 4 KiB leaf to replace.
fn walk_installing(root: usize, page: usize, promised: bool) -> KResult<Option<Leaf0>> {
    // Canary `table-refusable-canary`: the table is refusable like any other,
    // and a touch at the limit dies for it.
    let promised = promised && !cfg!(feature = "table-refusable-canary");
    let (p, level) = vmm::walk_level(root, page, true, promised)?;
    Ok((level == 0 || !BLOCK_LEAF_CHECKED).then_some(Leaf0(p)))
}

fn fault_once(space: SpaceRef, page: usize) -> KResult<Step> {
    let root = space.root();
    // The store counter first, then the slot: a store that ends between the
    // two moves the counter, and the wait below does not sleep.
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
    // Mappings are made below the stack and above the null guard, but the
    // walk below allocates tables: never into a table the kernel shares.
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
        // The object's frames were mapped with the mapping: a missing leaf is a
        // page its reclaimer took or another mapper restored, and the object
        // says which.
        Backing::Obj { obj } => return resolve_obj_fault(space, page, &m, obj, seq),
        Backing::Phys { .. } => return Err(KernelError::NotMapped),
        Backing::Anon { obj } => obj,
    };
    let idx = m.page_index(page);
    // A block leaf maps the page (a promoted block): it is resident, and the
    // access retries on it.
    if level != 0 && ARCH.pte_is_valid(seen) && BLOCK_LEAF_CHECKED {
        return Ok(Step::Mapped);
    }
    // A word that is neither empty nor a leaf (a run break's parked entry)
    // is not the pager's to replace.
    if seen != ARCH.pte_empty() && !ARCH.pte_is_valid(seen) {
        return Err(KernelError::AlreadyMapped);
    }
    let leaf = ARCH.pte_is_valid(seen).then(|| ARCH.pte_phys(seen));
    let res = slot::resolve(word, leaf).ok_or(KernelError::InvalidArg)?;
    let stored = match res {
        Resolve::Present => return Ok(Step::Mapped),
        // A leaf the slot does not name is never replaced
        // (`slot::Resolve::Foreign`), and it is not the pager's: at the first
        // look the caller judges it by the access (a refusing leaf kills, as
        // for any mapped page), after a raced attempt the access retries.
        // Canary `fault-foreign-retry-canary`: it is looked at again, and
        // a refusing leaf faults for ever.
        Resolve::Foreign if cfg!(feature = "fault-foreign-retry-canary") => return Ok(Step::Again),
        Resolve::Foreign => return Ok(Step::Mapped),
        Resolve::Wait => {
            MARKER_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerStore, || MARKER_SEQ.load(Ordering::Acquire) == seq);
            return Ok(Step::Again);
        }
        // A fork is copying the space's markers into its child: the page
        // stays out until it is done ([`ForkHold`]), and the fork's end wakes
        // the wait.
        Resolve::Restore(..) if forking => {
            MARKER_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerStore, || MARKER_SEQ.load(Ordering::Acquire) == seq);
            return Ok(Step::Held);
        }
        Resolve::Restore(kind, gen) => Some((kind, gen)),
        Resolve::Supply | Resolve::Install(_) => None,
    };
    let block = resv::block_of(page);
    let mut restored = None;
    // A page the pool holds is not a reservation's to zero.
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
                // Another thread restored the page first, and (the entry
                // being gone) the slot says what it is now.
                Supply::Raced => {
                    let same = space
                        .lock()
                        .is_some_and(|sp| anon_slot(&sp, page).is_some_and(|s| s.load(Ordering::Acquire) == word));
                    // The slot still names a page the pool no longer holds:
                    // it is lost, and the task that touched it dies.
                    return if same { Err(KernelError::InvalidArg) } else { Ok(Step::Again) };
                }
                Supply::Pending => return Err(KernelError::NotMapped),
            }
        }
    };
    let (Source::Plain(frame) | Source::Held(frame) | Source::Run { frame, .. }) = src;
    // The slot's storage, if it has none yet: taken now, never under the lock.
    let mut spare = match missing {
        0 => None,
        n => match Spare::take(root, n) {
            Ok(s) => Some(s),
            // `QuotaRefused`: the Domain is at its limit, which the trap tells
            // from a bad pointer (`vmm::UserFault::QuotaRefused`).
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
        // A fork began holding the space while this restore supplied: its
        // clone must see the page out. The next attempt waits
        // for the fork's end. Canary `fork-install-recheck-canary`.
        if stored.is_some() && t.forking != 0 && !cfg!(feature = "fork-install-recheck-canary") {
            held = true;
            return false;
        }
        // Unmapped or re-protected since the lookup: look again and let the
        // new layout answer (a removed mapping then kills, as any hole does).
        // Canary `mm-install-after-release-canary`: the mapping of the lookup
        // is believed, so a page `munmap` released is installed after it.
        let found = match t.anon_at(page) {
            // SAFETY (canary only): the object of the lookup's mapping, which
            // the row keeps alive through the pages it still maps.
            None if cfg!(feature = "mm-install-after-release-canary") => Some((&m, unsafe { anon_obj::get(h) })),
            f => f,
        };
        let Some((n, o)) = found else { return false };
        if n.write != m.write || n.backing != m.backing || n.page_index(page) != idx {
            return false;
        }
        // A slot with no storage now (its chunk freed by a `munmap` since
        // the first look) is looked at again.
        let slot = match spare.as_mut() {
            None => o.slot(idx),
            Some(sp) => o.slot_fill(idx, sp),
        };
        let Some(slot) = slot else { return false };
        // The entry the walk found must still be the page's: a promotion
        // (under this lock) takes the level-0 table away, and a split after it
        // may put a new table at the same level, so the level alone does not
        // tell. Walked again, without allocating, under the lock that
        // serialises promotion. Canary `fault-entry-rewalk-canary`.
        if !cfg!(feature = "fault-entry-rewalk-canary")
            && !vmm::walk_level(root, page, false, false).is_ok_and(|(p, level)| p == pte_ptr.0 && level == 0)
        {
            return false;
        }
        // SAFETY: `pte_ptr` is the page's level-0 entry in its live table:
        // found again just now, under the lock every promotion holds.
        let leaf_word = unsafe { &*(pte_ptr.0 as *const AtomicU64) };
        // Both words the decision was made on, or nothing: installs are
        // serialised by the space's lock, but the leaf is shared with walkers
        // that do not take it (a fork, `munmap`'s sweep).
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

/// Is `va` reserved and not committed, and would its page be writable? For
/// the kernel's "may I copy into this user range" checks: a reserved page is
/// committed by the copy itself (`vmm::translate_user`).
pub fn reserved_writable(r: SpaceRef, va: usize) -> Option<bool> {
    let sp = r.lock().filter(|sp| sp.recorded)?;
    sp.set.find(va & !(PAGE_SIZE - 1)).map(|m| m.write)
}

/// Does a mapping hold `va`?
pub fn contains(r: SpaceRef, va: usize) -> bool {
    reserved_writable(r, va).is_some()
}
