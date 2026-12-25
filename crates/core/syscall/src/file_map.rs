// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `NODE_MMAP` through one `MemKind::Paged` object per file, or per aligned window of [`MAX_MEMOBJ_PAGES`] of a larger one. The registry key is the filesystem's `InodeKey`, so every open of a file shares frames.
//! `MAP_SHARED` maps those frames and books the mapping, so the cache can drop a page and a writable mapping dirties it. `MAP_PRIVATE` copies at first touch and books nothing.
//! An unused entry stays until a full registry reaps it. Exit writes shared mappings back before the references go. A live mapping reaches the file at `munmap`, sync, exit, or the flusher. A file that grew is seen at the size last attached.

use alloc::vec::Vec;
use azos_abi::cap::CapPerms;
use azos_abi::error::Status;
use azos_common::caller_mem::Move;
use azos_ipc::memobj::{
    self, MapAccess, MemObjError, MemPerms, PagedError, MAX_MEMOBJS,
};
use azos_mm::pager::{self, FileRegion, PageBacking, PageKey, PAGE_KEY_LEN};
use azos_sync::SpinLock;

use crate::file_ops::{file_ops, FileMapSource};
use crate::handlers::{MMAP_PROT_READ, MMAP_PROT_WRITE};

pub const MAP_SHARED: u64 = azos_abi::mem::MapFlags::SHARED.bits();
pub const MAP_PRIVATE: u64 = azos_abi::mem::MapFlags::PRIVATE.bits();

/// Pages of a file one cache object holds: a whole file, but for one larger than the largest object.
///
/// Canary `cache-window-split-canary`: an object per 64 pages.
#[cfg(not(test))]
fn window_pages() -> usize {
    if cfg!(feature = "cache-window-split-canary") { memobj::MEMOBJ_RUN_PAGES } else { memobj::MAX_MEMOBJ_PAGES }
}

/// The tests choose it: small windows make a file of several objects, a large one a file of one.
#[cfg(test)]
pub static __WINDOW_PAGES: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(memobj::MEMOBJ_RUN_PAGES);

#[cfg(test)]
fn window_pages() -> usize {
    if cfg!(feature = "cache-window-split-canary") {
        return memobj::MEMOBJ_RUN_PAGES;
    }
    __WINDOW_PAGES.load(core::sync::atomic::Ordering::SeqCst)
}

pub const MAX_PIECES: usize = 8;

/// The lease `id` ended: the Domain `owner` no longer maps `obj` at `va` under it.
pub(crate) fn revoke_mapping(obj: u32, va: usize, owner: u32, id: u32) {
    memobj::memobj_revoke_mapping_ref(owner, obj, va, id);
}

/// What `mm` asks and tells about the lease of a private file mapping.
pub fn private_lease(id: u32, op: pager::LeaseOp) -> bool {
    match op {
        pager::LeaseOp::Alive => crate::file_lease::alive(id),
        pager::LeaseOp::Take => crate::file_lease::take_private(id),
        pager::LeaseOp::Drop => {
            crate::file_lease::forget_private(id);
            true
        }
    }
}

fn proc_tid() -> u32 {
    azos_sched::current_proc_tid()
}

/// A fork of the current process gave `child` the private mappings in `space`: its lease for each of their
/// groups. `false` when it cannot hold one; the mappings are then given back and the fork is refused.
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
pub fn share_leases(child: u32, space: pager::SpaceRef) -> bool {
    let parent = proc_tid();
    let mut pieces = 0;
    let done = pager::lease_groups(space, |group| {
        pieces += 1;
        crate::file_lease::share_with_child(parent, child, group)
    }) && (pieces == 0 || inherit_charges(child, space, pieces));
    if !done {
        forget_fork(space);
    }
    done
}

#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn inherit_charges(child: u32, space: pager::SpaceRef, pieces: usize) -> bool {
    // Read the cloned records. An in-flight mmap in the parent is not inherited.
    let mut local = [FileRegion::NONE; MAX_PIECES];
    let mut overflow = Vec::new();
    let files = if pieces <= local.len() {
        &mut local[..pieces]
    } else {
        if overflow.try_reserve_exact(pieces).is_err() {
            return false;
        }
        overflow.resize(pieces, FileRegion::NONE);
        &mut overflow[..]
    };
    let Ok(n) = pager::file_regions_in(space, 0, usize::MAX, files) else { return false };
    let share = memobj::memobj_share_of(crate::caps::domain_key_of(child));
    let mut reg = REG.lock_irqsave();
    for file in &files[..n] {
        let Some(i) = reg.iter().position(|e| e.used && e.obj == file.obj) else { return false };
        if charge(&mut reg[..], i, share, space).is_err() {
            return false;
        }
    }
    true
}

fn forget_charges(space: pager::SpaceRef) {
    for e in REG.lock_irqsave().iter_mut() {
        drop_mappers(e, |m| m.space == space);
    }
}

#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
pub(crate) fn forget_fork(space: pager::SpaceRef) {
    forget_charges(space);
    pager::forget(space);
}

/// Two full mappings. A longer range is refused. The list lives on the kernel stack.
pub const MUNMAP_FILES: usize = 2 * MAX_PIECES;

struct Mapper {
    space: pager::SpaceRef,
    /// The share of memory objects it was charged to.
    share: u64,
    refs: usize,
}

struct Entry {
    mappers: Vec<Mapper>,
    used: bool,
    /// Reserved for creation or being closed outside the lock.
    closing: bool,
    backing: usize,
    key: PageKey,
    /// File pages `window * window_pages() ..`.
    window: u64,
    obj: u32,
    /// Forget from this byte was refused. Unserved and unwritten until [`settle_stale`]. [`NOT_STALE`]: current.
    stale_from: u64,
}

/// [`Entry::stale_from`] of an entry whose pages are all current.
const NOT_STALE: u64 = u64::MAX;

const NO_ENTRY: Entry = Entry {
    mappers: Vec::new(),
    used: false,
    closing: false,
    backing: 0,
    key: PageKey([0; PAGE_KEY_LEN]),
    window: 0,
    obj: 0,
    stale_from: NOT_STALE,
};

/// One slot per MemObj: the registry cannot hold more objects than exist.
static REG: SpinLock<[Entry; MAX_MEMOBJS]> = SpinLock::new([const { NO_ENTRY }; MAX_MEMOBJS]);

fn backing_id(b: &'static dyn PageBacking) -> usize {
    b as *const dyn PageBacking as *const () as usize
}

fn entry_matches(e: &Entry, backing: usize, key: &PageKey, window: u64) -> bool {
    e.used && !e.closing && e.backing == backing && e.window == window && e.key == *key
}

/// Keep at least one slot for a non-file MemObj at the smallest table size.
const MEMOBJ_RESERVE: usize = 1;
const MMAP_OBJECTS: usize = MAX_MEMOBJS - CACHE_OBJECTS - MEMOBJ_RESERVE;
const _: () = assert!(MMAP_OBJECTS > 0);

/// The only way a mapper leaves its entry: the last one of a share gives the window back to it.
fn drop_mapper(e: &mut Entry, i: usize) {
    let share = e.mappers.swap_remove(i).share;
    if !e.mappers.iter().any(|m| m.share == share) {
        memobj::memobj_window_uncharge(share);
    }
}

fn drop_mappers(e: &mut Entry, gone: impl Fn(&Mapper) -> bool) {
    while let Some(i) = e.mappers.iter().position(&gone) {
        drop_mapper(e, i);
    }
}

/// A window is one slot of the table however many spaces map it, so a share pays for it once: a fork's copy pays nothing.
fn charge(reg: &mut [Entry], i: usize, share: u64, space: pager::SpaceRef) -> Result<(), i64> {
    let full = Status::NoMemory.to_syscall_ret();
    if let Some(m) = reg[i].mappers.iter_mut().find(|m| m.space == space) {
        m.refs += 1;
        return Ok(());
    }
    if cfg!(all(test, feature = "mmap-charge-first-mapper-canary")) && !reg[i].mappers.is_empty() {
        return Ok(());
    }
    if reg[i].mappers.len() == reg[i].mappers.capacity() {
        drop_mappers(&mut reg[i], |m| !m.space.live());
    }
    let mappers = &mut reg[i].mappers;
    mappers.try_reserve(1).map_err(|_| full)?;
    if !mappers.iter().any(|m| m.share == share) && !memobj::memobj_window_charge(share) {
        return Err(full);
    }
    mappers.push(Mapper { space, share, refs: 1 });
    Ok(())
}

fn uncharge(obj: u32, space: pager::SpaceRef) {
    let mut reg = REG.lock_irqsave();
    let Some(e) = reg.iter_mut().find(|e| e.used && e.obj == obj) else { return };
    if let Some(i) = e.mappers.iter().position(|m| m.space == space) {
        let m = &mut e.mappers[i];
        m.refs -= 1;
        if m.refs == 0 {
            drop_mapper(e, i);
        }
    }
}

/// One registry charge and one temporary object reference per piece.
fn object_of(src: &FileMapSource, window: u64, share: u64, space: pager::SpaceRef) -> Result<u32, i64> {
    let limit = if cfg!(all(test, feature = "mmap-global-bound-canary")) { MAX_MEMOBJS } else { MMAP_OBJECTS };
    let get = || {
        let (i, obj) = object_for(src.backing, &src.key, src.size, window, 0..limit)?;
        let mut reg = REG.lock_irqsave();
        if let Err(e) = charge(&mut reg[..], i, share, space) {
            drop(reg);
            memobj::memobj_paged_users_drop_ref(obj);
            return Err(e);
        }
        Ok(obj)
    };
    let obj = get().or_else(|_| {
        reap_orphans();
        get()
    })?;
    if !settle_stale(obj, false) {
        uncharge(obj, space);
        memobj::memobj_paged_users_drop_ref(obj);
        return Err(Status::Again.to_syscall_ret());
    }
    Ok(obj)
}

fn object_for(
    backing: &'static dyn PageBacking,
    key: &PageKey,
    size: u64,
    window: u64,
    mut slots: core::ops::Range<usize>,
) -> Result<(usize, u32), i64> {
    let id = backing_id(backing);
    let full = Status::NoMemory.to_syscall_ret();
    let slot = {
        let mut reg = REG.lock_irqsave();
        if let Some((i, e)) = reg.iter().enumerate().find(|(_, e)| entry_matches(e, id, key, window)) {
            memobj::memobj_paged_users_add_ref(e.obj);
            return Ok((i, e.obj));
        }
        // Reserve before allocating so in-flight creates also respect the budget.
        let i = slots.find(|&i| !reg[i].used && !reg[i].closing).ok_or(full)?;
        reg[i].closing = true;
        i
    };
    let made = memobj::memobj_create_paged(backing, *key, window * window_pages() as u64, window_pages(), size, MemPerms::ReadWrite);
    let mut reg = REG.lock_irqsave();
    let made = match made {
        Ok(m) => m,
        Err(e) => {
            reg[slot] = NO_ENTRY;
            return Err(crate::ipc_handlers::errno_for_memobj_err(e));
        }
    };
    if let Some((i, e)) = reg.iter().enumerate().find(|(_, e)| entry_matches(e, id, key, window)) {
        let obj = e.obj;
        memobj::memobj_paged_users_add_ref(obj);
        drop(reg);
        let _ = memobj::memobj_paged_close_ref(made);
        REG.lock_irqsave()[slot] = NO_ENTRY;
        return Ok((i, obj));
    }
    reg[slot] = Entry { used: true, backing: id, key: *key, window, obj: made, ..NO_ENTRY };
    memobj::memobj_paged_users_add_ref(made);
    Ok((slot, made))
}

/// An object a task still holds stays for a later pass.
fn reap_orphans() {
    for i in 0..MAX_MEMOBJS {
        close_idle(i);
    }
}

/// The object table's [`memobj::ReapHook`]: one window, so a create does not empty the cache.
pub fn reap_idle_window() -> bool {
    (0..MAX_MEMOBJS).any(close_idle)
}

/// `true` when the window's object went.
fn close_idle(i: usize) -> bool {
    // Exec can retire a space without an explicit munmap.
    drop_mappers(&mut REG.lock_irqsave()[i], |m| !m.space.live());
    // Closing writes the dirty pages back: not the ones the file changed under.
    let stale = {
        let reg = REG.lock_irqsave();
        (reg[i].used && reg[i].stale_from != NOT_STALE && memobj::memobj_paged_users_ref(reg[i].obj) == 0).then_some(reg[i].obj)
    };
    if stale.is_some_and(|obj| !settle_stale(obj, false)) {
        return false;
    }
    let obj = {
        let mut reg = REG.lock_irqsave();
        let e = &mut reg[i];
        if !e.used || e.closing || memobj::memobj_paged_users_ref(e.obj) != 0 {
            return false;
        }
        e.closing = true;
        e.obj
    };
    // A destroyed file's pages have nowhere to go: forgotten, not written back.
    if memobj::memobj_paged_gone_ref(obj) && retry_busy(|| memobj::memobj_paged_forget_ref(obj, 0)).is_err() {
        REG.lock_irqsave()[i].closing = false;
        return false;
    }
    let closed = memobj::memobj_paged_close_ref(obj).is_ok();
    let mut reg = REG.lock_irqsave();
    if closed {
        drop_mappers(&mut reg[i], |_| true);
        reg[i] = NO_ENTRY;
    } else {
        reg[i].closing = false;
    }
    closed
}

/// Unserved until [`settle_stale`] forgets from `from`.
fn mark_stale(obj: u32, from: u64) {
    let mut reg = REG.lock_irqsave();
    if let Some(e) = reg.iter_mut().find(|e| e.used && e.obj == obj) {
        e.stale_from = e.stale_from.min(from);
    }
}

/// `true` once nothing stale remains. `wait` retries. `munmap` and exit pass false and do not sleep.
fn settle_stale(obj: u32, wait: bool) -> bool {
    let from = {
        let reg = REG.lock_irqsave();
        reg.iter().find(|e| e.used && e.obj == obj).map_or(NOT_STALE, |e| e.stale_from)
    };
    if from == NOT_STALE {
        return true;
    }
    let r = if wait {
        retry_busy(|| memobj::memobj_paged_forget_ref(obj, from))
    } else {
        memobj::memobj_paged_forget_ref(obj, from)
    };
    if matches!(r, Err(PagedError::Obj(MemObjError::Busy))) {
        return false;
    }
    // A lower mark set meanwhile is a later forget's and stays.
    let mut reg = REG.lock_irqsave();
    if let Some(e) = reg.iter_mut().find(|e| e.used && e.obj == obj && e.stale_from >= from) {
        e.stale_from = NOT_STALE;
    }
    true
}

/// Stale bytes must not reach whatever now has the file's name. A refused forget is `Ok`.
fn writeback_current(obj: u32, wait: bool) -> Result<usize, PagedError> {
    if !settle_stale(obj, wait) {
        return Ok(0);
    }
    memobj::memobj_paged_writeback_ref(obj)
}

#[derive(Clone, Copy)]
struct Piece {
    obj: u32,
    start: usize,
    end: usize,
}

/// The PTEs are the caller's. This drops the booking and the reference.
fn drop_shared(tid: u32, obj: u32, va: usize) {
    let _ = memobj::memobj_take_mapping_at_ref(tid, obj, va);
    let _ = memobj::memobj_release_ref(tid, obj);
}

/// `READ` maps. A shared writable mapping needs `WRITE` and a writable backend. `NoDevice`, `Invalid`, `Busy`, `NoMemory` as named; `Again` when the file changed its name meanwhile; `Quota` past the Domain's page budget (a private mapping), `TableFull` with no memory object left.
pub fn sys_file_mmap(cap_raw: u64, len: u64, off: u64, prot: u64, flags: u64) -> i64 {
    let page = azos_arch::PAGE_SIZE;
    let einval = Status::Invalid.to_syscall_ret();
    let enomem = Status::NoMemory.to_syscall_ret();
    let shared = match flags {
        MAP_SHARED => true,
        MAP_PRIVATE => false,
        _ => return einval,
    };
    // Never executable (W^X), and a `PROT_NONE` file mapping is not one.
    if prot & !(MMAP_PROT_READ | MMAP_PROT_WRITE) != 0 || prot & (MMAP_PROT_READ | MMAP_PROT_WRITE) == 0 {
        return einval;
    }
    let write = prot & MMAP_PROT_WRITE != 0;
    if len == 0 || off as usize & (page - 1) != 0 {
        return einval;
    }
    let (Some(pages), Some(first_page)) = (
        (len as usize).checked_add(page - 1).map(|n| n / page),
        usize::try_from(off).ok().map(|o| o / page),
    ) else {
        return einval;
    };
    let window = window_pages();
    let in0 = first_page % window;
    let npieces = (in0 + pages).div_ceil(window);
    if npieces > MAX_PIECES {
        return enomem;
    }
    let Some(space) = azos_sched::current_aspace() else {
        return einval;
    };
    let need = if shared && write { CapPerms::READ.union(CapPerms::WRITE) } else { CapPerms::READ };
    let fd = match crate::handlers::file_fd_for(cap_raw, need, azos_abi::invoke::NODE_MMAP) {
        Ok(fd) => fd as i32,
        Err(e) => return e,
    };
    let file = crate::caps::handle_or_return!(cap_raw).to_word();
    let Some(src) = file_ops().and_then(|o| o.map_source(fd)) else {
        return Status::NoDevice.to_syscall_ret();
    };
    if shared && write {
        if !src.writable {
            return Status::Denied.to_syscall_ret();
        }
        // A shared writable mapping is a write path to the file.
        if crate::handlers::untyped_write_contained() {
            return crate::handlers::E_CONTAINED;
        }
    }
    if off >= src.size {
        return einval;
    }

    // Finding a window's object can write back and wait; the address space is not involved yet.
    let first_window = (first_page / window) as u64;
    let mut objs = [0u32; MAX_PIECES];
    let share = memobj::memobj_share_of(crate::caps::domain_key_of(proc_tid()));
    for k in 0..npieces {
        match object_of(&src, first_window + k as u64, share, space) {
            Ok(o) => objs[k] = o,
            Err(e) => {
                for &o in &objs[..k] {
                    uncharge(o, space);
                    memobj::memobj_paged_users_drop_ref(o);
                }
                return e;
            }
        }
    }
    // The objects were found by a key read before them. A rename or an unlink in between gives that name to another file, which this
    // mapping would read and write back. One that comes later finds the objects and changes their key.
    let renamed = file_ops().and_then(|o| o.map_source(fd))
        .is_none_or(|now| backing_id(now.backing) != backing_id(src.backing) || now.key != src.key);
    let r = if renamed {
        Status::Again.to_syscall_ret()
    } else {
        map_pieces(space, file, shared, write, pages, in0, &objs[..npieces])
    };
    // Each region has its own use of its object now.
    for &o in &objs[..npieces] {
        if r < 0 {
            uncharge(o, space);
        }
        memobj::memobj_paged_users_drop_ref(o);
    }
    r
}

fn map_pieces(space: azos_mm::aspace::SpaceRef, file: azos_abi::cap::HandleWord, shared: bool, write: bool, pages: usize, in0: usize, objs: &[u32]) -> i64 {
    let page = azos_arch::PAGE_SIZE;
    let enomem = Status::NoMemory.to_syscall_ret();
    let root = space.root();
    let _mm = azos_sched::group::mm_lock();
    crate::ipc_handlers::reap_stale_mappings();
    let tid = proc_tid();
    let mut pieces = [Piece { obj: 0, start: 0, end: 0 }; MAX_PIECES];
    let mut done = 0usize;

    // Same place as an anonymous map, no hint. A private mapping is charged like one.
    let Some(span) = pages.checked_mul(page) else { return enomem };
    let placed = if shared { crate::handlers::mmap_place_shared(root, span) } else { crate::handlers::mmap_place(root, 0, span, 0) };
    let Ok(base) = placed else { return enomem };
    let end = base + span;
    let charged = if shared { 0 } else { pages };
    if charged != 0 && !azos_sched::mm_charge(charged as u32) {
        return crate::handlers::over_budget();
    }

    // Where each object's piece goes, and how many of its pages.
    let mut listed = [(0u32, 0usize); MAX_PIECES];
    let mut cursor = base;
    let mut remaining = pages;
    for (k, (l, &obj)) in listed.iter_mut().zip(objs).enumerate() {
        *l = (obj, cursor);
        let n = remaining.min(window_pages() - if k == 0 { in0 } else { 0 });
        cursor += n * page;
        remaining -= n;
    }
    let listed = &listed[..objs.len()];

    // The lease and the group's list come before any holder is booked: a revoke that lands in between then finds the holders, or the recheck below finds the group dead.
    let group = match crate::file_lease::enter(tid, crate::caps::domain_key_of(tid), file, if shared { listed } else { &[] }, if shared { 0 } else { objs.len() }) {
        Ok(entered) => entered,
        Err(e) => {
            unwind(space, tid, shared, &[], charged);
            return e;
        }
    };
    #[cfg(test)]
    crate::file_lease::__after_enter();
    let mut failure = 0i64;
    for (k, &(obj, start)) in listed.iter().enumerate() {
        let in_win = if k == 0 { in0 } else { 0 };
        let piece = Piece { obj, start, end: listed.get(k + 1).map_or(end, |next| next.1) };
        let r = if shared {
            map_shared_piece(space, tid, piece, in_win, write, group)
        } else {
            pager::reserve_file(space, piece.start, piece.end, write, false, obj, in_win, group).map_err(|_| enomem)
        };
        match r {
            Ok(()) => {
                pieces[done] = piece;
                done += 1;
            }
            Err(e) => {
                failure = e;
                break;
            }
        }
    }
    if done == objs.len() && !cfg!(feature = "file-lease-recheck-skipped-canary") && !crate::file_lease::alive(group) {
        failure = Status::CapStale.to_syscall_ret();
    }
    if failure != 0 {
        unwind(space, tid, shared, &pieces[..done], charged);
        if shared {
            crate::file_lease::forget_added(group, listed);
        } else {
            objs.iter().for_each(|_| crate::file_lease::forget_private(group));
        }
        return failure;
    }
    if shared {
        crate::handlers::mmap_area_placed(base, end);
    } else {
        crate::handlers::mmap_placed(base, end);
    }
    base as i64
}

/// Book first, then the record, so a drop can see the mapping as soon as the record exists.
fn map_shared_piece(space: azos_mm::aspace::SpaceRef, tid: u32, p: Piece, in_win: usize, write: bool, lease: u32) -> Result<(), i64> {
    let page = azos_arch::PAGE_SIZE;
    if memobj::memobj_acquire_ref(tid, p.obj).is_err() {
        return Err(Status::NoMemory.to_syscall_ret());
    }
    let n = (p.end - p.start) / page;
    let access = MapAccess { write, max_write: write };
    let booked = matches!(
        memobj::memobj_note_mapping_at_ref(tid, p.obj, space, p.start, in_win, n, access),
        Ok(true)
    );
    if !booked {
        let _ = memobj::memobj_release_ref(tid, p.obj);
        return Err(Status::Busy.to_syscall_ret());
    }
    // A revoke before this finds a booking of no lease and leaves it: the caller asks for the group once every piece is booked.
    memobj::memobj_lease_mapping_ref(tid, p.obj, p.start, lease);
    if pager::reserve_file(space, p.start, p.end, write, true, p.obj, in_win, pager::NO_LEASE).is_err() {
        drop_shared(tid, p.obj, p.start);
        return Err(Status::NoMemory.to_syscall_ret());
    }
    Ok(())
}

/// Nothing was committed: the call has not returned an address.
fn unwind(space: azos_mm::aspace::SpaceRef, tid: u32, shared: bool, done: &[Piece], charged: usize) {
    if let (Some(first), Some(last)) = (done.first(), done.last()) {
        let _ = pager::release_range(space, first.start, last.end);
    }
    if shared {
        for p in done {
            drop_shared(tid, p.obj, p.start);
        }
    } else if charged != 0 {
        azos_sched::mm_discharge(charged as u32);
    }
}

/// What names the shared mappings of a `munmap` by their address ends here: under `mm_lock`, after the sweep and before the range goes back.
/// `files` is what `pager::file_regions_in` listed before the regions were removed; `spans[i]` the pages of `files[i]` whose leaves read as written when the sweep cleared them.
pub(crate) fn unmap_forget(files: &[FileRegion], spans: &[azos_mm::vmm::WrittenSpan]) {
    let tid = proc_tid();
    for (r, span) in files.iter().zip(spans).filter(|(r, _)| r.shared) {
        // Before the booking goes, so the group never lists a mapping it lost.
        if !cfg!(feature = "file-lease-unmap-leaks-canary") {
            crate::file_lease::forget(tid, r.obj, r.start);
        }
        // The pages the leaves wrote are marked as the booking goes: [`unmap_finish`], or whoever closes the object first, writes them.
        let _ = memobj::memobj_take_mapping_written_ref(tid, r.obj, r.start, span.bits);
        let _ = memobj::memobj_release_ref(tid, r.obj);
    }
}

/// The rest of a `munmap`, with no lock held: a write-back waits on the device. The addresses may be another mapping's by now, so nothing here names one.
pub(crate) fn unmap_finish(space: pager::SpaceRef, files: &[FileRegion]) {
    for r in files {
        uncharge(r.obj, space);
    }
    for r in files.iter().filter(|r| r.shared) {
        let _ = writeback_current(r.obj, false);
    }
    if !cfg!(feature = "file-lease-unmap-leaks-canary") {
        files.iter().filter(|r| !r.shared && r.lease != pager::NO_LEASE).for_each(|r| crate::file_lease::forget_private(r.lease));
    }
}

/// A longer list writes every cached window. Wider, still correct.
const EXIT_FILES: usize = 4 * MAX_PIECES;

/// Before `memobj_release_all`: that booking is what marks a writable mapping dirty. A member's exit does nothing.
pub fn exit_writeback(tid: u32) {
    if azos_sched::group::proc_tid(tid) == tid {
        if let Some(space) = azos_sched::task_aspace(tid) {
            forget_charges(space);
        }
    }
    if azos_sched::domain_shared(tid) {
        return;
    }
    writeback_all();
    crate::file_lease::release_owner(tid);
}

fn writeback_all() {
    let Some(space) = azos_sched::current_aspace() else {
        return;
    };
    let mut files = [FileRegion::NONE; EXIT_FILES];
    let Ok(n) = pager::file_regions_in(space, 0, usize::MAX, &mut files) else {
        // More mappings than the list holds: every cached window, whoever maps it.
        for i in 0..MAX_MEMOBJS {
            let obj = {
                let reg = REG.lock_irqsave();
                if !reg[i].used || reg[i].closing {
                    continue;
                }
                reg[i].obj
            };
            let _ = writeback_current(obj, false);
        }
        return;
    };
    for (i, r) in files[..n].iter().enumerate() {
        // Once per object: a window mapped twice has two regions.
        if r.shared && !files[..i].iter().any(|p| p.shared && p.obj == r.obj) {
            let _ = writeback_current(r.obj, false);
        }
    }
}

/// `Io` when a page could not be written.
pub(crate) fn flush_fd(fd: i32) -> Result<(), i64> {
    let Some(src) = file_ops().and_then(|o| o.map_source(fd)) else { return Ok(()) };
    let id = backing_id(src.backing);
    let mut failed = false;
    for i in 0..MAX_MEMOBJS {
        let obj = {
            let reg = REG.lock_irqsave();
            let e = &reg[i];
            if !(e.used && !e.closing && e.backing == id && e.key == src.key) {
                continue;
            }
            e.obj
        };
        if settle(obj).is_err() {
            failed = true;
        }
    }
    if failed { Err(Status::Io.to_syscall_ret()) } else { Ok(()) }
}

/// The flusher is not a task a yield hands the hart to.
const BUSY_TRIES: usize = 50;

/// Half the table, so shared memory and pipes keep the rest.
pub const CACHE_OBJECTS: usize = if MAX_MEMOBJS / 2 > 1 { MAX_MEMOBJS / 2 } else { 1 };

/// Pages the cache can hold at most: [`CACHE_OBJECTS`] objects, full.
pub const CACHE_PAGES: usize = CACHE_OBJECTS.saturating_mul(memobj::MAX_MEMOBJ_PAGES);

/// `Ok` means the pages are on the backing. A failed page stays dirty. A closed object has nothing left.
fn settle(obj: u32) -> Result<(), ()> {
    for _ in 0..BUSY_TRIES {
        if !settle_stale(obj, true) {
            return Err(());
        }
        let left = match memobj::memobj_paged_writeback_pass(obj) {
            Ok((_, left)) => left,
            Err(PagedError::Io(_)) => return Err(()),
            Err(PagedError::Obj(_)) => return Ok(()),
        };
        match memobj::memobj_paged_in_flight_ref(obj) {
            Ok(true) => crate::sleep::sleep_ms(1),
            // The other caller has ended, and its write may have failed: look again.
            Ok(_) if left != 0 => {}
            _ => return Ok(()),
        }
    }
    Err(())
}

/// Run `op` on the object until it is not `Busy`, a millisecond apart.
fn retry_busy<T>(mut op: impl FnMut() -> Result<T, PagedError>) -> Result<T, PagedError> {
    for _ in 0..BUSY_TRIES {
        match op() {
            Err(PagedError::Obj(MemObjError::Busy)) => crate::sleep::sleep_ms(1),
            other => return other,
        }
    }
    Err(PagedError::Obj(MemObjError::Busy))
}

/// One use taken. A full cache reaps idle objects and tries once more. `None`: no object.
fn use_window(backing: &'static dyn PageBacking, key: &PageKey, size: u64, w: u64) -> Option<u32> {
    let (_, obj) = match object_for(backing, key, size, w, MAX_MEMOBJS - CACHE_OBJECTS..MAX_MEMOBJS) {
        Ok(o) => o,
        Err(_) => {
            reap_orphans();
            object_for(backing, key, size, w, MAX_MEMOBJS - CACHE_OBJECTS..MAX_MEMOBJS).ok()?
        }
    };
    if !settle_stale(obj, true) || retry_busy(|| memobj::memobj_paged_set_size_ref(obj, size)).is_err() {
        memobj::memobj_paged_users_drop_ref(obj);
        return None;
    }
    Some(obj)
}

/// `(window, offset in it, bytes in it)` for `[off, off + len)`.
fn windows(off: u64, len: usize) -> impl Iterator<Item = (u64, usize, usize)> {
    let mut done = 0usize;
    let window_bytes = (window_pages() * azos_arch::PAGE_SIZE) as u64;
    core::iter::from_fn(move || {
        if done >= len {
            return None;
        }
        let pos = off.checked_add(done as u64)?;
        let at = (pos % window_bytes) as usize;
        let n = (len - done).min(window_bytes as usize - at);
        done += n;
        Some((pos / window_bytes, at, n))
    })
}

/// Up to `len` bytes handed to `put` with the object table locked, nothing past `size`. A short `put` ends the read with what
/// it took. `None`: the caller reads the backing, whatever `put` took so far.
pub fn cache_read_with(backing: &'static dyn PageBacking, key: &PageKey, size: u64, off: u64, len: usize, put: &mut Move<'_>) -> Option<usize> {
    let want = len.min(size.saturating_sub(off).min(usize::MAX as u64) as usize);
    let mut done = 0usize;
    for (w, at, n) in windows(off, want) {
        let obj = use_window(backing, key, size, w)?;
        let mut short = false;
        let r = memobj::memobj_paged_read_with(obj, at, n, &mut |k, part| ended(put(done + k, part), part.len(), &mut short));
        memobj::memobj_paged_users_drop_ref(obj);
        match r {
            Ok(m) if m == n => done += n,
            Ok(m) if short => return Some(done + m),
            _ => return None,
        }
    }
    Some(done)
}

/// `n` of `len` bytes moved, and whether the other end stopped there.
fn ended(n: usize, len: usize, short: &mut bool) -> usize {
    *short |= n < len;
    n
}

/// `len` bytes from `take`, asked with the object table locked: those written, and how many clean pages that dirtied. A short
/// `take` ends the write with what it gave. `None`: nothing written, and not for want of bytes. A later failure is a short count.
pub fn cache_write_with(backing: &'static dyn PageBacking, key: &PageKey, size: u64, off: u64, len: usize, take: &mut Move<'_>) -> Option<(usize, usize)> {
    let (mut done, mut newly, mut short) = (0usize, 0usize, false);
    for (w, at, n) in windows(off, len) {
        let Some(obj) = use_window(backing, key, size, w) else { break };
        let r = retry_busy(|| memobj::memobj_paged_write_with(obj, at, n, &mut |k, part| ended(take(done + k, part), part.len(), &mut short)));
        memobj::memobj_paged_users_drop_ref(obj);
        match r {
            Ok((m, nw)) => {
                done += m;
                newly += nw;
                if m < n {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    (done > 0 || short).then_some((done, newly))
}

#[cfg(test)]
pub fn cache_read(backing: &'static dyn PageBacking, key: &PageKey, size: u64, off: u64, dst: &mut [u8]) -> Option<usize> {
    let len = dst.len();
    cache_read_with(backing, key, size, off, len, &mut azos_common::caller_mem::take_in(dst))
}

#[cfg(test)]
pub fn cache_write(backing: &'static dyn PageBacking, key: &PageKey, size: u64, off: u64, src: &[u8]) -> Option<(usize, usize)> {
    cache_write_with(backing, key, size, off, src.len(), &mut azos_common::caller_mem::hand_out(src))
}

/// Does the entry cache a file of `backing` (the file `key`, or any when `None`)?
fn entry_of(e: &Entry, backing: usize, key: Option<&PageKey>) -> bool {
    e.used && !e.closing && e.backing == backing && key.map_or(true, |k| e.key == *k)
}

/// The object of the next entry at or after slot `from` for the file `key` (any
/// file of `backing` when `None`), and the slot after it.
fn next_entry(backing: usize, key: Option<&PageKey>, from: usize) -> Option<(u32, usize)> {
    let reg = REG.lock_irqsave();
    (from..MAX_MEMOBJS).find(|&i| entry_of(&reg[i], backing, key)).map(|i| (reg[i].obj, i + 1))
}

/// Every object of `backing` whose key `to` answers a new one for takes it, a mapping's included. The caller keeps other writers of
/// the names out.
pub fn cache_rekey(backing: &'static dyn PageBacking, to: &dyn Fn(&PageKey) -> Option<PageKey>) {
    let id = backing_id(backing);
    for e in REG.lock_irqsave().iter_mut().filter(|e| entry_of(e, id, None)) {
        if let Some(key) = to(&e.key) {
            e.key = key;
            memobj::memobj_paged_rekey_ref(e.obj, key);
        }
    }
}

/// `key: None` is every file of `backing`. `Err`: a page stays dirty.
pub fn cache_writeback(backing: &'static dyn PageBacking, key: Option<&PageKey>) -> Result<(), ()> {
    let id = backing_id(backing);
    let (mut from, mut failed) = (0, false);
    while let Some((obj, next)) = next_entry(id, key, from) {
        from = next;
        // Destroyed: the pages have nowhere to go, so they are discarded. A mapping keeps the file.
        let dead = REG.lock_irqsave().get(next - 1).filter(|e| e.used).map(|e| e.key);
        if dead.is_some_and(|k| backing.gone(&k)) {
            if retry_busy(|| memobj::memobj_paged_forget_ref(obj, 0)).is_ok() {
                close_idle(next - 1);
            }
            continue;
        }
        failed |= settle(obj).is_err();
    }
    if failed { Err(()) } else { Ok(()) }
}

/// The pages of the file `key` are old from now on: none is served or written back. Waits for nothing.
pub fn cache_expire(backing: &'static dyn PageBacking, key: &PageKey) {
    let id = backing_id(backing);
    for e in REG.lock_irqsave().iter_mut().filter(|e| entry_of(e, id, Some(key))) {
        e.stale_from = 0;
    }
}

/// Drop what [`cache_expire`] marked, whatever name its file has now. It does not wait: a busy page keeps the mark and goes at the next
/// use of its file.
pub fn cache_drop_expired(backing: &'static dyn PageBacking) {
    let id = backing_id(backing);
    let mut next = 0;
    while let Some((obj, after)) = next_entry(id, None, next) {
        next = after;
        settle_stale(obj, false);
    }
}

/// `key: None` is every file of `backing`. `false`: still pinned or being written. The object stays stale until a later forget.
pub fn cache_forget(backing: &'static dyn PageBacking, key: Option<&PageKey>, from: u64) -> bool {
    let id = backing_id(backing);
    let (mut next, mut all) = (0, true);
    while let Some((obj, after)) = next_entry(id, key, next) {
        next = after;
        match retry_busy(|| memobj::memobj_paged_forget_ref(obj, from)) {
            Ok(()) if from == 0 => {
                close_idle(after - 1);
            }
            Err(PagedError::Obj(MemObjError::Busy)) => {
                // Marked, so that the object is not served or written back
                // until the forget has gone through.
                mark_stale(obj, from);
                all = false;
            }
            // Closed since the walk: nothing left of it to serve.
            _ => {}
        }
    }
    all
}


#[cfg(test)]
pub fn __charged_for_tests(key: u32) -> usize {
    let share = memobj::memobj_share_of(key);
    REG.lock_irqsave().iter().filter(|e| e.mappers.iter().any(|m| m.share == share)).count()
}

#[cfg(test)]
pub fn __entries_for_tests() -> usize {
    REG.lock_irqsave().iter().filter(|e| e.used).count()
}


#[cfg(test)]
pub fn __reap_for_tests() {
    reap_orphans();
}


#[cfg(test)]
pub fn __object_for_tests(backing: &'static dyn PageBacking, key: &PageKey, window: u64) -> Option<u32> {
    let id = backing_id(backing);
    REG.lock_irqsave().iter().find(|e| entry_matches(e, id, key, window)).map(|e| e.obj)
}


#[cfg(test)]
pub fn __reset_for_tests() {
    memobj::set_cache_limits(usize::MAX, usize::MAX);
    memobj::memobj_paged_unpins_due();
    crate::file_lease::__reset_for_tests();
    let mut reg = REG.lock_irqsave();
    for e in reg.iter_mut().filter(|e| e.used) {
        let _ = memobj::memobj_paged_close_ref(e.obj);
        drop_mappers(e, |_| true);
        *e = NO_ENTRY;
    }
    __WINDOW_PAGES.store(memobj::MEMOBJ_RUN_PAGES, core::sync::atomic::Ordering::SeqCst);
}
