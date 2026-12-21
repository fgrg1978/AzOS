// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `NODE_MMAP` through a `MemKind::Paged` object per aligned window of [`MAX_MEMOBJ_PAGES`]. The registry key is the filesystem's `InodeKey`, so every open of a file shares frames.
//! `MAP_SHARED` maps those frames and books the mapping, so the cache can drop a page and a writable mapping dirties it. `MAP_PRIVATE` copies at first touch and books nothing.
//! An unused entry stays until a full registry reaps it. Exit writes shared mappings back before the references go. A live mapping reaches the file at `munmap`, sync, exit, or the flusher. A file that grew is seen at the size last attached.

use azos_abi::cap::CapPerms;
use azos_abi::error::Status;
use azos_ipc::memobj::{
    self, MapAccess, MemObjError, MemPerms, PagedError, MAX_MEMOBJS, MAX_MEMOBJ_PAGES,
};
use azos_mm::pager::{self, FileRegion, PageBacking, PageKey, PAGE_KEY_LEN};
use azos_sync::SpinLock;

use crate::file_ops::{file_ops, FileMapSource};
use crate::handlers::{MMAP_PROT_READ, MMAP_PROT_WRITE};

pub const MAP_SHARED: u64 = azos_abi::mem::MapFlags::SHARED.bits();
pub const MAP_PRIVATE: u64 = azos_abi::mem::MapFlags::PRIVATE.bits();

/// Pages of a cache object: the window of a file one object holds.
const WINDOW: usize = MAX_MEMOBJ_PAGES;

pub const MAX_PIECES: usize = 8;

/// A lease ended: the Domain `owner` keeps no holder of `obj`.
pub(crate) fn revoke_holders(obj: u32, owner: u32) {
    memobj::memobj_warrant_swept(obj, owner);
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
pub fn share_leases(child: u32, space: pager::SpaceRef) -> bool {
    let parent = proc_tid();
    let done = pager::lease_groups(space, |group| crate::file_lease::share_with_child(parent, child, group));
    if !done {
        pager::forget(space);
    }
    done
}

/// Two full mappings. A longer range is refused. The list lives on the kernel stack.
pub const MUNMAP_FILES: usize = 2 * MAX_PIECES;

#[derive(Clone, Copy)]
struct Entry {
    used: bool,
    /// Being closed outside the lock: not found.
    closing: bool,
    backing: usize,
    key: PageKey,
    /// File pages `window * WINDOW ..`.
    window: u64,
    obj: u32,
    /// Forget from this byte was refused. Unserved and unwritten until [`settle_stale`]. [`NOT_STALE`]: current.
    stale_from: u64,
}

/// [`Entry::stale_from`] of an entry whose pages are all current.
const NOT_STALE: u64 = u64::MAX;

const NO_ENTRY: Entry = Entry {
    used: false,
    closing: false,
    backing: 0,
    key: PageKey([0; PAGE_KEY_LEN]),
    window: 0,
    obj: 0,
    stale_from: NOT_STALE,
};

/// One slot per MemObj: the registry cannot hold more objects than exist.
static REG: SpinLock<[Entry; MAX_MEMOBJS]> = SpinLock::new([NO_ENTRY; MAX_MEMOBJS]);

fn backing_id(b: &'static dyn PageBacking) -> usize {
    b as *const dyn PageBacking as *const () as usize
}

fn entry_matches(e: &Entry, backing: usize, key: &PageKey, window: u64) -> bool {
    e.used && !e.closing && e.backing == backing && e.window == window && e.key == *key
}

/// One use is taken. Give it back once the region holds the object.
fn object_of(src: &FileMapSource, window: u64) -> Result<u32, i64> {
    let obj = object_for(src.backing, &src.key, src.size, window, MAX_MEMOBJS).or_else(|_| {
        // No room: the windows nobody uses give theirs back.
        reap_orphans();
        object_for(src.backing, &src.key, src.size, window, MAX_MEMOBJS)
    })?;
    // Pages the file changed under are not mapped: `Again`, the caller maps again.
    if !settle_stale(obj, false) {
        memobj::memobj_paged_users_drop_ref(obj);
        return Err(Status::Again.to_syscall_ret());
    }
    Ok(obj)
}

/// `NoMemory` once the registry holds `limit` objects and the window is not there.
fn object_for(
    backing: &'static dyn PageBacking,
    key: &PageKey,
    size: u64,
    window: u64,
    limit: usize,
) -> Result<u32, i64> {
    let id = backing_id(backing);
    {
        let mut reg = REG.lock_irqsave();
        if let Some(e) = reg.iter_mut().find(|e| entry_matches(e, id, key, window)) {
            memobj::memobj_paged_users_add_ref(e.obj);
            return Ok(e.obj);
        }
        if reg.iter().filter(|e| e.used).count() >= limit {
            return Err(Status::NoMemory.to_syscall_ret());
        }
    }
    // Made outside the lock: a MemObj is a table slot and a lock of its own.
    let first = window * WINDOW as u64;
    let made = memobj::memobj_create_paged(backing, *key, first, WINDOW, size, MemPerms::ReadWrite)
        .map_err(|_| Status::NoMemory.to_syscall_ret())?;
    let mut reg = REG.lock_irqsave();
    // Another task may have made the same window: its object stays, ours goes.
    if let Some(e) = reg.iter_mut().find(|e| entry_matches(e, id, key, window)) {
        memobj::memobj_paged_users_add_ref(e.obj);
        let obj = e.obj;
        drop(reg);
        let _ = memobj::memobj_paged_close_ref(made);
        return Ok(obj);
    }
    let room = reg.iter().filter(|e| e.used).count() < limit;
    match reg.iter_mut().find(|e| !e.used).filter(|_| room) {
        Some(e) => {
            *e = Entry { used: true, closing: false, backing: id, key: *key, window, obj: made, stale_from: NOT_STALE };
            memobj::memobj_paged_users_add_ref(made);
            Ok(made)
        }
        None => {
            drop(reg);
            let _ = memobj::memobj_paged_close_ref(made);
            Err(Status::NoMemory.to_syscall_ret())
        }
    }
}

/// An object a task still holds stays for a later pass.
fn reap_orphans() {
    for i in 0..MAX_MEMOBJS {
        close_idle(i);
    }
}

fn close_idle(i: usize) {
    // Closing writes the dirty pages back: not the ones the file changed under.
    let stale = {
        let reg = REG.lock_irqsave();
        (reg[i].used && reg[i].stale_from != NOT_STALE && memobj::memobj_paged_users_ref(reg[i].obj) == 0).then_some(reg[i].obj)
    };
    if stale.is_some_and(|obj| !settle_stale(obj, false)) {
        return;
    }
    let obj = {
        let mut reg = REG.lock_irqsave();
        let e = &mut reg[i];
        if !e.used || e.closing || memobj::memobj_paged_users_ref(e.obj) != 0 {
            return;
        }
        e.closing = true;
        e.obj
    };
    // A destroyed file's pages have nowhere to go: forgotten, not written back.
    if memobj::memobj_paged_gone_ref(obj) && retry_busy(|| memobj::memobj_paged_forget_ref(obj, 0)).is_err() {
        REG.lock_irqsave()[i].closing = false;
        return;
    }
    let closed = memobj::memobj_paged_close_ref(obj).is_ok();
    let mut reg = REG.lock_irqsave();
    if closed {
        reg[i] = NO_ENTRY;
    } else {
        reg[i].closing = false;
    }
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
fn drop_shared(tid: u32, obj: u32) {
    let _ = memobj::memobj_take_mapping_ref(tid, obj);
    let _ = memobj::memobj_release_ref(tid, obj);
}

/// `READ` maps. A shared writable mapping needs `WRITE` and a writable backend. `NoDevice`, `Invalid`, `Busy`, `NoMemory` as named.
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
    let in0 = first_page % WINDOW;
    let npieces = (in0 + pages).div_ceil(WINDOW);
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
    let first_window = (first_page / WINDOW) as u64;
    let mut objs = [0u32; MAX_PIECES];
    for k in 0..npieces {
        match object_of(&src, first_window + k as u64) {
            Ok(o) => objs[k] = o,
            Err(e) => {
                objs[..k].iter().for_each(|&o| memobj::memobj_paged_users_drop_ref(o));
                return e;
            }
        }
    }
    let r = map_pieces(space, cap_raw as u32, shared, write, pages, in0, &objs[..npieces]);
    // Each region has its own use of its object now.
    objs[..npieces].iter().for_each(|&o| memobj::memobj_paged_users_drop_ref(o));
    r
}

fn map_pieces(space: azos_mm::aspace::SpaceRef, file: u32, shared: bool, write: bool, pages: usize, in0: usize, objs: &[u32]) -> i64 {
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
        return enomem;
    }

    // The lease and the group's list come before any holder is booked: a revoke that lands in between then finds the holders, or the recheck below finds the group dead.
    let (group, added) = match crate::file_lease::enter(tid, crate::caps::domain_key_of(tid), file, if shared { objs } else { &[] }, if shared { 0 } else { objs.len() }) {
        Ok(entered) => entered,
        Err(e) => {
            unwind(space, tid, shared, &[], charged);
            return e;
        }
    };
    #[cfg(test)]
    crate::file_lease::__after_enter();
    let mut remaining = pages;
    let mut cursor = base;
    let mut failure = 0i64;
    for (k, &obj) in objs.iter().enumerate() {
        let in_win = if k == 0 { in0 } else { 0 };
        let n = remaining.min(WINDOW - in_win);
        let piece = Piece { obj, start: cursor, end: cursor + n * page };
        let r = if shared {
            map_shared_piece(space, tid, piece, in_win, write)
        } else {
            pager::reserve_file(space, piece.start, piece.end, write, false, obj, in_win, group).map_err(|_| enomem)
        };
        match r {
            Ok(()) => {
                pieces[done] = piece;
                done += 1;
                cursor = piece.end;
                remaining -= n;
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
            crate::file_lease::forget_added(group, objs, added);
        } else {
            objs.iter().for_each(|_| crate::file_lease::forget_private(group));
        }
        return failure;
    }
    if shared {
        crate::handlers::mmap_area_placed(base);
    } else {
        crate::handlers::mmap_placed(base, end);
    }
    base as i64
}

/// Book first, then the record, so a drop can see the mapping as soon as the record exists.
fn map_shared_piece(space: azos_mm::aspace::SpaceRef, tid: u32, p: Piece, in_win: usize, write: bool) -> Result<(), i64> {
    let page = azos_arch::PAGE_SIZE;
    match memobj::memobj_has_mapping_ref(tid, p.obj) {
        Ok(false) => {}
        Ok(true) => return Err(Status::Busy.to_syscall_ret()),
        Err(_) => return Err(Status::NoMemory.to_syscall_ret()),
    }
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
    if pager::reserve_file(space, p.start, p.end, write, true, p.obj, in_win, pager::NO_LEASE).is_err() {
        drop_shared(tid, p.obj);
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
            drop_shared(tid, p.obj);
        }
    } else if charged != 0 {
        azos_sched::mm_discharge(charged as u32);
    }
}

/// `files` is what `pager::file_regions_in` listed before the regions were removed.
pub(crate) fn unmap_finish(files: &[FileRegion]) {
    let tid = proc_tid();
    for r in files.iter().filter(|r| r.shared) {
        // While the booking still makes every page of a writable mapping dirty.
        let _ = writeback_current(r.obj, false);
        // Before the booking goes: a map of the same object by this domain is refused until then, so the group never lists a mapping it lost.
        if !cfg!(feature = "file-lease-unmap-leaks-canary") {
            crate::file_lease::forget(tid, r.obj);
        }
        drop_shared(tid, r.obj);
    }
    if !cfg!(feature = "file-lease-unmap-leaks-canary") {
        files.iter().filter(|r| !r.shared && r.lease != pager::NO_LEASE).for_each(|r| crate::file_lease::forget_private(r.lease));
    }
}

/// A longer list writes every cached window. Wider, still correct.
const EXIT_FILES: usize = 4 * MAX_PIECES;

/// Before `memobj_release_all`: that booking is what marks a writable mapping dirty. A member's exit does nothing.
pub fn exit_writeback(tid: u32) {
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

/// A store through a mapping and a `write` meet in one frame.
const WINDOW_BYTES: u64 = (WINDOW * azos_arch::PAGE_SIZE) as u64;

/// The flusher is not a task a yield hands the hart to.
const BUSY_TRIES: usize = 50;

/// Half the table, so shared memory and pipes keep the rest.
pub const CACHE_OBJECTS: usize = if MAX_MEMOBJS / 2 > 1 { MAX_MEMOBJS / 2 } else { 1 };

/// Pages the cache can hold at most: [`CACHE_OBJECTS`] windows, full.
pub const CACHE_PAGES: usize = CACHE_OBJECTS * WINDOW;

/// `Ok` means the pages are on the backing. A failed page stays dirty. A closed object has nothing left.
fn settle(obj: u32) -> Result<(), ()> {
    for _ in 0..BUSY_TRIES {
        if !settle_stale(obj, true) {
            return Err(());
        }
        match memobj::memobj_paged_writeback_ref(obj) {
            Ok(_) => {}
            Err(PagedError::Io(_)) => return Err(()),
            Err(PagedError::Obj(_)) => return Ok(()),
        }
        match memobj::memobj_paged_info_ref(obj) {
            Ok(i) if i.flushing != 0 => crate::sleep::sleep_ms(1),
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
    let obj = match object_for(backing, key, size, w, CACHE_OBJECTS) {
        Ok(o) => o,
        Err(_) => {
            reap_orphans();
            object_for(backing, key, size, w, CACHE_OBJECTS).ok()?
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
    core::iter::from_fn(move || {
        if done >= len {
            return None;
        }
        let pos = off.checked_add(done as u64)?;
        let at = (pos % WINDOW_BYTES) as usize;
        let n = (len - done).min(WINDOW_BYTES as usize - at);
        done += n;
        Some((pos / WINDOW_BYTES, at, n))
    })
}

/// Nothing past `size`. `None` and the caller reads the backing.
pub fn cache_read(backing: &'static dyn PageBacking, key: &PageKey, size: u64, off: u64, dst: &mut [u8]) -> Option<usize> {
    let want = dst.len().min(size.saturating_sub(off).min(usize::MAX as u64) as usize);
    let mut done = 0usize;
    for (w, at, n) in windows(off, want) {
        let obj = use_window(backing, key, size, w)?;
        let r = memobj::memobj_paged_read_ref(obj, at, &mut dst[done..done + n]);
        memobj::memobj_paged_users_drop_ref(obj);
        match r {
            Ok(m) if m == n => done += n,
            _ => return None,
        }
    }
    Some(done)
}

/// Bytes written and how many clean pages that dirtied. `None`: nothing written. A later failure is a short count.
pub fn cache_write(backing: &'static dyn PageBacking, key: &PageKey, size: u64, off: u64, src: &[u8]) -> Option<(usize, usize)> {
    let (mut done, mut newly) = (0usize, 0usize);
    for (w, at, n) in windows(off, src.len()) {
        let Some(obj) = use_window(backing, key, size, w) else { break };
        let r = retry_busy(|| memobj::memobj_paged_write_ref(obj, at, &src[done..done + n]));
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
    (done > 0).then_some((done, newly))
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

/// `key: None` is every file of `backing`. `false`: still pinned or being written. The object stays stale until a later forget.
pub fn cache_forget(backing: &'static dyn PageBacking, key: Option<&PageKey>, from: u64) -> bool {
    let id = backing_id(backing);
    let (mut next, mut all) = (0, true);
    while let Some((obj, after)) = next_entry(id, key, next) {
        next = after;
        match retry_busy(|| memobj::memobj_paged_forget_ref(obj, from)) {
            Ok(()) if from == 0 => close_idle(after - 1),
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
    crate::file_lease::__reset_for_tests();
    let mut reg = REG.lock_irqsave();
    for e in reg.iter_mut().filter(|e| e.used) {
        let _ = memobj::memobj_paged_close_ref(e.obj);
        *e = NO_ENTRY;
    }
}
