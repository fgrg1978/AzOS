// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The caller's anonymous pages, shared regions (`Cap<Shm>`), and their protection.

#[cfg(target_arch = "riscv32")]
use crate::rv32::is_kept;
use core::ptr::NonNull;

use azos_abi::call_error::{is_error_word, MemError};
use azos_abi::cap::{rights::Rights, targets::Shm, Cap, HandleWord};
use azos_abi::invoke::{DOMAIN_MPROTECT, DOMAIN_SELF, MEMOBJ_ACQUIRE, MEMOBJ_DESCRIBE, MEMOBJ_INFO_BYTES, MEMOBJ_RESTORE};
use azos_abi::syscall_nr::{SHM_CREATE_CLONE, SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP};

use super::caps::Names;
use super::{invoke, invoke_args, invoke_values, syscall3, syscall5};

word64! {
use azos_abi::call_error::TableError;
use azos_abi::invoke::{MEMOBJ_END_DROP, NODE_MMAP};
use azos_rings::region::SharedMap;
use azos_abi::cap::{targets::File, CapError, CapRef};
use core::sync::atomic::{AtomicU32, AtomicU8, AtomicUsize, Ordering};
}

// A riscv32 task holds no pipe and keeps no region for good.
word64! {
/// Regions this runtime reads through a view that lasts after the call that made it: a [`Kept`] region, a pipe. The word
/// of a handle is no secret and [`Cap::from_raw`] is safe, so [`release`] refuses these and [`let_go`] alone unmaps one.
static KEPT: [AtomicUsize; KEPT_MAX] = [const { AtomicUsize::new(0) }; KEPT_MAX];
/// Every pipe a process can hold, and as many regions kept for good besides.
const KEPT_MAX: usize = 2 * azos_rt_core::pipe_end::MAX_PIPES;

fn is_kept(w: HandleWord) -> bool {
    !cfg!(feature = "kept-region-releasable-canary") && KEPT.iter().any(|k| k.load(Ordering::Acquire) == w as usize)
}

/// Record `w` before it is mapped for good. `false` when the record is full.
pub(crate) fn keep_word(w: HandleWord) -> bool {
    let take = || KEPT.iter().any(|k| k.compare_exchange(0, w as usize, Ordering::AcqRel, Ordering::Relaxed).is_ok());
    if take() {
        return true;
    }
    forget_closed();
    take()
}

/// Make room from words whose handle is closed (a pipe the other runtime copy let go): a later handle in that slot has
/// another generation, so another word.
fn forget_closed() {
    for k in &KEPT {
        let old = k.load(Ordering::Acquire);
        let closed = CapRef::<Shm>::from_raw(old).is_some_and(|c| matches!(super::caps::info(c), Err(TableError::Cap(CapError::Stale))));
        if closed {
            let _ = k.compare_exchange(old, 0, Ordering::AcqRel, Ordering::Relaxed);
        }
    }
}

pub(crate) fn unrecord(w: HandleWord) {
    for k in &KEPT {
        let _ = k.compare_exchange(w as usize, 0, Ordering::AcqRel, Ordering::Relaxed);
    }
}

/// Unmap a region this runtime recorded, whoever made the record, and close its handle.
pub(crate) fn let_go(w: HandleWord) -> Result<(), MemError> {
    unrecord(w);
    unmap_region(w)
}

/// [`map`] of all of `shm` for the life of this task, recorded first so that [`release`] refuses it. `Busy` when this task
/// maps it already, `Cap(NoSpace)` when it keeps as many regions as it may.
pub(crate) fn map_kept(shm: CapRef<'static, Shm>) -> Result<(Region, NonNull<u8>), MemError> {
    if is_kept(shm.raw()) {
        return Err(MemError::Busy);
    }
    if !keep_word(shm.raw()) {
        return Err(MemError::Cap(CapError::NoSpace));
    }
    let mapped = acquire(shm).and_then(|region| Ok((region, map(shm)?)));
    if mapped.is_err() {
        unrecord(shm.raw());
    }
    mapped
}

/// The handle of a region mapped for the life of this task. Only this module makes one, and it is no owner: [`release`]
/// refuses its region, even through a `Cap` made from its word, so the view mapped with it never dangles.
#[derive(Clone, Copy)]
pub struct Kept {
    cap: CapRef<'static, Shm>,
}

impl Kept {
    /// The region's handle, a view: lent and named, never released.
    pub fn region(self) -> CapRef<'static, Shm> {
        self.cap
    }
}
}

pub use azos_abi::mem::{MapFlags, Prot};

pub const SHM_RO: u64 = 0;
/// [`create`]'s access: read-write.
pub const SHM_RW: u64 = 1;

/// Zeroed anonymous memory of `len` bytes with `prot`, placed by the kernel.
#[inline(always)]
pub fn map_anon(len: usize, prot: Prot) -> Result<NonNull<u8>, MemError> {
    map_pages(0, len, prot, MapFlags::NONE)
}

#[inline(always)]
fn map_pages(at: u64, len: usize, prot: Prot, flags: MapFlags) -> Result<NonNull<u8>, MemError> {
    place([0, at, len as u64, prot.bits(), flags.bits()])
}

/// `SYS_MO_MAP`: a new mapping, never over another one.
#[inline(always)]
fn place(w: [u64; 5]) -> Result<NonNull<u8>, MemError> {
    // SAFETY: no word names memory this program uses: a taken place is refused.
    address(unsafe { syscall5(SYS_MO_MAP, w[0], w[1], w[2], w[3], w[4]) })
}

/// [`map_anon`] plus `POPULATE` (commit every page now) and `LOCKED` (the range never faults). Any other bit is `Invalid`, and the call is not made.
#[inline(always)]
pub fn map_anon_with(len: usize, prot: Prot, flags: MapFlags) -> Result<NonNull<u8>, MemError> {
    let Some(flags) = anon_flags(flags, false) else { return Err(MemError::Invalid) };
    map_pages(0, len, prot, flags)
}

/// [`map_anon_with`] at `at`, never over another mapping (`Exists`). `Denied` outside a window this task may place in. `EXACT` is implied.
#[inline(always)]
pub fn map_anon_at(at: NonNull<u8>, len: usize, prot: Prot, flags: MapFlags) -> Result<NonNull<u8>, MemError> {
    let Some(flags) = anon_flags(flags, true) else { return Err(MemError::Invalid) };
    map_pages(at.as_ptr() as u64, len, prot, flags)
}

/// Anonymous `SYS_MO_MAP` flags: the caller may set `POPULATE` and `LOCKED`, and `EXACT` is set exactly when `placed`.
/// `None` for any other bit. `EXACT` without an address names nothing.
#[inline(always)]
fn anon_flags(flags: MapFlags, placed: bool) -> Option<MapFlags> {
    let choices = MapFlags::POPULATE.union(MapFlags::LOCKED);
    let allowed = if placed { choices.union(MapFlags::EXACT) } else { choices };
    if !flags.within(allowed) {
        return None;
    }
    Some(if placed && !cfg!(feature = "anon-exact-dropped-canary") { flags.union(MapFlags::EXACT) } else { flags })
}

/// Return anonymous pages of the caller.
///
/// # Safety
/// Any pages successfully unmapped must no longer be used by any thread, including through
/// references, the allocator, or the runtime. The caller must own the range or know it is protected against unmapping.
#[inline(always)]
pub unsafe fn unmap_anon(at: NonNull<u8>, len: usize) -> Result<(), MemError> {
    done(unsafe { syscall3(SYS_MO_UNMAP, 0, at.as_ptr() as u64, len as u64) })
}

word64! {
/// `len` bytes, whole pages, with a page on each side that holds nothing: a touch of either faults. The address is the first byte
/// between them. [`unmap_guarded`] gives all of it back.
#[inline(always)]
pub fn map_guarded(len: usize, prot: Prot) -> Result<NonNull<u8>, MemError> {
    let page = super::page_size();
    let Some(whole) = len.checked_add(2 * page) else { return Err(MemError::Invalid) };
    let base = map_pages(0, whole, prot, MapFlags::GUARDS)?;
    NonNull::new(base.as_ptr().wrapping_add(page)).ok_or(MemError::Invalid)
}

/// The `len` bytes [`map_guarded`] gave at `at`, and their guards.
///
/// # Safety
/// As [`unmap_anon`].
#[inline(always)]
pub unsafe fn unmap_guarded(at: NonNull<u8>, len: usize) -> Result<(), MemError> {
    let page = super::page_size();
    let Some(base) = NonNull::new(at.as_ptr().wrapping_sub(page)) else { return Err(MemError::Invalid) };
    // SAFETY: the caller's promise, and nothing is in the guards.
    unsafe { unmap_anon(base, len + 2 * page) }
}
}

/// New access for the caller's own pages at `at`. `Prot::NONE` returns their backing pages.
///
/// # Safety
/// The caller must own the range and ensure its new access is compatible with every live use.
/// For `Prot::NONE`, the requirements of [`unmap_anon`] apply.
#[inline(always)]
pub unsafe fn protect(at: NonNull<u8>, len: usize, prot: Prot) -> Result<(), MemError> {
    // SAFETY: the caller's contract.
    done(unsafe { invoke(DOMAIN_SELF.to_word(), DOMAIN_MPROTECT, [at.as_ptr() as u64, len as u64, prot.bits(), 0]) }.0)
}

/// Pages at addresses that are this value's alone: the drop gives them back. A touch their access does not allow ends the process.
#[cfg(target_pointer_width = "64")]
pub struct Pages {
    base: NonNull<u8>,
    bytes: usize,
    /// One mapping of anonymous pages, every one of which takes loads and stores.
    open: bool,
}

#[cfg(target_pointer_width = "64")]
pub fn pages(bytes: usize, prot: Prot) -> Result<Pages, MemError> {
    map_anon(bytes, prot).map(|base| Pages { base, bytes, open: prot == Prot::READ_WRITE })
}

/// `bytes` of `file` from `off`, both whole pages, shared with whoever maps or reads it, so it lends no slice. A touch after a
/// revoke of the file ends the process; the addresses stay this value's.
#[cfg(target_pointer_width = "64")]
pub fn map_file(file: impl Names<File>, off: u64, bytes: usize, prot: Prot) -> Result<Pages, MemError> {
    let (at, _) = invoke_values::<NODE_MMAP>(file.name(), [bytes as u64, off, prot.bits(), MapFlags::SHARED.bits()]);
    address(at).map(|base| Pages { base, bytes, open: false })
}

/// New access for the `len` bytes of `pages` from `off`, whole pages. `Prot::NONE` gives what they hold back. `Invalid` past the end.
#[cfg(target_pointer_width = "64")]
pub fn protect_pages(pages: &mut Pages, off: usize, len: usize, prot: Prot) -> Result<(), MemError> {
    let inside = off.checked_add(len).is_some_and(|end| end <= pages.bytes);
    let from = NonNull::new(pages.base.as_ptr().wrapping_add(off)).filter(|_| inside).ok_or(MemError::Invalid)?;
    pages.open &= prot == Prot::READ_WRITE;
    // SAFETY: inside the mapping, borrowed whole; `slice` lends no page that lost an access.
    unsafe { protect(from, len, prot) }
}

/// Give `pages` back and learn whether the kernel took them.
#[cfg(target_pointer_width = "64")]
pub fn unmap_pages(pages: Pages) -> Result<(), MemError> {
    give_back(&mut core::mem::ManuallyDrop::new(pages))
}

#[cfg(target_pointer_width = "64")]
fn give_back(pages: &mut Pages) -> Result<(), MemError> {
    // SAFETY: the value's own range, and the value ends here: `unmap_pages` and the drop are the callers.
    unsafe { unmap_anon(pages.base, pages.bytes) }
}

#[cfg(target_pointer_width = "64")]
impl Drop for Pages {
    fn drop(&mut self) {
        let _ = give_back(self);
    }
}

#[cfg(target_pointer_width = "64")]
impl Pages {
    pub fn base(&self) -> usize {
        self.base.as_ptr() as usize
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// The mapping as words other threads and the kernel may use meanwhile.
    pub fn shared(&self) -> Option<SharedMap<'_>> {
        // SAFETY: mapped until the drop. `slice` borrows the value whole, so no reference is live beside this one.
        unsafe { SharedMap::from_mapping(self.base(), self.bytes) }
    }

    /// The bytes of one anonymous mapping, while every page takes loads and stores.
    pub fn slice(&mut self) -> Option<&mut [u8]> {
        // SAFETY: as in `shared`, and borrowed whole for as long as the slice is.
        self.open.then(|| unsafe { core::slice::from_raw_parts_mut(self.base.as_ptr(), self.bytes) })
    }

    /// The pages from `off` on, cut off as a value of their own. `None`, and nothing changes, where no page begins inside.
    pub fn split_off(&mut self, off: usize) -> Option<Self> {
        if off == 0 || off >= self.bytes || !off.is_multiple_of(super::page_size()) {
            return None;
        }
        let base = NonNull::new(self.base.as_ptr().wrapping_add(off))?;
        let rest = Self { base, bytes: self.bytes - off, open: self.open };
        self.bytes = off;
        Some(rest)
    }

    /// `next`, taken into this value where it begins at its end, so that one call gives both back. They lend no slice from then on.
    pub fn join(&mut self, next: Self) -> Result<(), Self> {
        if next.base() != self.base() + self.bytes {
            return Err(next);
        }
        self.bytes += core::mem::ManuallyDrop::new(next).bytes;
        self.open = false;
        Ok(())
    }
}

/// A shared region of `pages` pages. `perms` is `SHM_RO` or `SHM_RW`, plus the kind and attribute fields of `SYS_MO_CREATE`. [`snapshot`] clones.
#[inline(always)]
pub fn create(pages: u64, perms: u64) -> Result<Cap<Shm>, MemError> {
    new_region(pages, perms, 0)
}

/// A copy-on-write snapshot of all of `src` (`READ`), with `perms` as in [`create`].
#[inline(always)]
pub fn snapshot(src: &Cap<Shm>, perms: u64) -> Result<Cap<Shm>, MemError> {
    new_region(0, perms | SHM_CREATE_CLONE, src.raw() as u64)
}

#[inline(always)]
fn new_region(pages: u64, perms: u64, src: u64) -> Result<Cap<Shm>, MemError> {
    let r = unsafe { syscall3(SYS_MO_CREATE, pages, perms, src) };
    if r != 0 && !is_error_word(r) {
        Cap::from_raw(r as azos_abi::cap::HandleWord).ok_or(MemError::Invalid)
    } else {
        Err(mem_error(r))
    }
}

/// Map `shm` (`READ`, and `WRITE` for a read-write region), writable exactly when the region is. One mapping per task and
/// region: a second is `Busy`. [`release`] removes it with the handle.
#[inline(always)]
pub fn map(shm: impl Names<Shm>) -> Result<NonNull<u8>, MemError> {
    map_object(shm.name(), 0)
}

/// [`create`] and [`map`] at once. A region that cannot be mapped is given back.
#[inline]
pub fn create_mapped(pages: u64, perms: u64) -> Result<(Cap<Shm>, NonNull<u8>), MemError> {
    let shm = create(pages, perms)?;
    match map(&shm) {
        Ok(base) => Ok((shm, base)),
        Err(e) => {
            let _ = release(shm);
            Err(e)
        }
    }
}

/// A read-write region holding `data` at its start, the rest zero, mapped here until [`release`].
#[cfg(target_pointer_width = "64")]
pub fn create_filled(data: &[u8]) -> Result<Cap<Shm>, MemError> {
    let mut region = scratch(data.len())?;
    region.as_mut().copy_from_slice(data);
    let region = core::mem::ManuallyDrop::new(region);
    Cap::from_raw(region.0.cap.raw()).ok_or(MemError::Invalid)
}

/// Private read-write region owned by this process, for exchanges with the kernel or another Domain.
#[cfg(target_pointer_width = "64")]
pub struct Mapped {
    cap: CapRef<'static, Shm>,
    map: SharedMap<'static>,
}

#[cfg(target_pointer_width = "64")]
pub fn mapped(bytes: usize) -> Result<Mapped, MemError> {
    let pages = bytes.div_ceil(super::page_size()).max(1);
    let (cap, base) = create_mapped(pages as u64, SHM_RW)?;
    // SAFETY: `pages` pages mapped read-write just now, which this value alone unmaps, in its drop.
    match unsafe { SharedMap::from_mapping(base.as_ptr() as usize, bytes) } {
        Some(map) => Ok(Mapped { cap: cap.leak(), map }),
        None => {
            let _ = release(cap);
            Err(MemError::Invalid)
        }
    }
}

#[cfg(target_pointer_width = "64")]
impl Mapped {
    pub fn cap(&self) -> CapRef<'_, Shm> {
        self.cap
    }

    pub fn shared(&self) -> SharedMap<'_> {
        self.map
    }

    /// Keep the region and its mapping for the life of this task: [`release`] refuses it from now on. The value back when
    /// this task keeps as many regions as it may.
    pub fn leak(self) -> Result<(Kept, SharedMap<'static>), Mapped> {
        if !keep_word(self.cap.raw()) {
            return Err(self);
        }
        let m = core::mem::ManuallyDrop::new(self);
        Ok((Kept { cap: m.cap }, m.map))
    }

    pub fn read(&self, off: usize, out: &mut [u8]) -> bool {
        let Some(cells) = self.map.cells::<AtomicU8>(off, out.len()) else { return false };
        for (b, c) in out.iter_mut().zip(cells) {
            *b = c.load(Ordering::Relaxed);
        }
        true
    }

    pub fn read_words(&self, out: &mut [u32]) -> bool {
        let Some(cells) = self.map.cells::<AtomicU32>(0, out.len()) else { return false };
        for (w, c) in out.iter_mut().zip(cells) {
            *w = u32::from_le(c.load(Ordering::Relaxed));
        }
        true
    }

    pub fn write_words(&mut self, words: &[u32]) -> bool {
        let Some(cells) = self.map.cells::<AtomicU32>(0, words.len()) else { return false };
        for (w, c) in words.iter().zip(cells) {
            c.store(w.to_le(), Ordering::Relaxed);
        }
        true
    }
}

#[cfg(target_pointer_width = "64")]
impl Drop for Mapped {
    fn drop(&mut self) {
        let _ = unmap_region(self.cap.raw());
    }
}

/// Zeroed memory of this process alone until the drop. Its addresses come back to the process after a quarantine.
#[cfg(target_pointer_width = "64")]
pub struct Scratch(Mapped);

/// `bytes` of [`Scratch`], charged now.
#[cfg(target_pointer_width = "64")]
pub fn scratch(bytes: usize) -> Result<Scratch, MemError> {
    mapped(bytes).map(Scratch)
}

#[cfg(target_pointer_width = "64")]
impl AsMut<[u8]> for Scratch {
    fn as_mut(&mut self) -> &mut [u8] {
        // SAFETY: a read-write mapping of `bytes` until the drop, and the region's handle never leaves this value to be mapped again.
        unsafe { core::slice::from_raw_parts_mut(self.0.map.base() as *mut u8, self.0.map.len()) }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Region {
    pub pages: usize,
    /// The object's own access, not the handle's.
    pub writable: bool,
}

/// What a region is and what using it takes, as [`describe`] reads it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Offer {
    pub region: Region,
    /// Pages a [`map`] or an [`acquire`] adds to what this process borrows (`domain::memory`), 0 when it pays for the region
    /// or uses it already.
    pub borrows: usize,
}

/// Read what the region `shm` names is (`READ`) before choosing to use it. Takes no reference and is charged nothing.
#[inline(always)]
pub fn describe(shm: impl Names<Shm>) -> Result<Offer, MemError> {
    let (r, w) = invoke_values::<MEMOBJ_DESCRIBE>(shm.name(), [0; 4]);
    if r < 0 {
        return Err(mem_error(r));
    }
    Ok(Offer { region: Region { pages: w[0] as usize, writable: w[1] & 1 != 0 }, borrows: w[2] as usize })
}

word64! {
/// Map all of `shm` for the life of this task: the view of a handle nobody owns any more ([`Cap::leak`]), and [`release`]
/// refuses its region from now on. `Busy` when this task maps it already, `Cap(NoSpace)` when it keeps as many regions as it
/// may. A store through a region that is not writable ends the task.
pub fn map_whole(shm: CapRef<'static, Shm>) -> Result<(Region, SharedMap<'static>), MemError> {
    let (region, base) = map_kept(shm)?;
    // SAFETY: all its pages, mapped just now. A region is mapped once in a task, so this is the only view of them, and its
    // record keeps any release in this task from unmapping it.
    let whole = unsafe { SharedMap::from_mapping(base.as_ptr() as usize, region.pages * super::page_size()) };
    whole.map(|map| (region, map)).ok_or(MemError::Invalid)
}
}

/// Take a reference on the region `shm` names (`READ`), which [`release`] gives back, and read its size and access.
#[inline(always)]
pub fn acquire(shm: impl Names<Shm>) -> Result<Region, MemError> {
    let mut info = [0u8; MEMOBJ_INFO_BYTES];
    let r = invoke_args::<MEMOBJ_ACQUIRE, _>(shm.name(), (&mut info,)).0;
    if r < 0 {
        return Err(mem_error(r));
    }
    Ok(Region { pages: u32::from_le_bytes([info[0], info[1], info[2], info[3]]) as usize, writable: u64::from(info[4]) == SHM_RW })
}

/// Give the region back (`READ`): unmap it here, drop every reference this process holds on it and close the handle. `Busy`,
/// with the handle left open, for a region this task maps for good ([`Kept`], [`map_whole`], a pipe): its view outlives any
/// owner a caller can make from the word.
#[inline(always)]
pub fn release<R: Rights>(shm: Cap<Shm, R>) -> Result<(), MemError> {
    let w = shm.into_raw();
    if is_kept(w) {
        return Err(MemError::Busy);
    }
    unmap_region(w)
}

#[inline(always)]
fn unmap_region(w: HandleWord) -> Result<(), MemError> {
    // SAFETY: what was mapped goes with the handle; the pointers `map` gave are raw, and a lasting view is refused above.
    done(unsafe { syscall3(SYS_MO_UNMAP, w as u64, 0, 0) })
}

word64! {
/// Give up the pipe `ends` this process holds on the region of `shm` (`SHM_END_READ`, `SHM_END_WRITE`). The kernel wakes the peers when an end loses its last holder.
#[inline(always)]
pub fn end_drop(shm: CapRef<'_, Shm>, ends: u64) -> Result<(), MemError> {
    done(invoke_values::<MEMOBJ_END_DROP>(shm.raw(), [ends, 0, 0, 0]).0)
}
}

#[inline(always)]
fn map_object(shm: azos_abi::cap::HandleWord, how: u64) -> Result<NonNull<u8>, MemError> {
    place([shm as u64, how, 0, 0, 0])
}

/// A mapping of memory another Domain lent. The lender can take the object back at any moment: the mapping
/// then reads as zeros and stores go nowhere, and this task lives. Ends on drop. 64-bit only: its access is read from a
/// `SYS_CAP_INFO` answer, whose expiry fits no 32-bit reply word. The access ends
/// with the last handle to the object, so the handle stays open for as long as the memory is read.
#[cfg(target_pointer_width = "64")]
#[must_use]
pub struct Loan {
    base: NonNull<u8>,
    bytes: usize,
    writable: bool,
}

/// Map what `shm` lends. `Busy` when this task already maps the object, through this handle or another.
/// Every server that maps a client's memory maps it here: [`map`] ends the server when the client revokes.
#[cfg(target_pointer_width = "64")]
pub fn borrow(shm: CapRef<'_, Shm>) -> Result<Loan, MemError> {
    let region = acquire(shm)?;
    let bytes = region.pages * super::page_size();
    let base = map_object(shm.raw(), azos_abi::syscall_nr::SHM_MAP_LOAN)?;
    // The object's access and the handle's: a store through a read-only leaf ends the task.
    let writable = region.writable && super::caps::info(shm).is_ok_and(|i| i.rights & azos_abi::cap::CapPerms::WRITE.bits() != 0);
    Ok(Loan { base, bytes, writable })
}

#[cfg(target_pointer_width = "64")]
impl Loan {
    pub fn base(&self) -> usize {
        self.base.as_ptr() as usize
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn writable(&self) -> bool {
        self.writable
    }

    /// The mapping as memory a ring can sit in. A store through one that is not [`writable`](Self::writable) ends this task.
    pub fn shared(&self) -> Option<SharedMap<'_>> {
        // SAFETY: mapped readable until the drop, and no reference into it is ever handed out.
        unsafe { SharedMap::from_mapping(self.base(), self.bytes) }
    }

    /// Copy the bytes from `off` into `dst`, as many as the mapping holds: the count. The lender can store to the same
    /// pages meanwhile, so the bytes are copied once and never handed out as a slice.
    pub fn read(&self, off: usize, dst: &mut [u8]) -> usize {
        let Some(room) = self.bytes.checked_sub(off) else { return 0 };
        let n = dst.len().min(room);
        let Some(cells) = self.shared().and_then(|map| map.cells::<AtomicU8>(off, n)) else { return 0 };
        for (d, cell) in dst.iter_mut().zip(cells) {
            *d = cell.load(Ordering::Relaxed);
        }
        n
    }

    /// Keep the mapping until [`Loan::reclaim`], as [`Loan::shared`]. Once the handle is closed or the owner takes the object
    /// back, it reads as zeros.
    pub fn leak(self) -> Option<SharedMap<'static>> {
        // SAFETY: as in `shared`, and only `reclaim` unmaps it from here on.
        let map = unsafe { SharedMap::from_mapping(self.base(), self.bytes) }?;
        core::mem::forget(self);
        Some(map)
    }

    /// The loan again, whose drop unmaps it.
    ///
    /// # Safety
    /// `map` came whole from [`Loan::leak`], once, and nothing made from it is used after the drop.
    pub unsafe fn reclaim(map: SharedMap<'static>) -> Option<Loan> {
        NonNull::new(map.base() as *mut u8).map(|base| Loan { base, bytes: map.len(), writable: false })
    }
}

#[cfg(target_pointer_width = "64")]
impl Drop for Loan {
    fn drop(&mut self) {
        let _ = unmap_pages(Pages { base: self.base, bytes: self.bytes, open: false });
    }
}

/// Bring `shm`'s swapped-out pages back under this process's reference (`MEMOBJ_RESTORE`), before mapping a swappable region. May wait on swap, so not from a real-time loop.
/// Needs `READ` and `MAP`, and a process that pins memory (`Invalid` otherwise).
#[inline(always)]
pub fn restore(shm: &Cap<Shm>) -> Result<(), MemError> {
    done(invoke_values::<MEMOBJ_RESTORE>(shm.raw(), [0; 4]).0)
}

#[inline(always)]
fn address(r: isize) -> Result<NonNull<u8>, MemError> {
    match NonNull::new(r as usize as *mut u8) {
        Some(p) if !is_error_word(r) => Ok(p),
        _ => Err(mem_error(r)),
    }
}

#[inline(always)]
fn done(r: isize) -> Result<(), MemError> {
    if r == 0 {
        Ok(())
    } else {
        Err(mem_error(r))
    }
}

#[cold]
#[inline(never)]
fn mem_error(w: isize) -> MemError {
    MemError::from_word(w)
}
