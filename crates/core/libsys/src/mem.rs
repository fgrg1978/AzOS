// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The caller's anonymous pages, shared regions (`Cap<Shm>`), and their protection.

use core::ptr::NonNull;

use azos_abi::call_error::{is_error_word, MemError};
use azos_abi::cap::{targets::Shm, Cap};
use azos_abi::invoke::{DOMAIN_MPROTECT, DOMAIN_SELF, MEMOBJ_ACQUIRE, MEMOBJ_DESCRIBE, MEMOBJ_RESTORE};
use azos_abi::syscall_nr::{SHM_CREATE_CLONE, SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP};

use super::caps::{HandleOf, Names};
use super::{invoke, syscall2, syscall3, syscall5};

word64! {
use azos_abi::cap::CapRef;
use azos_abi::invoke::MEMOBJ_END_DROP;
}

pub use azos_abi::mem::{MapFlags, Prot};

/// [`create`]'s access: read-only.
pub const SHM_RO: u64 = 0;
/// [`create`]'s access: read-write.
pub const SHM_RW: u64 = 1;

/// Bytes `MEMOBJ_ACQUIRE` writes: the page count as a little-endian `u32`, the access ([`SHM_RO`] or [`SHM_RW`]), three of padding.
const SHM_INFO_BYTES: usize = 8;

/// Zeroed anonymous memory of `len` bytes with `prot`, placed by the kernel.
#[inline(always)]
pub fn map_anon(len: usize, prot: Prot) -> Result<NonNull<u8>, MemError> {
    map_pages(0, len, prot, MapFlags::NONE)
}

#[inline(always)]
fn map_pages(at: u64, len: usize, prot: Prot, flags: MapFlags) -> Result<NonNull<u8>, MemError> {
    address(unsafe { syscall5(SYS_MO_MAP, 0, at, len as u64, prot.bits(), flags.bits()) })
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

/// New access for the caller's own pages at `at`. `Prot::NONE` returns their backing pages.
///
/// # Safety
/// The caller must own the range and ensure its new access is compatible with every live use.
/// For `Prot::NONE`, the requirements of [`unmap_anon`] apply.
#[inline(always)]
pub unsafe fn protect(at: NonNull<u8>, len: usize, prot: Prot) -> Result<(), MemError> {
    done(invoke(DOMAIN_SELF.to_word(), DOMAIN_MPROTECT, [at.as_ptr() as u64, len as u64, prot.bits(), 0]).0)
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
        Ok(unsafe { Cap::from_raw_unchecked(r as azos_abi::cap::HandleWord) })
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
/// Accesses copy words or bytes; no reference into the shared mapping escapes.
#[cfg(target_pointer_width = "64")]
pub struct Mapped {
    cap: CapRef<'static, Shm>,
    base: usize,
    bytes: usize,
}

#[cfg(target_pointer_width = "64")]
pub fn mapped(bytes: usize) -> Result<Mapped, MemError> {
    let pages = bytes.div_ceil(super::page_size()).max(1);
    let (cap, base) = create_mapped(pages as u64, SHM_RW)?;
    Ok(Mapped { cap: cap.leak(), base: base.as_ptr() as usize, bytes })
}

#[cfg(target_pointer_width = "64")]
impl Mapped {
    pub fn cap(&self) -> CapRef<'_, Shm> {
        self.cap
    }

    fn span(&self, off: usize, len: usize) -> bool {
        off.checked_add(len).is_some_and(|end| end <= self.bytes)
    }

    pub fn read(&self, off: usize, out: &mut [u8]) -> bool {
        if !self.span(off, out.len()) { return false; }
        for (i, b) in out.iter_mut().enumerate() {
            // SAFETY: the live mapping contains this byte; the peer may update it.
            *b = unsafe { ((self.base + off + i) as *const u8).read_volatile() };
        }
        true
    }

    pub fn read_words(&self, out: &mut [u32]) -> bool {
        if !self.span(0, core::mem::size_of_val(out)) { return false; }
        for (i, w) in out.iter_mut().enumerate() {
            // SAFETY: page-aligned live mapping, checked word range.
            *w = u32::from_le(unsafe { (self.base as *const u32).add(i).read_volatile() });
        }
        true
    }

    pub fn write_words(&mut self, words: &[u32]) -> bool {
        if !self.span(0, core::mem::size_of_val(words)) { return false; }
        for (i, w) in words.iter().enumerate() {
            // SAFETY: page-aligned writable mapping, checked word range.
            unsafe { (self.base as *mut u32).add(i).write_volatile(w.to_le()) };
        }
        true
    }
}

#[cfg(target_pointer_width = "64")]
impl Drop for Mapped {
    fn drop(&mut self) {
        let _ = release(self.cap.raw());
    }
}

/// Zeroed memory of this process alone until the drop. The next can have its addresses; anonymous memory never gets them again.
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
        unsafe { core::slice::from_raw_parts_mut(self.0.base as *mut u8, self.0.bytes) }
    }
}

/// What a region is, as [`acquire`] reads it.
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
    let (r, w) = invoke(shm.name(), MEMOBJ_DESCRIBE, [0; 4]);
    if r < 0 {
        return Err(mem_error(r));
    }
    Ok(Offer { region: Region { pages: w[0] as usize, writable: w[1] & 1 != 0 }, borrows: w[2] as usize })
}

/// Take a reference on the region `shm` names (`READ`), which [`release`] gives back, and read its size and access.
#[inline(always)]
pub fn acquire(shm: impl Names<Shm>) -> Result<Region, MemError> {
    let mut info = [0u8; SHM_INFO_BYTES];
    let r = invoke(shm.name(), MEMOBJ_ACQUIRE, [info.as_mut_ptr() as u64, 0, 0, 0]).0;
    if r < 0 {
        return Err(mem_error(r));
    }
    Ok(Region { pages: u32::from_le_bytes([info[0], info[1], info[2], info[3]]) as usize, writable: u64::from(info[4]) == SHM_RW })
}

/// Give the region back (`READ`): unmap it here, drop every reference this process holds on it and close the handle.
#[inline(always)]
pub fn release(shm: impl HandleOf<Shm>) -> Result<(), MemError> {
    done(unsafe { syscall3(SYS_MO_UNMAP, shm.give() as u64, 0, 0) })
}

word64! {
/// Give up the pipe `ends` this process holds on the region of `shm` (`SHM_END_READ`, `SHM_END_WRITE`). The kernel wakes the peers when an end loses its last holder.
#[inline(always)]
pub fn end_drop(shm: CapRef<'_, Shm>, ends: u64) -> Result<(), MemError> {
    done(invoke(shm.raw(), MEMOBJ_END_DROP, [ends, 0, 0, 0]).0)
}
}

#[inline(always)]
fn map_object(shm: azos_abi::cap::HandleWord, how: u64) -> Result<NonNull<u8>, MemError> {
    address(unsafe { syscall2(SYS_MO_MAP, shm as u64, how) })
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

    /// Copy the bytes from `off` into `dst`, as many as the mapping holds: the count. The lender can store to the same
    /// pages meanwhile, so the bytes are copied once and never handed out as a slice.
    pub fn read(&self, off: usize, dst: &mut [u8]) -> usize {
        let Some(room) = self.bytes.checked_sub(off) else { return 0 };
        let n = dst.len().min(room);
        // SAFETY: `off + n <= bytes`, all of it mapped readable until drop, and `dst` is a separate buffer of at least `n`.
        unsafe { core::ptr::copy_nonoverlapping(self.base.as_ptr().add(off), dst.as_mut_ptr(), n) };
        // A later read of `dst` is served from `dst`, never from the shared pages again.
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        n
    }

    /// For a table of plain words: the mapping stays until [`Loan::from_parts`] of the same pair is dropped.
    pub fn into_parts(self) -> (usize, usize) {
        let l = core::mem::ManuallyDrop::new(self);
        (l.base(), l.bytes)
    }

    /// # Safety
    /// `(base, bytes)` came from [`Loan::into_parts`], once, and nothing uses the mapping after the drop.
    pub unsafe fn from_parts(base: usize, bytes: usize) -> Option<Loan> {
        NonNull::new(base as *mut u8).map(|base| Loan { base, bytes, writable: false })
    }
}

#[cfg(target_pointer_width = "64")]
impl Drop for Loan {
    fn drop(&mut self) {
        unsafe { syscall3(SYS_MO_UNMAP, 0, self.base() as u64, self.bytes as u64) };
    }
}

/// Bring `shm`'s swapped-out pages back under this process's reference (`MEMOBJ_RESTORE`), before mapping a swappable region. May wait on swap, so not from a real-time loop.
/// Needs `READ` and `MAP`, and a process that pins memory (`Invalid` otherwise).
#[inline(always)]
pub fn restore(shm: &Cap<Shm>) -> Result<(), MemError> {
    done(invoke(shm.raw(), MEMOBJ_RESTORE, [0; 4]).0)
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
