// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The caller's anonymous pages, shared regions (`Cap<Shm>`), and their protection.

use core::ptr::NonNull;

use azos_abi::call_error::{is_error_word, MemError};
use azos_abi::cap::{targets::Shm, Cap};
use azos_abi::invoke::{DOMAIN_MPROTECT, DOMAIN_SELF, MEMOBJ_ACQUIRE, MEMOBJ_RESTORE};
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

#[inline(always)]
pub fn unmap_anon(at: NonNull<u8>, len: usize) -> Result<(), MemError> {
    done(unsafe { syscall3(SYS_MO_UNMAP, 0, at.as_ptr() as u64, len as u64) })
}

/// New access for the caller's own pages at `at`.
#[inline(always)]
pub fn protect(at: NonNull<u8>, len: usize, prot: Prot) -> Result<(), MemError> {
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

/// What a region is, as [`acquire`] reads it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Region {
    pub pages: usize,
    /// The object's own access, not the handle's.
    pub writable: bool,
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
    let bytes = region.pages * azos_abi::vdso::PAGE_FLOOR;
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
