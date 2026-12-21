// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The caller's anonymous pages, shared regions (`Cap<Shm>`), and their protection.

use core::ptr::NonNull;

use azos_abi::call_error::{is_error_word, MemError};
use azos_abi::cap::{targets::Shm, Cap};
use azos_abi::invoke::{DOMAIN_MPROTECT, DOMAIN_SELF, MEMOBJ_RESTORE};
use azos_abi::syscall_nr::{SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP};

use super::{invoke, syscall2, syscall3, syscall5};

pub use azos_abi::mem::{MapFlags, Prot};

/// Zeroed anonymous memory of `len` bytes with `prot`, placed by the kernel.
#[inline(always)]
pub fn map_anon(len: usize, prot: Prot) -> Result<NonNull<u8>, MemError> {
    address(unsafe { syscall5(SYS_MO_MAP, 0, 0, len as u64, prot.bits(), 0) })
}

/// [`map_anon`] plus `POPULATE` (commit every page now) and `LOCKED` (the range never faults). Any other bit is `Invalid`, and the call is not made.
#[inline(always)]
pub fn map_anon_with(len: usize, prot: Prot, flags: MapFlags) -> Result<NonNull<u8>, MemError> {
    let Some(flags) = anon_flags(flags, false) else { return Err(MemError::Invalid) };
    address(unsafe { syscall5(SYS_MO_MAP, 0, 0, len as u64, prot.bits(), flags.bits()) })
}

/// [`map_anon_with`] at `at`, never over another mapping (`Exists`). `Denied` outside a window this task may place in. `EXACT` is implied.
#[inline(always)]
pub fn map_anon_at(at: NonNull<u8>, len: usize, prot: Prot, flags: MapFlags) -> Result<NonNull<u8>, MemError> {
    let Some(flags) = anon_flags(flags, true) else { return Err(MemError::Invalid) };
    address(unsafe { syscall5(SYS_MO_MAP, 0, at.as_ptr() as u64, len as u64, prot.bits(), flags.bits()) })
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
    done(invoke(DOMAIN_SELF.as_raw(), DOMAIN_MPROTECT, [at.as_ptr() as u64, len as u64, prot.bits(), 0]).0)
}

/// A shared region of `pages` pages. `perms` is `SHM_RO` or `SHM_RW`, plus the attribute and clone fields of `SYS_MO_CREATE`.
#[inline(always)]
pub fn create(pages: u64, perms: u64) -> Result<Cap<Shm>, MemError> {
    let r = unsafe { syscall2(SYS_MO_CREATE, pages, perms) };
    if r != 0 && !is_error_word(r) {
        Ok(unsafe { Cap::from_raw_unchecked(r as u32) })
    } else {
        Err(mem_error(r))
    }
}

/// Map `shm`, writable exactly when the region is. One mapping per task and region. `shm_release_typed` removes it with the handle.
#[inline(always)]
pub fn map(shm: &Cap<Shm>) -> Result<NonNull<u8>, MemError> {
    address(unsafe { syscall2(SYS_MO_MAP, shm.raw() as u64, 0) })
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
