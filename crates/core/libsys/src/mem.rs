// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The caller's memory, typed: anonymous pages, shared regions (`Cap<Shm>`)
//! and their protection.

use core::ptr::NonNull;

use azos_abi::call_error::{is_error_word, MemError};
use azos_abi::cap::{targets::Shm, Cap};
use azos_abi::invoke::{DOMAIN_MPROTECT, DOMAIN_SELF, MEMOBJ_RESTORE};
use azos_abi::syscall_nr::{SYS_MO_CREATE, SYS_MO_MAP, SYS_MO_UNMAP};

use super::{invoke, syscall2, syscall3, syscall5};

pub use azos_abi::mem::{MapFlags, Prot};

/// Map `len` bytes of zeroed anonymous memory with `prot`, placed by the
/// kernel.
#[inline(always)]
pub fn map_anon(len: usize, prot: Prot) -> Result<NonNull<u8>, MemError> {
    address(unsafe { syscall5(SYS_MO_MAP, 0, 0, len as u64, prot.bits(), 0) })
}

/// Map `len` bytes of zeroed anonymous memory with `prot`, placed by the
/// kernel, made as `flags` asks: `POPULATE` commits every page now, `LOCKED`
/// also keeps the range from ever faulting (a real-time task's setup phase).
/// Any other bit is `Invalid`, without the call: a file's bits belong to a
/// file mapping, and `EXACT` to [`map_anon_at`].
#[inline(always)]
pub fn map_anon_with(len: usize, prot: Prot, flags: MapFlags) -> Result<NonNull<u8>, MemError> {
    let Some(flags) = anon_flags(flags, false) else { return Err(MemError::Invalid) };
    address(unsafe { syscall5(SYS_MO_MAP, 0, 0, len as u64, prot.bits(), flags.bits()) })
}

/// [`map_anon_with`] exactly at `at`, never over another mapping (`Exists`):
/// what a driver server lays a module window out with. The kernel takes the
/// placement only inside a window this task may place in (`Denied`).
/// `flags` as [`map_anon_with`]'s; `EXACT` may be given, it is implied.
#[inline(always)]
pub fn map_anon_at(at: NonNull<u8>, len: usize, prot: Prot, flags: MapFlags) -> Result<NonNull<u8>, MemError> {
    let Some(flags) = anon_flags(flags, true) else { return Err(MemError::Invalid) };
    address(unsafe { syscall5(SYS_MO_MAP, 0, at.as_ptr() as u64, len as u64, prot.bits(), flags.bits()) })
}

/// The flags word `SYS_MO_MAP` takes for an anonymous mapping asked for with
/// `flags`, `placed` when the caller names the address: `POPULATE` and
/// `LOCKED` are the caller's to choose, `EXACT` is set exactly when the
/// mapping is placed (given or not). `None` for any other bit: a file's bits
/// belong to a file mapping, and `EXACT` without an address names nothing.
#[inline(always)]
fn anon_flags(flags: MapFlags, placed: bool) -> Option<MapFlags> {
    let choices = MapFlags::POPULATE.union(MapFlags::LOCKED);
    let allowed = if placed { choices.union(MapFlags::EXACT) } else { choices };
    if !flags.within(allowed) {
        return None;
    }
    Some(if placed && !cfg!(feature = "anon-exact-dropped-canary") { flags.union(MapFlags::EXACT) } else { flags })
}

/// Unmap `len` bytes of anonymous memory at `at`.
#[inline(always)]
pub fn unmap_anon(at: NonNull<u8>, len: usize) -> Result<(), MemError> {
    done(unsafe { syscall3(SYS_MO_UNMAP, 0, at.as_ptr() as u64, len as u64) })
}

/// Change the access of `len` bytes of the caller's own pages at `at`.
#[inline(always)]
pub fn protect(at: NonNull<u8>, len: usize, prot: Prot) -> Result<(), MemError> {
    done(invoke(DOMAIN_SELF.as_raw(), DOMAIN_MPROTECT, [at.as_ptr() as u64, len as u64, prot.bits(), 0]).0)
}

/// A shared region of `pages` pages with the creation word `perms`
/// (`SHM_RO` or `SHM_RW`, with the attribute and clone fields of
/// `SYS_MO_CREATE`).
#[inline(always)]
pub fn create(pages: u64, perms: u64) -> Result<Cap<Shm>, MemError> {
    let r = unsafe { syscall2(SYS_MO_CREATE, pages, perms) };
    if r != 0 && !is_error_word(r) {
        Ok(unsafe { Cap::from_raw_unchecked(r as u32) })
    } else {
        Err(mem_error(r))
    }
}

/// Map the region `shm` names, writable exactly when the region is: its
/// base. One mapping per task and region; `shm_release_typed` removes it
/// together with the handle.
#[inline(always)]
pub fn map(shm: &Cap<Shm>) -> Result<NonNull<u8>, MemError> {
    address(unsafe { syscall2(SYS_MO_MAP, shm.raw() as u64, 0) })
}

/// Bring every page of `shm` that is out back into memory, with this
/// process's reference on it (`MEMOBJ_RESTORE`): what a real-time process
/// calls in its setup phase, before it maps a shared swappable region, never
/// in its loop (it may wait on the swap device). Needs `READ` and `MAP`, and
/// a process that pins memory (`Invalid` otherwise).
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
