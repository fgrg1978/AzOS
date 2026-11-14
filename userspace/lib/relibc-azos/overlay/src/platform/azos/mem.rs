// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Memory: anonymous mappings, over the memory family (`SYS_MO_MAP`,
//! `SYS_MO_UNMAP`). There is no program break.
//!
//! The native memory family maps memory objects. The only object this layer
//! creates is anonymous memory, so `mmap` is the anonymous form: a file is
//! not memory (read it), and the kernel places the mapping where it likes
//! (`MAP_FIXED` and an address hint are refused / ignored). That is what the
//! allocator (dlmalloc over `mmap`) and the TLS and stack mappings of relibc
//! itself need.

use super::{errno_code, nosys};
use azos_libsys::call_error::MemError;
use crate::{
    error::{Errno, Result},
    header::{
        errno::{EACCES, EINVAL, ENOMEM},
        sys_mman::{MAP_ANONYMOUS, MAP_FIXED, PROT_EXEC},
    },
    platform::types::{c_int, c_void, off_t},
};

pub(crate) unsafe fn mmap(
    addr: *mut c_void,
    len: usize,
    prot: c_int,
    flags: c_int,
    fildes: c_int,
    _off: off_t,
) -> Result<*mut c_void> {
    if flags & MAP_ANONYMOUS == 0 || fildes != -1 {
        // A mapping of a file: the node ops read and write it, they do not map it.
        return nosys();
    }
    if flags & MAP_FIXED != 0 || len == 0 {
        return Err(Errno(EINVAL));
    }
    if prot & PROT_EXEC != 0 {
        // Code is mapped by the loader from a signed image, never by the program.
        return Err(Errno(EACCES));
    }
    let (prot, flags) = azos_linux_abi::mman::anon_map_flags(len as u64, prot as u64, flags as u64)
        .map_err(|_| Errno(EINVAL))?;
    // `MAP_FIXED` is refused above: the address is a hint, or the exact
    // `MAP_FIXED_NOREPLACE` placement.
    let r = match azos_linux_abi::mman::anon_place(addr as u64, flags).map_err(|_| Errno(EINVAL))? {
        None => azos_libsys::mem::map_anon_with(len, prot, flags),
        Some(at) => match core::ptr::NonNull::new(at as usize as *mut u8) {
            Some(at) => azos_libsys::mem::map_anon_at(at, len, prot, flags),
            None => Err(MemError::Invalid),
        },
    };
    match r {
        Ok(p) => Ok(p.as_ptr().cast()),
        // The bare refusal: the mapping could not be made.
        Err(MemError::Refused) => Err(Errno(ENOMEM)),
        Err(e) => Err(errno_code(e.code())),
    }
}

pub(crate) unsafe fn munmap(addr: *mut c_void, len: usize) -> Result<()> {
    let at = core::ptr::NonNull::new(addr.cast::<u8>()).ok_or(Errno(EINVAL))?;
    azos_libsys::mem::unmap_anon(at, len).map_err(|e| errno_code(e.code()))
}

pub(crate) unsafe fn mprotect(_addr: *mut c_void, _len: usize, _prot: c_int) -> Result<()> {
    // A mapping keeps the rights it was made with.
    nosys()
}

/// There is no program break: the allocator and everything else that wants
/// memory maps it (`mmap`), so `brk` and `sbrk` are not answered.
pub(crate) fn brk(_addr: *mut c_void) -> Result<*mut c_void> {
    nosys()
}
