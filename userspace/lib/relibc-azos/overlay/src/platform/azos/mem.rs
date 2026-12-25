// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Anonymous mappings (`SYS_MO_MAP`, `SYS_MO_UNMAP`). No program break.
//!
//! Only anonymous memory is created here. A file is read, not mapped.
//! `MAP_FIXED` is refused. The allocator, TLS, and stacks all come through `mmap`.

use super::{errno_of, nosys};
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
        // Node ops read and write a file. They do not map it.
        return nosys();
    }
    if flags & MAP_FIXED != 0 || len == 0 {
        return Err(Errno(EINVAL));
    }
    if prot & PROT_EXEC != 0 {
        // Executable pages come from a signed image, loaded by the loader.
        return Err(Errno(EACCES));
    }
    let (prot, flags) = azos_linux_abi::mman::anon_map_flags(len as u64, prot as u64, flags as u64)
        .map_err(|_| Errno(EINVAL))?;
    // `MAP_FIXED` already failed above. A remaining address is a hint, or an
    // exact `MAP_FIXED_NOREPLACE` placement.
    let r = match azos_linux_abi::mman::anon_place(addr as u64, flags).map_err(|_| Errno(EINVAL))? {
        None => azos_libsys::mem::map_anon_with(len, prot, flags),
        Some(at) => match core::ptr::NonNull::new(at as usize as *mut u8) {
            Some(at) => azos_libsys::mem::map_anon_at(at, len, prot, flags),
            None => Err(MemError::Invalid),
        },
    };
    match r {
        Ok(p) => Ok(p.as_ptr().cast()),
        // `Refused` has no finer code, and `mmap` has no EDQUOT for a spent budget.
        Err(MemError::Refused | MemError::Quota) => Err(Errno(ENOMEM)),
        Err(e) => Err(errno_of(e)),
    }
}

pub(crate) unsafe fn munmap(addr: *mut c_void, len: usize) -> Result<()> {
    let at = core::ptr::NonNull::new(addr.cast::<u8>()).ok_or(Errno(EINVAL))?;
    // SAFETY: the caller of munmap is responsible for ending all uses.
    unsafe { azos_libsys::mem::unmap_anon(at, len) }.map_err(errno_of)
}

pub(crate) unsafe fn mprotect(_addr: *mut c_void, _len: usize, _prot: c_int) -> Result<()> {
    // Rights are fixed when the mapping is created.
    nosys()
}

/// No program break. Callers that want memory use `mmap`.
pub(crate) fn brk(_addr: *mut c_void) -> Result<*mut c_void> {
    nosys()
}
