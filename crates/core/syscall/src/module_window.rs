// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The module window of a module host (a Linux driver server, or the ring-3
//! host of a native `.az` module): `SYS_MO_MAP` with
//! [`MMAP_MAP_EXACT`] places anonymous memory at an exact address
//! inside it, and `DOMAIN_MODULE_MAP_X` refuses module text outside it.
//!
//! Kconfig `LX_MODULE_WINDOW_BASE` and `LX_MODULE_WINDOW_SIZE` say where it
//! is; `crates/core/sched/src/process.rs` checks at build time that it is
//! page-aligned, clear of the break and of the vDSO, and within an aarch64
//! direct branch of the lowest user address, which keeps every relocation of
//! a module placed in it within reach on all three ISAs.
//!
//! The placement is honoured only for a task that holds a live module token
//! (it called `DOMAIN_MODULE_VERIFY` and has not mapped that module yet), so
//! only a Linux driver server, in the middle of loading a module, uses it.
//! Every other native mapping keeps the bump at the break. It replaces
//! nothing: a page already mapped in the range answers `Exists`, a page the
//! kernel maps for itself (riscv64 shares the low gigabyte with the kernel's
//! device windows) `Invalid`. The pages are committed at once and never
//! executable; only `DOMAIN_MODULE_MAP_X` flips text to read-execute.

use azos_abi::error::Status;

pub use crate::handlers::MMAP_MAP_EXACT;

/// `[base, end)` of the window.
pub const fn window() -> (usize, usize) {
    (azos_limits::LX_MODULE_WINDOW_BASE, azos_limits::LX_MODULE_WINDOW_BASE + azos_limits::LX_MODULE_WINDOW_SIZE)
}

/// Does `[start, end)` lie inside the window?
pub fn contains(start: usize, end: usize) -> bool {
    let (lo, hi) = window();
    start < end && start >= lo && end <= hi
}

/// May the calling task place memory in the window? Only with the module
/// loader, and only while it holds a live module token.
pub fn caller_may_place() -> bool {
    #[cfg(any(feature = "lx-loader", feature = "az-modules"))]
    {
        crate::module_ops::caller_holds_token()
    }
    #[cfg(not(any(feature = "lx-loader", feature = "az-modules")))]
    {
        false
    }
}

/// `SYS_MO_MAP` with [`MMAP_MAP_EXACT`] in `user_pt`: `addr`, or
/// `Refused` (`allowed` is false: the caller holds no module token),
/// `Invalid` (not page-aligned, outside the window, `PROT_NONE`, or a page
/// the kernel maps), `Exists` (a page of the range is mapped or held by a
/// mapping's record), `NoMemory`
/// (the frame budget or the frames ran out; nothing stays mapped). The caller
/// holds the address-space lock and has refused `PROT_EXEC`.
pub fn map_fixed(user_pt: usize, addr: u64, len: usize, prot: u64, allowed: bool) -> i64 {
    if !allowed {
        return Status::Refused.to_syscall_ret();
    }
    let page = azos_arch::PAGE_SIZE;
    let start = addr as usize;
    if start % page != 0 || prot & (crate::handlers::MMAP_PROT_READ | crate::handlers::MMAP_PROT_WRITE) == 0 {
        return Status::Invalid.to_syscall_ret();
    }
    let pages = len.div_ceil(page);
    let Some(end) = pages.checked_mul(page).and_then(|s| start.checked_add(s)) else {
        return Status::Invalid.to_syscall_ret();
    };
    if !contains(start, end) {
        return Status::Invalid.to_syscall_ret();
    }
    // A record of a mapping holds the range, whatever its leaves are now (a
    // purged object's, an anonymous page not touched yet): committing over it
    // would leave frames no record names. Canary `module-fixed-record-canary`.
    if !cfg!(feature = "module-fixed-record-canary")
        && azos_mm::aspace::current_with_root(user_pt).is_some_and(|space| azos_mm::pager::covers(space, start, end))
    {
        return Status::Exists.to_syscall_ret();
    }
    let mut va = start;
    while va < end {
        if azos_mm::vmm::va_is_kernel_mapped(va) {
            return Status::Invalid.to_syscall_ret();
        }
        if azos_mm::vmm::translate_user(user_pt, va, false).is_some() {
            return Status::Exists.to_syscall_ret();
        }
        va += page;
    }
    if !azos_sched::mm_charge(pages as u32) {
        return Status::NoMemory.to_syscall_ret();
    }
    // The committed form of an anonymous mapping, as `sys_mmap` makes one for a
    // task that takes no page fault.
    let writable = prot & crate::handlers::MMAP_PROT_WRITE != 0;
    if !crate::handlers::commit_now(user_pt, start, pages, writable) {
        azos_sched::mm_discharge(pages as u32);
        return Status::NoMemory.to_syscall_ret();
    }
    start as i64
}
