// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `SYS_MO_MAP` with [`MMAP_MAP_EXACT`] places inside the module window only while a module token is live. Everyone else keeps the bump at the break. A page already there is `Exists`. A page the kernel maps for itself is `Invalid`.
//! The window is page-aligned, clear of the break and the vDSO, and sits within an aarch64 direct branch of the lowest user address, so a relocation placed there reaches on all three ISAs. Text becomes executable only through `DOMAIN_MODULE_MAP_X`.

use azos_abi::error::Status;

pub use crate::handlers::MMAP_MAP_EXACT;

/// Where a module host places module text and data: `[base, base + size)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleWindow {
    pub base: usize,
    pub size: usize,
}

impl ModuleWindow {
    pub const fn end(&self) -> usize {
        self.base + self.size
    }

    /// Does `[start, end)` lie inside the window? Never for an empty one.
    #[inline]
    pub const fn contains(&self, start: usize, end: usize) -> bool {
        start < end && start >= self.base && end <= self.end()
    }

    /// Whether the window is whole `page`-byte pages, at least one, inside `[lo, hi)`.
    pub const fn servable(&self, page: usize, lo: usize, hi: usize) -> bool {
        self.size != 0
            && self.base % page == 0
            && self.size % page == 0
            && self.base >= lo
            && self.base.checked_add(self.size).is_some()
            && self.end() <= hi
    }
}

/// The window of a native `.az` module host (Kconfig `AZ_MODULES`), in the
/// host's own address space: `AZ_MODULE_WINDOW_BASE` and `AZ_MODULE_WINDOW_SIZE`.
pub const AZ_WINDOW: ModuleWindow =
    ModuleWindow { base: azos_limits::AZ_MODULE_WINDOW_BASE, size: azos_limits::AZ_MODULE_WINDOW_SIZE };

#[cfg(feature = "az-modules")]
const _: () = assert!(
    AZ_WINDOW.servable(azos_arch::PAGE_SIZE, azos_sched::process::USER_LOW_MAX, azos_sched::process::MODULE_WINDOW_CEILING),
    "the native module host's window is misaligned or out of reach"
);

/// Does `[start, end)` lie inside the module window?
pub fn contains(start: usize, end: usize) -> bool {
    AZ_WINDOW.contains(start, end)
}

/// May the calling task place memory in the window? Only with module hosts
/// built, and only while its process holds a live module token.
pub fn caller_may_place() -> bool {
    #[cfg(feature = "az-modules")]
    {
        crate::module_ops::caller_holds_token()
    }
    #[cfg(not(feature = "az-modules"))]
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
        return crate::handlers::over_budget();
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
