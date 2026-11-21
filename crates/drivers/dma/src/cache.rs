// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Maintenance for DMA masters that do not snoop the CPU caches.
//!
//! A coherent master sees the same bytes the CPU does and needs nothing here.
//! A non-coherent one (JH7110 DMA on the VisionFive 2 reads RAM from behind
//! the CPU caches) needs work around each transfer. Before the device runs,
//! write dirty lines back (`clean`) or it reads stale RAM. For a buffer the
//! device will write, drop the lines too (`flush`), or a later eviction
//! overwrites what it stored. After the device has written, drop them again,
//! or the CPU reads what its cache still holds from before the device wrote.
//!
//! A bare invalidate is never used. A buffer that is not aligned to a cache
//! line shares its edge lines with neighbours, and invalidating those lines
//! would discard dirty data that is not part of the buffer.
//!
//! The arch pair is riscv64 Zicbom `cbo.clean` / `cbo.flush`. A U74 with no
//! Zicbom uses the SiFive `Flush64` for both halves ([`crate::ccache`] has no
//! clean-only operation, and flushing where a clean would do only costs a
//! refill). aarch64 is `dc cvac` / `dc civac`. x86_64 is coherent and installs
//! nothing. Boot installs the pair only when the hardware has it. On riscv64
//! that is the Zicbom probe, otherwise the cache controller named in the
//! device tree.
//!
//! Coherence belongs to the master, not the machine. Kconfig `DMA_NONCOHERENT`
//! is the platform default. A device-tree `dma-coherent` property, recorded
//! on the hardware bus, turns maintenance off for that device
//! ([`crate::registry::declare_mmio`]). Drivers call through [`Maintain`],
//! which is also what the host test models.

use crate::domain::DmaDomain;
use crate::Direction;

/// Maintenance routine over the virtual range `[va, va + len)`.
pub type CacheFn = unsafe fn(va: usize, len: usize);

azos_common::ro_hook! {
    static CLEAN: CacheFn;
}
azos_common::ro_hook! {
    static FLUSH: CacheFn;
}

/// Maintenance one transfer needs from the CPU caches, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheOp {
    None,
    /// Write dirty lines back and leave them cached.
    Clean,
    /// Write dirty lines back, then drop them.
    Flush,
}

/// Maintenance before the device starts. `ToDevice` writes dirty lines back.
/// A buffer the device will write is dropped, so a later eviction cannot
/// overwrite it.
pub const fn op_for_device(dir: Direction) -> CacheOp {
    match dir {
        Direction::ToDevice => CacheOp::Clean,
        Direction::FromDevice | Direction::Bidirectional => CacheOp::Flush,
    }
}

/// Maintenance after the device finishes. Lines the device wrote are dropped.
/// `ToDevice` needs nothing. The CPU already holds those bytes.
pub const fn op_for_cpu(dir: Direction) -> CacheOp {
    match dir {
        Direction::ToDevice => CacheOp::None,
        Direction::FromDevice | Direction::Bidirectional => CacheOp::Flush,
    }
}

/// Register the arch pair. Boot calls this once, and only when the CPU can
/// run the operations.
pub fn install(clean: CacheFn, flush: CacheFn) {
    CLEAN.set(clean);
    FLUSH.set(flush);
}

/// Both arch hooks have been registered.
pub fn installed() -> bool {
    CLEAN.is_set() && FLUSH.is_set()
}

/// Routines a bracketed transfer runs. The kernel uses the installed arch
/// pair. A host test passes a model of the caches.
pub trait Maintain {
    /// Write the dirty lines of `[va, va + len)` back and leave them cached.
    ///
    /// # Safety
    /// The range must be mapped kernel memory.
    unsafe fn clean(&self, va: usize, len: usize);
    /// Write the dirty lines of `[va, va + len)` back and drop them.
    ///
    /// # Safety
    /// The range must be mapped kernel memory.
    unsafe fn flush(&self, va: usize, len: usize);
}

/// The pair [`install`] registered.
///
/// With nothing installed the call is dropped. Boot refuses a non-coherent
/// domain that has no routines, and [`sync_for_device`] / [`sync_for_cpu`]
/// return before calling here when the domain is coherent. The drop is the
/// backstop for that coherent case.
struct Installed;

impl Installed {
    unsafe fn call(slot: &azos_common::hook::Hook<CacheFn>, va: usize, len: usize) {
        if let Some(f) = slot.get() {
            // SAFETY: the caller guarantees `[va, va + len)` is mapped kernel memory.
            unsafe { f(va, len) };
        }
    }
}

impl Maintain for Installed {
    unsafe fn clean(&self, va: usize, len: usize) {
        unsafe { Self::call(&CLEAN, va, len) }
    }
    unsafe fn flush(&self, va: usize, len: usize) {
        unsafe { Self::call(&FLUSH, va, len) }
    }
}

/// Write back `[va, va + len)` with the installed routine.
///
/// For memory a non-snooping unit reads, such as the IOMMU's tables. The
/// caller has already decided the machine is non-coherent. Nothing happens
/// when no routine was installed.
///
/// # Safety
/// `[va, va + len)` must be mapped kernel memory.
pub unsafe fn clean_installed(va: usize, len: usize) {
    unsafe { Installed.clean(va, len) }
}

/// Write back and drop `[va, va + len)` with the installed routine.
///
/// For memory a non-snooping unit wrote, such as the IOMMU's queues.
///
/// # Safety
/// `[va, va + len)` must be mapped kernel memory.
pub unsafe fn flush_installed(va: usize, len: usize) {
    unsafe { Installed.flush(va, len) }
}

unsafe fn run(m: &dyn Maintain, op: CacheOp, va: usize, len: usize) {
    match op {
        CacheOp::None => {}
        CacheOp::Clean => unsafe { m.clean(va, len) },
        CacheOp::Flush => unsafe { m.flush(va, len) },
    }
}

/// [`sync_for_device`] with the caller supplying `m`. Host tests pass a cache model.
///
/// # Safety
/// `[va, va + len)` must be mapped kernel memory.
pub unsafe fn sync_for_device_with(m: &dyn Maintain, domain: &dyn DmaDomain, va: usize, len: usize, dir: Direction) {
    if !domain.coherent() {
        unsafe { run(m, op_for_device(dir), va, len) };
    }
}

/// [`sync_for_cpu`] with the caller supplying `m`.
///
/// # Safety
/// `[va, va + len)` must be mapped kernel memory.
pub unsafe fn sync_for_cpu_with(m: &dyn Maintain, domain: &dyn DmaDomain, va: usize, len: usize, dir: Direction) {
    if !domain.coherent() {
        unsafe { run(m, op_for_cpu(dir), va, len) };
    }
}

/// Hand the buffer at `va` to the device of `domain`. A coherent domain does nothing.
///
/// # Safety
/// `[va, va + len)` must be mapped kernel memory.
pub unsafe fn sync_for_device(domain: &dyn DmaDomain, va: usize, len: usize, dir: Direction) {
    unsafe { sync_for_device_with(&Installed, domain, va, len, dir) }
}

/// Take the buffer at `va` back from the device of `domain`. Coherent domains skip this.
///
/// # Safety
/// `[va, va + len)` must be mapped kernel memory.
pub unsafe fn sync_for_cpu(domain: &dyn DmaDomain, va: usize, len: usize, dir: Direction) {
    unsafe { sync_for_cpu_with(&Installed, domain, va, len, dir) }
}

/// [`write_for_device`] with the caller supplying `m`.
///
/// # Safety
/// `[va, va + len)` must be mapped kernel memory.
pub unsafe fn write_for_device_with(
    m: &dyn Maintain,
    domain: &dyn DmaDomain,
    va: usize,
    len: usize,
    dir: Direction,
    write: impl FnOnce(),
) {
    write();
    if cfg!(feature = "write-no-sync-canary") {
        return;
    }
    unsafe { sync_for_device_with(m, domain, va, len, dir) }
}

/// Run `write` into `[va, va + len)` and hand that buffer to the device of
/// `domain` for a transfer of `dir`, as one step.
///
/// On a non-coherent domain those stores sit in the CPU cache as dirty lines.
/// A later eviction would write them over what the device stored there. Used
/// when the CPU clears a buffer before the device is started, such as a queue
/// page, including the clear after a reset.
///
/// # Safety
/// `[va, va + len)` must be mapped kernel memory.
pub unsafe fn write_for_device(domain: &dyn DmaDomain, va: usize, len: usize, dir: Direction, write: impl FnOnce()) {
    unsafe { write_for_device_with(&Installed, domain, va, len, dir, write) }
}
