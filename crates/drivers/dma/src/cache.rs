// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Maintenance for DMA masters that do not snoop the CPU caches.
//! A non-coherent master needs `clean` before it reads and `flush` around a
//! device write, so a stale line or a later eviction cannot hide or overwrite it.
//! A bare invalidate is never used: an unaligned buffer shares its edge lines,
//! and dropping them would discard a neighbour's dirty data.
//! For a device write, the CPU must leave every covered line, including neighbouring
//! bytes, unwritten from handoff through CPU sync. Writing a neighbour can dirty a
//! stale copy of the line and write it back over the device's data.
//! riscv64 is Zicbom `cbo.clean` / `cbo.flush`. A U74 with no Zicbom uses SiFive
//! `Flush64` for both (no clean-only operation; a flush only costs a refill). aarch64 is
//! `dc cvac` / `dc civac`. x86_64 installs nothing.
//! On riscv64, boot probes Zicbom first and falls back to the SiFive controller named in the device tree.
//! `DMA_NONCOHERENT` sets the platform default. A device marked `dma-coherent` skips maintenance.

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
    /// Write dirty lines back. The backend may also evict them.
    Clean,
    /// Write dirty lines back, then drop them.
    Flush,
}

/// Before the device starts. A buffer it will write is dropped so a later eviction cannot overwrite it.
pub const fn op_for_device(dir: Direction) -> CacheOp {
    match dir {
        Direction::ToDevice => CacheOp::Clean,
        Direction::FromDevice | Direction::Bidirectional => CacheOp::Flush,
    }
}

/// After the device finishes. Lines it wrote are dropped. `ToDevice` needs nothing: the CPU already holds those bytes.
pub const fn op_for_cpu(dir: Direction) -> CacheOp {
    match dir {
        Direction::ToDevice => CacheOp::None,
        Direction::FromDevice | Direction::Bidirectional => CacheOp::Flush,
    }
}

/// Register the arch pair. Boot calls this once, and only when the CPU can run the operations.
pub fn install(clean: CacheFn, flush: CacheFn) {
    CLEAN.set(clean);
    FLUSH.set(flush);
}

/// Both arch hooks have been registered.
pub fn installed() -> bool {
    CLEAN.is_set() && FLUSH.is_set()
}

/// Routines a bracketed transfer runs. The kernel uses the installed pair; a host test passes a cache model.
pub trait Maintain {
    /// Write the dirty lines of `[va, va + len)` back. The backend may also evict them.
    /// # Safety
    /// The range must be mapped kernel memory.
    unsafe fn clean(&self, va: usize, len: usize);
    /// Write the dirty lines of `[va, va + len)` back and drop them.
    /// # Safety
    /// The range must be mapped kernel memory.
    unsafe fn flush(&self, va: usize, len: usize);
}

/// The pair [`install`] registered. With nothing installed, the call is dropped.
/// Boot refuses a non-coherent domain with no routines.
/// When the domain is coherent, sync returns before calling here.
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

/// Write back `[va, va + len)` for a non-snooping reader, such as the IOMMU's tables.
/// Nothing happens when no routine was installed. The caller already decided the machine is non-coherent.
/// # Safety
/// `[va, va + len)` must be mapped kernel memory.
pub unsafe fn clean_installed(va: usize, len: usize) {
    unsafe { Installed.clean(va, len) }
}

/// Write back and drop `[va, va + len)` for memory a non-snooping unit wrote, such as the IOMMU's queues.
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
/// # Safety
/// `[va, va + len)` must be mapped kernel memory.
pub unsafe fn sync_for_device_with(m: &dyn Maintain, domain: &dyn DmaDomain, va: usize, len: usize, dir: Direction) {
    if !domain.coherent() {
        unsafe { run(m, op_for_device(dir), va, len) };
    }
}

/// [`sync_for_cpu`] with the caller supplying `m`.
/// # Safety
/// `[va, va + len)` must be mapped kernel memory.
pub unsafe fn sync_for_cpu_with(m: &dyn Maintain, domain: &dyn DmaDomain, va: usize, len: usize, dir: Direction) {
    if !domain.coherent() {
        unsafe { run(m, op_for_cpu(dir), va, len) };
    }
}

/// Hand the buffer at `va` to the device of `domain`. A coherent domain does nothing.
/// # Safety
/// `[va, va + len)` must be mapped kernel memory.
pub unsafe fn sync_for_device(domain: &dyn DmaDomain, va: usize, len: usize, dir: Direction) {
    unsafe { sync_for_device_with(&Installed, domain, va, len, dir) }
}

/// Take the buffer at `va` back from the device of `domain`. Coherent domains skip this.
/// # Safety
/// `[va, va + len)` must be mapped kernel memory.
pub unsafe fn sync_for_cpu(domain: &dyn DmaDomain, va: usize, len: usize, dir: Direction) {
    unsafe { sync_for_cpu_with(&Installed, domain, va, len, dir) }
}

/// [`write_for_device`] with the caller supplying `m`.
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

/// Run `write`, then hand the buffer to the device.
/// On a non-coherent domain those stores are dirty, and a later eviction would overwrite what the device stored.
/// Used when the CPU clears a buffer before the device starts, such as a queue page, including the clear after a reset.
/// # Safety
/// `[va, va + len)` must be mapped kernel memory.
pub unsafe fn write_for_device(domain: &dyn DmaDomain, va: usize, len: usize, dir: Direction, write: impl FnOnce()) {
    unsafe { write_for_device_with(&Installed, domain, va, len, dir, write) }
}
