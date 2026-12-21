// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `DOMAIN_MMIO_MAP`, the one way ring 3 maps device registers.
//!
//! The caller names a device of the hardware bus by its handle, not
//! an address; the bus decides the range, the capability whether it may be
//! written. See `crates/core/ipc/src/mmio_cap.rs` for the argument check.

use crate::handlers::*;
use azos_arch::PAGE_SIZE;

/// The most one `DOMAIN_MMIO_MAP` maps, counted in whole pages (1 MiB).
const WINDOW_MAX_BYTES: u64 = 1024 * 1024;

/// A capability refusal written at dispatch level returns -1, the value of
/// `dispatch.rs`'s `E_PERM`, not a handler's `NotOwner`.
const E_PERM: i64 = -1;

/// `DOMAIN_MMIO_MAP`: a0 = device handle, a1 = access (`CapPerms` bits: READ,
/// or READ|WRITE). Maps the pages holding the device's register window into the
/// calling task's user page table, read-only unless WRITE was asked, and
/// returns the virtual address of the window's first register; the bus refuses
/// a window whose pages expose another device.
///
/// Refusals, in order: a handle above `u32::MAX`, naming no device or a device
/// a kernel driver owns or may still take, one whose probe failed, or one with
/// no window, or any other access word, `Invalid`; no `Device` capability for the handle with the access asked
/// (WRITE needs a capability that carries WRITE), `-1`, recorded as a
/// capability denial. A mapping the page table cannot take is `-1`. The
/// mapping is booked with the bus before it is made: from then on no kernel
/// driver is bound to the device.
pub fn sys_mmio_map(a0: u64, a1: u64) -> i64 {
    let (index, _, writable) = match azos_ipc::mmio_cap::mmio_resolve(a0, a1) {
        Ok(r) => r,
        Err(e) => return e.status().to_syscall_ret(),
    };
    if !cap_check(azos_abi::cap::ty::MMIO, index, writable) {
        return E_PERM;
    }
    let Some((base, size)) = azos_ipc::mmio_cap::mmio_claim(index) else {
        return azos_abi::error::Status::Invalid.to_syscall_ret();
    };
    let page = PAGE_SIZE as u64;
    let offset = base % page;
    let mapped = size
        .checked_add(offset)
        .filter(|&span| size != 0 && span <= WINDOW_MAX_BYTES)
        .and_then(|span| {
            crate::phys_map::map_user(&crate::phys_map::Grant {
                pa: (base - offset) as usize,
                pages: span.div_ceil(page) as usize,
                write: writable,
                mem: azos_arch_api::MemType::Device,
            })
        })
        .map(|va| va + offset as usize);
    match mapped {
        Some(va) => va as i64,
        None => {
            azos_ipc::mmio_cap::mmio_unclaim(index);
            -1
        }
    }
}

/// Ops on a device the caller holds (`ty::MMIO`): the memory its device
/// reaches (`DEVICE_DMA_MAP`, `DEVICE_DMA_UNMAP`). The device and the object
/// are resolved in one hold of the caller's table; the binding is the
/// calling thread's, as an interrupt line it binds is, and its exit ends it.
pub(crate) fn device_op(c: &mut crate::invoke::Call) -> i64 {
    use azos_abi::cap::{ty, CapHandle, CapPerms};
    use azos_abi::error::Status;
    use azos_abi::invoke::{CLASS_CTL, DEVICE_DMA_MAP, DEVICE_DMA_UNMAP, DMA_BIDIRECTIONAL, DMA_FROM_DEVICE, DMA_TO_DEVICE};
    use azos_caps::cap::{targets, Cap, CapError};
    use azos_ipc::dma_bind::{self, DmaBindError, Direction};
    enum Refusal {
        Device(CapError),
        Object(CapError),
    }
    let map = match c.op {
        DEVICE_DMA_MAP => true,
        DEVICE_DMA_UNMAP => false,
        _ => return crate::invoke::UNKNOWN_OP,
    };
    let dir = match (map, c.w[1]) {
        (false, _) => Direction::Bidirectional,
        (true, DMA_TO_DEVICE) => Direction::ToDevice,
        (true, DMA_FROM_DEVICE) => Direction::FromDevice,
        (true, DMA_BIDIRECTIONAL) => Direction::Bidirectional,
        _ => return Status::Invalid.to_syscall_ret(),
    };
    if c.w[0] > u32::MAX as u64 {
        return Status::CapStale.to_syscall_ret();
    }
    let dev: Cap<targets::Mmio> = Cap::from_raw(CapHandle::from_raw(c.handle));
    let obj: Cap<targets::Shm> = Cap::from_raw(CapHandle::from_raw(c.w[0] as u32));
    let op = c.op;
    // A map gives a device a way to write memory: containment refuses it. The
    // unmap takes one back and stays live.
    let resolved = azos_caps::cap_store::with_table(c.tid, |t| {
        let d = if map { t.get_op(dev, CapPerms::WRITE, op) } else { t.get_op_uncontained(dev, CapPerms::WRITE, op) };
        let d = d.map_err(Refusal::Device)?;
        let o = t
            .get_op_uncontained(obj, CapPerms::RW, crate::invoke::class_op(ty::SHM, CLASS_CTL))
            .map_err(Refusal::Object)?;
        Ok((d, o))
    });
    let (dev, obj) = match resolved {
        None => return Status::CapStale.to_syscall_ret(),
        Some(Err(Refusal::Device(e))) => {
            crate::handlers::note_typed_denial_for(c.tid, ty::MMIO, e);
            return crate::invoke::errno_cap(e);
        }
        Some(Err(Refusal::Object(e))) => {
            crate::handlers::note_typed_denial_for(c.tid, ty::SHM, e);
            return crate::invoke::errno_cap(e);
        }
        Some(Ok(v)) => v,
    };
    let owner = c.tid;
    let errno = |e: DmaBindError| match e {
        DmaBindError::BadObject => Status::Invalid,
        DmaBindError::NoDomain => Status::NoDevice,
        DmaBindError::Busy => Status::Busy,
        DmaBindError::Full => Status::TableFull,
        DmaBindError::Refused | DmaBindError::Kept => Status::Io,
        DmaBindError::NotBound => Status::NotFound,
    }
    .to_syscall_ret();
    if !map {
        return dma_bind::unmap(owner, dev, obj).map_or_else(errno, |()| 0);
    }
    match dma_bind::map(owner, dev, obj, dir) {
        Ok(m) => {
            c.rep[..3].copy_from_slice(&[m.bus.0, m.len as u64, m.coherent as u64]);
            c.nrep = 3;
            0
        }
        Err(e) => errno(e),
    }
}
