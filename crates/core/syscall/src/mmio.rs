// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ops of a device the caller holds: its registers and its DMA.

use azos_abi::cap::{ty, CapHandle, CapPerms};
use azos_abi::error::Status;
use azos_abi::invoke::{DEVICE_DMA_MAP, DEVICE_DMA_UNMAP, DEVICE_MMIO_MAP};
use azos_arch::PAGE_SIZE;
use azos_caps::cap::{targets, Cap, CapError};

/// The most one `DEVICE_MMIO_MAP` maps, counted in whole pages (1 MiB).
const WINDOW_MAX_BYTES: u64 = 1024 * 1024;

/// `DEVICE_MMIO_MAP`: the capability names the device, `w0` the access. The window is booked with the bus
/// before it is mapped: from then on no kernel driver is bound to the device. Not judged by containment,
/// like the ACK of a line: a contained driver keeps its device.
fn map_window(c: &mut crate::invoke::Call, dev: Cap<targets::Mmio>) -> i64 {
    let Some(write) = azos_ipc::mmio_cap::mmio_access(c.w[0]) else { return Status::Invalid.to_syscall_ret() };
    let need = if write { CapPerms::RW } else { CapPerms::READ };
    let r = azos_caps::cap_store::with_table(c.tid, |t| t.get_op_uncontained(dev, need, c.op));
    let index = match r.unwrap_or(Err(CapError::Stale)) {
        Ok(index) => index,
        Err(e) => {
            crate::handlers::note_typed_denial_for(c.tid, ty::MMIO, e);
            return crate::invoke::errno_cap(e);
        }
    };
    let Some((base, size)) = azos_ipc::mmio_cap::mmio_claim(index) else {
        return Status::NoDevice.to_syscall_ret();
    };
    let refuse = |s: Status| {
        azos_ipc::mmio_cap::mmio_unclaim(index);
        s.to_syscall_ret()
    };
    let page = PAGE_SIZE as u64;
    let offset = base % page;
    let Some(span) = size.checked_add(offset).filter(|&s| size != 0 && s <= WINDOW_MAX_BYTES) else {
        return refuse(Status::Unsupported);
    };
    let grant = crate::phys_map::Grant {
        pa: (base - offset) as usize,
        pages: span.div_ceil(page) as usize,
        write,
        mem: azos_arch_api::MemType::Device,
    };
    let Some(va) = crate::phys_map::map_user(&grant) else { return refuse(Status::NoMemory) };
    c.rep[..2].copy_from_slice(&[va as u64 + offset, size]);
    c.nrep = 2;
    0
}

/// Ops on a device the caller holds (`ty::MMIO`): its registers ([`map_window`]) and the memory it
/// reaches (`DEVICE_DMA_MAP`, `DEVICE_DMA_UNMAP`). The device and the object
/// are resolved in one hold of the caller's table; the binding is the
/// process's, and the exit of the thread that made it ends it.
pub(crate) fn device_op(c: &mut crate::invoke::Call) -> i64 {
    use azos_abi::invoke::{CLASS_CTL, DMA_BIDIRECTIONAL, DMA_FROM_DEVICE, DMA_TO_DEVICE};
    use azos_ipc::dma_bind::{self, DmaBindError, Direction};
    enum Refusal {
        Device(CapError),
        Object(CapError),
    }
    let dev: Cap<targets::Mmio> = Cap::from_raw(CapHandle::from_word(c.handle).unwrap_or(azos_abi::cap::CAP_NULL));
    let map = match c.op {
        DEVICE_MMIO_MAP => return map_window(c, dev),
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
    let obj: Cap<targets::Shm> = Cap::from_raw(crate::caps::handle_or_return!(c.w[0]));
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
