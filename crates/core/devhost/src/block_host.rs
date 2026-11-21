// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `Block` interface the kernel hosts: raw sectors of one partition
//! (`block.part.<n>`, badge `n + 1`). Bytes move on the io_ring ([`block_io`]).
//! Sectors are relative to the partition; a run past the end is refused and recorded.

use azos_abi::cap::ty;
use azos_abi::cap::{CapPerms};
use azos_abi::error::Status;
use azos_devif::block::SECTOR_BYTES;
use azos_drv_api::block::partition_of_badge;
use azos_devif::{outcome, Out};
use azos_ipc::io_ring::{OpResult, IO_ERR_PERM};
use core::sync::atomic::{AtomicU32, Ordering};

use crate::caller::Caller;

/// Block requests refused for reaching outside the caller's partition.
/// The durable trace is the `SAFETY_CAP_DENIED` record each refusal also makes.
pub static BLOCK_SCOPE_REFUSALS: AtomicU32 = AtomicU32::new(0);

/// The `Block` interface served for one caller.
pub struct BlockServer(pub Caller);

impl azos_devif::Block for BlockServer {
    fn sectors(&self) -> Out<u64> {
        if let Err(o) = self.0.gate::<u64>(CapPerms::READ) {
            return o;
        }
        let Some(part) = partition_of_badge(self.0.badge) else {
            return Out::err(outcome::BAD_ARGUMENT);
        };
        match azos_drv_block::partition::partition(part) {
            Some((_, len)) => Out::ok(len),
            // A capability can name only a published partition, and the table
            // is published once: a missing one is not an answer to guess.
            None => Out::err(outcome::NOT_READY),
        }
    }
}

/// This call's bounce buffer: `len` zeroed bytes, or `None` when the heap
/// cannot give them. A buffer shared across the DMA and the copy races, so one
/// caller's bytes can land in another's sector, including below the partition
/// table (the flight recorder and the boot image).
pub fn bounce(len: usize) -> Option<alloc::vec::Vec<u8>> {
    let mut v = alloc::vec::Vec::new();
    v.try_reserve_exact(len).ok()?;
    v.resize(len, 0);
    Some(v)
}

/// A bounce buffer billed to the Domain's kernel-memory ledger for its life.
/// The row's `kmem_kib` bounds `len`. Dropping returns the bill, queued or not.
#[derive(Default)]
pub struct BilledBounce {
    buf: alloc::vec::Vec<u8>,
    key: u32,
    /// The bytes charged, which a drop gives back whatever the buffer has become.
    billed: u32,
}

impl BilledBounce {
    /// No buffer, nothing billed: a free pending slot's.
    pub const EMPTY: BilledBounce = BilledBounce { buf: alloc::vec::Vec::new(), key: 0, billed: 0 };

    /// `len` zeroed bytes charged to `tid`'s Domain. `None` when the ledger or
    /// the heap refuses. `atomic` records only in the lock-free ring.
    /// Canary `block-bounce-unbilled-canary`: the bytes are not billed.
    pub fn new(tid: u32, len: usize, atomic: bool) -> Option<BilledBounce> {
        // A bounce is at most the ring's data window (2048 bytes), far inside a u32.
        let billed = u32::try_from(len).ok()?;
        let key = if cfg!(feature = "block-bounce-unbilled-canary") { 0 } else { crate::block_host::domain_key(tid) };
        let class = azos_caps::cap_store::KMEM_BOUNCE;
        // Canary `block-bounce-plain-on-rt-canary`: the submit path charges like a call that may sleep.
        let atomic = atomic && !cfg!(feature = "block-bounce-plain-on-rt-canary");
        let ok = if atomic {
            azos_caps::cap_store::kmem_charge_atomic(key, class, len as u64)
        } else {
            azos_caps::cap_store::kmem_charge(key, class, len as u64)
        };
        if !ok {
            return None;
        }
        match bounce(len) {
            Some(buf) => Some(BilledBounce { buf, key, billed }),
            None => {
                azos_caps::cap_store::kmem_discharge(key, class, len as u64);
                None
            }
        }
    }
}

impl core::ops::Deref for BilledBounce {
    type Target = alloc::vec::Vec<u8>;
    #[inline]
    fn deref(&self) -> &Self::Target { &self.buf }
}

impl core::ops::DerefMut for BilledBounce {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.buf }
}

impl Drop for BilledBounce {
    // Inline: pending io_ring entries drop their buffer in another crate.
    #[inline]
    fn drop(&mut self) {
        if self.key != 0 && self.billed != 0 {
            azos_caps::cap_store::kmem_discharge(self.key, azos_caps::cap_store::KMEM_BOUNCE, u64::from(self.billed));
        }
    }
}

/// The Domain task `tid` runs in; `0` (nothing billed) for none.
fn domain_key(tid: u32) -> u32 {
    azos_caps::cap_store::domain_key_of(tid)
}

/// Scope of one block entry: partition `badge - 1`, `len` whole-sector bytes
/// from the relative `sector`, as `(lba, count)`. A run that does not fit is
/// refused and recorded. `Err` is the entry's negative errno.
pub fn scope(badge: u32, write: bool, sector: u64, len: usize) -> Result<(u64, u32), i32> {
    let Some(part) = partition_of_badge(badge) else {
        return Err(Status::Invalid.to_syscall_ret() as i32);
    };
    let count = (len / SECTOR_BYTES) as u64;
    if len == 0 || len % SECTOR_BYTES != 0 {
        return Err(Status::Invalid.to_syscall_ret() as i32);
    }
    let resolved = if cfg!(feature = "block-scope-canary") {
        // CANARY, never in a real build: the start is added, the end is not checked.
        azos_drv_block::partition::partition(part).map(|(start, _)| start.wrapping_add(sector))
    } else {
        azos_drv_block::partition::resolve(part, sector, count)
    };
    let Some(lba) = resolved else {
        let prior = BLOCK_SCOPE_REFUSALS.fetch_add(1, Ordering::Relaxed);
        crate::denial::untyped(ty::ENDPOINT, badge, write);
        if prior < 8 {
            azos_records::kwarn!(
                "[BLOCK] scope: tid {} partition {} refused {} sector {}+{}",
                azos_sched::current_task_tid(), part,
                if write { "write" } else { "read" }, sector, count);
        }
        return Err(IO_ERR_PERM);
    };
    // `resolve` bounds `count` by the partition, which fits a u32 request.
    Ok((lba, count as u32))
}

/// Inline block read or write when the entry cannot be queued. Moves `len`
/// whole-sector bytes at the relative `sector` and waits. [`scope`] checks the
/// run. `buf` is the ring's data page, copied once through the bounce buffer.
pub fn block_io(badge: u32, write: bool, sector: u64, buf: *mut u8, len: usize) -> OpResult {
    let (lba, count) = scope(badge, write, sector, len)?;
    let Some(mut kbuf) = BilledBounce::new(azos_sched::current_task_tid(), len, false) else {
        return Err(Status::NoMemory.to_syscall_ret() as i32);
    };
    azos_drv_block::blkdev::rt_io_check();
    if write {
        // SAFETY: `dispatch_sqe` bounded `[buf, buf + len)` inside the ring's
        // data buffer. Copied once, as payload.
        unsafe { core::ptr::copy_nonoverlapping(buf as *const u8, kbuf.as_mut_ptr(), len) };
        let r = azos_drv_block::blkdev::write_raw(lba, count, &kbuf);
        // The block cache may hold these sectors: tell it after the device
        // answers, whatever it answered. The cache lock is a leaf.
        azos_drv_block::blkdev::note_external_write(lba, count);
        r.map(|()| len as i32).map_err(|()| Status::Io.to_syscall_ret() as i32)
    } else {
        // Write back any queued sector of this range before the device read.
        azos_drv_block::blkdev::note_external_read(lba, count);
        match azos_drv_block::blkdev::read_raw(lba, count, &mut kbuf) {
            Ok(()) => {
                // SAFETY: as above.
                unsafe { core::ptr::copy_nonoverlapping(kbuf.as_ptr(), buf, len) };
                Ok(len as i32)
            }
            Err(()) => Err(Status::Io.to_syscall_ret() as i32),
        }
    }
}

/// The row of `Block` in the kernel's endpoint table.
pub const ROW: crate::row::Hosted = crate::hosted!(azos_devif::key::BLOCK, azos_devif::BlockIdl, BlockServer);
