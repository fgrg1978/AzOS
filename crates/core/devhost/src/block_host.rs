// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel `Block` host: raw sectors of one partition, by its badge (`azos_devif::block`), relative to its start, on whichever disk it is. A run past the end is refused and recorded. A real-time task's request is refused with `Refused`: it never does block I/O.

use azos_abi::cap::ty;
use azos_abi::cap::{CapPerms};
use azos_abi::error::Status;
use azos_devif::block::{self as wire, BlankDisk, INSTALL_TARGET, SECTOR_BYTES};
use azos_drv_api::block::{BlockError, DiskName, IdKind};
use azos_drv_block::install::{self, Answer, Blank, Erase, Why};
use azos_drv_block::registry::{self, Disk, Miss};
use azos_devif::{outcome, Out};
use azos_ipc::io_ring::{OpResult, SharedWindow, IO_ERR_PERM};
use core::sync::atomic::{AtomicU32, Ordering};

use crate::caller::Caller;

/// Block requests refused for reaching outside the caller's partition.
/// The durable trace is the `SAFETY_CAP_DENIED` record each refusal also makes.
pub static BLOCK_SCOPE_REFUSALS: AtomicU32 = AtomicU32::new(0);

azos_common::ro_hook! {
    /// Show the person the disk, what is asked about it, and a code. The answer goes to [`install::answer`]. `Err`: an outcome code, and nothing is shown.
    static SHOW: fn(&Blank) -> Result<(), u32>;
}

azos_common::ro_hook! {
    /// Look for the answer: what was typed since the last look, the time, and whether anybody still asks.
    static LOOK: fn();
}

azos_common::ro_hook! {
    /// An erase a person said yes to is over: which disk, and what it came to.
    static ERASED: fn(&DiskName, Erase);
}

azos_common::ro_hook! {
    /// A blank disk a person said yes to was looked at again: which, and whether it is open.
    static OPENED: fn(&DiskName, bool);
}

/// Installed once at boot, in a build that has [`install::ON`]. `show` answers an outcome code when it cannot.
pub fn set_install_hooks(show: fn(&Blank) -> Result<(), u32>, look: fn(), erased: fn(&DiskName, Erase), opened: fn(&DiskName, bool)) {
    SHOW.set(show);
    LOOK.set(look);
    ERASED.set(erased);
    OPENED.set(opened);
}

fn blank_disk(b: Blank, name: u64) -> BlankDisk {
    BlankDisk {
        name,
        id: *b.name.id.padded(),
        id_kind: match b.name.id.kind() {
            IdKind::Serial => wire::BLANK_ID_SERIAL,
            IdKind::Wwn => wire::BLANK_ID_WWN,
        },
        id_len: b.name.id.as_bytes().len() as u8,
        block_shift: b.block_shift,
        sectors: b.sectors,
    }
}

pub struct BlockServer(pub Caller);

impl BlockServer {
    /// The gate of the installer's ops.
    fn installer<T: Default + azos_idl::Wire>(&self, class: CapPerms) -> Result<(), Out<T>> {
        // Canary `installer-any-partition-canary`: a partition's endpoint answers what an installer asks.
        if (!install::ON || self.0.badge != INSTALL_TARGET) && !cfg!(feature = "installer-any-partition-canary") {
            return Err(Out::err(outcome::UNSUPPORTED));
        }
        self.0.gate::<T>(class)
    }

    fn question(&self, name: u64, erase: bool) -> Out<()> {
        if let Err(o) = self.installer(CapPerms::WRITE) {
            return o;
        }
        let disk = match install::ask(name, erase, self.0.tid) {
            Ok(b) => b,
            Err(Why::Busy) => return Out::err(outcome::BUSY),
            Err(Why::Used) => return Out::err(outcome::REFUSED),
            Err(_) => return Out::err(outcome::NO_RESOURCE),
        };
        match SHOW.get().map_or(Err(outcome::UNSUPPORTED), |show| show(&disk)) {
            Ok(()) => Out::ok(()),
            Err(code) => {
                install::answer(disk.question, false, 0);
                Out::err(code)
            }
        }
    }
}

/// `NOT_READY`: there is one, and no seed yet to number it with.
fn offered(n: u32, used: bool) -> Out<BlankDisk> {
    let Some(b) = install::offered(n as usize, used) else { return Out::err(outcome::NO_RESOURCE) };
    install::number(&b.name).map_or(Out::err(outcome::NOT_READY), |name| Out::ok(blank_disk(b, name)))
}

/// Task `tid` ended, in its own context: its question comes off the screen, and the disk it was given is closed.
pub fn installer_exit(tid: u32) {
    if install::ON && install::holder_gone(tid) {
        if let Some(look) = LOOK.get() {
            look();
        }
    }
}

impl azos_devif::Block for BlockServer {
    fn sectors(&self) -> Out<u64> {
        if let Err(o) = self.0.gate::<u64>(CapPerms::READ) {
            return o;
        }
        match registry::sectors(self.0.badge) {
            Ok(len) => Out::ok(len),
            Err(Miss::Badge) => Out::err(outcome::BAD_ARGUMENT),
            // Not published, or taken out since.
            Err(_) => Out::err(if cfg!(feature = "block-sectors-unopened-canary") {
                outcome::BAD_ARGUMENT
            } else {
                outcome::NOT_READY
            }),
        }
    }

    fn blank(&self, n: u32) -> Out<BlankDisk> {
        if let Err(o) = self.installer(CapPerms::READ) {
            return o;
        }
        offered(n, false)
    }

    fn used(&self, n: u32) -> Out<BlankDisk> {
        if let Err(o) = self.installer(CapPerms::READ) {
            return o;
        }
        offered(n, true)
    }

    fn ask(&mut self, name: u64) -> Out<()> {
        self.question(name, false)
    }

    fn erase(&mut self, name: u64) -> Out<()> {
        self.question(name, true)
    }

    fn asked(&mut self) -> Out<u32> {
        if let Err(o) = self.installer(CapPerms::READ) {
            return o;
        }
        if let Some(look) = LOOK.get() {
            look();
        }
        // Here, and not where the answer was heard: this task can wait for any disk.
        let now = azos_time::now_ms();
        if let (Some((name, how)), Some(erased)) = (install::erase_due(self.0.tid, now), ERASED.get()) {
            erased(&name, how);
        }
        if let (Some((name, open)), Some(opened)) = (install::open_due(self.0.tid, now), OPENED.get()) {
            opened(&name, open);
        }
        Out::ok(match install::answered() {
            Answer::None => wire::ASKED_NOTHING,
            Answer::Waiting => wire::ASKED_WAITING,
            Answer::Open => wire::ASKED_OPEN,
            Answer::Refused => wire::ASKED_REFUSED,
            Answer::NotDone => wire::ASKED_NOT_DONE,
            Answer::Erased(Erase::Whole) => wire::ASKED_ERASED | wire::ASKED_WHOLE,
            Answer::Erased(_) => wire::ASKED_ERASED,
            Answer::Erasing(part) => wire::ASKED_ERASING | (part as u32) << 16,
        })
    }

    fn installed(&mut self) -> Out<u32> {
        if let Err(o) = self.installer(CapPerms::WRITE) {
            return o;
        }
        match install::named() {
            Ok(n) => Out::ok(n as u32),
            Err(Why::Table) => Out::err(outcome::NO_RESOURCE),
            Err(Why::Lost) => Out::err(outcome::FAULT),
            Err(Why::Twin) => Out::err(outcome::REFUSED),
            Err(_) => Out::err(outcome::NOT_READY),
        }
    }
}

/// The status a ring-3 caller gets for a failed request.
/// Canary `blk-status-collapse-canary`: every failure is `Io`.
pub fn status_of(e: BlockError) -> Status {
    if cfg!(feature = "blk-status-collapse-canary") {
        return Status::Io;
    }
    match e {
        BlockError::Io | BlockError::PreFlush => Status::Io,
        BlockError::Medium => Status::Medium,
        BlockError::DataCheck => Status::DataCheck,
        BlockError::Timeout => Status::TimedOut,
        BlockError::Deadline => Status::Deadline,
        BlockError::NoDevice => Status::NoDevice,
        BlockError::Unsupported => Status::Unsupported,
        BlockError::Refused => Status::Refused,
        BlockError::Range | BlockError::Invalid => Status::Invalid,
    }
}

fn failed(e: BlockError) -> i32 {
    status_of(e).to_syscall_ret() as i32
}

/// `len` zeroed bytes for this call, or `None` when the heap cannot give them.
/// A buffer shared across the DMA and the copy races, so one caller's bytes can land in another's sector, including below the partition table (the flight recorder and the boot image).
pub fn bounce(len: usize) -> Option<alloc::vec::Vec<u8>> {
    let mut v = alloc::vec::Vec::new();
    v.try_reserve_exact(len).ok()?;
    v.resize(len, 0);
    Some(v)
}

/// Billed to the Domain's kernel-memory ledger until drop, queued or not. The row's `kmem_kib` bounds `len`.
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

    /// `len` zeroed bytes charged to `tid`'s Domain. `None` when the ledger or the heap refuses. `atomic` records only in the lock-free ring.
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
    // Pending io_ring entries drop this buffer in another crate.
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

/// `len` whole-sector bytes from the relative `sector` of the partition `badge` names, as `(disk, lba, count)`. A run that does not fit is refused and recorded. `Err` is the entry's negative errno.
pub fn scope(badge: u32, write: bool, sector: u64, len: usize) -> Result<(Disk, u64, u32), i32> {
    let count = (len / SECTOR_BYTES) as u64;
    if len == 0 || len % SECTOR_BYTES != 0 {
        return Err(Status::Invalid.to_syscall_ret() as i32);
    }
    let resolved = if cfg!(feature = "block-scope-canary") {
        // CANARY, never in a real build: the start is added, the end is not checked.
        registry::resolve(badge, 0, 1).map(|(disk, start)| (disk, start.wrapping_add(sector)))
    } else {
        registry::resolve(badge, sector, count)
    };
    if resolved == Err(Miss::Badge) {
        return Err(Status::Invalid.to_syscall_ret() as i32);
    }
    // A disk that was taken out. The capability is already dead, so only an entry that raced it gets here.
    if resolved == Err(Miss::Gone) {
        return Err(Status::NoDevice.to_syscall_ret() as i32);
    }
    let Ok((disk, lba)) = resolved else {
        let prior = BLOCK_SCOPE_REFUSALS.fetch_add(1, Ordering::Relaxed);
        crate::denial::untyped(ty::ENDPOINT, badge, write);
        if prior < 8 {
            azos_records::kwarn!(
                "[BLOCK] scope: tid {} partition {:#x} refused {} sector {}+{}",
                azos_sched::current_task_tid(), badge,
                if write { "write" } else { "read" }, sector, count);
        }
        return Err(IO_ERR_PERM);
    };
    // `resolve` bounds `count` by the partition, which fits a u32 request.
    Ok((disk, lba, count as u32))
}

/// Inline read or write when the entry cannot be queued: the whole-sector bytes of `buf` at the relative `sector`, then wait. [`scope`] checks the run. A real-time caller gets `Refused` before anything is billed or sent. `buf` is copied once, through the bounce buffer.
pub fn block_io(badge: u32, write: bool, sector: u64, buf: SharedWindow<'_>) -> OpResult {
    let len = buf.len();
    let (disk, lba, count) = scope(badge, write, sector, len)?;
    let op = if write { azos_drv_block::blkdev::RT_OP_WRITE } else { azos_drv_block::blkdev::RT_OP_READ };
    azos_drv_block::blkdev::rt_io_check(op, lba).map_err(failed)?;
    let Some(mut kbuf) = BilledBounce::new(azos_sched::current_task_tid(), len, false) else {
        return Err(Status::NoMemory.to_syscall_ret() as i32);
    };
    if write {
        buf.copy_out(&mut kbuf);
        let r = azos_drv_block::blkdev::write_raw(disk, lba, count, &kbuf);
        // The block cache may hold these sectors of the boot disk: tell it after the device answers, whatever it answered. The cache lock is a leaf.
        if disk == Disk::Boot {
            azos_drv_block::blkdev::note_external_write(lba, count);
        }
        r.map(|()| len as i32).map_err(failed)
    } else {
        // Write back any queued sector of this range before the device read.
        if disk == Disk::Boot {
            azos_drv_block::blkdev::note_external_read(lba, count);
        }
        azos_drv_block::blkdev::read_raw(disk, lba, count, &mut kbuf).map_err(failed)?;
        buf.copy_in(&kbuf);
        Ok(len as i32)
    }
}

pub const ROW: crate::row::Hosted = crate::hosted!(azos_devif::key::BLOCK, azos_devif::BlockIdl, BlockServer);
