// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The descriptor table: its slots, the reference a capability holds on one, and when a slot's references may start again.
//! No file system behind it, so the kernel's claim (`kernel/src/boot/fd_claim.rs`) runs on it in a host test.

use azos_limits::MAX_FDS;

pub const NO_IDX: u32 = u32::MAX;

#[derive(Copy, Clone)]
pub struct FileDesc {
    /// High half: the incarnation, one more at each open of the slot, carried by a reference ([`fd_ref`]).
    /// Low half: owner changes, which end a transfer in progress and leave the reference good.
    pub(super) generation: u64,
    pub inode_idx: u32,   // NO_IDX = no inode
    /// Index into [`FdTableN::descs`]. `dup`, and a forked child's inherited descriptors, share one offset.
    pub desc:      u16,
    pub flags:     u32,
    pub in_use:    bool,
    /// TID this descriptor was opened for, or [`FD_NO_OWNER`]. Whose exit closes it and whose quota it counts in, never who may use it:
    /// that is whoever holds a capability with its reference.
    pub owner_task: u32,
}

/// How a reference packs `(descriptor, incarnation)`. A `Cap<File>` stores one (`azos_caps::cap::objref::FILE`).
pub const FILE_REF: azos_common::slot_ref::Layout = azos_common::slot_ref::file(MAX_FDS);

/// No task owns it (stdio from `fd_table_init`, kernel opens). `fd_release_owned` does not reclaim it. 0 is not a usable TID.
pub const FD_NO_OWNER: u32 = 0;

const ZEROED_FD: FileDesc = FileDesc {
    generation: 0, inode_idx: NO_IDX, desc: 0, flags: 0, in_use: false, owner_task: FD_NO_OWNER,
};

/// Shared offset of one `open` (a parent and its forked child may share it). Lock order is `KERNEL_FD_TABLE`, then `FS` (`fd_free`, `vfs_read`, `vfs_write`, `vfs_lseek`), then the backend's lock. Drop the capability table first.
#[derive(Copy, Clone)]
pub struct OpenDesc {
    pub offset: u64,
    pub refs:   u16,
    pub(super) position_held: bool,
    /// How many opens this slot has held.
    pub(super) opens: u32,
}

const ZEROED_DESC: OpenDesc = OpenDesc { offset: 0, refs: 0, position_held: false, opens: 0 };

#[derive(Copy, Clone)]
pub struct FdTableN<const N: usize> {
    pub fds: [FileDesc; N],
    pub descs: [OpenDesc; N],
    /// Steps under way with the table released, by descriptor.
    pub(super) steps: [u16; N],
}

impl<const N: usize> FdTableN<N> {
    pub const fn new() -> Self {
        FdTableN { fds: [ZEROED_FD; N], descs: [ZEROED_DESC; N], steps: [0; N] }
    }

    /// `fd` spent its incarnations.
    #[cfg(test)]
    pub(super) fn spend(&mut self, fd: usize) {
        self.fds[fd].generation = u64::from(FILE_REF.gen_max()) << 32;
    }

    #[inline]
    pub fn off(&self, fd: i32) -> u64 {
        let d = self.fds[fd as usize].desc as usize;
        if d < N { self.descs[d].offset } else { 0 }
    }

    #[inline]
    pub(super) fn set_off(&mut self, fd: i32, v: u64) {
        let d = self.fds[fd as usize].desc as usize;
        if d < N {
            self.descs[d].offset = v;
        }
    }

    pub(super) fn desc_alloc(&mut self, offset: u64) -> Option<u16> {
        let i = self.descs.iter().position(|d| d.refs == 0)?;
        self.descs[i] = OpenDesc { offset, refs: 1, position_held: false, opens: self.descs[i].opens.wrapping_add(1) };
        Some(i as u16)
    }

    pub fn desc_refs(&self, fd: i32) -> u16 {
        if fd < 0 || fd as usize >= N || !self.fds[fd as usize].in_use {
            return 0;
        }
        let d = self.fds[fd as usize].desc as usize;
        if d < N { self.descs[d].refs } else { 0 }
    }
}

pub type FdTable = FdTableN<MAX_FDS>;

/// Incarnation of a free slot whose index a sweep is walking ([`fd_take_spent`]).
const SWEEPING: u32 = u32::MAX;

impl FileDesc {
    const fn incarnation(&self) -> u32 { (self.generation >> 32) as u32 }

    /// The generation of the next open on this slot.
    pub(super) const fn reopened(&self) -> u64 { (self.incarnation() as u64 + 1) << 32 }
}

/// Lowest free descriptor from `first` with an incarnation left.
pub(super) fn free_slot<const N: usize>(t: &FdTableN<N>, first: usize) -> Option<usize> {
    (first..N).find(|&fd| !t.fds[fd].in_use && t.fds[fd].incarnation() < FILE_REF.gen_max())
}

/// The reference to open `fd`, or -1. Stale from the close on, whoever opens the number next.
pub fn fd_ref<const N: usize>(table: &FdTableN<N>, fd: i32) -> i32 {
    match fd_get(table, fd) {
        Some(e) => FILE_REF.pack(fd as u32, e.incarnation()) as i32,
        None => -1,
    }
}

/// The open descriptor `file` ([`fd_ref`]) names. Asked under the lock the use holds.
/// Canary `file-no-gen-canary`: whatever is open at that number.
pub fn fd_live<const N: usize>(table: &FdTableN<N>, file: i32) -> Option<i32> {
    let r = u32::try_from(file).ok()?;
    let fd = FILE_REF.idx(r) as i32;
    let e = fd_get(table, fd)?;
    (e.incarnation() == FILE_REF.gen(r) || cfg!(feature = "file-no-gen-canary")).then_some(fd)
}

/// Take the open `file` ([`fd_ref`]) from whoever holds it: no reference names it and no task owns it from here on, and the step a
/// transfer has under way is its last. Its slot is taken until the caller closes the descriptor answered, once
/// [`fd_step_under_way`] says no.
pub fn fd_withdraw<const N: usize>(table: &mut FdTableN<N>, file: i32) -> Option<i32> {
    let fd = fd_live(table, file)?;
    let e = &mut table.fds[fd as usize];
    e.generation = e.reopened();
    e.owner_task = FD_NO_OWNER;
    Some(fd)
}

/// Is a step of a transfer on descriptor `fd` under way with the table released?
pub fn fd_step_under_way<const N: usize>(table: &FdTableN<N>, fd: i32) -> bool {
    usize::try_from(fd).ok().and_then(|fd| table.steps.get(fd)).is_some_and(|&n| n != 0)
}

/// A free descriptor whose incarnations ran out: nothing opens on it until [`fd_restart`], and the caller sweeps every
/// capability that names its index in between, with the table released. Asked only when no other slot is free.
pub fn fd_take_spent<const N: usize>(table: &mut FdTableN<N>) -> Option<u32> {
    let fd = (0..N).find(|&fd| !table.fds[fd].in_use && table.fds[fd].incarnation() == FILE_REF.gen_max())?;
    table.fds[fd].generation = (SWEEPING as u64) << 32;
    Some(fd as u32)
}

/// No capability names `fd` any more: its incarnations start again.
pub fn fd_restart<const N: usize>(table: &mut FdTableN<N>, fd: u32) {
    if let Some(e) = table.fds.get_mut(fd as usize).filter(|e| !e.in_use && e.incarnation() == SWEEPING) {
        e.generation = 0;
    }
}

/// A descriptor of the table `lock` takes, from `take`, and the table still held. `None`: `admit` refused the table, or no slot is free
/// and none has spent its incarnations. When every free slot has spent them, one is taken ([`fd_take_spent`]), `sweep` revokes every
/// capability that names its index with the table released, and only then does it start again ([`fd_restart`]).
pub fn fd_claim_with<const N: usize, G: core::ops::DerefMut<Target = FdTableN<N>>>(
    lock: &dyn Fn() -> G,
    admit: &dyn Fn(&FdTableN<N>) -> bool,
    take: &mut dyn FnMut(&mut FdTableN<N>) -> i32,
    sweep: &mut dyn FnMut(u32) -> usize,
) -> (G, Option<i32>) {
    let mut t = lock();
    loop {
        if !admit(&*t) { return (t, None); }
        let fd = take(&mut *t);
        if fd >= 0 { return (t, Some(fd)); }
        let Some(spent) = fd_take_spent(&mut *t) else { return (t, None) };
        drop(t);
        sweep(spent);
        t = lock();
        fd_restart(&mut *t, spent);
    }
}

pub fn fd_get<const N: usize>(table: &FdTableN<N>, fd: i32) -> Option<&FileDesc> {
    if fd < 0 || fd as usize >= N {
        return None;
    }
    // Masked after the check (Spectre v1, `azos_limits::nospec`).
    let fd = azos_limits::nospec::array_index_nospec(fd as usize, N) as i32;
    if !table.fds[fd as usize].in_use {
        return None;
    }
    Some(&table.fds[fd as usize])
}
