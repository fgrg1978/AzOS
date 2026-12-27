// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The kernel's claim of a descriptor (`kernel/src/boot/fd_claim.rs`) over the real table and the real capability tables.

use super::harness::serial;
use crate::fd_claim::fd_claim_in;
use crate::fd_table::{fd_live, fd_ref, free_slot, FdTable, FileDesc, FD_NO_OWNER, NO_IDX};
use azos_caps::cap::{targets::File, Cap, CapError, CapPerms};
use azos_caps::cap_store;
use std::sync::Mutex;

/// An open that needs no file: what `fd_alloc` does to the slot.
fn open(t: &mut FdTable) -> i32 {
    let Some(fd) = free_slot(t, 0) else { return -1 };
    t.fds[fd] = FileDesc { generation: t.fds[fd].reopened(), inode_idx: NO_IDX, desc: 0, flags: 0, in_use: true, owner_task: FD_NO_OWNER };
    fd as i32
}

/// The first reference of a restarted descriptor is the word an old capability holds. The claim revokes that capability, in
/// whichever Domain, before anyone can open the index again; a capability on another descriptor stays.
///
/// Mutants `fd-claim-kernel-sweeps-nothing`, `fd-claim-sweeps-another-index`.
#[test]
fn restart_revokes_old_capabilities() {
    let _g = serial();
    const HOLDER: u32 = 6561;
    const OTHER: u32 = 6562;
    for (tid, slot) in [(HOLDER, 61), (OTHER, 62)] {
        ipc_task_pool::shim_bind(tid, slot);
        cap_store::reset(tid);
    }
    let grant = |tid: u32, file: i32| -> Cap<File> { cap_store::grant(tid, CapPerms::RW, file as u32).expect("a free slot") };
    let held = |tid, cap: Cap<File>| cap_store::get(tid, cap, CapPerms::READ);

    let table = Mutex::new(FdTable::new());
    let (first, beside, old, last, kept) = {
        let mut t = table.lock().unwrap();
        let (fd, next) = (open(&mut t), open(&mut t));
        let (first, beside) = (fd_ref(&t, fd), fd_ref(&t, next));
        let (old, last) = (grant(HOLDER, first), grant(OTHER, first));
        let kept = grant(HOLDER, beside);
        for fd in 0..t.fds.len() {
            if fd != next as usize {
                t.fds[fd].in_use = false;
                t.spend(fd);
            }
        }
        (first, beside, old, last, kept)
    };
    assert_eq!((held(HOLDER, old), held(OTHER, last)), (Ok(first as u32), Ok(first as u32)), "a close leaves the capabilities");

    let (t, got) = fd_claim_in(&|| table.lock().unwrap(), &|_| true, &mut open);
    let fd = got.expect("a spent descriptor starts again");
    assert_eq!(fd_ref(&t, fd), first, "with the word of its first life");
    assert_eq!(fd_live(&t, first), Some(fd));
    assert_eq!(held(HOLDER, old), Err(CapError::Stale), "the first life's capability does not reach the new file");
    assert_eq!(held(OTHER, last), Err(CapError::Stale), "nor a copy in another Domain");
    assert_eq!(held(HOLDER, kept), Ok(beside as u32), "another descriptor's stays");
    let new = grant(OTHER, first);
    assert_eq!(held(OTHER, new), Ok(first as u32), "the new file's own resolves");

    for tid in [HOLDER, OTHER] {
        cap_store::reset(tid);
        ipc_task_pool::shim_kill(tid);
    }
}

/// A claim refused at the caller's own ceiling answers `Quota`, which closing one of its own descriptors cures; `TableFull` is kept
/// for the table every task shares.
///
/// Mutant: the ceiling answers `TableFull`. Canary `fd-quota-as-full-canary`.
#[test]
fn a_claim_names_whose_limit() {
    use azos_abi::error::Status;
    let _g = serial();
    let table = Mutex::new(FdTable::new());
    let (t, got) = fd_claim_in(&|| table.lock().unwrap(), &|_| false, &mut |_| panic!("a caller at its ceiling is not given a slot"));
    assert_eq!(got, None);
    assert_eq!(crate::fd_claim::refused(&t, &|_| false), Status::Quota.to_syscall_ret(), "the caller's ceiling read as a full table");
    drop(t);
    let (t, got) = fd_claim_in(&|| table.lock().unwrap(), &|_| true, &mut |_| -1);
    assert_eq!(got, None);
    assert_eq!(crate::fd_claim::refused(&t, &|_| true), Status::TableFull.to_syscall_ret());
    assert_eq!(crate::fd_claim::OWN_CEILING, Status::Quota.to_syscall_ret());
}
