// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `errno_for_*_err`: a capability or driver error becomes a syscall errno. A wrong arm hands ring 3 a retry where the capability is dead.
// Every test takes `serial()`. The denial recorder and the current-task shim are shared, and a neighbour wrote into the state another test was asserting.

use azos_abi::error::Status;
use azos_caps::cap::CapError;
use crate::ipc_handlers::*;
use super::harness::serial;

/// Every `errno_for_*_err` function maps `CapError::{Stale, WrongKind,
/// MissingPerms, Contained}` through its own `CapError` variant identically
/// — this is the shared prefix every one of the seven matches starts with.
/// Table-driven so the property reads as one statement instead of seven
/// copy-pasted match arms.
#[test]
fn every_cap_error_prefix_maps_to_the_same_four_errnos() {
    let _g = serial();
    assert_eq!(
        errno_for_port_err(azos_ipc::port::PortCapError::Cap(CapError::Stale)),
        Status::CapStale.to_syscall_ret()
    );
    assert_eq!(
        errno_for_port_err(azos_ipc::port::PortCapError::Cap(CapError::WrongKind)),
        Status::CapKind.to_syscall_ret()
    );
    assert_eq!(
        errno_for_port_err(azos_ipc::port::PortCapError::Cap(CapError::MissingPerms)),
        Status::CapPerms.to_syscall_ret()
    );
    assert_eq!(
        errno_for_port_err(azos_ipc::port::PortCapError::Cap(CapError::Contained)),
        Status::Contained.to_syscall_ret()
    );
    assert_eq!(errno_for_port_err(azos_ipc::port::PortCapError::Cap(CapError::Spent)), Status::Quota.to_syscall_ret());
    assert_eq!(errno_for_port_err(azos_ipc::port::PortCapError::Cap(CapError::OverQuota)), Status::Quota.to_syscall_ret());

    assert_eq!(
        errno_for_memobj_err(azos_ipc::memobj::MemObjError::Cap(CapError::Stale)),
        Status::CapStale.to_syscall_ret()
    );
    assert_eq!(
        errno_for_memobj_err(azos_ipc::memobj::MemObjError::Cap(CapError::WrongKind)),
        Status::CapKind.to_syscall_ret()
    );
    assert_eq!(
        errno_for_memobj_err(azos_ipc::memobj::MemObjError::Cap(CapError::MissingPerms)),
        Status::CapPerms.to_syscall_ret()
    );
    assert_eq!(
        errno_for_memobj_err(azos_ipc::memobj::MemObjError::Cap(CapError::Contained)),
        Status::Contained.to_syscall_ret()
    );
    assert_eq!(errno_for_memobj_err(azos_ipc::memobj::MemObjError::Cap(CapError::Spent)), Status::Quota.to_syscall_ret());
    assert_eq!(errno_for_memobj_err(azos_ipc::memobj::MemObjError::Cap(CapError::OverQuota)), Status::Quota.to_syscall_ret());

}

/// `PortCapError`'s kind-specific arms: `Full`/`Empty`/`Closed`.
///
/// **WHY this one matters.** `Full` maps to `TableFull` here (port table
/// exhausted -- "too many open"), while `Empty` is `Again` ("try again").
#[test]
fn port_error_kind_specific_arms_map_correctly() {
    let _g = serial();
    use azos_ipc::port::PortCapError;
    assert_eq!(errno_for_port_err(PortCapError::Full), Status::TableFull.to_syscall_ret());
    assert_eq!(errno_for_port_err(PortCapError::Empty), Status::Again.to_syscall_ret());
    assert_eq!(errno_for_port_err(PortCapError::Closed), Status::BadHandle.to_syscall_ret());
}

/// **An empty port and a contained poll are two answers**: a loop that waits on
/// `Again` must not wait for the end of a containment.
///
/// Mutant: `contained-reads-as-again`.
#[test]
fn contained_poll_is_not_empty() {
    let _g = serial();
    use azos_ipc::port::PortCapError;
    let (empty, held) = (errno_for_port_err(PortCapError::Empty), errno_for_port_err(PortCapError::Cap(CapError::Contained)));
    assert_ne!(empty, held);
    assert_eq!(crate::handlers::E_CONTAINED, held, "the untyped calls say the same");
    assert_eq!(azos_ipc::io_ring::IO_ERR_CONTAINED as i64, held, "and the ring");
    assert_eq!(crate::invoke::errno_cap(CapError::Contained), held);
    assert_eq!(crate::khost::refusal_code(CapError::Contained, -1), held);
    assert_eq!(crate::khost::refusal_code(CapError::Spent, -1), Status::Quota.to_syscall_ret());
    assert_eq!(crate::khost::refusal_code(CapError::OverQuota, -1), Status::Quota.to_syscall_ret());
    assert_eq!(crate::invoke::errno_cap(CapError::OverQuota), Status::Quota.to_syscall_ret(), "a MOVE past the receiver's quota");
}

/// `MemObjError`'s kind-specific arms: `NoMem`/`Quota`/`BadArg`/`Closed`/`Full`.
#[test]
fn shm_error_kind_specific_arms_map_correctly() {
    let _g = serial();
    use azos_ipc::memobj::MemObjError;
    assert_eq!(errno_for_memobj_err(MemObjError::NoMem), Status::NoMemory.to_syscall_ret());
    assert_eq!(errno_for_memobj_err(MemObjError::Quota), Status::Quota.to_syscall_ret());
    assert_eq!(errno_for_memobj_err(MemObjError::BadArg), Status::Invalid.to_syscall_ret());
    assert_eq!(errno_for_memobj_err(MemObjError::Closed), Status::BadHandle.to_syscall_ret());
    assert_eq!(errno_for_memobj_err(MemObjError::Full), Status::TableFull.to_syscall_ret());
}

/// `errno_for_ioring_err` (`azos_ipc::io_ring::IoRingCapError`) -- the
/// eighth `Cap`-wrapping enum, and the last syscall errno mapper to get a
/// test (it lives in `crates/core/syscall/src/ipc_handlers.rs`). Its four `Cap`
/// arms are the shared prefix; asserted here
/// rather than folded into `every_cap_error_prefix_maps_to_the_same_four_
/// errnos` because a mutation confined to *this* function's arms would not
/// change any of the other seven, so the assertion has to name this one.
#[test]
fn ioring_cap_error_prefix_maps_to_the_same_four_errnos() {
    let _g = serial();
    use azos_ipc::io_ring::IoRingCapError;
    assert_eq!(
        errno_for_ioring_err(IoRingCapError::Cap(CapError::Stale)),
        Status::CapStale.to_syscall_ret()
    );
    assert_eq!(
        errno_for_ioring_err(IoRingCapError::Cap(CapError::WrongKind)),
        Status::CapKind.to_syscall_ret()
    );
    assert_eq!(
        errno_for_ioring_err(IoRingCapError::Cap(CapError::MissingPerms)),
        Status::CapPerms.to_syscall_ret()
    );
    assert_eq!(
        errno_for_ioring_err(IoRingCapError::Cap(CapError::Contained)),
        Status::Contained.to_syscall_ret()
    );
    assert_eq!(errno_for_ioring_err(IoRingCapError::Cap(CapError::Spent)), Status::Quota.to_syscall_ret());
    assert_eq!(errno_for_ioring_err(IoRingCapError::Cap(CapError::OverQuota)), Status::Quota.to_syscall_ret());
}

/// `IoRingCapError`'s kind-specific arms: `NoMem`/`Closed`/`Full`/
/// `SubmitError(_)`.
///
/// **`Full` is the arm worth naming.** It means "the caller's cap-table has
/// no free slot -- the ring was rolled back" (`io_ring.rs`'s own doc), and
/// maps to `TableFull`. `Again` would tell ring 3 to retry a
/// condition that will never clear on its own, which is the same
/// same-name/different-answer trap `port_error_kind_specific_arms_map_
/// correctly` documents.
#[test]
fn ioring_error_kind_specific_arms_map_correctly() {
    let _g = serial();
    use azos_ipc::io_ring::IoRingCapError;
    assert_eq!(errno_for_ioring_err(IoRingCapError::NoMem), Status::NoMemory.to_syscall_ret());
    assert_eq!(errno_for_ioring_err(IoRingCapError::Closed), Status::BadHandle.to_syscall_ret());
    assert_eq!(errno_for_ioring_err(IoRingCapError::Full), Status::TableFull.to_syscall_ret());
    // The payload must be ignored, not keyed on: both land on Io. The
    // per-op status is surfaced through the CQ, not through errno.
    assert_eq!(errno_for_ioring_err(IoRingCapError::SubmitError(0)), Status::Io.to_syscall_ret());
    assert_eq!(
        errno_for_ioring_err(IoRingCapError::SubmitError(i32::MIN)),
        Status::Io.to_syscall_ret()
    );
    // A submit that ran nothing because the CQ was full: retry after a drain.
    assert_eq!(errno_for_ioring_err(IoRingCapError::CqFull), Status::Busy.to_syscall_ret());
    assert_eq!(errno_for_ioring_err(IoRingCapError::Busy), Status::Busy.to_syscall_ret());
    assert_eq!(errno_for_ioring_err(IoRingCapError::Restricted), Status::Refused.to_syscall_ret());
}
