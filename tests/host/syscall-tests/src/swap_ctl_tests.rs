// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `NODE_SWAP_ON` and `NODE_SWAP_OFF` on a `Cap<Swap>` (`swap_ctl.rs`) with a fake controller behind the hook. The kernel's own checks (one call at a time, the row the area was attached for) are in mm-tests `swap_hold_tests`.
// `swap-write-not-needed-canary`: a read-only handle swaps.
// `swap-any-row-canary`: any handle swaps the first row.
// `swap-busy-as-refused-canary`: a busy area answers refused.
// `swap-grant-lendable-canary`: a minted handle may be handed on.

use super::harness::{serial, UserHandle};
use crate::dispatch::SyscallOut;
use crate::invoke::sys_invoke;
use crate::swap_ctl::{control, set_swap_hook, Refused};
use azos_abi::cap::CapPerms;
use azos_abi::error::Status;
use azos_abi::invoke::{INVOKE_REGS, NODE_SWAP_OFF, NODE_SWAP_ON};
use azos_caps::cap::targets;
use azos_caps::swap_cap::{__swap_rows_reset_for_tests as reset_for_tests, swap_grant_cap, swap_resource};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

static NEXT_TID: AtomicU32 = AtomicU32::new(0x7d20_0001);
static SEEN: Mutex<Vec<(bool, String)>> = Mutex::new(Vec::new());
static ANSWER: Mutex<Result<usize, Refused>> = Mutex::new(Ok(0));

fn fake(on: bool, row: &[u8]) -> Result<usize, Refused> {
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((on, String::from_utf8(row.to_vec()).expect("a row name")));
    *ANSWER.lock().unwrap_or_else(|e| e.into_inner())
}

/// A clean row table and a controller that answers `answer`.
fn arm(answer: Result<usize, Refused>) {
    reset_for_tests();
    answer_with(answer);
    set_swap_hook(fake);
}

/// The controller's next answer, with nothing seen yet; the rows and the handles stay.
fn answer_with(answer: Result<usize, Refused>) {
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    *ANSWER.lock().unwrap_or_else(|e| e.into_inner()) = answer;
}

fn seen() -> Vec<(bool, String)> {
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn caller_in(slot: usize) -> u32 {
    let tid = NEXT_TID.fetch_add(1, Ordering::SeqCst);
    ipc_task_pool::shim_bind(tid, slot);
    azos_caps::cap_store::reset(tid);
    tid
}

/// The word of the `Cap<Swap>` the topology row of `tid` grants on `row`.
fn grant(tid: u32, row: &str) -> u64 {
    swap_grant_cap(tid, &format!("swap.{row}"), CapPerms::WRITE).expect("a swap grant").raw().user_word(tid)
}

/// **A `Cap<Swap>` swaps the row it was granted for**: the controller is told the row and the direction, and what it answers is the call's value.
#[test]
fn cap_swaps_its_row() {
    let _g = serial();
    arm(Ok(2048));
    let tid = caller_in(49);
    let h = grant(tid, "disk0");
    assert_eq!(control(tid, h, NODE_SWAP_ON), 2048);
    assert_eq!(seen(), vec![(true, "disk0".to_string())]);
    answer_with(Ok(0));
    assert_eq!(control(tid, h, NODE_SWAP_OFF), 0);
    assert_eq!(seen(), vec![(false, "disk0".to_string())]);
    answer_with(Ok(7));
    azos_sched::set_current_task_tid(tid);
    let mut out = SyscallOut::new();
    assert_eq!(sys_invoke(h, INVOKE_REGS | u64::from(NODE_SWAP_ON), 0, 0, 0, 0, &mut out), 7, "through the dispatcher");
    assert_eq!(seen(), vec![(true, "disk0".to_string())]);
    azos_sched::set_current_task_tid(0);
}

/// **A handle without `WRITE` is refused before the controller is asked**, and so is a word that is no handle and a handle of another kind.
///
/// **Canary.** `swap-write-not-needed-canary`: `READ` is enough.
#[test]
fn read_only_is_refused() {
    let _g = serial();
    arm(Ok(1));
    let tid = caller_in(49);
    let res = swap_resource(b"disk0").unwrap();
    let ro = azos_caps::cap_store::grant::<targets::Swap>(tid, CapPerms::READ, res).unwrap().raw().user_word(tid);
    assert_eq!(control(tid, ro, NODE_SWAP_ON), Status::CapPerms.to_syscall_ret());
    assert_eq!(control(tid, ro, NODE_SWAP_OFF), Status::CapPerms.to_syscall_ret());
    assert_eq!(control(tid, 0, NODE_SWAP_ON), Status::CapStale.to_syscall_ret(), "no handle");
    let other = azos_caps::cap_store::grant::<targets::Launch>(tid, CapPerms::WRITE, 0).unwrap().raw().user_word(tid);
    assert_eq!(control(tid, other, NODE_SWAP_ON), Status::CapKind.to_syscall_ret(), "another kind");
    assert_eq!(seen(), vec![], "the controller was never asked");
}

/// **A busy area answers `Busy`**, and every other refusal its own word: a caller tells "try later" from "never".
///
/// **Canary.** `swap-busy-as-refused-canary`: busy answers refused.
#[test]
fn busy_answers_busy() {
    let _g = serial();
    let tid = caller_in(49);
    let word = |e: Refused| {
        arm(Err(e));
        let h = grant(tid, "disk0");
        let r = control(tid, h, NODE_SWAP_ON);
        azos_caps::cap_store::with_table(tid, |t| t.delete_where(|_, _| true));
        r
    };
    assert_eq!(word(Refused::Busy), Status::Busy.to_syscall_ret());
    assert_eq!(word(Refused::Refused), Status::Refused.to_syscall_ret());
    assert_eq!(word(Refused::NoRow), Status::NotFound.to_syscall_ret());
    assert_eq!(word(Refused::Off), Status::Unsupported.to_syscall_ret());
    assert_eq!(word(Refused::NotAttached), Status::Invalid.to_syscall_ret());
    assert_eq!(word(Refused::InUse), Status::Again.to_syscall_ret());
}

/// **A handle reaches its own row and no other**: two tasks hold a handle each, on two rows, and each call names only the row of the handle it used.
///
/// **Canary.** `swap-any-row-canary`: the first row the table knows, whatever the handle names.
#[test]
fn cap_keeps_to_its_row() {
    let _g = serial();
    arm(Ok(1));
    let first = caller_in(49);
    let second = caller_in(48);
    let _ = grant(first, "first");
    let hs = grant(second, "second");
    assert_eq!(control(second, hs, NODE_SWAP_ON), 1);
    assert_eq!(seen(), vec![(true, "second".to_string())]);
    assert!(control(first, hs, NODE_SWAP_ON) < 0, "another task's word");
    assert_eq!(seen().len(), 1);
}

/// **The grant is the minter's alone**: `WRITE` and nothing else, so the handle can neither be copied nor handed on; a right of any other mix, a target that is no `swap.NAME` and a name outside the topology's alphabet mint nothing.
///
/// **Canary.** `swap-grant-lendable-canary`: the minted handle also carries the right to hand it on.
#[test]
fn grant_cannot_be_lent() {
    let _g = serial();
    arm(Ok(0));
    let tid = caller_in(49);
    let h = swap_grant_cap(tid, "swap.disk0", CapPerms::WRITE).unwrap().raw();
    let (ty, perms, _) = azos_caps::cap_store::read_table(tid, |t| t.peek_raw(h)).flatten().unwrap();
    assert_eq!(ty, azos_abi::cap::ty::SWAP);
    assert!(perms == CapPerms::WRITE);
    assert!(swap_grant_cap(tid, "swap.disk0", CapPerms::RW).is_none());
    assert!(swap_grant_cap(tid, "swap.disk0", CapPerms::READ).is_none());
    assert!(swap_grant_cap(tid, "disk0", CapPerms::WRITE).is_none());
    assert!(swap_grant_cap(tid, "swap.", CapPerms::WRITE).is_none());
    assert!(swap_grant_cap(tid, "swap.a/b", CapPerms::WRITE).is_none());
}

/// **`CAP_INFO_SWAP` finds the handle of a named row**; a row it holds no grant on, a row no grant names, a spelling no row has and an unmapped name answer `NotFound`, `NotFound`, `Invalid` and `Fault`.
#[test]
fn swap_handles_found_by_row() {
    use super::invoke_guards::{ring3, SCRATCH};
    let _g = serial();
    arm(Ok(0));
    let (tid, page) = ring3();
    let h = grant(tid, "disk0");
    let put = |name: &[u8]| {
        // SAFETY: `page` is the host's view of the mapped scratch page; the names are far shorter than it.
        unsafe { core::ptr::copy_nonoverlapping(name.as_ptr(), page, name.len()) };
        crate::swap_ctl::sys_lookup(SCRATCH as u64, name.len() as u64)
    };
    assert_eq!(put(b"disk0"), h as i64);
    swap_resource(b"disk1").unwrap();
    assert_eq!(put(b"disk1"), Status::NotFound.to_syscall_ret(), "a row it holds no grant on");
    assert_eq!(put(b"disk2"), Status::NotFound.to_syscall_ret(), "a row no grant names");
    assert_eq!(put(b"a/b"), Status::Invalid.to_syscall_ret());
    assert_eq!(put(b""), Status::Invalid.to_syscall_ret());
    assert_eq!(put(&[b'a'; 25]), Status::Invalid.to_syscall_ret(), "too long");
    assert_eq!(crate::swap_ctl::sys_lookup(0x10, 5), Status::Fault.to_syscall_ret());
}
