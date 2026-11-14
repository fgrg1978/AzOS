// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `Cap<Thread>` (`crates/core/syscall/src/thread_cap.rs`): the handle a thread
// create mints, and `SYS_IPC_REPLY_DELEGATE`, the call that takes one, with
// the real capability store. `SYS_THREAD_CREATE` itself is not hosted here:
// `mint` is what its `before_release` hook calls. The warrant move is the
// ipc shim's stand-in; the real one is tested with its queues in
// `tests/host/ipc-fast-tests`.
//
// No Kconfig option: a Thread handle is the ABI word of the call, not a
// choice (a "handle or task id" switch would be the compatibility path the
// native ABI does not keep).
//
// **Canaries.** `delegate-by-tid-canary` takes a word naming a thread of the
// process by its task id as that thread: `a_task_id_is_no_thread_handle` and
// `the_process_id_is_no_handle_of_any_call` go red. `thread-cap-ended-canary`
// stops asking whether the thread lives in the holder's process:
// `a_handle_to_an_ended_thread_is_stale` and
// `a_thread_handle_names_no_thread_of_another_process` go red.
// `thread-cap-close-keeps-canary` leaves the slot on a close:
// `a_closed_thread_handle_is_refused` goes red. `thread-cap-read-only-canary`
// mints without `WRITE`: `a_delegate_moves_the_warrant_to_the_thread_the_handle_names`
// goes red. `thread-cap-transferable-canary` mints it with `DUP` and `TRANSFER`:
// `a_thread_handle_never_leaves_its_process` goes red.

use super::harness::serial;
use crate::dispatch::SyscallOut;
use crate::invoke::sys_invoke;
use azos_abi::cap::{ty, CapHandle, CapPerms};
use azos_abi::error::Status;
use azos_abi::invoke::{DOMAIN_INFO, INVOKE_REGS};
use azos_ipc::cap::{targets::Domain as DomainTarget, targets::Thread as ThreadTarget, Cap};
use azos_ipc::fastcall::{shim_answer_all, shim_serve, warrant_peer};
use azos_sched::domain::{self, Key};
use azos_sched::filter::SyscallFilter;
use std::sync::atomic::{AtomicU32, Ordering};

const SLOT_SERVER: usize = 54;
const SLOT_STRANGER: usize = 55;
static NEXT_TID: AtomicU32 = AtomicU32::new(0x7b50_0001);
const CALL: u64 = 0x51;
const CLIENT: u32 = 0x7b5f_0001;

/// A process of one leader in a Domain of its own, made the calling task,
/// serving one call.
fn server() -> (u32, Key) {
    let dom = domain::create().unwrap();
    let tid = NEXT_TID.fetch_add(1, Ordering::SeqCst);
    ipc_task_pool::shim_bind(tid, SLOT_SERVER);
    azos_ipc::cap_store::reset(tid);
    azos_sched::set_current_task_tid(tid);
    azos_sched::scheduler::set_current_syscall_filter(SyscallFilter::disabled());
    azos_sched::shim_bind_domain(tid, dom);
    shim_serve(CALL, tid, CLIENT);
    (tid, dom)
}

/// A thread of `leader`'s process, live in its Domain.
fn thread_of(leader: u32, dom: Key) -> u32 {
    let tid = NEXT_TID.fetch_add(1, Ordering::SeqCst);
    azos_sched::shim_bind_domain(tid, dom);
    azos_sched::group::shim_set_member(tid as usize, leader);
    azos_sched::group::shim_set_member_tid(tid);
    tid
}

fn done(tids: &[u32], doms: &[Key]) {
    azos_sched::set_current_task_tid(0);
    azos_sched::shim_unbind_domains();
    azos_sched::group::shim_reset();
    shim_answer_all();
    for &t in tids {
        azos_sched::shim_set_exiting(t, false);
        azos_ipc::cap_store::reset(t);
    }
    for &k in doms.iter().rev() {
        domain::leave(k);
    }
}

fn errno(e: Status) -> i64 {
    e.to_syscall_ret()
}

fn delegate(to: u64) -> i64 {
    crate::thread_cap::sys_ipc_reply_delegate(CALL, to)
}

fn word(h: CapHandle) -> u64 {
    u64::from(h.as_raw())
}

fn mint(me: u32, thread: u32) -> CapHandle {
    crate::thread_cap::mint(me, thread).expect("a slot for the handle")
}

/// **A Thread handle hands the call's reply warrant to the thread it names:**
/// the delegate answers 0, the worker holds the warrant and the server no
/// longer does. The handle is `ty::THREAD`, `WRITE` only: it can be neither
/// copied nor moved out of the process.
#[test]
fn a_delegate_moves_the_warrant_to_the_thread_the_handle_names() {
    let _g = serial();
    let (me, dom) = server();
    let worker = thread_of(me, dom);
    let h = mint(me, worker);
    assert_eq!(h.kind(), ty::THREAD.raw());
    assert_eq!(delegate(word(h)), 0);
    assert_eq!(warrant_peer(CALL, worker), Some((CLIENT, true)), "the worker answers the call");
    assert_eq!(warrant_peer(CALL, me), None, "the server gave the warrant away");
    assert_eq!(delegate(word(h)), errno(Status::NotOwner), "a second move by the old holder");
    done(&[me, worker], &[dom]);
}

/// **A task id is not a thread handle:** the worker's id, a Thread word no
/// slot holds, and a handle of another type are refused, and the warrant
/// stays with the server.
#[test]
fn a_task_id_is_no_thread_handle() {
    let _g = serial();
    let (me, dom) = server();
    let worker = thread_of(me, dom);
    let _held = mint(me, worker);
    assert_eq!(delegate(u64::from(worker)), errno(Status::CapStale), "the worker's task id");
    assert_eq!(delegate(word(CapHandle::pack(ty::THREAD, 1, 900))), errno(Status::CapStale), "a forged word");
    assert_eq!(delegate(u64::MAX), errno(Status::CapStale), "a word past 32 bits");
    let other: Cap<DomainTarget> = azos_ipc::cap_store::grant(me, CapPerms::RW, dom).unwrap();
    assert_eq!(delegate(word(other.raw())), errno(Status::CapKind), "a Domain handle");
    assert_eq!(warrant_peer(CALL, me), Some((CLIENT, true)), "nothing moved");
    assert_eq!(warrant_peer(CALL, worker), None);
    done(&[me, worker], &[dom]);
}

/// **The process id (`SYS_GETPID`, the native `self_id`) is a name that
/// opens nothing:** as a delegate's target, a Domain handle to stop, a handle
/// to invoke and a handle to close it is refused, and the warrant stays. The
/// calls that still read a task id give it nothing the caller lacks:
/// `SYS_SCHEDCTL` answers it exactly as its own `0` (and refuses another
/// task's id), and `DOMAIN_WAIT` finds no child by it. (`DOMAIN_SUP_GIVE_UP`'s
/// authority is the kernel's record of the caller's spawns, behind a hook
/// this suite does not host.)
#[test]
fn the_process_id_is_no_handle_of_any_call() {
    let _g = serial();
    let (me, dom) = server();
    let pid = crate::handlers::sys_getpid();
    assert_eq!(pid, i64::from(me), "the leader's own id");
    let pid = pid as u64;
    assert_eq!(delegate(pid), errno(Status::CapStale), "delegate");
    if azos_limits::DOMAIN_CAP {
        assert_eq!(crate::domain_cap::resolve_alert(me, pid), Err(errno(Status::CapStale)), "alert");
    }
    let mut out = SyscallOut::new();
    assert_eq!(sys_invoke(pid, INVOKE_REGS | u64::from(DOMAIN_INFO), 0, 0, 0, 0, &mut out), errno(Status::CapKind), "invoke");
    assert!(crate::handlers::sys_close_typed(pid) < 0, "close");
    const NO_CLASS: u64 = 99;
    let own = crate::schedctl::sys_schedctl(0, NO_CLASS, 0, 0, 0, 0);
    assert_eq!(crate::schedctl::sys_schedctl(pid, NO_CLASS, 0, 0, 0, 0), own, "schedctl: the caller itself, as 0");
    assert_eq!(crate::schedctl::sys_schedctl(pid + 1, NO_CLASS, 0, 0, 0, 0), errno(Status::Refused), "schedctl: another task");
    azos_sched::shim_program_exit_notes(&[], &[]);
    assert_eq!(crate::handlers::sys_domain_wait(pid, 0, 0), errno(Status::NotChild), "wait: no child by that id");
    let _ = azos_sched::shim_take_exit_table();
    assert_eq!(warrant_peer(CALL, me), Some((CLIENT, true)), "nothing moved");
    done(&[me], &[dom]);
}

/// **A closed handle is refused,** and a second close is `CapStale`; the
/// thread runs on.
#[test]
fn a_closed_thread_handle_is_refused() {
    let _g = serial();
    let (me, dom) = server();
    let worker = thread_of(me, dom);
    let h = mint(me, worker);
    assert_eq!(crate::handlers::sys_close_typed(word(h)), 0);
    assert_eq!(delegate(word(h)), errno(Status::CapStale), "the slot is gone");
    assert_eq!(crate::handlers::sys_close_typed(word(h)), errno(Status::CapStale), "closed once");
    assert!(azos_sched::idx_for_tid(worker).is_some(), "closing is not stopping");
    assert_eq!(warrant_peer(CALL, me), Some((CLIENT, true)));
    done(&[me, worker], &[dom]);
}

/// **A handle does not outlive its thread:** a thread that is ending, or has
/// ended, is `CapStale` while the slot is still held.
#[test]
fn a_handle_to_an_ended_thread_is_stale() {
    let _g = serial();
    let (me, dom) = server();
    let worker = thread_of(me, dom);
    let h = mint(me, worker);
    azos_sched::shim_set_exiting(worker, true);
    assert_eq!(delegate(word(h)), errno(Status::CapStale), "ending");
    azos_sched::shim_set_exiting(worker, false);
    azos_sched::shim_unbind_domains();
    azos_sched::shim_bind_domain(me, dom);
    assert_eq!(delegate(word(h)), errno(Status::CapStale), "ended");
    assert_eq!(warrant_peer(CALL, me), Some((CLIENT, true)));
    assert_eq!(crate::handlers::sys_close_typed(word(h)), 0, "the stale slot still closes");
    done(&[me, worker], &[dom]);
}

/// **A Thread handle names a thread of the holder's process only:** a slot
/// that names a live thread of another process (which no mint makes, and no
/// move can bring, the handle having no `TRANSFER`) is `CapStale`.
#[test]
fn a_thread_handle_names_no_thread_of_another_process() {
    let _g = serial();
    let (me, dom) = server();
    let other_dom = domain::create().unwrap();
    let stranger = NEXT_TID.fetch_add(1, Ordering::SeqCst);
    ipc_task_pool::shim_bind(stranger, SLOT_STRANGER);
    azos_sched::shim_bind_domain(stranger, other_dom);
    let h: Cap<ThreadTarget> = azos_ipc::cap_store::grant(me, CapPerms::WRITE, stranger).unwrap();
    assert_eq!(delegate(word(h.raw())), errno(Status::CapStale));
    assert_eq!(warrant_peer(CALL, me), Some((CLIENT, true)));
    done(&[me, stranger], &[dom, other_dom]);
}

/// **A Thread handle never leaves its process:** it is `WRITE` only (no
/// `DUP`, no `TRANSFER`), so a move to another Domain is refused and the
/// handle stays.
#[test]
fn a_thread_handle_never_leaves_its_process() {
    let _g = serial();
    let (me, dom) = server();
    let worker = thread_of(me, dom);
    let h = mint(me, worker);
    let perms = azos_ipc::cap_store::read_table(me, |t| t.peek_raw(h)).flatten().map(|(_, p, _)| p);
    assert_eq!(perms, Some(CapPerms::WRITE), "no DUP, no TRANSFER");
    let other_dom = domain::create().unwrap();
    let stranger = NEXT_TID.fetch_add(1, Ordering::SeqCst);
    ipc_task_pool::shim_bind(stranger, SLOT_STRANGER);
    azos_ipc::cap_store::reset(stranger);
    azos_sched::shim_bind_domain(stranger, other_dom);
    assert!(azos_ipc::cap_store::move_cap(me, stranger, h, None).is_err(), "moved to another process");
    assert_eq!(delegate(word(h)), 0, "the handle is still the server's");
    done(&[me, worker, stranger], &[dom, other_dom]);
}
