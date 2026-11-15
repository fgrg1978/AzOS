// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The endpoint object, every ISA.
//! Kernel tasks make the fast calls through `syscall_dispatch_out`, the arms
//! ring 3 reaches.
//!
//! * `ipc_server_death_completes_call_peer_died`: a server accepts a call
//!   and dies without answering; the caller's call returns `PeerDied`.
//!   Canary `canary=ipc-no-peer-died`: the death leaves the accepted call in
//!   service, nobody completes it, the caller never returns, and the wait
//!   times out: `not ok`.
//! * `ipc_endpoint_destroy_completes_call_revoked`: the owner destroys its
//!   endpoint with a call in service and one queued; both return
//!   `Revoked`.
//! * `ipc_endpoint_many_callers_queue`: callers queue on one endpoint while
//!   its server sleeps, then all are answered, each with its own reply.
//! * `ipc_endpoint_slot_reused_after_grace`: a destroyed endpoint's slot is
//!   held out of the pool until a grace period has passed (`call_rcu`).
//!   Canary `canary=rcu-free-no-grace`: the slot is back at once, `not ok`.
//! * `ipc_reply_warrant_moves_to_worker_and_is_send_once`: a
//!   server accepts a call and moves its reply warrant to a worker task; the
//!   server can no longer answer, the worker answers, the caller gets the
//!   worker's words, and a second reply on the warrant is refused.
//!   Canary `canary=ipc-reply-twice`: the second reply is delivered, `not ok`.
//! * `waitgraph_ipc_call_boosts_server`: an RT client's call boosts a low-priority server
//!   through the wait graph's IpcCall edge while it serves, and the reply
//!   puts the server back at its base. Canary `canary=ipc-call-no-edge`: the
//!   call takes no edge, the server serves at its base, `not ok`.

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicUsize, Ordering};

use azos_abi::error::Status;
use azos_abi::syscall_nr::{SYS_IPC_ACCEPT, SYS_IPC_CALL, SYS_IPC_REPLY};
use azos_caps::cap::CapPerms;
use azos_syscall::SyscallOut;

const PRIO: u32 = 12;
const NOT_YET: i64 = i64::MIN;

fn dispatch(num: u64, a: [u64; 6], out: &mut SyscallOut) -> i64 {
    let regs = azos_sched::UserRegs::default();
    azos_syscall::syscall_dispatch_out(num, a[0], a[1], a[2], a[3], a[4], a[5], 0, 0, &regs, out)
}

fn sleep_ms(ms: u64) {
    let per_ms = (azos_drv_sys::timebase::TIMER_FREQ / 1000).max(1);
    let due = azos_drv_sys::timebase::now() + ms * per_ms;
    azos_sched::task_block(azos_sched::WaitReason::Timer(due));
}

/// The client's capability on endpoint `name` (WRITE), as a raw handle.
fn client_cap(name: &[u8]) -> Option<u64> {
    let me = azos_sched::current_task_tid();
    azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::WRITE, name).map(|c| c.raw().0 as u64)
}

/// Claim endpoint `name` as its server (READ).
fn serve(name: &[u8]) -> bool {
    let me = azos_sched::current_task_tid();
    azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::READ, name).is_some()
}

// ── PeerDied ────────────────────────────────────────────────────────────────

const DIE_EP: &[u8] = b"n5.die";
static DIE_READY: AtomicBool = AtomicBool::new(false);
static DIE_ACCEPTED: AtomicBool = AtomicBool::new(false);
static DIE_RC: AtomicI64 = AtomicI64::new(NOT_YET);

fn die_server(_: usize) {
    if !serve(DIE_EP) {
        return;
    }
    DIE_READY.store(true, Ordering::Release);
    let mut out = SyscallOut::new();
    // Take the call, then return without answering: the task exits with
    // the call in service.
    let h = dispatch(SYS_IPC_ACCEPT, [0; 6], &mut out);
    DIE_ACCEPTED.store(h >= 0, Ordering::Release);
}

fn die_client(_: usize) {
    let Some(cap) = client_cap(DIE_EP) else {
        DIE_RC.store(-12345, Ordering::Release);
        return;
    };
    let mut out = SyscallOut::new();
    let rc = dispatch(SYS_IPC_CALL, [cap, 0, 0xD1E, 0, 0, 0], &mut out);
    DIE_RC.store(rc, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn ipc_server_death_completes_call_peer_died() {
        azos_sched::task_create_affinity("n5-die-srv", die_server, 0, PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || DIE_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("n5-die-cli", die_client, 0, PRIO, -1);
        crate::ktest::wait("the caller was never completed (no PeerDied)",
            || DIE_RC.load(Ordering::Acquire) != NOT_YET)?;
        if !DIE_ACCEPTED.load(Ordering::Acquire) {
            return Err("the server never took the call");
        }
        if DIE_RC.load(Ordering::Acquire) != Status::PeerDied.to_syscall_ret() {
            return Err("the call returned something other than PeerDied");
        }
        Ok(())
    }
}

// ── Revoked ─────────────────────────────────────────────────────────────────

const REV_EP: &[u8] = b"n5.rev";
static REV_READY: AtomicBool = AtomicBool::new(false);
static REV_ACCEPTED: AtomicBool = AtomicBool::new(false);
static REV_GO: AtomicBool = AtomicBool::new(false);
static REV_DESTROYED: AtomicBool = AtomicBool::new(false);
static REV_SRV_DONE: AtomicBool = AtomicBool::new(false);
static REV_RC: [AtomicI64; 2] = [const { AtomicI64::new(NOT_YET) }; 2];

fn rev_server(_: usize) {
    if !serve(REV_EP) {
        REV_SRV_DONE.store(true, Ordering::Release);
        return;
    }
    REV_READY.store(true, Ordering::Release);
    let mut out = SyscallOut::new();
    let h = dispatch(SYS_IPC_ACCEPT, [0; 6], &mut out);
    REV_ACCEPTED.store(h >= 0, Ordering::Release);
    // Wait for the second call to be queued, then destroy the endpoint with
    // one call in service and one queued.
    while !REV_GO.load(Ordering::Acquire) {
        sleep_ms(5);
    }
    crate::ktest::until(|| azos_ipc::fastcall::census().0 >= 1);
    let me = azos_sched::current_task_tid();
    if let Some(r) = azos_ipc::endpoint::endpoint_ref_by_name(REV_EP) {
        REV_DESTROYED.store(azos_ipc::endpoint::destroy_ref_as(r, me).is_ok(), Ordering::Release);
    }
    // The in-service call is over: answering it is refused.
    let late = dispatch(SYS_IPC_REPLY, [h as u64, 0, 1, 0, 0, 0], &mut out);
    if late == 0 {
        REV_DESTROYED.store(false, Ordering::Release);
    }
    REV_SRV_DONE.store(true, Ordering::Release);
}

fn rev_client(k: usize) {
    let Some(cap) = client_cap(REV_EP) else {
        REV_RC[k].store(-12345, Ordering::Release);
        return;
    };
    if k == 1 {
        REV_GO.store(true, Ordering::Release);
    }
    let mut out = SyscallOut::new();
    let rc = dispatch(SYS_IPC_CALL, [cap, 0, 0x5EF + k as u64, 0, 0, 0], &mut out);
    REV_RC[k].store(rc, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn ipc_endpoint_destroy_completes_call_revoked() {
        azos_sched::task_create_affinity("n5-rev-srv", rev_server, 0, PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || REV_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("n5-rev-cli0", rev_client, 0, PRIO, -1);
        crate::ktest::wait("the server never took the first call", || REV_ACCEPTED.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("n5-rev-cli1", rev_client, 1, PRIO, -1);
        crate::ktest::wait("a caller was never completed (no Revoked)", || {
            REV_RC.iter().all(|r| r.load(Ordering::Acquire) != NOT_YET)
        })?;
        // The destroy wakes the callers before the server can say how it went.
        crate::ktest::wait("the server never finished", || REV_SRV_DONE.load(Ordering::Acquire))?;
        if !REV_DESTROYED.load(Ordering::Acquire) {
            return Err("the owner could not destroy its endpoint, or answered a revoked call");
        }
        let want = Status::Revoked.to_syscall_ret();
        if REV_RC.iter().any(|r| r.load(Ordering::Acquire) != want) {
            return Err("a call returned something other than -EREVOKED");
        }
        Ok(())
    }
}

// ── Many callers on one endpoint ────────────────────────────────────────────

const MANY_EP: &[u8] = b"n5.many";
/// Callers at once: bounded by the ktest kernel's task slots, not by the
/// fast call (the host suite queues 150, past the old table's 64 slots).
const MANY: usize = 12;
static MANY_READY: AtomicBool = AtomicBool::new(false);
static MANY_OK: AtomicUsize = AtomicUsize::new(0);
static MANY_SEEN_QUEUED: AtomicU32 = AtomicU32::new(0);

fn many_server(_: usize) {
    if !serve(MANY_EP) {
        return;
    }
    MANY_READY.store(true, Ordering::Release);
    // Let every caller queue before serving any.
    crate::ktest::until_for(2000, || azos_ipc::fastcall::census().0 as usize >= MANY);
    MANY_SEEN_QUEUED.store(azos_ipc::fastcall::census().0, Ordering::Release);
    let mut out = SyscallOut::new();
    for _ in 0..MANY {
        let h = dispatch(SYS_IPC_ACCEPT, [0; 6], &mut out);
        if h < 0 {
            return;
        }
        let w0 = out.regs[1];
        dispatch(SYS_IPC_REPLY, [h as u64, 0, w0 + 1, 0, 0, 0], &mut out);
    }
}

fn many_client(k: usize) {
    let Some(cap) = client_cap(MANY_EP) else { return };
    let mut out = SyscallOut::new();
    let w = 0x1000 + k as u64;
    let rc = dispatch(SYS_IPC_CALL, [cap, 0, w, 0, 0, 0], &mut out);
    if rc == (w + 1) as i64 {
        MANY_OK.fetch_add(1, Ordering::AcqRel);
    }
}

azos_ktest::ktest_late! {
    fn ipc_endpoint_many_callers_queue() {
        // Both implementations: the old table holds this many in its slots.
        azos_sched::task_create_affinity("n5-many-srv", many_server, 0, PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || MANY_READY.load(Ordering::Acquire))?;
        for k in 0..MANY {
            azos_sched::task_create_affinity("n5-many-cli", many_client, k, PRIO, -1);
        }
        crate::ktest::wait("not every caller was answered", || MANY_OK.load(Ordering::Acquire) == MANY)?;
        if (MANY_SEEN_QUEUED.load(Ordering::Acquire) as usize) < MANY / 2 {
            return Err("the callers never queued together on the endpoint");
        }
        Ok(())
    }
}

// ── Grace period before a slot is reused ────────────────────────────────────

azos_ktest::ktest_late! {
    fn ipc_endpoint_slot_reused_after_grace() {
        if !azos_sync::qsbr::ON {
            return Err("RCU_QSBR is off in this ktest kernel");
        }
        let me = azos_sched::current_task_tid();
        let r = azos_ipc::endpoint::endpoint_create(me).ok_or("no endpoint slot free")?;
        let i = azos_caps::objref::ENDPOINT.idx(r) as usize;
        // In a read section: this CPU passes no quiescent state, so the
        // grace period the destroy started cannot end between the destroy
        // and the check, however long a loaded host stalls this task.
        let held = {
            let _rd = azos_sync::qsbr::read();
            azos_ipc::endpoint::destroy_ref_as(r, me).map_err(|_| "the owner could not destroy it")?;
            azos_ipc::endpoint::slot_held(i)
        };
        if !held {
            return Err("the slot was back in the pool before a grace period");
        }
        crate::ktest::wait("the slot never came back after the grace period",
            || !azos_ipc::endpoint::slot_held(i))?;
        Ok(())
    }
}

// ── Notices on event ports (Kconfig IPC_PORT_NOTICES) ──────────
//
// * `ipc_no_senders_on_last_revoke`: two send capabilities (WRITE, no READ)
//   to an endpoint; revoking the first posts nothing, revoking the last
//   posts one `PORT_EVENT_NO_SENDERS` (code NoSenders) to the port the
//   server bound the endpoint to, and only one.
// * `ipc_no_senders_once_after_staggered_exits`: two client tasks each hold
//   one; the first exits and nothing arrives (the count is 1), the second
//   exits and the notice arrives, once. Canary `canary=ipc-no-senders-wipe`:
//   an exit's table wipe does not count its send capabilities out, the count
//   never falls and the waits time out: `not ok`.
// * `ipc_no_senders_grant_revoke_race`: two CPUs grant and revoke send
//   capabilities in a loop while a third is held: no notice and an exact
//   count after the race; revoking the held one posts one notice.
// * `port_source_gone_wakes_the_waiter`: a task waits on a port bound to an
//   endpoint; destroying it wakes it with
//   `PORT_EVENT_SOURCE_GONE` (code Revoked). Canary `canary=port-no-vanish`:
//   the source stays bound and silent, the wait times out: `not ok`.
// * `port_serves_a_call_and_an_irq_on_one_wait`: a server binds its
//   endpoint's calls (`PORT_SRC_CALLS`) and an interrupt line to one port
//   and only ever waits there; a client's call and a delivery on the line
//   both wake it, the call is taken with the poll accept and answered.
//   Canary `canary=port-calls-none`: the call signals no port, the server's
//   wait times out and the caller is never answered: `not ok`.
// * `port_serves_calls_and_a_doorbell_on_one_wait`: the same with no
//   interrupt line, so it runs with IRQ_THREADED too: the poll accept answers
//   `Again` with nothing queued and `Invalid` for an unknown flag, a kernel
//   producer's wake rings a doorbell, and two queued calls come on one event,
//   the first marked `MSG_MORE`. Canary `canary=port-calls-none`: `not ok`.

use azos_abi::syscall_nr::{
    PORT_EVENT_NO_SENDERS, PORT_EVENT_SOURCE_GONE, PORT_SRC_ENDPOINT, SYS_INVOKE, SYS_PORT_WAIT,
};
use azos_abi::invoke::{INVOKE_REGS, PORT_BIND, PORT_POLL};
use azos_caps::cap::targets::Endpoint as EpTarget;

type Verdict = Result<(), &'static str>;

/// A decoded 16-byte port event: (key, source type, code).
pub(crate) type Ev = (u64, u8, u16);

pub(crate) fn decode(b: &[u8; 16]) -> Ev {
    let key = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let c = azos_abi::syscall_nr::PORT_EVENT_CODE_OFFSET;
    (key, b[8], u16::from_le_bytes([b[c], b[c + 1]]))
}

/// One event from `port`, without blocking.
pub(crate) fn poll(port: u64) -> Option<Ev> {
    let mut buf = [0u8; 16];
    let mut out = SyscallOut::new();
    (dispatch(SYS_INVOKE, [port, INVOKE_REGS | PORT_POLL as u64, buf.as_mut_ptr() as u64, 0, 0, 0], &mut out) == 16)
        .then(|| decode(&buf))
}

/// Wait up to `ms` for an event on `port`: `None` when the time passed.
pub(crate) fn wait_event(port: u64, ms: u64) -> Option<Ev> {
    let now = azos_abi::time::ticks_to_ns(azos_drv_sys::timebase::now(), azos_drv_sys::timebase::TIMER_FREQ);
    let mut buf = [0u8; 16];
    let mut out = SyscallOut::new();
    let rc = dispatch(SYS_PORT_WAIT, [port, buf.as_mut_ptr() as u64, now + ms * 1_000_000, 0, 0, 0], &mut out);
    (rc == 16).then(|| decode(&buf))
}

pub(crate) fn bind(port: u64, ty: u64, src: u64, key: u64) -> i64 {
    bind_at(port, ty, src, key, 0)
}

/// [`bind`] with `PORT_BIND`'s fourth word (a doorbell's offset).
fn bind_at(port: u64, ty: u64, src: u64, key: u64, w3: u64) -> i64 {
    let mut out = SyscallOut::new();
    dispatch(SYS_INVOKE, [port, INVOKE_REGS | PORT_BIND as u64, ty, src, key, w3], &mut out)
}

/// A new port in the current task's table, as a raw handle.
pub(crate) fn new_port() -> Result<u64, &'static str> {
    let me = azos_sched::current_task_tid();
    azos_ipc::port::port_create_cap(me).map(|c| c.raw().0 as u64).ok_or("no port slot free")
}

/// An anonymous endpoint served by the current task, and its server
/// capability (`RW`: its receive right, not a sender).
fn new_endpoint() -> Result<(u32, u64), &'static str> {
    let me = azos_sched::current_task_tid();
    let r = azos_ipc::endpoint::endpoint_create(me).ok_or("no endpoint slot free")?;
    let c = azos_caps::objref::grant_packed::<EpTarget>(me, CapPerms::RW, r).ok_or("no server capability")?;
    Ok((r, c.raw().0 as u64))
}

/// A send capability to `r` in the current task's table.
fn sender(r: u32) -> Option<azos_caps::cap::Cap<EpTarget>> {
    azos_caps::objref::grant_packed::<EpTarget>(azos_sched::current_task_tid(), CapPerms::WRITE, r)
}

fn no_senders(e: Option<Ev>, key: u64) -> bool {
    e == Some((key, PORT_EVENT_NO_SENDERS, Status::NoSenders as u16))
}

/// Each scenario runs in its own kernel task (a task's table and port
/// waits); its verdict comes back here.
static VERDICT: [azos_sync::SpinLock<Option<Verdict>>; 6] = [const { azos_sync::SpinLock::new(None) }; 6];

fn report(k: usize, v: Verdict) {
    *VERDICT[k].lock() = Some(v);
}

fn verdict_of(k: usize, name: &str, entry: fn(usize)) -> Verdict {
    if !azos_limits::IPC_PORT_NOTICES {
        return Err("Kconfig IPC_PORT_NOTICES is off in this ktest kernel");
    }
    azos_sched::task_create_affinity(name, entry, k, PRIO, -1);
    crate::ktest::wait("the scenario task never reported", || VERDICT[k].lock().is_some())?;
    VERDICT[k].lock().take().unwrap_or(Err("no verdict"))
}

// ── 1. The last sender revoked ──────────────────────────────────────────────

const KEY_REVOKE: u64 = 0x5E_0001;

fn sc_revoke() -> Verdict {
    let me = azos_sched::current_task_tid();
    let (r, srv) = new_endpoint()?;
    let a = sender(r).ok_or("no first send capability")?;
    let b = sender(r).ok_or("no second send capability")?;
    if azos_ipc::endpoint::senders_of(r) != Some(2) {
        return Err("two send capabilities did not count as two (the server's RW counted?)");
    }
    let port = new_port()?;
    if bind(port, PORT_SRC_ENDPOINT, srv, KEY_REVOKE) != 0 {
        return Err("the server could not bind its endpoint to its port");
    }
    if poll(port).is_some() {
        return Err("a notice arrived at bind with two senders left");
    }
    azos_caps::cap_store::revoke(me, a);
    if poll(port).is_some() {
        return Err("a notice arrived with one sender left");
    }
    azos_caps::cap_store::revoke(me, b);
    if !no_senders(poll(port), KEY_REVOKE) {
        return Err("no NoSenders notice (key, type 5, ENOSENDERS) after the last send capability was revoked");
    }
    if poll(port).is_some() {
        return Err("the notice arrived twice");
    }
    if azos_ipc::endpoint::senders_of(r) != Some(0) {
        return Err("the count is not 0 after both revokes");
    }
    Ok(())
}

fn revoke_task(k: usize) {
    report(k, sc_revoke());
}

azos_ktest::ktest_late! {
    fn ipc_no_senders_on_last_revoke() {
        verdict_of(0, "n5b-revoke", revoke_task)
    }
}

// ── 2. Senders exit one after the other ─────────────────────────────────────

const KEY_EXIT: u64 = 0x5E_0002;
static EXIT_REF: AtomicU32 = AtomicU32::new(0);
static EXIT_GRANTED: AtomicUsize = AtomicUsize::new(0);
static EXIT_GO: [AtomicBool; 2] = [const { AtomicBool::new(false) }; 2];

fn exit_client(k: usize) {
    let r = EXIT_REF.load(Ordering::Acquire);
    if sender(r).is_none() {
        return;
    }
    EXIT_GRANTED.fetch_add(1, Ordering::AcqRel);
    while !EXIT_GO[k].load(Ordering::Acquire) {
        sleep_ms(5);
    }
    // Returns: the task exits holding its send capability, and its table is
    // wiped (`cap_store::reset`).
}

/// Poll `cond` every 10 ms for up to `ms`.
fn within(ms: u64, mut cond: impl FnMut() -> bool) -> bool {
    let mut waited = 0;
    while !cond() {
        if waited >= ms {
            return false;
        }
        sleep_ms(10);
        waited += 10;
    }
    true
}

fn sc_exits() -> Verdict {
    let (r, srv) = new_endpoint()?;
    let port = new_port()?;
    EXIT_REF.store(r, Ordering::Release);
    for k in 0..2 {
        azos_sched::task_create_affinity("n5b-exit-cli", exit_client, k, PRIO, -1);
    }
    if !within(2000, || EXIT_GRANTED.load(Ordering::Acquire) == 2) {
        return Err("the clients never took their send capabilities");
    }
    if bind(port, PORT_SRC_ENDPOINT, srv, KEY_EXIT) != 0 {
        return Err("the server could not bind its endpoint to its port");
    }
    if poll(port).is_some() {
        return Err("a notice arrived at bind with two senders left");
    }
    EXIT_GO[0].store(true, Ordering::Release);
    if !within(2000, || azos_ipc::endpoint::senders_of(r) == Some(1)) {
        return Err("the first client's exit did not count its send capability out");
    }
    if wait_event(port, 100).is_some() {
        return Err("a notice arrived after the first exit, with one sender left");
    }
    EXIT_GO[1].store(true, Ordering::Release);
    if !no_senders(wait_event(port, 10_000), KEY_EXIT) {
        return Err("no NoSenders notice after the last sender exited");
    }
    if poll(port).is_some() {
        return Err("the notice arrived twice");
    }
    Ok(())
}

fn exits_task(k: usize) {
    report(k, sc_exits());
}

azos_ktest::ktest_late! {
    fn ipc_no_senders_once_after_staggered_exits() {
        verdict_of(1, "n5b-exits", exits_task)
    }
}

// ── 3. Grants and revokes race on two CPUs ──────────────────────────────────

const KEY_RACE: u64 = 0x5E_0003;
/// Grant/revoke pairs each racer makes.
const RACE_ROUNDS: usize = 2000;
static RACE_REF: AtomicU32 = AtomicU32::new(0);
static RACE_DONE: AtomicUsize = AtomicUsize::new(0);
static RACE_FAILED: AtomicBool = AtomicBool::new(false);

fn racer(_: usize) {
    let me = azos_sched::current_task_tid();
    let r = RACE_REF.load(Ordering::Acquire);
    for _ in 0..RACE_ROUNDS {
        match sender(r) {
            Some(c) => azos_caps::cap_store::revoke(me, c),
            None => RACE_FAILED.store(true, Ordering::Release),
        }
    }
    RACE_DONE.fetch_add(1, Ordering::AcqRel);
}

fn sc_race() -> Verdict {
    let me = azos_sched::current_task_tid();
    let (r, srv) = new_endpoint()?;
    let anchor = sender(r).ok_or("no held send capability")?;
    let port = new_port()?;
    if bind(port, PORT_SRC_ENDPOINT, srv, KEY_RACE) != 0 {
        return Err("the server could not bind its endpoint to its port");
    }
    RACE_REF.store(r, Ordering::Release);
    // On two CPUs of their own when the boot has them; with fewer (the
    // `-smp 1` hold rows) unpinned, racing by preemption only.
    let (ca, cb) = if azos_percpu::nr_cpu_ids() >= 3 { (1, 2) } else { (-1, -1) };
    azos_sched::task_create_affinity("n5b-race-a", racer, 0, PRIO, ca);
    azos_sched::task_create_affinity("n5b-race-b", racer, 1, PRIO, cb);
    if !within(20_000, || RACE_DONE.load(Ordering::Acquire) == 2) {
        return Err("the racers never finished");
    }
    if RACE_FAILED.load(Ordering::Acquire) {
        return Err("a racer's grant was refused");
    }
    if poll(port).is_some() {
        return Err("a notice arrived while a send capability was held");
    }
    if azos_ipc::endpoint::senders_of(r) != Some(1) {
        return Err("the count drifted under the race (not 1 with the held capability)");
    }
    azos_caps::cap_store::revoke(me, anchor);
    if !no_senders(poll(port), KEY_RACE) {
        return Err("no NoSenders notice after the held capability was revoked");
    }
    if poll(port).is_some() {
        return Err("the notice arrived twice");
    }
    Ok(())
}

fn race_task(k: usize) {
    report(k, sc_race());
}

azos_ktest::ktest_late! {
    fn ipc_no_senders_grant_revoke_race() {
        verdict_of(2, "n5b-race", race_task)
    }
}

// ── 4. A gone source wakes its waiter ───────────────────────────────────────

const KEY_EP: u64 = 0x5E_0005;
static GONE_EP: AtomicU32 = AtomicU32::new(0);
static GONE_STAGE: AtomicUsize = AtomicUsize::new(0);

fn gone_event(e: Option<Ev>, key: u64) -> bool {
    e == Some((key, PORT_EVENT_SOURCE_GONE, Status::Revoked as u16))
}

fn sc_gone() -> Verdict {
    let port = new_port()?;
    let (r, srv) = new_endpoint()?;
    if bind(port, PORT_SRC_ENDPOINT, srv, KEY_EP) != 0 {
        return Err("the endpoint could not be bound");
    }
    // No sender exists: the bind reports it at once (level at bind).
    if !no_senders(poll(port), KEY_EP) {
        return Err("binding an endpoint with no sender did not report it");
    }
    GONE_EP.store(r, Ordering::Release);
    GONE_STAGE.store(1, Ordering::Release);
    if !gone_event(wait_event(port, 10_000), KEY_EP) {
        return Err("the waiter was not woken with SOURCE_GONE (EREVOKED) when its endpoint was destroyed");
    }
    if poll(port).is_some() {
        return Err("a gone source reported twice");
    }
    Ok(())
}

fn gone_task(k: usize) {
    report(k, sc_gone());
}

azos_ktest::ktest_late! {
    fn port_source_gone_wakes_the_waiter() {
        if !azos_limits::IPC_PORT_NOTICES {
            return Err("Kconfig IPC_PORT_NOTICES is off in this ktest kernel");
        }
        azos_sched::task_create_affinity("n5b-gone", gone_task, 3, PRIO, -1);
        crate::ktest::wait("the waiter never bound its endpoint",
            || GONE_STAGE.load(Ordering::Acquire) >= 1 || VERDICT[3].lock().is_some())?;
        if GONE_STAGE.load(Ordering::Acquire) >= 1 {
            let _ = azos_ipc::endpoint::destroy_ref(GONE_EP.load(Ordering::Acquire));
        }
        crate::ktest::wait("the waiter never reported", || VERDICT[3].lock().is_some())?;
        VERDICT[3].lock().take().unwrap_or(Err("no verdict"))
    }
}

// ── One wait for a call and an interrupt (azos_srv) ─────────────────────────

const KEY_CALLS: u64 = 0xF1_4001;
const KEY_IRQ: u64 = 0xF1_4002;
/// A line no controller input has: `irq_bind`'s test line stands for it.
const ONE_LINE: u32 = 0x7E0;
const ONE_WORD: u64 = 0x5EED;
/// The server's endpoint, for the client (0: not yet).
static ONE_EP: AtomicU32 = AtomicU32::new(0);
static ONE_RC: AtomicI64 = AtomicI64::new(NOT_YET);

fn one_client(_: usize) {
    let Some(c) = sender(ONE_EP.load(Ordering::Acquire)) else {
        ONE_RC.store(-1, Ordering::Release);
        return;
    };
    let mut out = SyscallOut::new();
    let rc = dispatch(SYS_IPC_CALL, [c.raw().0 as u64, 0, ONE_WORD, 0, 0, 0], &mut out);
    ONE_RC.store(rc, Ordering::Release);
}

fn sc_one_wait() -> Verdict {
    use azos_abi::ipc_msg::{MsgDesc, MSG_VERSION};
    use azos_abi::syscall_nr::{IPC_ACCEPT_F_POLL, PORT_EVENT_CALLS, PORT_EVENT_IRQ, PORT_SRC_CALLS};
    use azos_ipc::irq_bind::{self, Route};
    let me = azos_sched::current_task_tid();
    let (r, srv) = new_endpoint()?;
    let port = new_port()?;
    if bind(port, PORT_SRC_CALLS, srv, KEY_CALLS) != 0 {
        return Err("the server could not bind its endpoint's calls to its port");
    }
    let pref = azos_caps::cap_store::get(me, azos_caps::cap::Cap::<azos_caps::cap::targets::Port>::from_raw(
        azos_abi::cap::CapHandle(port as u32)), CapPerms::READ).map_err(|_| "the port capability does not resolve")?;
    irq_bind::set_test_line(Some(ONE_LINE));
    let cpu = azos_sched::smp::current_cpu_id() as u32;
    // No reservation behind the line: the test is about one wait over two
    // sources, not about the budget a threaded handler runs on.
    if irq_bind::irq_bind_port_plain(ONE_LINE, me, pref, KEY_IRQ, Route::Cpu(cpu)).is_err() {
        irq_bind::set_test_line(None);
        return Err("the test line could not be bound to the port");
    }
    ONE_EP.store(r, Ordering::Release);
    azos_sched::task_create_affinity("f14-one-cli", one_client, 0, PRIO, -1);
    // The device's top half: mask-until-ACK, then queue.
    irq_bind::test_line_set_masked(true);
    azos_ipc::irq_dispatch(ONE_LINE);
    let (mut irq, mut call) = (false, false);
    let mut verdict = Ok(());
    while !(irq && call) {
        match wait_event(port, 2000) {
            Some((KEY_IRQ, PORT_EVENT_IRQ, _)) => {
                irq = true;
                let _ = irq_bind::irq_ack_unmask(&azos_irq::CHIP, ONE_LINE, me);
            }
            Some((KEY_CALLS, PORT_EVENT_CALLS, _)) => {
                let mut req = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
                let mut out = SyscallOut::new();
                let h = dispatch(SYS_IPC_ACCEPT, [&mut req as *mut MsgDesc as u64, IPC_ACCEPT_F_POLL, 0, 0, 0, 0], &mut out);
                if h < 0 {
                    // The event is the queueing of a call nobody withdraws:
                    // an empty or refused poll accept is the flag broken.
                    verdict = Err(if h == Status::Again.to_syscall_ret() {
                        "the poll accept found no call the port announced"
                    } else {
                        "the poll accept was refused"
                    });
                    break;
                }
                let rep = MsgDesc { version: MSG_VERSION, n_words: 1, words: [req.words[0] + 1, 0, 0, 0, 0, 0, 0, 0], ..MsgDesc::default() };
                if dispatch(SYS_IPC_REPLY, [h as u64, &rep as *const MsgDesc as u64, 0, 0, 0, 0], &mut out) != 0 {
                    verdict = Err("the reply to the call taken with the poll accept was refused");
                    break;
                }
                call = true;
            }
            Some(_) => {
                verdict = Err("an event the port's two sources do not report");
                break;
            }
            None if !call => {
                verdict = Err("the call never reached the port (the server would sleep for ever)");
                break;
            }
            None => {
                verdict = Err("the interrupt never reached the port");
                break;
            }
        }
    }
    irq_bind::irq_unbind_all(&azos_irq::CHIP, me);
    irq_bind::set_test_line(None);
    verdict?;
    crate::ktest::wait("the caller was never answered", || ONE_RC.load(Ordering::Acquire) != NOT_YET)?;
    if ONE_RC.load(Ordering::Acquire) != (ONE_WORD + 1) as i64 {
        return Err("the caller's answer is not the server's");
    }
    Ok(())
}

fn one_wait_task(k: usize) {
    report(k, sc_one_wait());
}

azos_ktest::ktest_late! {
    fn port_serves_a_call_and_an_irq_on_one_wait() {
        azos_sched::task_create_affinity("f14-one-srv", one_wait_task, 4, PRIO, -1);
        crate::ktest::wait("the server never reported", || VERDICT[4].lock().is_some())?;
        VERDICT[4].lock().take().unwrap_or(Err("no verdict"))
    }
}

// ── One wait for calls and a doorbell, every configuration ─────────────────

const KEY_BELL: u64 = 0xF1_4003;
/// The doorbell word's offset in its region.
const BELL_OFF: u64 = 8;
static TWO_EP: AtomicU32 = AtomicU32::new(0);
static TWO_RC: [AtomicI64; 2] = [const { AtomicI64::new(NOT_YET) }; 2];

fn two_client(k: usize) {
    let Some(c) = sender(TWO_EP.load(Ordering::Acquire)) else {
        TWO_RC[k].store(-1, Ordering::Release);
        return;
    };
    let mut out = SyscallOut::new();
    let rc = dispatch(SYS_IPC_CALL, [c.raw().0 as u64, 0, ONE_WORD + k as u64, 0, 0, 0], &mut out);
    TWO_RC[k].store(rc, Ordering::Release);
}

/// The poll accept: its handle (or code) and the request.
fn accept_poll(flags: u64) -> (i64, azos_abi::ipc_msg::MsgDesc) {
    let mut req = azos_abi::ipc_msg::MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..Default::default() };
    let mut out = SyscallOut::new();
    let h = dispatch(SYS_IPC_ACCEPT, [&mut req as *mut _ as u64, flags, 0, 0, 0, 0], &mut out);
    (h, req)
}

fn reply_word(h: i64, w: u64) -> i64 {
    use azos_abi::ipc_msg::{MsgDesc, MSG_VERSION};
    let rep = MsgDesc { version: MSG_VERSION, n_words: 1, words: [w, 0, 0, 0, 0, 0, 0, 0], ..MsgDesc::default() };
    let mut out = SyscallOut::new();
    dispatch(SYS_IPC_REPLY, [h as u64, &rep as *const MsgDesc as u64, 0, 0, 0, 0], &mut out)
}

fn sc_calls_and_bell() -> Verdict {
    use azos_abi::ipc_msg::MSG_MORE;
    use azos_abi::syscall_nr::{IPC_ACCEPT_F_POLL, PORT_EVENT_CALLS, PORT_EVENT_DOORBELL, PORT_SRC_CALLS, PORT_SRC_DOORBELL};
    let me = azos_sched::current_task_tid();
    let (r, srv) = new_endpoint()?;
    let port = new_port()?;
    if bind(port, PORT_SRC_CALLS, srv, KEY_CALLS) != 0 {
        return Err("the server could not bind its endpoint's calls to its port");
    }
    if accept_poll(IPC_ACCEPT_F_POLL).0 != Status::Again.to_syscall_ret() {
        return Err("the poll accept with nothing queued is not -EAGAIN");
    }
    if accept_poll(2).0 != Status::Invalid.to_syscall_ret() {
        return Err("an unknown accept flag is not -EINVAL");
    }
    // The doorbell, rung the way a kernel producer of a shared ring rings it.
    if azos_sched::futex_table::SHARED {
        let region = azos_ipc::memobj::memobj_create_ref(me, 1, azos_ipc::memobj::MemPerms::ReadWrite)
            .ok_or("no region for the doorbell")?;
        let cap = azos_caps::cap_store::grant::<azos_caps::cap::targets::Shm>(me, CapPerms::READ, region)
            .ok_or("no capability on the doorbell's region")?;
        if bind_at(port, PORT_SRC_DOORBELL, cap.raw().0 as u64, KEY_BELL, BELL_OFF) != 0 {
            return Err("the doorbell would not bind");
        }
        azos_syscall::vdso_notify::notify_wake_kernel(region, BELL_OFF as u32, 1);
        if wait_event(port, 2000) != Some((KEY_BELL, PORT_EVENT_DOORBELL, 0)) {
            return Err("the producer's wake never rang the doorbell");
        }
    }
    // Two calls queue, then one event announces both: MSG_MORE on the first.
    TWO_EP.store(r, Ordering::Release);
    for k in 0..2 {
        azos_sched::task_create_affinity("f14-two-cli", two_client, k, PRIO, -1);
    }
    crate::ktest::wait("the two calls never queued", || azos_ipc::fastcall::census().0 >= 2)?;
    if !matches!(wait_event(port, 2000), Some((KEY_CALLS, PORT_EVENT_CALLS, _))) {
        return Err("the calls never reached the port (the server would sleep for ever)");
    }
    let (h1, q1) = accept_poll(IPC_ACCEPT_F_POLL);
    if h1 < 0 || q1.flags & MSG_MORE == 0 {
        return Err("the first call was not taken, or not marked MSG_MORE");
    }
    let (h2, q2) = accept_poll(IPC_ACCEPT_F_POLL);
    if h2 < 0 || q2.flags & MSG_MORE != 0 {
        return Err("the second call was not taken, or marked MSG_MORE");
    }
    if reply_word(h1, q1.words[0] + 1) != 0 || reply_word(h2, q2.words[0] + 1) != 0 {
        return Err("a reply was refused");
    }
    crate::ktest::wait("a caller was never answered", || TWO_RC.iter().all(|c| c.load(Ordering::Acquire) != NOT_YET))?;
    if (0..2).any(|k| TWO_RC[k].load(Ordering::Acquire) != (ONE_WORD + k as u64 + 1) as i64) {
        return Err("a caller's answer is not the server's");
    }
    Ok(())
}

fn calls_bell_task(k: usize) {
    report(k, sc_calls_and_bell());
}

azos_ktest::ktest_late! {
    fn port_serves_calls_and_a_doorbell_on_one_wait() {
        azos_sched::task_create_affinity("f14-two-srv", calls_bell_task, 5, PRIO, -1);
        crate::ktest::wait("the server never reported", || VERDICT[5].lock().is_some())?;
        VERDICT[5].lock().take().unwrap_or(Err("no verdict"))
    }
}

// ── Reply warrant ─────────────────────────────────────────────

const WAR_EP: &[u8] = b"n11.war";
static WAR_READY: AtomicBool = AtomicBool::new(false);
static WAR_WORKER: AtomicU32 = AtomicU32::new(0);
/// The accepted call's handle, handed to the worker (0: not yet).
static WAR_HANDLE: AtomicI64 = AtomicI64::new(0);
/// 1 ok; negative: which step failed.
static WAR_SERVER: AtomicI64 = AtomicI64::new(NOT_YET);
static WAR_WORKER_RC: AtomicI64 = AtomicI64::new(NOT_YET);
static WAR_RC: AtomicI64 = AtomicI64::new(NOT_YET);

fn war_server(_: usize) {
    if !serve(WAR_EP) {
        WAR_SERVER.store(-1, Ordering::Release);
        return;
    }
    WAR_READY.store(true, Ordering::Release);
    let me = azos_sched::current_task_tid();
    let mut out = SyscallOut::new();
    let h = dispatch(SYS_IPC_ACCEPT, [0; 6], &mut out);
    if h < 0 {
        WAR_SERVER.store(-2, Ordering::Release);
        return;
    }
    let worker = WAR_WORKER.load(Ordering::Acquire);
    if azos_ipc::fastcall::delegate(h as u64, me, worker) != azos_ipc::fastcall::Delegated::Moved {
        WAR_SERVER.store(-3, Ordering::Release);
        return;
    }
    // Given away: the server's own answer is refused.
    if azos_ipc::fastcall::reply_warrant(h as u64, me, [1, 0, 0, 0]) != azos_ipc::FastIpcReply::Refused {
        WAR_SERVER.store(-4, Ordering::Release);
        return;
    }
    WAR_SERVER.store(1, Ordering::Release);
    WAR_HANDLE.store(h, Ordering::Release);
    // Stay alive until the worker has answered: a server's exit drains its
    // endpoint, and the drain ends every call in service there PEER_DIED,
    // a delegated one too (`ep_queue::release_holder` covers only the
    // calls on endpoints the holder does not serve). The worker is meant
    // to be a thread of the server's domain, which outlives neither.
    let mut waited = 0;
    while WAR_WORKER_RC.load(Ordering::Acquire) == NOT_YET && waited < 3000 {
        sleep_ms(5);
        waited += 5;
    }
}

fn war_worker(_: usize) {
    WAR_WORKER.store(azos_sched::current_task_tid(), Ordering::Release);
    let me = azos_sched::current_task_tid();
    let mut waited = 0;
    while WAR_HANDLE.load(Ordering::Acquire) == 0 && waited < 3000 {
        sleep_ms(5);
        waited += 5;
    }
    let h = WAR_HANDLE.load(Ordering::Acquire) as u64;
    if h == 0 {
        WAR_WORKER_RC.store(-1, Ordering::Release);
        return;
    }
    // What the reply arm does on delivery: wake the caller.
    match azos_ipc::fastcall::reply_warrant(h, me, [0x0A11, 0, 0, 0]) {
        azos_ipc::FastIpcReply::Woke { caller_tid, .. } => {
            azos_sched::wait::wake_fast_ipc_client_tid(caller_tid, h);
        }
        _ => {
            WAR_WORKER_RC.store(-2, Ordering::Release);
            return;
        }
    }
    // Send-once: the second answer is refused (canary: delivered).
    let again = azos_ipc::fastcall::reply_warrant(h, me, [0xBAD, 0, 0, 0]);
    WAR_WORKER_RC.store(if again == azos_ipc::FastIpcReply::Refused { 1 } else { -3 }, Ordering::Release);
}

fn war_client(_: usize) {
    let Some(cap) = client_cap(WAR_EP) else {
        WAR_RC.store(-12345, Ordering::Release);
        return;
    };
    let mut out = SyscallOut::new();
    let rc = dispatch(SYS_IPC_CALL, [cap, 0, 0x11, 0, 0, 0], &mut out);
    WAR_RC.store(rc, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn ipc_reply_warrant_moves_to_worker_and_is_send_once() {
        azos_sched::task_create_affinity("n11-war-wrk", war_worker, 0, PRIO, -1);
        crate::ktest::wait("the worker never started", || WAR_WORKER.load(Ordering::Acquire) != 0)?;
        azos_sched::task_create_affinity("n11-war-srv", war_server, 0, PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || WAR_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("n11-war-cli", war_client, 0, PRIO, -1);
        crate::ktest::wait("the caller was never answered", || WAR_RC.load(Ordering::Acquire) != NOT_YET)?;
        crate::ktest::wait("the worker never finished", || WAR_WORKER_RC.load(Ordering::Acquire) != NOT_YET)?;
        match WAR_SERVER.load(Ordering::Acquire) {
            1 => {}
            -3 => return Err("the server could not move its reply warrant"),
            -4 => return Err("the server still answered after giving its warrant away"),
            _ => return Err("the server never took the call"),
        }
        if WAR_RC.load(Ordering::Acquire) != 0x0A11 {
            return Err("the caller did not get the worker's answer");
        }
        match WAR_WORKER_RC.load(Ordering::Acquire) {
            1 => Ok(()),
            -3 => Err("a second reply on one warrant was delivered"),
            _ => Err("the worker could not answer on the warrant"),
        }
    }
}

// ── ABI v2 of the call ───────────────────────────────────────
//
// * `ipc_v2_call_carries_caps_words_and_badge`: a caller mints a badged copy
//   of its endpoint capability (`SYS_CAP_DERIVE`) and makes a v2 call
//   (`SYS_IPC_CALL`) through it with every inline word the kernel allows
//   (Kconfig `IPC_MSG_INLINE_WORDS`) and two capabilities (or
//   `IPC_MSG_MAX_CAPS`, if fewer); the server's `SYS_IPC_ACCEPT` sees the
//   badge, every word and the capabilities in its own table, and its
//   `SYS_IPC_REPLY` returns words and one capability to the caller.
//   Canary `canary=ipc-desc-as-regs`: the accept reads every call in the register form (four
//   words, no badge, one capability), `not ok`.

use azos_abi::ipc_msg::{CapDesc, MsgDesc, CAP_MODE_DUP, CAP_MODE_MOVE, MSG_BADGED, MSG_VERSION};
use azos_abi::syscall_nr::SYS_CAP_DERIVE;
use azos_caps::cap::targets::Shm;

const V2_EP: &[u8] = b"n11b.v2";
const V2_BADGE: u64 = 0xB0B;
const V2_REQ_RES: [u32; 2] = [0x5101, 0x5102];
const V2_RSP_RES: u32 = 0x5103;
static V2_READY: AtomicBool = AtomicBool::new(false);
/// 1 = the server saw everything; a negative step where it did not.
static V2_SERVER: AtomicI64 = AtomicI64::new(NOT_YET);
/// 1 = the caller got everything back; else a negative step.
static V2_CLIENT: AtomicI64 = AtomicI64::new(NOT_YET);

fn v2_words() -> usize {
    azos_limits::IPC_MSG_INLINE_WORDS as usize
}

fn v2_caps() -> usize {
    (azos_limits::IPC_MSG_MAX_CAPS as usize).min(V2_REQ_RES.len())
}

fn v2_server(_: usize) {
    if !serve(V2_EP) {
        V2_SERVER.store(-1, Ordering::Release);
        return;
    }
    V2_READY.store(true, Ordering::Release);
    let me = azos_sched::current_task_tid();
    let mut out = SyscallOut::new();
    // A buffer whose header declares no descriptor of this ABI is refused
    // before a call is taken, and nothing is written into it.
    let mut unheaded = MsgDesc { words: [0x5a; azos_abi::ipc_msg::MSG_WORDS_MAX], ..MsgDesc::default() };
    let r = dispatch(SYS_IPC_ACCEPT, [&mut unheaded as *mut MsgDesc as u64, azos_abi::syscall_nr::IPC_ACCEPT_F_POLL, 0, 0, 0, 0], &mut out);
    if r != azos_abi::error::Status::Invalid.to_syscall_ret() || unheaded.words[0] != 0x5a {
        V2_SERVER.store(-7, Ordering::Release);
        return;
    }
    let mut m = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
    let h = dispatch(SYS_IPC_ACCEPT, [&mut m as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
    if h < 0 {
        V2_SERVER.store(-2, Ordering::Release);
        return;
    }
    let step = if m.flags & MSG_BADGED == 0 || m.badge != V2_BADGE {
        -3
    } else if m.n_words as usize != v2_words()
        || m.words.iter().take(v2_words()).enumerate().any(|(k, &w)| w != 0x100 + k as u64)
    {
        -4
    } else if m.n_caps as usize != v2_caps()
        || m.caps.iter().take(v2_caps()).zip(V2_REQ_RES).any(|(c, res)| {
            let cap: azos_caps::cap::Cap<Shm> = azos_caps::cap::Cap::from_raw(azos_abi::cap::CapHandle(c.handle));
            azos_caps::cap_store::get(me, cap, CapPerms::READ) != Ok(res)
        })
    {
        -5
    } else {
        1
    };
    // Answer either way, so the caller returns: words, and one capability.
    let mut r = MsgDesc { version: MSG_VERSION, n_words: v2_words() as u8, ..MsgDesc::default() };
    for (k, w) in r.words.iter_mut().take(v2_words()).enumerate() {
        *w = 0x200 + k as u64;
    }
    if azos_limits::IPC_MSG_MAX_CAPS > 0 {
        if let Some(c) = azos_caps::cap_store::grant::<Shm>(me, CapPerms::RW_DELEGATE, V2_RSP_RES) {
            r.n_caps = 1;
            r.caps[0] = CapDesc { handle: c.raw().0, mode: CAP_MODE_MOVE, _pad: 0, rights: 0, expiry_ns: 0 };
        }
    }
    let rc = dispatch(SYS_IPC_REPLY, [h as u64, &r as *const MsgDesc as u64, 0, 0, 0, 0], &mut out);
    V2_SERVER.store(if rc != 0 { -6 } else { step }, Ordering::Release);
}

fn v2_client(_: usize) {
    let me = azos_sched::current_task_tid();
    let wd = CapPerms::from_bits_truncate(CapPerms::WRITE.bits() | CapPerms::DUP.bits());
    let Some(ep) = azos_ipc::endpoint::endpoint_named_cap(me, wd, V2_EP) else {
        V2_CLIENT.store(-1, Ordering::Release);
        return;
    };
    let mut out = SyscallOut::new();
    let badged = dispatch(SYS_CAP_DERIVE, [ep.raw().0 as u64, wd.bits() as u64, V2_BADGE, 0, 0, 0], &mut out);
    if badged <= 0 {
        V2_CLIENT.store(-2, Ordering::Release);
        return;
    }
    let mut m = MsgDesc { version: MSG_VERSION, n_words: v2_words() as u8, n_caps: v2_caps() as u8, ..MsgDesc::default() };
    for (k, w) in m.words.iter_mut().take(v2_words()).enumerate() {
        *w = 0x100 + k as u64;
    }
    for (c, res) in m.caps.iter_mut().zip(V2_REQ_RES).take(v2_caps()) {
        let Some(cap) = azos_caps::cap_store::grant::<Shm>(me, CapPerms::RW_DELEGATE, res) else {
            V2_CLIENT.store(-3, Ordering::Release);
            return;
        };
        *c = CapDesc { handle: cap.raw().0, mode: CAP_MODE_MOVE, _pad: 0, rights: 0, expiry_ns: 0 };
    }
    let rc = dispatch(SYS_IPC_CALL, [badged as u64, &mut m as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out);
    let step = if rc != 0 {
        -4
    } else if m.n_words as usize != v2_words()
        || m.words.iter().take(v2_words()).enumerate().any(|(k, &w)| w != 0x200 + k as u64)
    {
        -5
    } else if azos_limits::IPC_MSG_MAX_CAPS > 0 && {
        let cap: azos_caps::cap::Cap<Shm> = azos_caps::cap::Cap::from_raw(azos_abi::cap::CapHandle(m.caps[0].handle));
        m.n_caps != 1 || azos_caps::cap_store::get(me, cap, CapPerms::READ) != Ok(V2_RSP_RES)
    } {
        -6
    } else {
        1
    };
    V2_CLIENT.store(step, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn ipc_v2_call_carries_caps_words_and_badge() {
        if !azos_caps::cap::SLOT_EXT {
            return Err("Kconfig CAP_SLOT_EXT is off in this ktest kernel: nothing can be badged");
        }
        azos_sched::task_create_affinity("n11b-v2-srv", v2_server, 0, PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || V2_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("n11b-v2-cli", v2_client, 0, PRIO, -1);
        crate::ktest::wait("the caller never returned", || V2_CLIENT.load(Ordering::Acquire) != NOT_YET)?;
        crate::ktest::wait("the server never finished", || V2_SERVER.load(Ordering::Acquire) != NOT_YET)?;
        match V2_SERVER.load(Ordering::Acquire) {
            1 => {}
            -1 => return Err("the server could not claim its endpoint"),
            -2 => return Err("the v2 accept took no call"),
            -3 => return Err("the server did not see the call's badge"),
            -4 => return Err("the server did not get every inline word"),
            -5 => return Err("the capabilities did not land in the server's table"),
            _ => return Err("the v2 reply was refused"),
        }
        match V2_CLIENT.load(Ordering::Acquire) {
            1 => Ok(()),
            -1 => Err("the caller got no endpoint capability"),
            -2 => Err("the badged mint was refused"),
            -3 => Err("the caller could not grant itself the capabilities to send"),
            -4 => Err("the v2 call was not answered"),
            -5 => Err("the caller did not get every answer word"),
            _ => Err("the answer's capability did not land in the caller's table"),
        }
    }
}

// ── A v2 call taken by a v1 accept ──────────────────────────
//
// * `ipc_v2_call_refused_by_v1_accept`: a caller makes a descriptor-form
//   call with every inline word the build allows and two capabilities (the
//   first MOVE, the second DUP, no `MSG_KEEP`; or `IPC_MSG_MAX_CAPS`, if
//   fewer), more than the registers name, to a server that accepts with the
//   register form. The accept refuses it, the call
//   returns `MsgForm`, the caller holds exactly what it held before (the
//   MOVE one back, the DUP one once: FX3) and the server neither saw the
//   call nor holds any of them. Counted by table occupancy: the Shm
//   kind is packed, so a by-resource presence test always answers no.
//   A v1 call then releases the server, which must see only that one.
//   Canary `canary=ipc-v1-takes-v2`: the v1 accept takes the v2 call (its
//   first four words and first capability), `not ok`.

const V1A_EP: &[u8] = b"n11c.v1a";
const V1A_RES: [u32; 2] = [0x5201, 0x5202];
const V1A_RELEASE: u64 = 0x11C;
static V1A_READY: AtomicBool = AtomicBool::new(false);
/// 1 = the server saw only the v1 call and holds none of the caller's
/// capabilities; a negative step where it did not.
static V1A_SERVER: AtomicI64 = AtomicI64::new(NOT_YET);
/// 1 = refused with `MsgForm` and both capabilities back; else a step.
static V1A_CLIENT: AtomicI64 = AtomicI64::new(NOT_YET);

fn v1a_server(_: usize) {
    if !serve(V1A_EP) {
        V1A_SERVER.store(-1, Ordering::Release);
        return;
    }
    let me = azos_sched::current_task_tid();
    let base = azos_caps::cap_store::occupied(me);
    V1A_READY.store(true, Ordering::Release);
    let mut out = SyscallOut::new();
    let mut step = 1;
    // At most two calls: the v2 one (only under the canary) and the release.
    for _ in 0..2 {
        let h = dispatch(SYS_IPC_ACCEPT, [0; 6], &mut out);
        if h < 0 {
            V1A_SERVER.store(-2, Ordering::Release);
            return;
        }
        let w0 = out.regs[1];
        // Answer either way, so its caller returns.
        dispatch(SYS_IPC_REPLY, [h as u64, 0, w0, 0, 0, 0], &mut out);
        if w0 == V1A_RELEASE {
            break;
        }
        step = -3;
    }
    if step == 1 && azos_caps::cap_store::occupied(me) != base {
        step = -4;
    }
    V1A_SERVER.store(step, Ordering::Release);
}

fn v1a_client(_: usize) {
    let me = azos_sched::current_task_tid();
    let Some(ep) = client_cap(V1A_EP) else {
        V1A_CLIENT.store(-1, Ordering::Release);
        return;
    };
    // More words than a register-form accept names (and two capabilities
    // where the build allows them): a call it must refuse.
    let n = v2_caps();
    let nw = azos_limits::IPC_MSG_INLINE_WORDS as usize;
    let mut m = MsgDesc { version: MSG_VERSION, n_words: nw as u8, n_caps: n as u8, ..MsgDesc::default() };
    for (k, w) in m.words.iter_mut().take(nw).enumerate() {
        *w = 0x100 + k as u64;
    }
    for (k, (c, res)) in m.caps.iter_mut().zip(V1A_RES).take(n).enumerate() {
        let Some(cap) = azos_caps::cap_store::grant::<Shm>(me, CapPerms::RW_DELEGATE, res) else {
            V1A_CLIENT.store(-2, Ordering::Release);
            return;
        };
        let mode = if k == 0 { CAP_MODE_MOVE } else { CAP_MODE_DUP };
        *c = CapDesc { handle: cap.raw().0, mode, _pad: 0, rights: 0, expiry_ns: 0 };
    }
    let before = azos_caps::cap_store::occupied(me);
    let mut out = SyscallOut::new();
    let rc = dispatch(SYS_IPC_CALL, [ep, &mut m as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out);
    let step = if rc != Status::MsgForm.to_syscall_ret() {
        -3
    } else if azos_caps::cap_store::occupied(me) != before {
        -4
    } else {
        1
    };
    // Release the server with a v1 call, whatever happened above.
    let _ = dispatch(SYS_IPC_CALL, [ep, 0, V1A_RELEASE, 0, 0, 0], &mut out);
    V1A_CLIENT.store(step, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn ipc_v2_call_refused_by_v1_accept() {
        azos_sched::task_create_affinity("n11c-v1a-srv", v1a_server, 0, PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || V1A_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("n11c-v1a-cli", v1a_client, 0, PRIO, -1);
        crate::ktest::wait("the caller never returned", || V1A_CLIENT.load(Ordering::Acquire) != NOT_YET)?;
        crate::ktest::wait("the server never finished", || V1A_SERVER.load(Ordering::Acquire) != NOT_YET)?;
        match V1A_CLIENT.load(Ordering::Acquire) {
            1 => {}
            -1 => return Err("the caller got no endpoint capability"),
            -2 => return Err("the caller could not grant itself the capabilities to send"),
            -3 => return Err("the v2 call was not refused with -EMSGFORM"),
            _ => return Err("the caller does not hold exactly its capabilities again (a MOVE lost, or a DUP twice)"),
        }
        match V1A_SERVER.load(Ordering::Acquire) {
            1 => Ok(()),
            -1 => Err("the server could not claim its endpoint"),
            -2 => Err("the v1 accept took no call"),
            -3 => Err("the v1 accept took the v2 call"),
            _ => Err("the server holds a capability of the refused call"),
        }
    }
}

// ── A refused v2 call whose caller dies before it collects (FX3) ───────────
//
// * `ipc_v2_refused_call_caps_revoked_on_caller_exit`: a caller moves its
//   capabilities to a server and queues a v2 call (the kernel calls the
//   syscall makes, without its collect), the server's v1 accept refuses it,
//   and the caller exits without collecting. The exit sweep must revoke
//   every capability from the server's table: the server never accepted the
//   call. A v1 call then releases the server. With the sweep blind to a
//   refused call (before FX3), the capabilities stay until the server
//   exits, and the wait for its table times out: `not ok`.

const V1X_EP: &[u8] = b"fx3.v1x";
const V1X_RES: [u32; 2] = [0x5301, 0x5302];
const V1X_RELEASE: u64 = 0xF3;
static V1X_READY: AtomicBool = AtomicBool::new(false);
static V1X_SERVER_TID: AtomicU32 = AtomicU32::new(0);
/// The server's table occupancy with its endpoint claimed.
static V1X_BASE: AtomicUsize = AtomicUsize::new(0);
/// 1 = the call was refused and the caller is leaving; else a step.
static V1X_CLIENT: AtomicI64 = AtomicI64::new(NOT_YET);
/// 1 = the server took only the release call; else a step.
static V1X_SERVER: AtomicI64 = AtomicI64::new(NOT_YET);

fn v1x_server(_: usize) {
    if !serve(V1X_EP) {
        V1X_SERVER.store(-1, Ordering::Release);
        return;
    }
    let me = azos_sched::current_task_tid();
    V1X_BASE.store(azos_caps::cap_store::occupied(me), Ordering::Release);
    V1X_SERVER_TID.store(me, Ordering::Release);
    V1X_READY.store(true, Ordering::Release);
    let mut out = SyscallOut::new();
    let h = dispatch(SYS_IPC_ACCEPT, [0; 6], &mut out);
    if h < 0 {
        V1X_SERVER.store(-2, Ordering::Release);
        return;
    }
    let w0 = out.regs[1];
    dispatch(SYS_IPC_REPLY, [h as u64, 0, w0, 0, 0, 0], &mut out);
    V1X_SERVER.store(if w0 == V1X_RELEASE { 1 } else { -3 }, Ordering::Release);
}

fn v1x_client(_: usize) {
    use azos_caps::cap_store::{self, CapXfer};
    use azos_ipc::fastcall::{self, Payload, V2_CAPS};
    let (idx, me) = azos_sched::current_task_slot().unwrap_or((usize::MAX, 0));
    let dest = client_cap(V1X_EP).and_then(|ep| azos_ipc::endpoint::endpoint_resolve(me, ep as u32).ok());
    let Some(dest) = dest else {
        V1X_CLIENT.store(-1, Ordering::Release);
        return;
    };
    let n = v2_caps().min(V2_CAPS);
    let mut xs = [CapXfer::new(azos_abi::cap::CapHandle(0), false); 2];
    for (x, res) in xs.iter_mut().zip(V1X_RES).take(n) {
        let Some(cap) = cap_store::grant::<Shm>(me, CapPerms::RW_DELEGATE, res) else {
            V1X_CLIENT.store(-2, Ordering::Release);
            return;
        };
        x.handle = cap.raw();
    }
    // What `sys_ipc_call_v2` does before it waits: move, then publish.
    let mut got = [azos_abi::cap::CapHandle(0); 2];
    if cap_store::move_caps(me, dest.owner, &xs[..n], false, &mut got[..n]).is_err() {
        V1X_CLIENT.store(-3, Ordering::Release);
        return;
    }
    let mut p = Payload::EMPTY;
    p.n_words = 1;
    p.words[0] = 0xF30;
    p.n_caps = n as u8;
    for (c, h) in p.caps.iter_mut().zip(got.iter()).take(n) {
        *c = h.0;
    }
    let words = [0xF30, 0, 0, 0];
    let moved = got[0].0;
    let Some(h) = fastcall::call_v2_msg(idx, me, dest, words, moved, false, 0, &p, false) else {
        V1X_CLIENT.store(-4, Ordering::Release);
        return;
    };
    azos_sched::scheduler::fast_ipc_call_handoff(dest.owner, h);
    // Wait for the refusal, then leave WITHOUT collecting it.
    for _ in 0..1000 {
        if fastcall::wait_state(h, me) == azos_ipc::FastIpcWait::Ready {
            V1X_CLIENT.store(1, Ordering::Release);
            return;
        }
        sleep_ms(1);
    }
    V1X_CLIENT.store(-5, Ordering::Release);
}

fn v1x_release(_: usize) {
    let Some(ep) = client_cap(V1X_EP) else { return };
    let mut out = SyscallOut::new();
    let _ = dispatch(SYS_IPC_CALL, [ep, 0, V1X_RELEASE, 0, 0, 0], &mut out);
}

azos_ktest::ktest_late! {
    fn ipc_v2_refused_call_caps_revoked_on_caller_exit() {
        azos_sched::task_create_affinity("fx3-v1x-srv", v1x_server, 0, PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || V1X_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("fx3-v1x-cli", v1x_client, 0, PRIO, -1);
        crate::ktest::wait("the caller never left", || V1X_CLIENT.load(Ordering::Acquire) != NOT_YET)?;
        match V1X_CLIENT.load(Ordering::Acquire) {
            1 => {}
            -1 => return Err("the caller got no endpoint destination"),
            -2 => return Err("the caller could not grant itself the capabilities to send"),
            -3 => return Err("the capabilities did not move to the server"),
            -4 => return Err("the v2 call was not queued"),
            _ => return Err("the v1 accept did not refuse the v2 call"),
        }
        let srv = V1X_SERVER_TID.load(Ordering::Acquire);
        let base = V1X_BASE.load(Ordering::Acquire);
        let swept = crate::ktest::wait("the server still holds the refused call's capabilities after its caller exited", || {
            azos_caps::cap_store::occupied(srv) == base
        });
        azos_sched::task_create_affinity("fx3-v1x-rel", v1x_release, 0, PRIO, -1);
        crate::ktest::wait("the server never finished", || V1X_SERVER.load(Ordering::Acquire) != NOT_YET)?;
        swept?;
        match V1X_SERVER.load(Ordering::Acquire) {
            1 => Ok(()),
            -1 => Err("the server could not claim its endpoint"),
            -2 => Err("the v1 accept took no call"),
            _ => Err("the v1 accept took the v2 call"),
        }
    }
}

// ── N7g: the call's wait-graph edge ─────────────────────────────────────────

const WG_EP: &[u8] = b"n7g.pi";
/// A low-priority server (past RT_PRIORITY_THRESHOLD) and an RT client.
const WG_SERVER_PRIO: u32 = azos_sched::task::RT_PRIORITY_THRESHOLD + 8;
const WG_CLIENT_PRIO: u32 = 4;
static WG_READY: AtomicBool = AtomicBool::new(false);
static WG_SERVING: AtomicU32 = AtomicU32::new(u32::MAX);
static WG_AFTER: AtomicU32 = AtomicU32::new(u32::MAX);
static WG_RC: AtomicI64 = AtomicI64::new(NOT_YET);

fn wg_server(_: usize) {
    if !serve(WG_EP) {
        return;
    }
    WG_READY.store(true, Ordering::Release);
    let me = azos_sched::current_task_tid();
    let mut out = SyscallOut::new();
    let h = dispatch(SYS_IPC_ACCEPT, [0; 6], &mut out);
    if h < 0 {
        return;
    }
    // Serving: the client's edge holds the boost.
    WG_SERVING.store(azos_sched::task_priority(me).unwrap_or(u32::MAX), Ordering::Release);
    let w0 = out.regs[1];
    dispatch(SYS_IPC_REPLY, [h as u64, 0, w0 + 1, 0, 0, 0], &mut out);
    WG_AFTER.store(azos_sched::task_priority(me).unwrap_or(u32::MAX), Ordering::Release);
}

fn wg_client(_: usize) {
    let Some(cap) = client_cap(WG_EP) else {
        WG_RC.store(-12345, Ordering::Release);
        return;
    };
    let mut out = SyscallOut::new();
    let rc = dispatch(SYS_IPC_CALL, [cap, 0, 0x7A, 0, 0, 0], &mut out);
    WG_RC.store(rc, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn waitgraph_ipc_call_boosts_server() {
        azos_sched::task_create_affinity("n7g-srv", wg_server, 0, WG_SERVER_PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || WG_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("n7g-cli", wg_client, 0, WG_CLIENT_PRIO, -1);
        crate::ktest::wait("the call was never answered", || WG_RC.load(Ordering::Acquire) != NOT_YET)?;
        crate::ktest::wait("the server never sampled after its reply",
            || WG_AFTER.load(Ordering::Acquire) != u32::MAX)?;
        if WG_RC.load(Ordering::Acquire) != 0x7B {
            Err("the call returned something other than the server's answer")
        } else if WG_SERVING.load(Ordering::Acquire) > WG_CLIENT_PRIO {
            Err("no boost: the server served below its RT client's priority")
        } else if WG_AFTER.load(Ordering::Acquire) != WG_SERVER_PRIO {
            Err("not restored: the server kept the boost after its reply")
        } else {
            Ok(())
        }
    }
}
