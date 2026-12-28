// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! IPC fast path (Kconfig `IPC_FASTPATH`) on every ISA.
//! Kernel tasks call `azos_syscall::fastpath::entry`, as each ISA's trap entry does,
//! over their own register file, and fall back to `syscall_dispatch_out`.
//! `ipc_fastpath_taken_when_parked` requires all `ROUNDS` answers to be correct.
//! On one hart, at least `ROUNDS / 2` calls and `ROUNDS / 2` replies must take the fast path.
//! A tick in a hand-off's enqueue can leave the peer runnable, so the ordinary path answers that call.
//! The server's first call is its ordinary accept, from the deposit.
//! Canary `canary=ipc-force-slow`: the fast path is off for the boot, answers stay right,
//! and the counters do not move: `not ok`.
//! `ipc_fastpath_switches_directly_beside_a_reservation`: the same exchange beside a blocked
//! task holding a reservation on that hart switches directly, once no other task waits for the hart.
//! Canary `canary=ipc-direct-resv` refuses it.
//! `ipc_fastpath_not_taken_when_calls_queued`: two callers call a server that is asleep, not
//! in its accept, so the calls queue and a fast reply would jump the second call.
//! Answers stay right and no counter moves. With `IPC_FASTPATH` compiled out, both are Ok at once.
//! `ipc_resolve_cache_follows_revoke_and_reown` (Kconfig `IPC_RESOLVE_CACHE`): a cached
//! destination follows its endpoint to a new owner, and a call through a revoked capability
//! is refused after a cached hit, on either path.
//! Resume points (Kconfig `IPC_FASTPATH_RESUME`): `ipc_fastpath_resumes_at_the_point` finishes
//! a parked peer's syscall at its resume point, both ways. A task parked with a point that
//! something else wakes resumes where it blocked and spends that point: a killed server,
//! a caller woken with PeerDied when its server dies, or a server woken by an ordinary call.
//! `ipc_fastpath_boosting_call_is_slow_and_boosts`: a call that must boost its server stays
//! on the ordinary path and boosts. `ipc_fastpath_call_edge_is_in_the_graph`: a fast-blocked
//! caller's edge is the one a deadlock walk follows.

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicUsize, Ordering};

use azos_abi::syscall_nr::{SYS_IPC_ACCEPT, SYS_IPC_CALL, SYS_IPC_REPLY, SYS_IPC_REPLY_ACCEPT};
use azos_caps::cap::CapPerms;
use azos_syscall::fastpath::{self, FastResume, IpcRegs};
use azos_syscall::SyscallOut;

use super::hand_offs::HandOffs;

const PRIO: u32 = 12;
/// Client round trips of one exchange in `hit_rounds`.
const ROUNDS: u64 = 16;
/// Exchanges after which a hart another task always waits for is a failure.
const EXCHANGES: u64 = 50;
/// The client's last call.
const LAST: u64 = u64::MAX - 1;

/// Arguments `a0` through `a6` for a kernel task's call, plus whether the call leaves a resume point.
#[repr(C)]
struct Regs([u64; 7], bool);

impl IpcRegs for Regs {
    fn arg(&self, n: usize) -> u64 {
        self.0[n]
    }
    fn set_out(&mut self, n: usize, v: u64) {
        self.0[1 + n] = v;
    }
    fn resume_point(&self) -> FastResume {
        let pc = Self::resume_pc();
        if !self.1 || pc == 0 {
            return FastResume::NONE;
        }
        FastResume { sp: self as *const Regs as usize, pc }
    }
    /// Trampoline address while the boot leaves resume points, or 0 under runtime canary `ipc-resume-off`.
    fn resume_pc() -> usize {
        if fastpath::resume_stub() == 0 {
            return 0;
        }
        ipc_ktest_resume_tramp as *const () as usize
    }
    unsafe fn finish_at(at: usize, a0: i64, out: Option<&[u64; 6]>) {
        // SAFETY: the caller's contract: `at` is the `Regs` of a claimed
        // task's call (see `resume_point`), on its stack, which no CPU runs.
        let r = unsafe { &mut *(at as *mut Regs) };
        r.0[0] = a0 as u64;
        if let Some(out) = out {
            r.0[1..].copy_from_slice(out);
        }
    }
}

/// `num` with arguments `a`, as a trap entry makes the call.
/// The fast path runs when it takes the call, and ordinary dispatch otherwise. Returns `(a0, a0..a6)`.
pub(crate) fn call(num: u64, a: [u64; 6]) -> (i64, [u64; 7]) {
    call_regs(num, a, false)
}

/// A register-form call of `cap` with the word `w`: the answer's first word, or the refusal.
pub(crate) fn call_word(cap: u64, w: u64) -> i64 {
    let (rc, r) = call(SYS_IPC_CALL, [cap, 0, w, 0, 0, 0]);
    if rc == 0 { r[1] as i64 } else { rc }
}

/// Like [`call`], but leaves a resume point when `point` is set.
fn call_regs(num: u64, a: [u64; 6], point: bool) -> (i64, [u64; 7]) {
    let mut r = Regs([a[0], a[1], a[2], a[3], a[4], a[5], 0], point);
    if fastpath::wants(num) {
        if let Some(rc) = fastpath::entry(num, &mut r) {
            return (rc, r.0);
        }
    }
    let regs = azos_sched::UserRegs::default();
    let mut out = SyscallOut::new();
    let rc = azos_syscall::syscall_dispatch_out(num, a[0], a[1], a[2], a[3], a[4], a[5], 0, 0, &regs, &mut out);
    if out.written {
        for (k, v) in out.regs.iter().enumerate() {
            r.0[1 + k] = *v;
        }
    }
    (rc, r.0)
}

/// Waits until server `tid` is parked in its accept. Only that state deposits on the fast path these tests count.
pub(crate) fn until_parked(tid: u32) {
    crate::ktest::until(|| {
        azos_sched::idx_for_tid(tid)
            .is_some_and(|i| azos_sched::scheduler::ipc_fast_parked(i, tid, azos_sched::WaitReason::FastIpcServer(tid)))
    });
}

pub(crate) fn my_slot() -> usize {
    azos_sched::current_task_slot().map_or(usize::MAX, |(i, _)| i)
}

/// Returns endpoint `name` as a client handle with WRITE permission.
pub(crate) fn client_cap(name: &[u8]) -> Option<u64> {
    let me = azos_sched::current_task_tid();
    azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::WRITE, name).map(|c| azos_syscall::caps::seal_handle(azos_sched::current_task_tid(), c.raw()))
}

/// Claims endpoint `name` for this task as the server, with READ permission.
pub(crate) fn serve(name: &[u8]) -> bool {
    let me = azos_sched::current_task_tid();
    azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::READ, name).is_some()
}

struct Hit {
    ep: &'static [u8],
    ready: AtomicBool,
    srv_tid: AtomicU32,
    done: AtomicBool,
    right: AtomicU32,
    calls: AtomicU32,
    replies: AtomicU32,
    served: AtomicBool,
    /// Round trips the client made, but the last.
    sent: AtomicU32,
    /// Hart 0's hand-offs over them ([`HandOffs`]).
    switched: AtomicU32,
    reserved: AtomicU32,
    queued: AtomicU32,
}

impl Hit {
    const fn new(ep: &'static [u8]) -> Self {
        Hit {
            ep,
            ready: AtomicBool::new(false),
            srv_tid: AtomicU32::new(0),
            done: AtomicBool::new(false),
            right: AtomicU32::new(0),
            calls: AtomicU32::new(0),
            replies: AtomicU32::new(0),
            served: AtomicBool::new(false),
            sent: AtomicU32::new(0),
            switched: AtomicU32::new(0),
            reserved: AtomicU32::new(0),
            queued: AtomicU32::new(0),
        }
    }

    fn hand_offs(&self) -> HandOffs {
        HandOffs {
            switched: self.switched.load(Ordering::Acquire),
            reserved: self.reserved.load(Ordering::Acquire),
            queued: self.queued.load(Ordering::Acquire),
        }
    }
}

/// The pinned client's hart.
fn local_hand_offs() -> HandOffs {
    use azos_sched::scheduler::ipc_direct::Refusal;
    use azos_arch::Cpu as _;
    let (switched, refused) = azos_sched::scheduler::ktest_direct_census(azos_arch::ARCH.hart_id());
    HandOffs { switched, reserved: refused[Refusal::Deadline as usize], queued: refused[Refusal::Queued as usize] }
}

const PARKED: usize = 0;
const BESIDE: usize = 1;
static HIT: [Hit; 2] = [Hit::new(b"fp.hit"), Hit::new(b"fp.hit.resv")];

fn hit_server(n: usize) {
    let s = &HIT[n];
    if !serve(s.ep) {
        s.served.store(true, Ordering::Release);
        return;
    }
    let before = fastpath::hits_of(my_slot()).1;
    s.srv_tid.store(azos_sched::current_task_tid(), Ordering::Release);
    s.ready.store(true, Ordering::Release);
    // The server parks in ordinary accept, then uses reply-and-accept until its final reply.
    let (mut h, mut r) = call(SYS_IPC_ACCEPT, [0; 6]);
    while h >= 0 && r[2] != LAST {
        (h, r) = call(SYS_IPC_REPLY_ACCEPT, [h as u64, 0, r[2] + 1, 0, 0, 0]);
    }
    if h >= 0 {
        call(SYS_IPC_REPLY, [h as u64, 0, r[2] + 1, 0, 0, 0]);
    }
    s.replies.store(fastpath::hits_of(my_slot()).1.wrapping_sub(before), Ordering::Release);
    s.served.store(true, Ordering::Release);
}

fn hit_client(n: usize) {
    let s = &HIT[n];
    let Some(cap) = client_cap(s.ep) else {
        s.done.store(true, Ordering::Release);
        return;
    };
    let before = fastpath::hits_of(my_slot()).0;
    until_parked(s.srv_tid.load(Ordering::Acquire));
    let c0 = local_hand_offs();
    for turn in 1..=EXCHANGES {
        for k in 0..ROUNDS {
            let w = 0x500 + k;
            if call_word(cap, w) == (w + 1) as i64 {
                s.right.fetch_add(1, Ordering::AcqRel);
            }
        }
        let c1 = local_hand_offs();
        s.sent.store((turn * ROUNDS) as u32, Ordering::Release);
        s.switched.store(c1.switched.wrapping_sub(c0.switched), Ordering::Release);
        s.reserved.store(c1.reserved.wrapping_sub(c0.reserved), Ordering::Release);
        s.queued.store(c1.queued.wrapping_sub(c0.queued), Ordering::Release);
        if n != BESIDE || s.hand_offs().verdict((turn * ROUNDS) as u32).is_some() {
            break;
        }
        // Another task waited for the hart all along: let it run.
        azos_syscall::sleep::sleep_ms(10);
    }
    call_word(cap, LAST);
    s.calls.store(fastpath::hits_of(my_slot()).0.wrapping_sub(before), Ordering::Release);
    s.done.store(true, Ordering::Release);
}

/// Exchanges of `ROUNDS` round trips between a server and a client of `HIT[n]` on the same hart.
fn hit_rounds(n: usize, cpu: i8) -> Result<&'static Hit, &'static str> {
    let s = &HIT[n];
    // One hart: each side is parked when the other reaches it.
    azos_sched::task_create_affinity("fp-hit-srv", hit_server, n, PRIO, cpu);
    crate::ktest::wait("the server never claimed its endpoint", || s.ready.load(Ordering::Acquire))?;
    azos_sched::task_create_affinity("fp-hit-cli", hit_client, n, PRIO, cpu);
    crate::ktest::wait("the client did not finish its calls",
        || s.done.load(Ordering::Acquire) && s.served.load(Ordering::Acquire))?;
    let sent = s.sent.load(Ordering::Acquire);
    if sent == 0 || s.right.load(Ordering::Acquire) != sent {
        return Err("a call came back with a wrong answer");
    }
    if s.calls.load(Ordering::Acquire) < sent / 2 {
        return Err("the calls to a parked server did not take the fast path");
    }
    if s.replies.load(Ordering::Acquire) < sent / 2 {
        return Err("the replies to a parked client did not take the fast path");
    }
    Ok(s)
}

azos_ktest::ktest_late! {
    fn ipc_fastpath_taken_when_parked() {
        if !fastpath::ENABLED {
            return Ok(());
        }
        hit_rounds(PARKED, 0).map(|_| ())
    }
}

const WORD_EP: &[u8] = b"fp.word";
/// Answers that read as a kernel status, or as negative, when the status shares their register.
const WORDS_LIKE_ERRORS: [u64; 4] = [
    azos_abi::error::Status::PeerDied.to_syscall_ret() as u64,
    azos_abi::error::Status::Deadline.to_syscall_ret() as u64,
    u64::MAX,
    1 << 63,
];
static WORD_SRV_TID: AtomicU32 = AtomicU32::new(0);
static WORD_READY: AtomicBool = AtomicBool::new(false);
static WORD_DONE: AtomicBool = AtomicBool::new(false);
static WORD_WRONG: AtomicU32 = AtomicU32::new(0);

/// Echo two calls for each word, one a path.
fn word_server(_: usize) {
    if !serve(WORD_EP) {
        return;
    }
    WORD_SRV_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    WORD_READY.store(true, Ordering::Release);
    for _ in 0..2 * WORDS_LIKE_ERRORS.len() {
        let (h, r) = call(SYS_IPC_ACCEPT, [0; 6]);
        if h < 0 {
            return;
        }
        call(SYS_IPC_REPLY, [h as u64, 0, r[2], r[3], r[4], r[5]]);
    }
}

fn word_client(_: usize) {
    let Some(cap) = client_cap(WORD_EP) else { return };
    for w in WORDS_LIKE_ERRORS {
        let args = [cap, 0, w, 2, 3, 4];
        until_parked(WORD_SRV_TID.load(Ordering::Acquire));
        let (rc, r) = call(SYS_IPC_CALL, args);
        let mut out = SyscallOut::new();
        let slow = azos_syscall::syscall_dispatch_out(
            SYS_IPC_CALL, args[0], args[1], args[2], args[3], args[4], args[5], 0, 0, &azos_sched::UserRegs::default(), &mut out);
        if (rc, &r[1..5]) != (0, &args[2..]) || (slow, &out.regs[..4]) != (0, &args[2..]) {
            WORD_WRONG.fetch_add(1, Ordering::AcqRel);
        }
    }
    WORD_DONE.store(true, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn ipc_reply_word_not_status() {
        azos_sched::task_create_affinity("fp-word-srv", word_server, 0, PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || WORD_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("fp-word-cli", word_client, 0, PRIO, -1);
        crate::ktest::wait("the calls were not answered", || WORD_DONE.load(Ordering::Acquire))?;
        if WORD_WRONG.load(Ordering::Acquire) != 0 {
            return Err("a word the server sent did not come back whole beside a 0 status");
        }
        Ok(())
    }
}

static RESV_READY: AtomicBool = AtomicBool::new(false);
static RESV_ADMITTED: AtomicBool = AtomicBool::new(false);
static RESV_DONE: AtomicBool = AtomicBool::new(false);
static RESV_GONE: AtomicBool = AtomicBool::new(false);
static RESV_TID: AtomicU32 = AtomicU32::new(0);

/// Stays blocked beside the pair until it is woken. A runnable task would refuse the hand-off as `Queued`, legitimately.
fn resv_holder(_: usize) {
    RESV_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    RESV_READY.store(true, Ordering::Release);
    while !RESV_DONE.load(Ordering::Acquire) {
        azos_sched::wq_block_current();
    }
    if RESV_ADMITTED.load(Ordering::Acquire) {
        azos_sched::rt::withdraw(my_slot(), PRIO);
    }
    RESV_GONE.store(true, Ordering::Release);
}

/// Admits the holder on the exchange hart, which pins it there; `Busy` while it still runs elsewhere.
fn reserve_on(h: usize, cpu: usize) -> bool {
    let r = azos_sched::rt::Reservation {
        runtime_us: 100, period_us: 10_000, deadline_us: 0, cpu_mask: 1u64 << cpu, band: false, level: PRIO,
    };
    let mut admitted = false;
    crate::ktest::until(|| match azos_sched::rt::reserve(h, r) {
        Err(azos_sched::rt_core::Refusal::Busy) => false,
        res => {
            admitted = res.is_ok();
            true
        }
    });
    admitted && azos_sched::rt::task_reservation(h).is_some()
}

fn beside_a_reservation(cpu: i8) -> Result<(), &'static str> {
    if !RESV_ADMITTED.load(Ordering::Acquire) {
        return Err("the holder's reservation was not admitted on the exchange hart");
    }
    let s = hit_rounds(BESIDE, cpu)?;
    let (sent, seen) = (s.sent.load(Ordering::Acquire), s.hand_offs());
    let verdict = seen.verdict(sent).unwrap_or(Err("another task waited for the hart at every hand-off"));
    if verdict.is_err() {
        azos_records::kprintln!("# beside a reservation: {} round trips, {:?}", sent, seen);
    }
    verdict
}

azos_ktest::ktest_late! {
    fn ipc_fastpath_switches_directly_beside_a_reservation() {
        if !fastpath::ENABLED {
            return Ok(());
        }
        let mut current = [(0, 0, [0; 8]); azos_sched::MAX_CPUS];
        azos_sched::current_snapshot(&mut current);
        let online = (0..azos_percpu::nr_cpu_ids().min(current.len()).min(64)).filter(|&cpu| azos_percpu::cpu_online(cpu));
        let cpu = super::hand_offs::exchange_cpu(online.map(|cpu| {
            let tid = current[cpu].0;
            (cpu, tid == 0 || azos_sched::task_priority(tid) == Some(azos_sched::IDLE_PRIORITY))
        }));
        let h = azos_sched::task_create_affinity("fp-resv", resv_holder, 0, PRIO, cpu as i8);
        crate::ktest::wait("the reservation holder never started", || RESV_READY.load(Ordering::Acquire))?;
        RESV_ADMITTED.store(reserve_on(h, cpu), Ordering::Release);
        let verdict = beside_a_reservation(cpu as i8);
        RESV_DONE.store(true, Ordering::Release);
        let tid = RESV_TID.load(Ordering::Acquire);
        azos_sched::wq_wake_by_tid(tid);
        crate::ktest::wait("the reservation holder did not exit",
            || RESV_GONE.load(Ordering::Acquire) && azos_sched::idx_for_tid(tid).is_none())?;
        verdict
    }
}


const Q_EP: &[u8] = b"fp.queued";
static Q_READY: AtomicBool = AtomicBool::new(false);
static Q_SERVED: AtomicBool = AtomicBool::new(false);
static Q_QUEUED: AtomicUsize = AtomicUsize::new(0);
static Q_RIGHT: AtomicU32 = AtomicU32::new(0);
static Q_CALL_HITS: AtomicU32 = AtomicU32::new(0);
static Q_REPLY_HITS: AtomicI64 = AtomicI64::new(-1);
static Q_DONE: AtomicUsize = AtomicUsize::new(0);

fn q_server(_: usize) {
    if !serve(Q_EP) {
        Q_SERVED.store(true, Ordering::Release);
        return;
    }
    let before = fastpath::hits_of(my_slot()).1;
    Q_READY.store(true, Ordering::Release);
    // Asleep, not in the accept: the calls cannot find it parked and queue.
    crate::ktest::until(|| Q_QUEUED.load(Ordering::Acquire) >= 2 && azos_ipc::fastcall::census().0 >= 2);
    let (h, r) = call(SYS_IPC_ACCEPT, [0; 6]);
    if h >= 0 {
        // The second call is queued: the fast reply must not jump it.
        let (h2, r2) = call(SYS_IPC_REPLY_ACCEPT, [h as u64, 0, r[2] + 1, 0, 0, 0]);
        if h2 >= 0 {
            call(SYS_IPC_REPLY, [h2 as u64, 0, r2[2] + 1, 0, 0, 0]);
        }
    }
    Q_REPLY_HITS.store(i64::from(fastpath::hits_of(my_slot()).1.wrapping_sub(before)), Ordering::Release);
    Q_SERVED.store(true, Ordering::Release);
}

fn q_client(k: usize) {
    let Some(cap) = client_cap(Q_EP) else {
        Q_DONE.fetch_add(1, Ordering::AcqRel);
        return;
    };
    let before = fastpath::hits_of(my_slot()).0;
    Q_QUEUED.fetch_add(1, Ordering::AcqRel);
    let w = 0x700 + k as u64;
    if call_word(cap, w) == (w + 1) as i64 {
        Q_RIGHT.fetch_add(1, Ordering::AcqRel);
    }
    Q_CALL_HITS.fetch_add(fastpath::hits_of(my_slot()).0.wrapping_sub(before), Ordering::AcqRel);
    Q_DONE.fetch_add(1, Ordering::AcqRel);
}

azos_ktest::ktest_late! {
    fn ipc_fastpath_not_taken_when_calls_queued() {
        if !fastpath::ENABLED {
            return Ok(());
        }
        azos_sched::task_create_affinity("fp-q-srv", q_server, 0, PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || Q_READY.load(Ordering::Acquire))?;
        for k in 0..2 {
            azos_sched::task_create_affinity("fp-q-cli", q_client, k, PRIO, -1);
        }
        crate::ktest::wait("a caller was not answered",
            || Q_DONE.load(Ordering::Acquire) == 2 && Q_SERVED.load(Ordering::Acquire))?;
        if Q_RIGHT.load(Ordering::Acquire) != 2 {
            return Err("a call came back with a wrong answer");
        }
        if Q_CALL_HITS.load(Ordering::Acquire) != 0 {
            return Err("a call to a server that was not parked took the fast path");
        }
        if Q_REPLY_HITS.load(Ordering::Acquire) != 0 {
            return Err("a reply with a call still queued took the fast path");
        }
        Ok(())
    }
}

// The client calls server A twice: a miss that stores the destination, then a hit.
// A answers the stop word, orphans the endpoint as a supervised driver's exit does, and ends.
// Server B claims it. Later calls on the same capability, and on the destination still cached
// for A, must reach B. After a cached hit, revoking the capability must refuse the next call.
// Canary `canary=ipc-force-slow` leaves the fast path off. The resolve cache still serves the call arm.

const RC_EP: &[u8] = b"fp.rcache";
/// The word that ends a server: answered with itself.
const RC_STOP: u64 = 0x5709;
static RC_A_READY: AtomicBool = AtomicBool::new(false);
/// The endpoint's current owner, published before its `_READY`.
static RC_SRV_TID: AtomicU32 = AtomicU32::new(0);
static RC_A_GONE: AtomicBool = AtomicBool::new(false);
static RC_B_READY: AtomicBool = AtomicBool::new(false);
static RC_B_GONE: AtomicBool = AtomicBool::new(false);
static RC_DONE: AtomicBool = AtomicBool::new(false);
/// The client's verdict: 0 passed, else the step that failed (`RC_WHY`).
static RC_FAIL: AtomicUsize = AtomicUsize::new(usize::MAX);
const RC_WHY: [&str; 10] = [
    "",
    "the client got no capability to the endpoint",
    "a call to the first server came back with a wrong answer",
    "the resolve cache did not keep the client's destination",
    "the first server did not answer its stop word",
    "the first server did not hand its endpoint on",
    "a call after the endpoint changed owner did not reach the new owner",
    "a call through a revoked capability was not refused",
    "the client got no second capability to stop the new owner",
    "the new owner did not answer its stop word",
];

/// Serve `RC_EP` (claimed), answering `w + add`, until `RC_STOP`.
fn rc_serve(add: u64) {
    let (mut h, mut r) = call(SYS_IPC_ACCEPT, [0; 6]);
    while h >= 0 {
        if r[2] == RC_STOP {
            call(SYS_IPC_REPLY, [h as u64, 0, RC_STOP, 0, 0, 0]);
            return;
        }
        (h, r) = call(SYS_IPC_REPLY_ACCEPT, [h as u64, 0, r[2] + add, 0, 0, 0]);
    }
}

fn rc_server_a(_: usize) {
    if serve(RC_EP) {
        RC_SRV_TID.store(azos_sched::current_task_tid(), Ordering::Release);
        RC_A_READY.store(true, Ordering::Release);
        rc_serve(1);
        // Kept for a successor, as a supervised driver's exit keeps it.
        azos_ipc::endpoint::endpoint_orphan_all(azos_sched::current_task_tid());
    }
    RC_A_GONE.store(true, Ordering::Release);
}

fn rc_server_b(_: usize) {
    if serve(RC_EP) {
        RC_SRV_TID.store(azos_sched::current_task_tid(), Ordering::Release);
        RC_B_READY.store(true, Ordering::Release);
        rc_serve(2);
    }
    RC_B_GONE.store(true, Ordering::Release);
}

/// True when both calls to `cap` are answered with the word plus `add`.
fn rc_calls(cap: u64, base: u64, add: u64) -> bool {
    (0..2).all(|k| call_word(cap, base + k) == (base + k + add) as i64)
}

/// Runs the client's steps. `Err(k)` is the step that failed.
fn rc_steps() -> Result<(), usize> {
    use azos_ipc::endpoint::resolve_cache;
    let cap = client_cap(RC_EP).ok_or(1usize)?;
    let me = azos_sched::current_task_tid();
    // The cache keeps the opened handle, not the word this task holds.
    let held = azos_syscall::caps::open_handle(me, cap).map_err(|_| 1usize)?;
    let kept = || !resolve_cache::ENABLED || resolve_cache::cached(my_slot()) == Some((me, held.to_word()));
    until_parked(RC_SRV_TID.load(Ordering::Acquire));
    if !rc_calls(cap, 0x900, 1) {
        return Err(2);
    }
    if !kept() {
        return Err(3);
    }
    if call_word(cap, RC_STOP) != RC_STOP as i64 {
        return Err(4);
    }
    // The test body starts B once A is gone.
    if !crate::ktest::until(|| RC_B_READY.load(Ordering::Acquire)) {
        return Err(5);
    }
    until_parked(RC_SRV_TID.load(Ordering::Acquire));
    if !rc_calls(cap, 0xA00, 2) || !kept() {
        return Err(6);
    }
    azos_caps::cap_store::revoke(me, azos_caps::cap::Cap::<azos_caps::cap::targets::Endpoint>::from_raw(held));
    if call_word(cap, 0xB00) != -1 {
        return Err(7);
    }
    let stop = client_cap(RC_EP).ok_or(8usize)?;
    if call_word(stop, RC_STOP) != RC_STOP as i64 {
        return Err(9);
    }
    Ok(())
}

fn rc_client(_: usize) {
    RC_FAIL.store(rc_steps().err().unwrap_or(0), Ordering::Release);
    RC_DONE.store(true, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn ipc_resolve_cache_follows_revoke_and_reown() {
        azos_sched::task_create_affinity("rc-srv-a", rc_server_a, 0, PRIO, 0);
        crate::ktest::wait("the first server never claimed its endpoint", || RC_A_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("rc-cli", rc_client, 0, PRIO, 0);
        // A client that gave up stops nobody: its step is the verdict.
        crate::ktest::wait("the first server did not stop",
            || RC_A_GONE.load(Ordering::Acquire) || RC_DONE.load(Ordering::Acquire))?;
        if let k @ 1..=4 = RC_FAIL.load(Ordering::Acquire) {
            return Err(RC_WHY[k]);
        }
        azos_sched::task_create_affinity("rc-srv-b", rc_server_b, 0, PRIO, 0);
        crate::ktest::wait("the client did not finish its calls", || RC_DONE.load(Ordering::Acquire))?;
        match RC_FAIL.load(Ordering::Acquire) {
            0 => {}
            k => return Err(RC_WHY.get(k).copied().unwrap_or("the client failed")),
        }
        crate::ktest::wait("the new owner did not stop", || RC_B_GONE.load(Ordering::Acquire))?;
        Ok(())
    }
}

// When a fast hand-off leaves a resume point, its saved stack pointer refers to the task's `Regs`.
// The claim writes the result there and starts the task at `ipc_ktest_resume_tramp`,
// on a stack under those `Regs`. `ipc_ktest_resumed` runs the `rcall` continuation and exits.
// Resumed where it blocked, the call returns and `rcall` runs that same continuation.
// `at` says which way it ran, and the test reads `ipc_fast_resume_held` for a spent point.
// `ipc_fastpath_resumes_at_the_point`: the caller's first call leaves a point and the server's
// fast reply finishes it. The server's reply-and-accept leaves one, and the caller's second call finishes it.
// Canary `canary=ipc-resume-off` leaves no point, and `canary=ipc-force-slow` skips the fast path.
// Answers stay right and nothing starts at a point.
// The fast path may decline a call, so a missed point is retried a few times on the pair's own endpoint.
// A wrong answer fails the test at once.
// `ipc_fastpath_resume_point_kill`: a server parked with a point is force-stopped and resumes where it blocked,
// its point spent, and its call ends.
// In `ipc_fastpath_resume_point_drain`, the server exits without answering. The caller resumes
// where it blocked, has spent its resume point, and receives PeerDied.
// `ipc_fastpath_resume_point_ordinary_call`: the arm's own code, not the fast path, wakes a server parked
// with a point. It resumes where it blocked, its point spent, and its accept returns that call.
// Canary `canary=ipc-resume-stale` keeps the point when a task resumes where it blocked.
// That turns the kill, drain, and ordinary-call tests red.
// `ipc-resume-off` and `ipc-force-slow` turn those three red: no task parks with a point, so the precondition fails.

/// Continuation once a call returns: argument, `a0`, `a0` through `a6`, and whether it resumed at the point.
type Cont = fn(usize, i64, [u64; 7], bool);

/// Per task slot, the continuation for that task's pending `rcall` and its argument.
static CONT: [AtomicUsize; azos_limits::MAX_TASKS] = [const { AtomicUsize::new(0) }; azos_limits::MAX_TASKS];
static CONT_ARG: [AtomicUsize; azos_limits::MAX_TASKS] = [const { AtomicUsize::new(0) }; azos_limits::MAX_TASKS];

/// Calls `num` with `a` and leaves a resume point. `cont` runs with the result whichever way the call ends.
fn rcall(num: u64, a: [u64; 6], cont: Cont, arg: usize) {
    let slot = my_slot();
    if let (Some(c), Some(x)) = (CONT.get(slot), CONT_ARG.get(slot)) {
        c.store(cont as usize, Ordering::Release);
        x.store(arg, Ordering::Release);
    }
    let (rc, r) = call_regs(num, a, true);
    cont(arg, rc, r, false);
}

// A resume point starts here: `sp` is the call's `Regs` and becomes the argument.
// The stack continues below those registers, 16-byte aligned.
#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    ".global ipc_ktest_resume_tramp",
    ".balign 4",
    "ipc_ktest_resume_tramp:",
    "    mv   a0, sp",
    "    andi sp, sp, -16",
    "    call ipc_ktest_resumed",
    "    unimp",
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl ipc_ktest_resume_tramp",
    ".balign 4",
    "ipc_ktest_resume_tramp:",
    "    mov  x0, sp",
    "    and  x9, x0, #~15",
    "    mov  sp, x9",
    "    bl   ipc_ktest_resumed",
    "    brk  #0",
);
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl ipc_ktest_resume_tramp",
    "ipc_ktest_resume_tramp:",
    "    mov  rdi, rsp",
    "    and  rsp, -16",
    "    call ipc_ktest_resumed",
    "    ud2",
);

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("ipc_ktest_resume_tramp: no trampoline for this ISA");

unsafe extern "C" {
    fn ipc_ktest_resume_tramp();
}

/// A task started at its resume point runs what its call's return would have reached.
/// It reaps the zombie the switch would and turns interrupts on as the hand-off left them.
/// It then runs the continuation and exits.
/// Frames above this stack are abandoned.
#[unsafe(no_mangle)]
extern "C" fn ipc_ktest_resumed(regs: *const Regs) -> ! {
    azos_sched::scheduler::azos_ipc_fast_resumed();
    {
        use azos_arch::Interrupts as _;
        azos_arch::ARCH.enable_all();
    }
    // SAFETY: the `Regs` the claim wrote, in this task's abandoned frames,
    // above this stack.
    let r = unsafe { (*regs).0 };
    let slot = my_slot();
    let cont = CONT.get(slot).map_or(0, |c| c.load(Ordering::Acquire));
    let arg = CONT_ARG.get(slot).map_or(0, |x| x.load(Ordering::Acquire));
    if cont != 0 {
        // SAFETY: stored by `rcall` from a `Cont`.
        let cont: Cont = unsafe { core::mem::transmute::<usize, Cont>(cont) };
        cont(arg, r[0] as i64, r, true);
    }
    azos_sched::task_exit()
}

/// Whether the task in `slot` still holds a resume point.
fn held(slot: usize) -> bool {
    azos_sched::scheduler::ipc_fast_resume_held(slot)
}


const RP_EPS: [&[u8]; 4] = [b"fp.resume0", b"fp.resume1", b"fp.resume2", b"fp.resume3"];
static RP_TRY: AtomicUsize = AtomicUsize::new(0);
static RP_READY: AtomicBool = AtomicBool::new(false);
static RP_SRV_DONE: AtomicBool = AtomicBool::new(false);
static RP_CLI_DONE: AtomicBool = AtomicBool::new(false);
static RP_CAP: AtomicUsize = AtomicUsize::new(0);
static RP_RIGHT: AtomicU32 = AtomicU32::new(0);
static RP_SRV_AT: AtomicU32 = AtomicU32::new(0);
static RP_CLI_AT: AtomicU32 = AtomicU32::new(0);
static RP_SRV_WORD: AtomicUsize = AtomicUsize::new(0);
/// The server's slot and TID, for the client to see it parked.
static RP_SRV_SLOT: AtomicUsize = AtomicUsize::new(usize::MAX);
static RP_SRV_TID: AtomicU32 = AtomicU32::new(0);
static RP_NOT_PARKED: AtomicBool = AtomicBool::new(false);

fn rp_server(_: usize) {
    if !serve(RP_EPS[RP_TRY.load(Ordering::Acquire)]) {
        RP_SRV_DONE.store(true, Ordering::Release);
        return;
    }
    RP_SRV_SLOT.store(my_slot(), Ordering::Release);
    RP_SRV_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    RP_READY.store(true, Ordering::Release);
    // The first call through the ordinary accept, parked.
    let (h, r) = call(SYS_IPC_ACCEPT, [0; 6]);
    if h < 0 {
        RP_SRV_DONE.store(true, Ordering::Release);
        return;
    }
    // Its answer and the wait for the next one, leaving a point.
    rcall(SYS_IPC_REPLY_ACCEPT, [h as u64, 0, r[2] + 1, 0, 0, 0], rp_server_next, 0);
}

fn rp_server_next(_: usize, h: i64, r: [u64; 7], at: bool) {
    if at {
        RP_SRV_AT.fetch_add(1, Ordering::AcqRel);
    }
    RP_SRV_WORD.store(r[2] as usize, Ordering::Release);
    if h >= 0 {
        // An ordinary reply: the caller parked without a point and resumes where it blocked.
        call(SYS_IPC_REPLY, [h as u64, 0, r[2] + 1, 0, 0, 0]);
    }
    RP_SRV_DONE.store(true, Ordering::Release);
}

/// Waits until the server is parked in accept, as `ipc_fast_parked` reads it.
/// A call that arrives earlier queues, leaves no point, and looks like a missed resume.
/// Reports a timeout if the client does not observe the server parked within the wait bound.
fn rp_server_parks() -> bool {
    let (slot, tid) = (RP_SRV_SLOT.load(Ordering::Acquire), RP_SRV_TID.load(Ordering::Acquire));
    let parked = crate::ktest::until(|| {
        azos_sched::scheduler::ipc_fast_parked(slot, tid, azos_sched::WaitReason::FastIpcServer(tid))
    });
    if !parked {
        RP_NOT_PARKED.store(true, Ordering::Release);
        RP_CLI_DONE.store(true, Ordering::Release);
    }
    parked
}

fn rp_client(_: usize) {
    let Some(cap) = client_cap(RP_EPS[RP_TRY.load(Ordering::Acquire)]) else {
        RP_CLI_DONE.store(true, Ordering::Release);
        return;
    };
    RP_CAP.store(cap as usize, Ordering::Release);
    if !rp_server_parks() {
        return;
    }
    rcall(SYS_IPC_CALL, [cap, 0, 0x600, 0, 0, 0], rp_client_next, 0);
}

fn rp_client_next(_: usize, rc: i64, r: [u64; 7], at: bool) {
    if at {
        RP_CLI_AT.fetch_add(1, Ordering::AcqRel);
    }
    if rc == 0 && r[1] == 0x601 {
        RP_RIGHT.fetch_add(1, Ordering::AcqRel);
    }
    // The reply woke this task before the server's REPLY_ACCEPT parked it.
    if !rp_server_parks() {
        return;
    }
    let cap = RP_CAP.load(Ordering::Acquire) as u64;
    if call_word(cap, 0x602) == 0x603 {
        RP_RIGHT.fetch_add(1, Ordering::AcqRel);
    }
    RP_CLI_DONE.store(true, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn ipc_fastpath_resumes_at_the_point() {
        if azos_sync::qsbr::ON && azos_limits::NOHZ_FULL {
            if fastpath::RESUME || fastpath::resume_stub() != 0 {
                return Err("a tickless CPU could resume past its QSBR user boundary");
            }
            return Ok(());
        }
        if !fastpath::RESUME {
            return azos_ktest::skip!("no resume points in this configuration");
        }
        for attempt in 0..RP_EPS.len() {
            RP_TRY.store(attempt, Ordering::Release);
            for flag in [&RP_READY, &RP_SRV_DONE, &RP_CLI_DONE] {
                flag.store(false, Ordering::Release);
            }
            for count in [&RP_RIGHT, &RP_SRV_AT, &RP_CLI_AT] {
                count.store(0, Ordering::Release);
            }
            azos_sched::task_create_affinity("fp-rp-srv", rp_server, 0, PRIO, 0);
            crate::ktest::wait("the server never claimed its endpoint", || RP_READY.load(Ordering::Acquire))?;
            azos_sched::task_create_affinity("fp-rp-cli", rp_client, 0, PRIO, 0);
            crate::ktest::wait("the calls were not answered", || {
                RP_NOT_PARKED.load(Ordering::Acquire)
                    || (RP_CLI_DONE.load(Ordering::Acquire) && RP_SRV_DONE.load(Ordering::Acquire))
            })?;
            if RP_NOT_PARKED.load(Ordering::Acquire) {
                return Err("the server never parked in its accept");
            }
            if RP_RIGHT.load(Ordering::Acquire) != 2 || RP_SRV_WORD.load(Ordering::Acquire) != 0x602 {
                return Err("a call or an accept came back with a wrong answer");
            }
            if RP_CLI_AT.load(Ordering::Acquire) == 1 && RP_SRV_AT.load(Ordering::Acquire) == 1 {
                return Ok(());
            }
        }
        if RP_CLI_AT.load(Ordering::Acquire) != 1 {
            return Err("the fast reply did not finish the caller's call at its resume point");
        }
        Err("the fast call did not finish the server's accept at its resume point")
    }
}


/// One scenario's state (`PK[k]`, `k` the task argument).
struct Pk {
    ready: AtomicBool,
    srv_slot: AtomicUsize,
    srv_tid: AtomicU32,
    cli_slot: AtomicUsize,
    cli_done: AtomicBool,
    cli_rc: AtomicI64,
    /// DRAIN: the caller held a point when its server ended, and the server is ending.
    pre: AtomicBool,
    /// Set once the server is parked with its point. Until then, a call is another try to get it there.
    armed: AtomicBool,
    srv_done: AtomicBool,
    /// The parked side's call returned: where (`at`), with what, and whether its point was still held.
    done: AtomicBool,
    at: AtomicBool,
    rc: AtomicI64,
    word: AtomicUsize,
    held: AtomicBool,
}

const NOT_YET: i64 = i64::MIN;

static PK: [Pk; 3] = [const {
    Pk {
        ready: AtomicBool::new(false),
        srv_slot: AtomicUsize::new(usize::MAX),
        srv_tid: AtomicU32::new(0),
        cli_slot: AtomicUsize::new(usize::MAX),
        cli_done: AtomicBool::new(false),
        cli_rc: AtomicI64::new(NOT_YET),
        pre: AtomicBool::new(false),
        armed: AtomicBool::new(false),
        srv_done: AtomicBool::new(false),
        done: AtomicBool::new(false),
        at: AtomicBool::new(false),
        rc: AtomicI64::new(NOT_YET),
        word: AtomicUsize::new(0),
        held: AtomicBool::new(false),
    }
}; 3];

/// `KILL`, `DRAIN`, and `ORDINARY` are indexes into `PK`.
/// How many exchanges a scenario gets to see its server parked with a point.
const PK_TRIES: usize = 4;
const KILL: usize = 0;
const DRAIN: usize = 1;
const ORDINARY: usize = 2;
const PK_EP: [&[u8]; 3] = [b"fp.rp.kill", b"fp.rp.drain", b"fp.rp.call"];

/// Records where the parked side returned, and whether its resume point was still held.
fn pk_back(k: usize, rc: i64, r: [u64; 7], at: bool) {
    let p = &PK[k];
    if k != DRAIN && rc >= 0 && !p.armed.load(Ordering::Acquire) {
        rcall(SYS_IPC_REPLY_ACCEPT, [rc as u64, 0, r[2] + 1, 0, 0, 0], pk_back, k);
        return;
    }
    p.at.store(at, Ordering::Release);
    p.rc.store(rc, Ordering::Release);
    p.word.store(r[2] as usize, Ordering::Release);
    p.held.store(held(my_slot()), Ordering::Release);
    if k == ORDINARY && rc >= 0 {
        call(SYS_IPC_REPLY, [rc as u64, 0, r[2] + 1, 0, 0, 0]);
    }
    p.done.store(true, Ordering::Release);
}

/// KILL and ORDINARY answer one call and park for the next with a point. DRAIN takes one call and ends.
fn pk_server(k: usize) {
    let p = &PK[k];
    if !serve(PK_EP[k]) {
        p.done.store(true, Ordering::Release);
        return;
    }
    p.srv_slot.store(my_slot(), Ordering::Release);
    p.srv_tid.store(azos_sched::current_task_tid(), Ordering::Release);
    p.ready.store(true, Ordering::Release);
    let (h, r) = call(SYS_IPC_ACCEPT, [0; 6]);
    if h < 0 {
        p.done.store(true, Ordering::Release);
        return;
    }
    if k == DRAIN {
        // Wait until the caller is parked with its point, then end unanswered.
        // Its call is already here, so blocked means blocked in that call, and the verdict is immediate.
        let slot = p.cli_slot.load(Ordering::Acquire);
        crate::ktest::until(|| held(slot) || azos_sched::scheduler::ipc_fast_blocked(slot));
        p.pre.store(held(slot), Ordering::Release);
        p.srv_done.store(true, Ordering::Release);
        return;
    }
    rcall(SYS_IPC_REPLY_ACCEPT, [h as u64, 0, r[2] + 1, 0, 0, 0], pk_back, k);
}

/// First caller. It leaves a resume point only in the DRAIN scenario.
fn pk_client(k: usize) {
    let p = &PK[k];
    p.cli_slot.store(my_slot(), Ordering::Release);
    let Some(cap) = client_cap(PK_EP[k]) else {
        p.cli_done.store(true, Ordering::Release);
        return;
    };
    let (slot, tid) = (p.srv_slot.load(Ordering::Acquire), p.srv_tid.load(Ordering::Acquire));
    crate::ktest::until(|| {
        azos_sched::scheduler::ipc_fast_parked(slot, tid, azos_sched::WaitReason::FastIpcServer(tid))
    });
    if k == DRAIN {
        rcall(SYS_IPC_CALL, [cap, 0, 0x800, 0, 0, 0], pk_back, k);
    } else {
        p.cli_rc.store(call_word(cap, 0x800), Ordering::Release);
    }
    p.cli_done.store(true, Ordering::Release);
}

/// Second caller for ORDINARY. It uses the syscall path, not the fast path.
fn pk_ordinary_client(k: usize) {
    let p = &PK[k];
    let Some(cap) = client_cap(PK_EP[k]) else {
        p.cli_rc.store(-12345, Ordering::Release);
        return;
    };
    let regs = azos_sched::UserRegs::default();
    let mut out = SyscallOut::new();
    let rc = azos_syscall::syscall_dispatch_out(SYS_IPC_CALL, cap, 0, 0x900, 0, 0, 0, 0, 0, &regs, &mut out);
    p.cli_rc.store(super::ipc_endpoint::answered(rc, &out), Ordering::Release);
}

/// Starts the pair. For DRAIN the server checks the caller's point, otherwise this waits for the server's point.
fn pk_park(k: usize) -> Result<(), &'static str> {
    let p = &PK[k];
    azos_sched::task_create_affinity("fp-pk-srv", pk_server, k, PRIO, 0);
    crate::ktest::wait("the server never claimed its endpoint", || p.ready.load(Ordering::Acquire))?;
    for _ in 0..PK_TRIES {
        azos_sched::task_create_affinity("fp-pk-cli", pk_client, k, PRIO, 0);
        if k == DRAIN {
            return Ok(());
        }
        crate::ktest::wait("the call was not answered", || p.cli_done.load(Ordering::Acquire))?;
        if p.cli_rc.load(Ordering::Acquire) != 0x801 {
            return Err("the call came back with a wrong answer");
        }
        // The point is written before the server reads as parked, so a park without one is known at once.
        let (slot, tid) = (p.srv_slot.load(Ordering::Acquire), p.srv_tid.load(Ordering::Acquire));
        crate::ktest::until(|| {
            held(slot) || azos_sched::scheduler::ipc_fast_parked(slot, tid, azos_sched::WaitReason::FastIpcServer(tid))
        });
        if held(slot) {
            p.armed.store(true, Ordering::Release);
            return Ok(());
        }
        // A declined fast reply leaves the server in ordinary accept for the next attempt.
        p.cli_done.store(false, Ordering::Release);
        p.cli_rc.store(NOT_YET, Ordering::Release);
    }
    Err("the server never parked with a resume point")
}

/// Checks that the parked side resumed where it blocked and that its point was spent.
fn pk_back_where_it_blocked(k: usize) -> Result<(), &'static str> {
    let p = &PK[k];
    crate::ktest::wait("the parked task never came back", || p.done.load(Ordering::Acquire))?;
    if p.at.load(Ordering::Acquire) {
        return Err("a wake that is not the fast path's started the task at its resume point");
    }
    if p.held.load(Ordering::Acquire) {
        return Err("the task resumed where it blocked and kept its resume point");
    }
    Ok(())
}

azos_ktest::ktest_late! {
    fn ipc_fastpath_resume_point_kill() {
        if !fastpath::RESUME {
            return azos_ktest::skip!("no resume points in this configuration");
        }
        pk_park(KILL)?;
        let p = &PK[KILL];
        if !azos_sched::scheduler::task_stop(p.srv_tid.load(Ordering::Acquire), true, azos_abi::ushell::StopReason::TEST) {
            return Err("the parked server could not be stopped");
        }
        pk_back_where_it_blocked(KILL)?;
        if p.rc.load(Ordering::Acquire) >= 0 {
            return Err("the killed server's accept returned a call");
        }
        Ok(())
    }
}

azos_ktest::ktest_late! {
    fn ipc_fastpath_resume_point_drain() {
        if !fastpath::RESUME {
            return azos_ktest::skip!("no resume points in this configuration");
        }
        pk_park(DRAIN)?;
        crate::ktest::wait("the server never ended", || PK[DRAIN].srv_done.load(Ordering::Acquire))?;
        if !PK[DRAIN].pre.load(Ordering::Acquire) {
            return Err("the caller never parked with a resume point");
        }
        pk_back_where_it_blocked(DRAIN)?;
        if PK[DRAIN].rc.load(Ordering::Acquire) != azos_abi::error::Status::PeerDied.to_syscall_ret() {
            return Err("the drained call returned something other than -EPEERDIED");
        }
        Ok(())
    }
}

azos_ktest::ktest_late! {
    fn ipc_fastpath_resume_point_ordinary_call() {
        if !fastpath::RESUME {
            return azos_ktest::skip!("no resume points in this configuration");
        }
        pk_park(ORDINARY)?;
        let p = &PK[ORDINARY];
        p.cli_rc.store(NOT_YET, Ordering::Release);
        azos_sched::task_create_affinity("fp-pk-ord", pk_ordinary_client, ORDINARY, PRIO, 0);
        pk_back_where_it_blocked(ORDINARY)?;
        if p.rc.load(Ordering::Acquire) < 0 || p.word.load(Ordering::Acquire) != 0x900 {
            return Err("the server's accept did not return the ordinary call");
        }
        crate::ktest::wait("the ordinary call was not answered", || p.cli_rc.load(Ordering::Acquire) != NOT_YET)?;
        if p.cli_rc.load(Ordering::Acquire) != 0x901 {
            return Err("the ordinary call came back with a wrong answer");
        }
        Ok(())
    }
}

// A call lends its priority through a wait-graph edge. The fast path records that edge
// as the ordinary call does, and only a lazy one (`waitgraph::block_on_quiet`), so a call
// the graph must act on stays on the ordinary path. Both tests are Ok at once without the fast path.
// `ipc_fastpath_boosting_call_is_slow_and_boosts`: an RT caller calls a low-priority server
// parked in accept on one hart, with every other fast-path precondition holding.
// The call stays ordinary and the edge boosts the server while it serves.
// The reply stays ordinary too, because the edge is not lazy, and the server then returns to its own priority.
// Canary `canary=ipc-call-no-edge` takes no edge: the call is fast and nothing is boosted.
// By hand, `block_on_quiet` ignoring its predicate makes every edge lazy, and the same goes red.
// `ipc_fastpath_call_edge_is_in_the_graph`: a caller that owns a kernel mutex wait object
// calls its server on the fast path. While it is fast-blocked, its edge names the server's call node.
// The server's block on that object is refused as a cycle (`EDEADLK`): the walk follows that edge.
// Canary `canary=ipc-call-no-edge`: the fast call takes no edge, so the cycle is not seen.
// Canary `canary=ipc-force-slow`: there is no fast call, so the test is red on its precondition.

use azos_sync::waitgraph::{self, EdgeKind, PiWaiters, SchedPi as _, UnblockReason, WaitError};

/// Whether fast-path support was compiled in for these wait-graph tests.
fn graph_fast_path() -> bool {
    fastpath::ENABLED
}

const WB_EP: &[u8] = b"fp.wg.boost";
/// A low-priority server (past RT_PRIORITY_THRESHOLD) and an RT caller.
const WB_SERVER_PRIO: u32 = azos_sched::task::RT_PRIORITY_THRESHOLD + 8;
const WB_CLIENT_PRIO: u32 = 4;
const WB_STOP: u64 = 0x5709;
static WB_READY: AtomicBool = AtomicBool::new(false);
static WB_SRV_TID: AtomicU32 = AtomicU32::new(0);
static WB_SERVING: AtomicU32 = AtomicU32::new(u32::MAX);
static WB_REPLY_HITS: AtomicI64 = AtomicI64::new(-1);
static WB_SRV_DONE: AtomicBool = AtomicBool::new(false);
static WB_RC: AtomicI64 = AtomicI64::new(NOT_YET);
static WB_CALL_HITS: AtomicI64 = AtomicI64::new(-1);
static WB_AFTER: AtomicU32 = AtomicU32::new(u32::MAX);
static WB_CLI_DONE: AtomicBool = AtomicBool::new(false);

fn wb_server(_: usize) {
    if !serve(WB_EP) {
        WB_SRV_DONE.store(true, Ordering::Release);
        return;
    }
    let me = azos_sched::current_task_tid();
    WB_SRV_TID.store(me, Ordering::Release);
    let before = fastpath::hits_of(my_slot()).1;
    WB_READY.store(true, Ordering::Release);
    let (mut h, mut r) = call(SYS_IPC_ACCEPT, [0; 6]);
    let mut first = true;
    while h >= 0 {
        if first {
            // Serving the RT caller's call: its edge holds the boost.
            WB_SERVING.store(azos_sched::task_priority(me).unwrap_or(u32::MAX), Ordering::Release);
            first = false;
        }
        if r[2] == WB_STOP {
            call(SYS_IPC_REPLY, [h as u64, 0, WB_STOP, 0, 0, 0]);
            break;
        }
        (h, r) = call(SYS_IPC_REPLY_ACCEPT, [h as u64, 0, r[2] + 1, 0, 0, 0]);
    }
    WB_REPLY_HITS.store(i64::from(fastpath::hits_of(my_slot()).1.wrapping_sub(before)), Ordering::Release);
    WB_SRV_DONE.store(true, Ordering::Release);
}

fn wb_client(_: usize) {
    let Some(cap) = client_cap(WB_EP) else {
        WB_CLI_DONE.store(true, Ordering::Release);
        return;
    };
    until_parked(WB_SRV_TID.load(Ordering::Acquire));
    let before = fastpath::hits_of(my_slot()).0;
    let rc = call_word(cap, 0x7A);
    WB_CALL_HITS.store(i64::from(fastpath::hits_of(my_slot()).0.wrapping_sub(before)), Ordering::Release);
    WB_RC.store(rc, Ordering::Release);
    // Parked again after its reply: its boost has ended.
    until_parked(WB_SRV_TID.load(Ordering::Acquire));
    WB_AFTER.store(azos_sched::task_priority(WB_SRV_TID.load(Ordering::Acquire)).unwrap_or(u32::MAX), Ordering::Release);
    call(SYS_IPC_CALL, [cap, 0, WB_STOP, 0, 0, 0]);
    WB_CLI_DONE.store(true, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn ipc_fastpath_boosting_call_is_slow_and_boosts() {
        if !graph_fast_path() {
            return Ok(());
        }
        azos_sched::task_create_affinity("fp-wb-srv", wb_server, 0, WB_SERVER_PRIO, 0);
        crate::ktest::wait("the server never claimed its endpoint", || WB_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("fp-wb-cli", wb_client, 0, WB_CLIENT_PRIO, 0);
        crate::ktest::wait("the calls were not answered",
            || WB_CLI_DONE.load(Ordering::Acquire) && WB_SRV_DONE.load(Ordering::Acquire))?;
        if WB_RC.load(Ordering::Acquire) != 0x7B {
            return Err("the call returned something other than the server's answer");
        }
        if WB_CALL_HITS.load(Ordering::Acquire) != 0 {
            return Err("a call that must boost its server took the fast path");
        }
        if WB_SERVING.load(Ordering::Acquire) > WB_CLIENT_PRIO {
            return Err("no boost: the server served below its RT caller's priority");
        }
        if WB_REPLY_HITS.load(Ordering::Acquire) != 0 {
            return Err("a reply to a call that boosted its server took the fast path");
        }
        if WB_AFTER.load(Ordering::Acquire) != WB_SERVER_PRIO {
            return Err("not restored: the server kept the boost after its reply");
        }
        Ok(())
    }
}

const WE_EP: &[u8] = b"fp.wg.edge";
/// A kernel mutex's wait object, owned by the caller while it calls.
static WE_OBJ: PiWaiters = PiWaiters::new(EdgeKind::Mutex);
static WE_READY: AtomicBool = AtomicBool::new(false);
static WE_SRV_TID: AtomicU32 = AtomicU32::new(0);
static WE_CLI_SLOT: AtomicUsize = AtomicUsize::new(usize::MAX);
/// The server's finding: 1 cycle refused, 2 no edge, 3 cycle accepted, 4 another refusal.
static WE_SEEN: AtomicU32 = AtomicU32::new(0);
static WE_SRV_DONE: AtomicBool = AtomicBool::new(false);
static WE_RC: AtomicI64 = AtomicI64::new(NOT_YET);
static WE_HITS: AtomicI64 = AtomicI64::new(-1);
static WE_CLI_DONE: AtomicBool = AtomicBool::new(false);

fn we_server(_: usize) {
    if !serve(WE_EP) {
        WE_SRV_DONE.store(true, Ordering::Release);
        return;
    }
    WE_SRV_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    WE_READY.store(true, Ordering::Release);
    let (h, r) = call(SYS_IPC_ACCEPT, [0; 6]);
    if h >= 0 {
        let me = my_slot() as waitgraph::TaskId;
        let cli = WE_CLI_SLOT.load(Ordering::Acquire) as waitgraph::TaskId;
        // The caller is waiting on this server, so its edge should be present.
        // Blocking on the object the caller owns closes a cycle through that edge.
        let seen = if azos_sched::classes::PI.blocked_on(cli).is_none() {
            2
        } else {
            match waitgraph::block_on(me, &WE_OBJ) {
                Err(WaitError::Deadlock) => 1,
                Ok(()) => {
                    waitgraph::unblock(me, &WE_OBJ, UnblockReason::ObjectGone);
                    3
                }
                Err(_) => 4,
            }
        };
        WE_SEEN.store(seen, Ordering::Release);
        call(SYS_IPC_REPLY, [h as u64, 0, r[2] + 1, 0, 0, 0]);
    }
    WE_SRV_DONE.store(true, Ordering::Release);
}

fn we_client(_: usize) {
    let slot = my_slot();
    WE_CLI_SLOT.store(slot, Ordering::Release);
    let Some(cap) = client_cap(WE_EP) else {
        WE_CLI_DONE.store(true, Ordering::Release);
        return;
    };
    // This call must find the server parked: the test allows it no ordinary path.
    until_parked(WE_SRV_TID.load(Ordering::Acquire));
    WE_OBJ.set_owner(Some(slot as waitgraph::TaskId));
    let before = fastpath::hits_of(slot).0;
    let rc = call_word(cap, 0x7C);
    WE_HITS.store(i64::from(fastpath::hits_of(slot).0.wrapping_sub(before)), Ordering::Release);
    WE_OBJ.set_owner(None);
    WE_RC.store(rc, Ordering::Release);
    WE_CLI_DONE.store(true, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn ipc_fastpath_call_edge_is_in_the_graph() {
        if !graph_fast_path() {
            return Ok(());
        }
        // One hart: the server is parked when the caller calls.
        azos_sched::task_create_affinity("fp-we-srv", we_server, 0, PRIO, 0);
        crate::ktest::wait("the server never claimed its endpoint", || WE_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("fp-we-cli", we_client, 0, PRIO, 0);
        crate::ktest::wait("the call was not answered",
            || WE_CLI_DONE.load(Ordering::Acquire) && WE_SRV_DONE.load(Ordering::Acquire))?;
        if WE_RC.load(Ordering::Acquire) != 0x7D {
            return Err("the call returned something other than the server's answer");
        }
        if WE_HITS.load(Ordering::Acquire) != 1 {
            return Err("the call to a parked server did not take the fast path");
        }
        match WE_SEEN.load(Ordering::Acquire) {
            1 => Ok(()),
            2 => Err("the fast-blocked caller had no wait-graph edge"),
            3 => Err("a cycle through the fast call's edge was not refused"),
            _ => Err("the server's block was refused for another reason"),
        }
    }
}
