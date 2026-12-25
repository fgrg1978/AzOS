// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The scheduler under the real `futex.rs` and `futex_table.rs`, pulled unmodified, and under the real `fastcall.rs`
//! (`shims/ipc`). **Not part of the kernel.**
//! One hart: each system call of a task runs on a host thread of its own, and one thread at a time has the hart, from
//! the moment the test gives it until the call answers or blocks. So a test is one interleaving, always the same.

extern crate self as azos_time;

#[path = "../../../../../../crates/core/sched/src/futex.rs"]
pub mod futex;
#[path = "../../../../../../crates/core/sched/src/futex_table.rs"]
pub mod futex_table;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU32, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use azos_sync::pi_futex as pf;
use azos_sync::waitgraph::{self, EdgeKind, PiAttr, SchedPi, TaskId, WaitObj};

/// A call of these tests takes microseconds: one that still has the hart then never gives it back.
const LIMIT: Duration = Duration::from_secs(20);

pub const TIMER_FREQ: u64 = 1_000_000;

/// No test here depends on time.
pub fn now() -> u64 {
    0
}

#[derive(Default)]
struct Task {
    tid: u32,
    process: u32,
    parked: bool,
    reason: WaitReason,
    /// A wake it has not consumed: it ends the block it is in, or its next one.
    woken: bool,
}

struct Hart {
    tasks: BTreeMap<usize, Task>,
    running: Option<usize>,
    turns: usize,
}

static HART: Mutex<Hart> = Mutex::new(Hart { tasks: BTreeMap::new(), running: None, turns: 0 });
static SWITCH: Condvar = Condvar::new();

thread_local! {
    static ME: Cell<Option<usize>> = const { Cell::new(None) };
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Slot `slot` holds the task `tid` of process `process`, with no wake pending.
pub fn set_task(slot: usize, tid: u32, process: u32) {
    lock(&HART).tasks.insert(slot, Task { tid, process, ..Task::default() });
}

/// Where another hart can take a step inside a call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum At {
    /// A call is about to drop the edge of the caller it ends for (`shims/ipc`).
    CallEnds,
    /// The wait of the task in this slot is about to be cleared.
    WaitClears(usize),
}

static STEP: Mutex<Option<(At, fn())>> = Mutex::new(None);

/// `f` runs the next time a call is at `at`, once.
pub fn step_at(at: At, f: fn()) {
    *lock(&STEP) = Some((at, f));
}

pub fn step_pending() -> bool {
    lock(&STEP).is_some()
}

/// A call is at `at`: the step waiting for it runs.
pub fn reach(at: At) {
    let mut step = lock(&STEP);
    let due = if step.is_some_and(|(when, _)| when == at) { step.take() } else { None };
    drop(step);
    if let Some((_, f)) = due {
        f();
    }
}

/// The hart, held by the thread of a call.
struct Turn(usize);

impl Turn {
    fn wait(slot: usize) -> Turn {
        let mut h = lock(&HART);
        while h.running != Some(slot) {
            h = SWITCH.wait(h).unwrap_or_else(|e| e.into_inner());
        }
        Turn(slot)
    }

    fn give_back(&self) {
        let mut h = lock(&HART);
        if h.running == Some(self.0) {
            h.running = None;
            SWITCH.notify_all();
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.give_back();
    }
}

/// A system call of one task.
pub struct Call(Arc<Mutex<Option<i64>>>);

impl Call {
    /// `None` while it is blocked.
    pub fn answer(&self) -> Option<i64> {
        *lock(&self.0)
    }
}

/// The task in `slot` makes the call `f`, which runs until it answers or blocks.
pub fn call(slot: usize, f: impl FnOnce() -> i64 + Send + 'static) -> Call {
    let answer = Arc::new(Mutex::new(None));
    let out = Arc::clone(&answer);
    std::thread::Builder::new()
        .name(format!("task slot {slot}"))
        .spawn(move || {
            azos_arch::set_hart(0);
            ME.with(|m| m.set(Some(slot)));
            let _turn = Turn::wait(slot);
            let r = f();
            *lock(&out) = Some(r);
        })
        .expect("a thread for the call");
    run(slot);
    Call(answer)
}

fn run(slot: usize) {
    let mut h = lock(&HART);
    h.turns += 1;
    h.running = Some(slot);
    SWITCH.notify_all();
    let (_h, late) =
        SWITCH.wait_timeout_while(h, LIMIT, |h| h.running == Some(slot)).unwrap_or_else(|e| e.into_inner());
    if late.timed_out() {
        // It may hold the futex table's lock: no other test of this process could go on.
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "panicked at sync_test_sched: slot {slot} kept the hart for {LIMIT:?}, a walk with no end");
        let _ = err.flush();
        std::process::exit(101);
    }
}

/// Run every woken task until none is left, at most `bound` turns.
pub fn run_woken(bound: usize) {
    for _ in 0..=bound {
        let next = lock(&HART).tasks.iter().find(|(_, t)| t.parked && t.woken).map(|(&s, _)| s);
        let Some(slot) = next else { return };
        run(slot);
    }
    panic!("tasks still wake each other after {bound} turns");
}

/// Turns given since the process started.
pub fn turns() -> usize {
    lock(&HART).turns
}

/// A wake that carries nothing.
pub fn wake(slot: usize) {
    if let Some(t) = lock(&HART).tasks.get_mut(&slot) {
        t.woken = true;
    }
}

pub use scheduler::{idx_for_tid, live_idx_for_tid, tid_for_idx};

pub fn current_proc_tid() -> u32 {
    let h = lock(&HART);
    ME.with(Cell::get).and_then(|s| h.tasks.get(&s)).map_or(0, |t| t.process)
}

pub use task::WaitReason;

pub fn task_priority(tid: u32) -> Option<u32> {
    idx_for_tid(tid).map(|slot| u32::from(PI.runs_at(slot)))
}

pub fn task_block_unless_killed(reason: WaitReason) {
    wait::task_block_outcome(reason);
}

pub mod task {
    #[derive(Clone, Copy, PartialEq, Eq, Default)]
    pub enum WaitReason {
        #[default]
        None,
        FastIpcClient(u64),
        FastIpcServer(u32),
        Timer(u64),
    }
}

pub mod wait {
    use super::*;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum BlockOutcome {
        Returned,
        Refused,
    }

    static CLIENT_WAKES: Mutex<Vec<(u32, u64)>> = Mutex::new(Vec::new());

    static PREEMPTIBLE_WAKES: AtomicU32 = AtomicU32::new(0);

    pub fn wake_fast_ipc_client_tid(caller_tid: u32, handle: u64) {
        if !azos_sync::preempt::disabled() {
            PREEMPTIBLE_WAKES.fetch_add(1, Ordering::Relaxed);
        }
        lock(&CLIENT_WAKES).push((caller_tid, handle));
    }

    /// Callers woken with preemption on since the last look: the waker could have lost the CPU just before.
    pub fn take_preemptible_wakes() -> u32 {
        PREEMPTIBLE_WAKES.swap(0, Ordering::Relaxed)
    }

    /// The callers woken since the last look, each with its call.
    pub fn take_client_wakes() -> Vec<(u32, u64)> {
        std::mem::take(&mut *lock(&CLIENT_WAKES))
    }

    pub fn wake_fast_ipc_server(tid: u32) -> bool {
        let mut hart = lock(&HART);
        let Some(t) = hart.tasks.values_mut().find(|t| t.tid == tid) else { return false };
        let accepting = t.parked && t.reason == WaitReason::FastIpcServer(tid);
        if accepting || !t.parked { t.woken = true; }
        accepting
    }

    pub fn task_block_outcome(reason: task::WaitReason) -> BlockOutcome {
        let me = ME.with(Cell::get).expect("a task blocks");
        let mut h = lock(&HART);
        let t = h.tasks.get_mut(&me).expect("the caller's slot");
        if !t.woken {
            t.reason = reason;
            t.parked = true;
            h.running = None;
            SWITCH.notify_all();
            while h.running != Some(me) {
                h = SWITCH.wait(h).unwrap_or_else(|e| e.into_inner());
            }
        }
        let t = h.tasks.get_mut(&me).expect("the caller's slot");
        t.reason = WaitReason::None;
        t.parked = false;
        t.woken = false;
        BlockOutcome::Returned
    }
}

pub mod scheduler {
    use super::*;

    pub mod attrib {
        pub enum Src {
            Futex,
            Notify,
        }
    }

    pub fn ipc_fast_parked(slot: usize, tid: u32, reason: WaitReason) -> bool {
        lock(&HART).tasks.get(&slot).is_some_and(|t| t.tid == tid && t.parked && t.reason == reason)
    }

    pub fn fast_ipc_call_handoff(server_tid: u32, handle: u64) {
        wait::wake_fast_ipc_server(server_tid);
        task_block_unless_killed(WaitReason::FastIpcClient(handle));
    }

    pub fn current_slot() -> Option<usize> {
        ME.with(Cell::get)
    }

    pub fn current_task_tid() -> u32 {
        current_slot().and_then(tid_for_idx).unwrap_or(0)
    }

    pub fn idx_for_tid(tid: u32) -> Option<usize> {
        lock(&HART).tasks.iter().find(|(_, t)| t.tid == tid).map(|(&s, _)| s)
    }

    /// No task of these tests is half gone.
    pub fn live_idx_for_tid(tid: u32) -> Option<usize> {
        idx_for_tid(tid)
    }

    pub fn tid_for_idx(idx: usize) -> Option<u32> {
        lock(&HART).tasks.get(&idx).map(|t| t.tid)
    }

    pub fn slot_is_exiting(_idx: usize) -> bool {
        false
    }

    pub fn current_stop_request() -> Option<()> {
        None
    }

    pub fn wake_task_by_tid_as(tid: u32, pred: &dyn Fn(&task::WaitReason) -> bool, _src: attrib::Src) -> bool {
        let Some(slot) = idx_for_tid(tid) else { return false };
        pred(&task::WaitReason::Timer(0)) && {
            wake(slot);
            true
        }
    }
}

pub mod group {
    use super::*;

    pub fn proc_of(idx: usize, tid: u32) -> u32 {
        lock(&HART).tasks.get(&idx).map_or(tid, |t| t.process)
    }
}

/// A user word: its address, and whether its page is in.
struct UserWord {
    word: &'static AtomicU32,
    resident: bool,
}

static MEMORY: Mutex<Vec<UserWord>> = Mutex::new(Vec::new());
static ON_FAULT: Mutex<Option<fn()>> = Mutex::new(None);
static OUT_AGAIN: AtomicUsize = AtomicUsize::new(0);

pub fn addr(word: &'static AtomicU32) -> u64 {
    word as *const AtomicU32 as u64
}

/// A new user word holding 0, its page in.
pub fn user_word() -> &'static AtomicU32 {
    let word: &'static AtomicU32 = Box::leak(Box::new(AtomicU32::new(0)));
    lock(&MEMORY).push(UserWord { word, resident: true });
    word
}

/// The page of `word` goes out. The next fault-in runs `f` first.
pub fn page_out(word: &'static AtomicU32, f: fn()) {
    *lock(&ON_FAULT) = Some(f);
    set_resident(addr(word), false);
}

/// The page of `word` is out, and the next `times` fault-ins find it out again before their caller looks.
pub fn page_out_again(word: &'static AtomicU32, times: usize) {
    OUT_AGAIN.store(times, Ordering::SeqCst);
    set_resident(addr(word), false);
}

fn set_resident(a: u64, resident: bool) -> bool {
    lock(&MEMORY).iter_mut().find(|w| addr(w.word) == a).map(|w| w.resident = resident).is_some()
}

fn resident(a: u64) -> Option<&'static AtomicU32> {
    lock(&MEMORY).iter().find(|w| addr(w.word) == a && w.resident).map(|w| w.word)
}

/// `azos_mm::uaccess::UserError`, as far as the futex code uses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserError {
    Fault,
    NoMemory,
}

impl UserError {
    pub fn to_syscall_ret(self) -> i64 {
        use azos_abi::error::Status;
        match self {
            UserError::Fault => Status::Fault,
            UserError::NoMemory => Status::NoMemory,
        }
        .to_syscall_ret()
    }
}

static NO_MEMORY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// While `dry`, no page that is out comes back: there is no frame for it.
pub fn no_frames(dry: bool) {
    NO_MEMORY.store(dry, Ordering::SeqCst);
}

pub struct UserPtr<T>(u64, PhantomData<T>);

impl UserPtr<u32> {
    pub fn new(addr: u64) -> Self {
        UserPtr(addr, PhantomData)
    }

    pub fn fault_in(self) -> Result<(), UserError> {
        if NO_MEMORY.load(Ordering::SeqCst) {
            return Err(UserError::NoMemory);
        }
        let f = lock(&ON_FAULT).take();
        if let Some(f) = f {
            f();
        }
        let stays = OUT_AGAIN.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_err();
        if set_resident(self.0, stays) { Ok(()) } else { Err(UserError::Fault) }
    }

    pub fn read(self) -> Result<u32, UserError> {
        if self.read_resident().is_none() {
            UserPtr::new(self.0).fault_in()?;
        }
        self.read_resident().ok_or(UserError::Fault)
    }

    pub fn read_resident(&self) -> Option<u32> {
        resident(self.0).map(|w| w.load(Ordering::SeqCst))
    }

    pub fn cas_resident(self, old: u32, new: u32) -> Option<Result<(), u32>> {
        resident(self.0).map(|w| w.compare_exchange(old, new, Ordering::SeqCst, Ordering::SeqCst).map(|_| ()))
    }
}

static TICK_AT_UNBOOST: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The next time the graph takes a task's urgency back, a tick asks for its CPU: the switch comes as the critical section ends.
pub fn tick_at_unboost() {
    TICK_AT_UNBOOST.store(true, Ordering::SeqCst);
}

/// Has the task in `slot` a wake it has not run for yet?
pub fn has_wake(slot: usize) -> bool {
    lock(&HART).tasks.get(&slot).is_some_and(|t| t.woken)
}

/// Every task is fair unless a test makes it real-time ([`Classes::set_rt`]). The graph's edges, and the priority it gives
/// each task, are kept.
pub struct Classes {
    on: [AtomicUsize; azos_limits::MAX_TASKS],
    /// Real-time priority, the smaller the more urgent; 0 is fair.
    own: [AtomicU8; azos_limits::MAX_TASKS],
    /// The same after the graph's last word on the slot.
    runs_at: [AtomicU8; azos_limits::MAX_TASKS],
}

pub static PI: Classes = Classes {
    on: [const { AtomicUsize::new(0) }; azos_limits::MAX_TASKS],
    own: [const { AtomicU8::new(0) }; azos_limits::MAX_TASKS],
    runs_at: [const { AtomicU8::new(0) }; azos_limits::MAX_TASKS],
};

pub mod classes {
    pub use super::{PI, PI as PI_INLINE};
}

impl Classes {
    /// The task in `slot` gets a real-time priority of its own.
    pub fn set_rt(&self, slot: usize, prio: u8) {
        self.own[slot].store(prio, Ordering::SeqCst);
        self.runs_at[slot].store(prio, Ordering::SeqCst);
        waitgraph::attr_changed(slot as TaskId);
    }

    /// The priority the task in `slot` runs at.
    pub fn runs_at(&self, slot: usize) -> u8 {
        self.runs_at[slot].load(Ordering::SeqCst)
    }

    fn give(&self, t: TaskId, to: PiAttr) {
        let prio = if let PiAttr::Rt { prio } = to { prio } else { 0 };
        self.runs_at[t as usize].store(prio, Ordering::SeqCst);
    }
}

impl SchedPi for Classes {
    fn base_attr(&self, t: TaskId) -> PiAttr {
        match self.own[t as usize].load(Ordering::SeqCst) {
            0 => PiAttr::Fair { prio: 20 },
            prio => PiAttr::Rt { prio },
        }
    }
    fn boost(&self, t: TaskId, to: PiAttr) {
        self.give(t, to);
    }
    fn unboost(&self, t: TaskId, to: PiAttr) {
        self.give(t, to);
        if TICK_AT_UNBOOST.swap(false, Ordering::SeqCst) {
            azos_sync::preempt::set_need_resched();
        }
    }
    fn set_blocked_on(&self, t: TaskId, on: Option<WaitObj>) {
        if on.is_none() {
            reach(At::WaitClears(t as usize));
        }
        self.on[t as usize].store(on.map_or(0, WaitObj::addr), Ordering::SeqCst);
    }
    fn blocked_on(&self, t: TaskId) -> Option<WaitObj> {
        WaitObj::from_addr(self.on[t as usize].load(Ordering::SeqCst))
    }
    fn on_cpu(&self, _t: TaskId) -> bool {
        false
    }
}

/// What the kernel installs at boot (`kernel/src/boot/sync`).
pub fn boot() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        waitgraph::register_sched(&PI);
        waitgraph::register_owner_died(EdgeKind::FutexPi, &futex::PI_TABLE);
        pf::register(&pf::PI_FUTEX);
        pf::register_table(&futex::PI_TABLE);
    });
}
