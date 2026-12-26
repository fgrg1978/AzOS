// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Futex wait, wake and requeue. A private key is the caller's process. A shared shm word uses [`Key::Shared`], so native notify and Linux futex meet.
//! A waiter blocks on `WaitReason::Timer`. A forced stop, or a Linux signal to deliver, wakes it as `Interrupted`.

use core::sync::atomic::{AtomicBool, Ordering};

pub use crate::futex_table::{Key, Look};
use crate::futex_table::{self as ft, FutexEnv, Tid, WaitResult};
use crate::scheduler::attrib::Src;
use crate::task::WaitReason;
use crate::UserError;

use azos_abi::error::Status;
use azos_sync::preempt::critical_section;

/// Positive. The calls return them negated.
pub const AGAIN: i64 = Status::Again as i64;
pub const INTERRUPTED: i64 = Status::Interrupted as i64;
pub const FAULT: i64 = Status::Fault as i64;
pub const INVALID: i64 = Status::Invalid as i64;
pub const UNSUPPORTED: i64 = Status::Unsupported as i64;
pub const TIMED_OUT: i64 = Status::TimedOut as i64;

struct KernelEnv;

impl FutexEnv for KernelEnv {
    fn now(&self) -> u64 {
        azos_time::now()
    }
    fn block(&self, deadline: u64) -> bool {
        crate::wait::task_block_outcome(WaitReason::Timer(deadline)) == crate::wait::BlockOutcome::Refused
    }
    fn wake(&self, tid: Tid, _deadline: u64) {
        crate::scheduler::wake_task_by_tid_as(tid.raw(), &|r| matches!(r, WaitReason::Timer(_)), Src::Futex);
    }
    fn stopped(&self) -> bool {
        // A forced stop, or a Linux signal to deliver, ends the wait as Interrupted.
        if crate::scheduler::current_stop_request().is_some() {
            return true;
        }
        #[cfg(feature = "personality-linux")]
        if crate::scheduler::signal::current_deliverable() {
            return true;
        }
        false
    }
}

/// The wake is logged as a notify.
struct NotifyEnv;

impl FutexEnv for NotifyEnv {
    fn now(&self) -> u64 {
        KernelEnv.now()
    }
    fn block(&self, deadline: u64) -> bool {
        KernelEnv.block(deadline)
    }
    fn wake(&self, tid: Tid, _deadline: u64) {
        crate::scheduler::wake_task_by_tid_as(tid.raw(), &|r| matches!(r, WaitReason::Timer(_)), Src::Notify);
    }
    fn stopped(&self) -> bool {
        KernelEnv.stopped()
    }
}

/// Runtime canary `canary=futex-requeue-wake-all`: a requeue wakes every waiter and moves none.
static CANARY_REQUEUE_WAKE_ALL: AtomicBool = AtomicBool::new(false);

/// Arm the `futex-requeue-wake-all` canary (boot only).
pub fn canary_requeue_wake_all() {
    CANARY_REQUEUE_WAKE_ALL.store(true, Ordering::Relaxed);
}

pub fn private_key(addr: u64) -> Option<Key> {
    let idx = crate::scheduler::current_slot()?;
    let tid = crate::scheduler::current_task_tid();
    Some(Key::Private { domain: crate::group::proc_of(idx, tid), addr })
}

fn status(r: WaitResult) -> i64 {
    match r {
        WaitResult::Woken | WaitResult::Requeued | WaitResult::PiOwner => 0,
        WaitResult::Proxied => 0,
        WaitResult::Invalid => -INVALID,
        WaitResult::TimedOut => -TIMED_OUT,
        WaitResult::ValueChanged | WaitResult::NoSpace => -AGAIN,
        WaitResult::Fault => -FAULT,
        WaitResult::Refused | WaitResult::Stopped => -INTERRUPTED,
    }
}

/// A look under the table lock faults nothing in, so `None` means not now.
/// `Ok`: look again. `Err`: the call ends with it.
pub type Settle<'a> = &'a dyn Fn() -> Result<(), UserError>;

/// Deadline is absolute timer ticks, `None` for none.
/// 0 if woken, `Again` if the word differs, else `TimedOut`, `Interrupted` or the word's [`UserError`].
pub fn wait(look: Look, settle: Settle, expected: u32, deadline: Option<u64>) -> i64 {
    let tid = crate::scheduler::current_task_tid();
    loop {
        match ft::wait_key(&KernelEnv, Tid::new(tid), look, expected, deadline.unwrap_or(u64::MAX)) {
            WaitResult::Fault => match settle() {
                Ok(()) => {}
                Err(e) => return e.to_syscall_ret(),
            },
            r => return status(r),
        }
    }
}

/// `Invalid`, and nobody woken, when a `FUTEX_WAIT_REQUEUE_PI` waiter is among them.
pub fn wake_key(key: Key, n: u32) -> i64 {
    // Gate canary only: a wake that wakes nobody.
    if cfg!(feature = "futex-wake-noop-canary") {
        return 0;
    }
    let woken = match key {
        Key::Private { .. } => ft::wake_key_checked(&KernelEnv, key, n),
        Key::Shared { .. } => ft::wake_key_checked(&NotifyEnv, key, n),
    };
    match woken {
        Ok(k) => k as i64,
        Err(r) => status(r),
    }
}

/// The shm lookup runs here, before `wake_key` takes the table lock.
pub fn wake_in(proc_id: u32, addr: u64, n: u32) -> i64 {
    wake_key(robust_key(proc_id, addr), n)
}

azos_common::ro_hook! {
    /// `(region, offset)` when `proc_id` maps `addr` from shm. Unset means none.
    static SHM_WORD_OF: fn(u32, u64) -> Option<(u32, u32)>;
}

/// The lookup takes `MEMOBJS` and must never take the futex table.
/// It runs before the table lock (order TABLE -> MEMOBJS).
pub fn register_shm_word_of(f: fn(u32, u64) -> Option<(u32, u32)>) {
    SHM_WORD_OF.set(f);
}

/// A shm word is `Key::Shared`. Any other word is the process's private key.
pub fn robust_key(proc_id: u32, addr: u64) -> Key {
    let shm = match SHM_WORD_OF.get() {
        Some(f) if ft::SHARED => f(proc_id, addr),
        _ => None,
    };
    ft::exit_word_key(proc_id, addr, shm)
}

/// `(woken, moved)`. `Again` when the word does not hold `cmp`.
/// `Invalid`, with nothing done, when the keys differ in kind or a `FUTEX_WAIT_REQUEUE_PI` waiter is among them.
pub fn requeue(
    look: Look, settle: Settle, to: Key, nr_wake: u32, nr_requeue: u32, cmp: Option<u32>,
) -> Result<(u32, u32), i64> {
    if !ft::REQUEUE {
        return Err(-UNSUPPORTED);
    }
    let wake_all = CANARY_REQUEUE_WAKE_ALL.load(Ordering::Relaxed);
    loop {
        match ft::requeue_key(&KernelEnv, look, to, nr_wake, nr_requeue, cmp, wake_all) {
            Err(WaitResult::Fault) => settle().map_err(UserError::to_syscall_ret)?,
            r => return r.map_err(status),
        }
    }
}

/// [`requeue`], then `ring` with the key `look` gave the source when it woke
/// anyone: the doorbell a plain wake of that word rings.
pub fn requeue_user(
    look: Look, settle: Settle, to: Key, nr_wake: u32, nr_requeue: u32, cmp: Option<u32>, ring: &dyn Fn(Key),
) -> Result<(u32, u32), i64> {
    let source = core::cell::Cell::new(None);
    let keyed = || {
        let l = look();
        source.set(l.map(|(k, _)| k));
        l
    };
    let moved = requeue(&keyed, settle, to, nr_wake, nr_requeue, cmp)?;
    if let (true, Some(k)) = (nr_wake > 0, source.get()) {
        ring(k);
    }
    Ok(moved)
}

use azos_sync::pi_futex::{Names, PiBucket, PiName, UserFault};
use azos_sync::pi_names::NAMES;
use azos_sync::waitgraph::{self, TaskId};

pub trait PiWord {
    fn read(&self) -> Result<u32, UserFault>;
    fn cmpxchg(&self, expected: u32, new: u32) -> Result<u32, UserFault>;
    /// No lock held. `Ok` means a `UserFault` under the table lock may be tried again.
    fn fault_in(&self) -> Result<(), UserError> {
        Err(UserError::Fault)
    }
}

/// A shm page, or a word the caller already translated.
pub struct KvaWord(pub &'static core::sync::atomic::AtomicU32);

impl PiWord for KvaWord {
    fn read(&self) -> Result<u32, UserFault> {
        Ok(self.0.load(Ordering::Acquire))
    }
    fn cmpxchg(&self, expected: u32, new: u32) -> Result<u32, UserFault> {
        Ok(match self.0.compare_exchange(expected, new, Ordering::AcqRel, Ordering::Acquire) {
            Ok(v) | Err(v) => v,
        })
    }
}

/// Valid only while the table lock is held.
pub struct PiKeyGuard<'a> {
    table: &'a mut ft::FutexTable,
    entry: usize,
    key: Key,
    word: &'a dyn PiWord,
    c: PiCaller,
}

/// Taken once per call. Linux TID names also carry the caller's process id.
#[derive(Clone, Copy)]
pub struct PiCaller {
    names: Names,
    me: TaskId,
    /// Read for `Names::LinuxTid` only.
    proc_id: u32,
}

impl PiCaller {
    pub fn of(names: Names, me: TaskId) -> Self {
        let proc_id = if names == Names::LinuxTid { crate::current_proc_tid() } else { 0 };
        PiCaller { names, me, proc_id }
    }

    pub fn current(names: Names) -> Self {
        Self::of(names, crate::scheduler::current_slot().map_or(TaskId::MAX, |i| i as TaskId))
    }

    /// In Linux TID words only a task of the caller's process.
    fn task_of(&self, tid: Tid) -> Option<TaskId> {
        let i = crate::scheduler::idx_for_tid(tid.raw())?;
        if self.names == Names::LinuxTid {
            return azos_sync::pi_names::of_process(i as TaskId, crate::group::proc_of(i, tid.raw()), self.proc_id);
        }
        Some(i as TaskId)
    }

    /// The task of a row the table hands to the PI code: the one place a waiter's TID turns into what that code names.
    fn waiter(&self, b: &dyn PiBucket, tid: Tid) -> Option<TaskId> {
        if CANARY_REQUEUE_PI_TID_NAME.load(Ordering::Relaxed) {
            return b.owner_task(PiName::new(tid.raw())?);
        }
        self.task_of(tid).filter(|&t| !crate::scheduler::slot_is_exiting(t as usize))
    }
}

impl PiKeyGuard<'_> {
    #[inline(always)]
    fn owner(&self, name: PiName) -> Option<TaskId> {
        match self.c.names {
            Names::Native => NAMES.resolve_native(self.c.me, name),
            Names::Foreign => NAMES.resolve_foreign(self.c.me, name),
            Names::LinuxTid | Names::KernelTid => self.c.task_of(Tid::new(name.raw())),
        }
    }
}

impl PiBucket for PiKeyGuard<'_> {
    fn pi_slot(&mut self) -> &mut u32 {
        self.table.pi_slot(self.entry)
    }
    fn read_word(&self) -> Result<u32, UserFault> {
        self.word.read()
    }
    fn cmpxchg_word(&mut self, expected: u32, new: u32) -> Result<u32, UserFault> {
        self.word.cmpxchg(expected, new)
    }
    // A slot mid-exit (`TASK_EXITING`) never becomes
    // a PI word's owner; the locker retries (`LockPiStep::Retry`).
    // Nor does a first thread that has ended and waits for the others: it has ended for them.
    fn owner_task(&self, name: PiName) -> Option<TaskId> {
        self.owner(name).filter(|&t| !crate::scheduler::slot_is_exiting(t as usize) && !waitgraph::gone(t))
    }
    fn owner_exiting(&self, name: PiName) -> bool {
        self.owner(name).is_some_and(|t| crate::scheduler::slot_is_exiting(t as usize))
    }
    fn name_of(&self, t: TaskId) -> Option<PiName> {
        match self.c.names {
            Names::Native => NAMES.native_of(t),
            Names::Foreign => NAMES.foreign_of(t),
            Names::LinuxTid | Names::KernelTid => crate::scheduler::tid_for_idx(t as usize).and_then(PiName::new),
        }
    }
    fn robust(&self) -> bool {
        self.c.names == Names::Native
    }
    fn owner_ended(&self, name: PiName) -> bool {
        self.robust() && (NAMES.ended(self.c.me, name) || self.owner(name).is_some_and(waitgraph::gone))
    }
    fn no_owner(&self) -> i32 {
        self.c.names.no_owner()
    }
    fn key_rec(&self) -> [u64; 2] {
        self.key.to_rec()
    }
}

/// `None` when no entry is free, or `FUTEX_PI` is off: the caller answers `NoMemory` or `Unsupported`.
pub fn with_pi_key<R>(key: Key, word: &dyn PiWord, c: PiCaller, f: impl FnOnce(&mut dyn PiBucket) -> R) -> Option<R> {
    on_pi_key(&mut ft::TABLE.lock_irqsave(), key, word, c, f)
}

/// [`with_pi_key`] with the table already locked.
fn on_pi_key<R>(
    t: &mut ft::FutexTable, key: Key, word: &dyn PiWord, c: PiCaller, f: impl FnOnce(&mut dyn PiBucket) -> R,
) -> Option<R> {
    let entry = t.pi_entry(key)?;
    let r = f(&mut PiKeyGuard { table: &mut *t, entry, key, word, c });
    t.pi_put(key, entry);
    Some(r)
}

/// Translated on every access, so a relock never trusts a translation taken before the sleep.
/// No fault, allocation, or TLB shootdown under the table lock. A missing page is `UserFault`.
pub struct UserWord(pub u64);

impl PiWord for UserWord {
    fn fault_in(&self) -> Result<(), UserError> {
        crate::UserPtr::<u32>::new(self.0).fault_in()
    }
    fn read(&self) -> Result<u32, UserFault> {
        crate::UserPtr::<u32>::new(self.0).read_resident().ok_or(UserFault)
    }
    fn cmpxchg(&self, expected: u32, new: u32) -> Result<u32, UserFault> {
        let swapped = crate::UserPtr::<u32>::new(self.0).cas_resident(expected, new).ok_or(UserFault)?;
        Ok(swapped.map_or_else(|seen| seen, |()| expected))
    }
}

fn pi_wake(t: TaskId) {
    if let Some(tid) = crate::scheduler::tid_for_idx(t as usize) {
        KernelEnv.wake(Tid::new(tid), 0);
    }
}

/// Kconfig `FUTEX_PI_EXIT_RETRY_US` in timer ticks (at least one).
const EXIT_RETRY_TICKS: u64 = {
    let t = azos_time::TIMER_FREQ as u64 * azos_limits::FUTEX_PI_EXIT_RETRY_US as u64 / 1_000_000;
    if t == 0 { 1 } else { t }
};

/// `c` is woken as the owner and answers an error: the waiter behind it is next.
fn pass_on(key: Key, word: &dyn PiWord, c: PiCaller) {
    let _whole = critical_section();
    if let Some(Some(t)) = with_pi_key(key, word, c, |b| azos_sync::pi_futex::heir_declines(b, c.me)) {
        pi_wake(t);
    }
}

/// A word that cannot be read is faulted in with the lock dropped and the task off the graph: the fault-in may sleep on
/// a kernel mutex, and a task waits on one object at a time. What a handover gave stays in the word and the state.
fn pi_finish(ops: &dyn azos_sync::pi_futex::PiFutexOps, key: Key, word: &dyn PiWord, c: PiCaller, timed_out: bool) -> Option<i32> {
    use azos_sync::pi_futex as pf;
    let me = c.me;
    loop {
        let r = with_pi_key(key, word, c, |b| ops.lock_pi_finish(b, me, timed_out))?;
        if r == -pf::NOT_RECOVERABLE {
            pass_on(key, word, c);
        }
        if r != -pf::FAULT {
            return Some(r);
        }
        with_pi_key(key, word, c, |b| ops.lock_pi_leave(b, me));
        if let Err(e) = word.fault_in() {
            pass_on(key, word, c);
            return Some(e.to_syscall_ret() as i32);
        }
    }
}

/// Sleeps with no lock held. A spurious wake restarts at prepare. `Unsupported` while `FUTEX_PI` is off.
/// `pi_futex::block_commit` holds the `futex-pi-no-edge` canary. `EDEADLK` ends the call there.
pub fn pi_call_key(key: Key, word: &dyn PiWord, names: Names, cmd: azos_sync::pi_futex::PiCmd) -> i64 {
    use azos_sync::pi_futex::{self as pf, LockPiStep, PiCmd};
    let Some(ops) = pf::ops() else { return -UNSUPPORTED };
    let Some(me) = crate::scheduler::current_slot() else { return -(pf::NO_TASK as i64) };
    let me = me as TaskId;
    let c = PiCaller::of(names, me);
    let (deadline, try_only) = match cmd {
        PiCmd::Unlock => loop {
            // The unlock ends the caller's boost. Without the CPU it would leave the heir asleep on a lock that is its own.
            let whole = critical_section();
            let step = with_pi_key(key, word, c, |b| ops.unlock_pi(b, me));
            if let Some(Ok(Some(t))) = step {
                pi_wake(t);
            }
            drop(whole);
            return match step {
                None => -(pf::NO_MEMORY as i64),
                Some(Err(e)) if e == -pf::FAULT => match word.fault_in() {
                    Ok(()) => continue,
                    Err(e) => e.to_syscall_ret(),
                },
                Some(Err(e)) => e as i64,
                Some(Ok(_)) => 0,
            };
        },
        PiCmd::TryLock => (u64::MAX, true),
        PiCmd::Lock { deadline } => (deadline.unwrap_or(u64::MAX), false),
    };
    loop {
        let p = match with_pi_key(key, word, c, |b| ops.lock_pi_prepare(b, me, try_only)) {
            None => return -(pf::NO_MEMORY as i64),
            Some(LockPiStep::Acquired) => return 0,
            Some(LockPiStep::Err(e)) if e == -pf::FAULT => match word.fault_in() {
                Ok(()) => continue,
                Err(e) => return e.to_syscall_ret(),
            },
            Some(LockPiStep::Err(e)) => return e as i64,
            Some(LockPiStep::Block(p)) => p,
            // The owner is mid-exit: sleep `FUTEX_PI_EXIT_RETRY_US` with the lock dropped, then prepare again.
            Some(LockPiStep::Retry) => {
                let now = KernelEnv.now();
                if deadline != u64::MAX && now >= deadline {
                    return -(pf::TIMED_OUT as i64);
                }
                if KernelEnv.stopped() {
                    return -(pf::INTERRUPTED as i64);
                }
                let _ = KernelEnv.block(now.saturating_add(EXIT_RETRY_TICKS).min(deadline));
                continue;
            }
        };
        // The table lock is dropped: walk (boost the owner chain), then sleep.
        if let Err(e) = pf::block_commit(p) {
            // The refused block is off the graph; a state made for it goes too.
            let _ = with_pi_key(key, word, c, |b| ops.lock_pi_leave(b, me));
            return e.status().to_syscall_ret();
        }
        let past = |now: u64| deadline != u64::MAX && now >= deadline;
        let stopped = KernelEnv.stopped();
        let refused = if stopped || past(KernelEnv.now()) { false } else { KernelEnv.block(deadline) };
        let timed_out = past(KernelEnv.now());
        let Some(r) = pi_finish(ops, key, word, c, timed_out) else { return -(pf::NO_MEMORY as i64) };
        if r == -pf::INTERRUPTED && !refused && !stopped && !KernelEnv.stopped() {
            continue;
        }
        return r as i64;
    }
}

/// Runtime canary `canary=futex-requeue-pi-plain`: no PI word for the top waiter, so `FUTEX_WAIT_REQUEUE_PI` returns `Again` owning nothing.
static CANARY_REQUEUE_PI_PLAIN: AtomicBool = AtomicBool::new(false);

/// Arm the `futex-requeue-pi-plain` canary (boot only).
pub fn canary_requeue_pi_plain() {
    CANARY_REQUEUE_PI_PLAIN.store(true, Ordering::Relaxed);
}

/// Runtime canary `canary=futex-requeue-pi-no-proxy`: nobody is enqueued on the PI word, so the owner is not boosted while they sleep.
static CANARY_REQUEUE_PI_NO_PROXY: AtomicBool = AtomicBool::new(false);

/// Arm the `futex-requeue-pi-no-proxy` canary (boot only).
pub fn canary_requeue_pi_no_proxy() {
    CANARY_REQUEUE_PI_NO_PROXY.store(true, Ordering::Relaxed);
}

/// Runtime canary `canary=futex-requeue-pi-tid-name`: a requeued waiter's TID is read as an owner name, which in native words is another thread's or nobody's.
static CANARY_REQUEUE_PI_TID_NAME: AtomicBool = AtomicBool::new(false);

/// Arm (`false` disarms) the `futex-requeue-pi-tid-name` canary.
pub fn canary_requeue_pi_tid_name(on: bool) {
    CANARY_REQUEUE_PI_TID_NAME.store(on, Ordering::Relaxed);
}

/// 0 means it owns `to`. `Again` if the word differs or a wake was not a requeue-PI. `Invalid` when `from == to`.
/// A proxy enqueue finishes the lock on handover. Woken requeued, it runs its own `LOCK_PI` on the same deadline.
pub fn wait_requeue_pi(
    look: Look, settle: Settle, to: Key, expected: u32, deadline: Option<u64>, to_word: &dyn PiWord, names: Names,
) -> i64 {
    use azos_sync::pi_futex::{self as pf, PiCmd};
    if !pf::ENABLED || pf::ops().is_none() {
        return -UNSUPPORTED;
    }
    // `from == to` is refused under the lock, by the look's key.
    let tid = crate::scheduler::current_task_tid();
    let until = deadline.unwrap_or(u64::MAX);
    let r = loop {
        match ft::wait_requeue_pi_key(&KernelEnv, Tid::new(tid), look, to, expected, until) {
            WaitResult::Fault => match settle() {
                Ok(()) => {}
                Err(e) => return e.to_syscall_ret(),
            },
            r => break r,
        }
    };
    if r == WaitResult::Proxied {
        // Enqueued on `to` by proxy: finish the lock there. A spurious wake locks it afresh below.
        let Some(ops) = pf::ops() else { return -UNSUPPORTED };
        let Some(me) = crate::scheduler::current_slot() else { return -(pf::NO_TASK as i64) };
        let past = until != u64::MAX && KernelEnv.now() >= until;
        match pi_finish(ops, to, to_word, PiCaller::of(names, me as TaskId), past) {
            None => return -(pf::NO_MEMORY as i64),
            Some(e) if e == -pf::INTERRUPTED && !KernelEnv.stopped() => {}
            Some(e) => return e as i64,
        }
    }
    match r {
        WaitResult::PiOwner => 0,
        WaitResult::Requeued | WaitResult::Proxied => pi_call_key(to, to_word, names, PiCmd::Lock { deadline }),
        // Woken without a requeue-PI (Linux: -EWOULDBLOCK).
        WaitResult::Woken => -AGAIN,
        r => status(r),
    }
}

/// The top waiter wakes owning `to` if it was free. The rest are enqueued unwoken and boost the owner at once.
/// The count is woken plus requeued. `-EAGAIN` on cmpval, `-EINVAL` if a waiter is plain, bound elsewhere, or `from == to`.
pub fn cmp_requeue_pi(
    look: Look, settle: Settle, to: Key, nr_requeue: u32, cmpval: u32, to_word: &dyn PiWord, names: Names,
) -> i64 {
    use azos_sync::pi_futex as pf;
    use ft::RequeuePiError as E;
    if !pf::ENABLED || pf::ops().is_none() {
        return -UNSUPPORTED;
    }
    // `from == to` is refused under the lock, by the look's key.
    let plain = CANARY_REQUEUE_PI_PLAIN.load(Ordering::Relaxed);
    let c = PiCaller::current(names);
    let n = nr_requeue.saturating_add(1);
    let mut proxy = |t: &mut ft::FutexTable, top: Tid, more: bool| -> Result<bool, i32> {
        on_pi_key(t, to, to_word, c, |b| match c.waiter(b, top) {
            Some(top) => pf::proxy_lock(b, top, more),
            None => Ok(false),
        })
        .unwrap_or(Err(-pf::NO_MEMORY))
    };
    let no_proxy = CANARY_REQUEUE_PI_NO_PROXY.load(Ordering::Relaxed);
    let mut enqueue = |t: &mut ft::FutexTable, tid: Tid| -> bool {
        !no_proxy
            && on_pi_key(t, to, to_word, c, |b| c.waiter(b, tid).is_some_and(|w| pf::proxy_enqueue(b, w))) == Some(true)
    };
    loop {
        return match ft::requeue_pi_key(&KernelEnv, look, to, n, cmpval, plain, &mut proxy, &mut enqueue) {
            Ok(k) => k as i64,
            // Nothing was taken: settle with the lock dropped and run again.
            Err(E::Fault) => match settle() {
                Ok(()) => continue,
                Err(e) => e.to_syscall_ret(),
            },
            Err(E::ValueChanged) => -AGAIN,
            Err(E::Invalid) => -INVALID,
            Err(E::Pi(e)) if e == -pf::FAULT => match to_word.fault_in() {
                Ok(()) => continue,
                Err(e) => e.to_syscall_ret(),
            },
            Err(E::Pi(e)) => e as i64,
        };
    }
}

/// [`wait_requeue_pi`] on the caller's own PI word `pi` with native names; `Fault` when the caller has no process.
pub fn wait_requeue_pi_native(look: Look, settle: Settle, pi: u64, expected: u32, deadline: Option<u64>) -> i64 {
    let Some(to) = private_key(pi) else { return -FAULT };
    wait_requeue_pi(look, settle, to, expected, deadline, &UserWord(pi), Names::Native)
}

/// [`cmp_requeue_pi`] on the caller's own PI word `pi` with native names; `Fault` when the caller has no process.
pub fn cmp_requeue_pi_native(look: Look, settle: Settle, pi: u64, nr_requeue: u32, cmpval: u32) -> i64 {
    let Some(to) = private_key(pi) else { return -FAULT };
    cmp_requeue_pi(look, settle, to, nr_requeue, cmpval, &UserWord(pi), Names::Native)
}

/// Private PI calls are keyed by the caller's process. A shm word without `FUTEX_PRIVATE_FLAG` is keyed by its region.
pub struct FutexPiTable;
pub static PI_TABLE: FutexPiTable = FutexPiTable;

impl azos_sync::pi_futex::PiTable for FutexPiTable {
    fn call(&self, uaddr: u64, cmd: azos_sync::pi_futex::PiCmd, names: Names) -> i64 {
        if uaddr & 3 != 0 {
            return -INVALID;
        }
        let word = UserWord(uaddr);
        // Fault outside the lock: an unreadable word never reaches the table.
        if let Err(e) = crate::UserPtr::<u32>::new(uaddr).read() {
            return e.to_syscall_ret();
        }
        let Some(key) = private_key(uaddr) else { return -FAULT };
        pi_call_key(key, &word, names, cmd)
    }

    fn owner_died(&self, proc_id: u32, uaddr: u64, dead: TaskId) -> Option<bool> {
        let ops = azos_sync::pi_futex::ops()?;
        let word = UserWord(uaddr);
        // Resolved here, before the table lock: TABLE is never held over MEMOBJS.
        let key = robust_key(proc_id, uaddr);
        let c = PiCaller::current(Names::LinuxTid);
        // Faulted in with no lock held, in the dying task's space. The page can go out again before the table lock: then it is
        // faulted in again. A word left to the walk wakes no PI waiter, and a leader that exits before its threads waits for the
        // one asleep on it.
        loop {
            let reached = word.fault_in().is_ok();
            let _whole = critical_section(); // as in an unlock
            if !reached {
                // No page to write in, and this task may outlive its walk by all its threads: the heir writes the word.
                pi_wake(with_pi_key(key, &NoWord, c, |b| azos_sync::pi_futex::owner_died_unreached(b, dead))??);
                return Some(true);
            }
            let step = with_pi_key(key, &word, c, |b| -> Result<Option<Option<TaskId>>, UserFault> {
                let before = b.read_word()?;
                match ops.owner_died(b, dead) {
                    Ok(Some(t)) => Ok(Some(Some(t))),
                    // Nobody waits (`OWNER_DIED` is written), or it is not this task's word. The word tells them apart.
                    Ok(None) => Ok((b.read_word()? != before).then_some(None)),
                    Err(e) if e == -azos_sync::pi_futex::FAULT => Err(UserFault),
                    Err(_) => Ok(None),
                }
            })?;
            match step {
                Err(UserFault) if !cfg!(feature = "robust-pi-one-try-canary") => continue,
                Err(UserFault) => return None,
                Ok(r) => {
                    let heir = r?;
                    if let Some(t) = heir {
                        pi_wake(t);
                    }
                    return Some(heir.is_some());
                }
            }
        }
    }
}

/// A hand-over that decides on the state alone. The heir writes the word in its own address space.
struct NoWord;

impl PiWord for NoWord {
    fn read(&self) -> Result<u32, UserFault> {
        Err(UserFault)
    }
    fn cmpxchg(&self, _expected: u32, _new: u32) -> Result<u32, UserFault> {
        Err(UserFault)
    }
}

/// A task exits owning a PI word the robust walk did not hand over. The top waiter becomes the owner and writes `TID | FUTEX_WAITERS` itself.
impl azos_sync::waitgraph::OwnerDiedHook for FutexPiTable {
    fn owner_died(&self, obj: &azos_sync::waitgraph::PiWaiters, _dead: TaskId) {
        use azos_sync::pi_futex as pf;
        let Some((_, ps)) = pf::state_of_waiters(obj) else { return };
        let Some(key) = Key::from_rec(ps.key_rec()) else { return };
        // The hand-over decides on the state alone and reads no name.
        if let Some(Some(t)) = with_pi_key(key, &NoWord, PiCaller::current(Names::KernelTid), |b| pf::exit_handover(b, obj)) {
            pi_wake(t);
        }
    }
}
