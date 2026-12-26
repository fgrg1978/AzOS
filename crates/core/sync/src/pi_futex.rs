// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PI futexes on the wait graph: the seam between the futex
//! table's per-bucket `pi_state` slot (N9) and the graph (N7).
//!
//! N10 implements [`PiFutexOps`] ([`PI_FUTEX`]) over a static pool of
//! `pi_state`s; N9's bucket code calls it through [`PiBucket`] and runs it
//! from its [`PiTable`], which the Linux personality reaches through
//! [`sys_futex_pi`]. Kconfig `FUTEX_PI` (default n): n, the pool is empty and the PI operations return
//! `Unsupported` exactly as today.
//!
//! # The word (Linux protocol, bit-exact)
//!
//! `NAME | FUTEX_WAITERS | FUTEX_OWNER_DIED`. 0 is free. `NAME` is the
//! owner's name in the call's [`Names`]: a native thread-table name, a
//! personality runtime's thread id, or the in-kernel Linux personality's
//! TID. The bucket looks a name up in the CALLER's process only
//! ([`crate::pi_names`]), so a word can name a thread of that process or
//! nobody. User space takes a free word with `cmpxchg(0 -> NAME)` and
//! releases an uncontended one with `cmpxchg(NAME -> 0)`; the kernel is
//! entered only when that fails. The
//! kernel sets `FUTEX_WAITERS` before a waiter sleeps, so the owner's
//! user-space release fails and enters `UNLOCK_PI`. Constants equal
//! `azos_abi::syscall_nr::FUTEX_PI_*` and `azos_linux_abi::robust::FUTEX_*`
//! (pinned by `futex_word_protocol_is_linux_bit_exact`).
//!
//! # Operations (Linux semantics, `man 2 futex`)
//!
//! * `LOCK_PI`: no TID in the word -> take it (`TID | (word & OWNER_DIED)`:
//!   the bit is kept, user space reports `EOWNERDEAD` from it), return 0.
//!   Owned -> attach/create the `pi_state` (owner = the thread the word's
//!   name gives in the caller's process; [`PiBucket::no_owner`] if none),
//!   set `FUTEX_WAITERS`,
//!   block on the graph (`EdgeKind::FutexPi`), sleep; `EDEADLK` on a cycle
//!   or when the caller is the owner; `TimedOut` (absolute
//!   `CLOCK_REALTIME`, or `CLOCK_MONOTONIC` for `LOCK_PI2`); `Interrupted` never
//!   (the call restarts).
//! * `TRYLOCK_PI`: as `LOCK_PI` without sleeping: `Again` if owned. Also
//!   takes over an `OWNER_DIED` word with no live owner.
//! * `UNLOCK_PI`: caller must own the word (`Refused` otherwise). No waiters
//!   -> word = 0. Waiters -> ownership passes to the top waiter **in the
//!   kernel**: word = `new TID | FUTEX_WAITERS`, the bit ALWAYS set, even
//!   for the last waiter (as Linux): the new owner's
//!   release then enters `UNLOCK_PI`, which finds no waiter and frees the
//!   word. The graph unboosts the caller, the new owner wakes already
//!   holding the lock.
//! * `WAIT_REQUEUE_PI` (cond var wait, `uaddr` -> PI `uaddr2`) and
//!   `CMP_REQUEUE_PI` (`nr_wake` must be 1, `uaddr != uaddr2`, else
//!   `Invalid`): the waker atomically tries to take `uaddr2`
//!   for the top waiter ([`proxy_lock`]; it wakes owning it). The rest wake
//!   marked requeued and each runs its own `LOCK_PI` on `uaddr2`, with no
//!   bucket lock held (`waitgraph::block_prepare` enqueues only the
//!   current task; N10b's design). Linux instead blocks them on the
//!   `rt_mutex` by proxy without waking them. The table side is
//!   `azos_sched::futex::{wait_requeue_pi, cmp_requeue_pi}`.
//! * Owner died: the exit path's robust-list walk calls
//!   [`PiFutexOps::owner_died`] for every PI word the dying task owns: the
//!   word gets `FUTEX_OWNER_DIED`, ownership passes to the top waiter as in
//!   `UNLOCK_PI` (it returns with the bit set; user space sees
//!   `EOWNERDEAD`), or the word stays `OWNER_DIED` with no TID when nobody
//!   waits.
//! * Native words need no list: a dead owner is known from its name, and its
//!   heir or next locker gets `FUTEX_OWNER_DIED` ([`PiBucket::robust`],
//!   [`PiBucket::owner_ended`]); a name never issued stays `CapStale`. An
//!   owner that unlocks with the bit still set leaves
//!   [`NOT_RECOVERABLE_WORD`]: every sleeper and every later locker gets
//!   `NotRecoverable`. User space clears the bit once the state is whole.
//!
//! # Locking
//!
//! Bucket SpinLock (N9) -> `PiWaiters` wait lock (N7) -> per-task PI lock ->
//! run-queue lock. The enqueue happens under the bucket lock
//! (`waitgraph::block_prepare`), the walk after it is dropped
//! (`waitgraph::block_commit`), the sleep last. A `pi_state` is freed only
//! after a grace period (`call_rcu`) once its last waiter left.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

use azos_common::cell::SetOnce;

use crate::spinlock::SpinLock;
use crate::waitgraph::{self, EdgeKind, PendingBlock, PiWaiters, TaskId, UnblockReason, WaitError};

/// Kconfig `FUTEX_PI`.
pub const ENABLED: bool = azos_limits::FUTEX_PI;

/// The owner's name (Linux `FUTEX_TID_MASK`).
pub const FUTEX_TID_MASK: u32 = azos_abi::syscall_nr::FUTEX_PI_OWNER_MASK;
/// The last owner died holding the word (Linux `FUTEX_OWNER_DIED`).
pub const FUTEX_OWNER_DIED: u32 = azos_abi::syscall_nr::FUTEX_PI_OWNER_DIED;
/// Someone may sleep on the word; unlock must enter the kernel (Linux
/// `FUTEX_WAITERS`).
pub const FUTEX_WAITERS: u32 = azos_abi::syscall_nr::FUTEX_PI_WAITERS;

/// What a PI word's owner field holds for a thread, in the scheme of the word's [`Names`]. A type of its own: a kernel
/// TID and a task slot are other numbers, and only a bucket turns a name into a task ([`PiBucket::owner_task`]) or back.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PiName(u32);

impl PiName {
    /// `None` for 0 (nobody) and past the owner field.
    pub const fn new(raw: u32) -> Option<PiName> {
        if raw == 0 || raw > FUTEX_TID_MASK { None } else { Some(PiName(raw)) }
    }

    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// The owner name a word holds, `None` for 0.
#[inline]
pub const fn word_owner(w: u32) -> Option<PiName> {
    PiName::new(w & FUTEX_TID_MASK)
}

/// The word an in-kernel handover writes: the new owner, `FUTEX_WAITERS`
/// always (as Linux, even to the last waiter: the new owner's release goes
/// through `UNLOCK_PI`, which frees the word), and `FUTEX_OWNER_DIED` only
/// for a handover from [`PiFutexOps::owner_died`] (`UNLOCK_PI` clears it, as
/// Linux does).
#[inline]
pub const fn handover_word(new_owner: PiName, owner_died: bool) -> u32 {
    new_owner.raw() | FUTEX_WAITERS | if owner_died { FUTEX_OWNER_DIED } else { 0 }
}

/// A `pi_state` in N10's pool: what N9's per-bucket slot stores. Raw value
/// 0 is reserved for "empty", so N9 may keep the slot as a plain `u32`
/// (`PiStateId::from_raw`/`raw`) or as `Option<PiStateId>`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PiStateId(core::num::NonZeroU32);

impl PiStateId {
    pub const fn from_raw(v: u32) -> Option<Self> {
        match core::num::NonZeroU32::new(v) {
            Some(n) => Some(PiStateId(n)),
            None => None,
        }
    }

    pub const fn raw(self) -> u32 {
        self.0.get()
    }
}

/// A fault reading or writing the user word (unmapped, not writable):
/// `Fault` to user space.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UserFault;

/// What N9 lends the PI code for one futex key, **under its bucket lock**.
/// N9 implements it on its bucket guard; N10 never sees the bucket layout.
pub trait PiBucket {
    /// The `pi_state` slot of THIS futex key (0 = none): one per key/entry
    /// in the bucket, never one shared by the whole bucket.
    fn pi_slot(&mut self) -> &mut u32;
    /// Atomic read of the user word, faults reported, no sleep (the bucket
    /// lock is a SpinLock: N9 pre-faults the page before taking it, as
    /// Linux's `fault_in_user_writeable` retry loop does).
    fn read_word(&self) -> Result<u32, UserFault>;
    /// Atomic compare-and-exchange on the user word; returns the value seen.
    fn cmpxchg_word(&mut self, expected: u32, new: u32) -> Result<u32, UserFault>;
    /// The live thread of the caller's process the owner name `name`
    /// gives, as a scheduler slot, or `None`. A task mid-exit is not live: a
    /// PI word never gets it as its owner.
    fn owner_task(&self, name: PiName) -> Option<TaskId>;
    /// Does `name` give a thread mid-exit ([`Self::owner_task`] says `None`
    /// for it)? Its word is about to be handed over (robust walk or exit
    /// hook): a locker retries (Linux `handle_exit_race`) instead of failing.
    fn owner_exiting(&self, _name: PiName) -> bool {
        false
    }
    /// The name task `t` writes as an owner, in the same words: the caller's
    /// when it takes the word, the top waiter's on a handover. `None`: it has
    /// none (the call answers `NoTask`).
    fn name_of(&self, t: TaskId) -> Option<PiName>;
    /// Native words: an owner's death always reaches its heir or next locker as `FUTEX_OWNER_DIED`.
    fn robust(&self) -> bool {
        false
    }
    /// `name` was issued by the caller's process and no thread of it holds it now.
    fn owner_ended(&self, _name: PiName) -> bool {
        false
    }
    /// The status (positive) for a word whose name gives nobody and carries
    /// no `FUTEX_OWNER_DIED`: `NoTask` in the Linux words (ESRCH), `CapStale`
    /// for a native name.
    fn no_owner(&self) -> i32 {
        NO_TASK
    }
    /// This key, packed by the table (`[0, 0]`: none). A new `pi_state`
    /// records it, so the owner's exit (the graph's [`OwnerDiedHook`]) finds
    /// the key's lock again (Linux keeps `pi_state->key`).
    fn key_rec(&self) -> [u64; 2] {
        [0, 0]
    }
}

/// Result of the under-lock half of `LOCK_PI` / `WAIT_REQUEUE_PI`.
#[must_use]
pub enum LockPiStep {
    /// The caller owns the word now; return 0.
    Acquired,
    /// The caller is enqueued; N9 drops the bucket lock, then calls
    /// [`block_commit`]`(pending)` (this module's, which holds the canary),
    /// then sleeps until woken or the
    /// timeout, then calls [`PiFutexOps::lock_pi_finish`].
    Block(PendingBlock),
    /// Return `-errno` (Again for TRYLOCK_PI owned, EDEADLK, NoTask,
    /// Fault, Invalid).
    Err(i32),
    /// The word's owner is mid-exit (Linux
    /// `handle_exit_race`'s Again/Busy): N9 drops the bucket lock, lets
    /// the exit run (a sleep of Kconfig `FUTEX_PI_EXIT_RETRY_US`, so a
    /// higher-priority locker cannot starve it), then prepares again; never
    /// seen by user space.
    Retry,
}

/// The PI futex operations N9's dispatcher calls. **Implemented by N10.**
///
/// Every `&mut dyn PiBucket` argument is valid only under that bucket's
/// lock; no method sleeps; each is O(1) plus the graph's O(W) enqueue.
pub trait PiFutexOps: Sync {
    /// `LOCK_PI`, `LOCK_PI2` and `TRYLOCK_PI` (`try_only`), under the lock.
    fn lock_pi_prepare(&self, b: &mut dyn PiBucket, me: TaskId, try_only: bool) -> LockPiStep;

    /// After the sleep, under the bucket lock again: if the caller now owns
    /// the word, fix the word (`TID | WAITERS`, `OWNER_DIED` kept
    /// when the handover came from `owner_died`) and return 0; on timeout
    /// leave the graph (`UnblockReason::Timeout`) and return `TimedOut`
    /// (unless ownership arrived meanwhile: then 0, as Linux).
    fn lock_pi_finish(&self, b: &mut dyn PiBucket, me: TaskId, timed_out: bool) -> i32;

    /// The caller ends a `LOCK_PI` that blocked without finishing it (the walk
    /// refused the block, or the word can no longer be reached), under the lock:
    /// off the graph if it still is on it, and a state nobody uses any more goes.
    fn lock_pi_leave(&self, b: &mut dyn PiBucket, me: TaskId);

    /// `UNLOCK_PI`, under the lock. Returns the task to wake (the new
    /// owner), which N9 wakes after dropping the lock, or `-errno`. A [`PiBucket::robust`]
    /// word with `FUTEX_OWNER_DIED` still set becomes [`NOT_RECOVERABLE_WORD`], and
    /// the task woken answers `NotRecoverable`.
    fn unlock_pi(&self, b: &mut dyn PiBucket, me: TaskId) -> Result<Option<TaskId>, i32>;

    /// `CMP_REQUEUE_PI` with both buckets locked (N9 locks them in address
    /// order). `cmpval` is checked against `from`'s word first (`Again`).
    /// Returns (woken-and-owning, requeued) counts, or `-errno`. Unused:
    /// the table runs requeue-PI itself (`PiBucket` cannot reach `from`'s
    /// rows) with [`proxy_lock`]; this one answers `Unsupported`.
    fn cmp_requeue_pi(
        &self,
        from: &mut dyn PiBucket,
        to: &mut dyn PiBucket,
        cmpval: u32,
        nr_requeue: u32,
    ) -> Result<(u32, u32), i32>;

    /// The robust-list walk found a PI word `dead` owned: set
    /// `FUTEX_OWNER_DIED` and hand over as `UNLOCK_PI` does. Returns the
    /// task to wake. Called from the exit path, task context, bucket locked.
    fn owner_died(&self, b: &mut dyn PiBucket, dead: TaskId) -> Result<Option<TaskId>, i32>;
}

// ── Statuses (native codes, positive; the methods return them negated) ──

use azos_abi::error::Status;

/// An unlock or an owner-died hand-over by a task that does not own the word.
pub const NOT_OWNER: i32 = Status::NotOwner as i32;
pub const NO_TASK: i32 = Status::NoTask as i32;
/// A native owner name that gives no thread of the caller's process: unknown,
/// free, or a slot another thread took since. The name is the process's
/// handle on a thread, and a handle that names nothing live is stale.
pub const NAME_STALE: i32 = Status::CapStale as i32;
/// `lock_pi_finish` woke without owning the word and without a timeout (a
/// stop request, a spurious wake): the dispatcher restarts the operation;
/// user space never sees it.
pub const INTERRUPTED: i32 = Status::Interrupted as i32;
pub const AGAIN: i32 = Status::Again as i32;
/// The `pi_state` pool (`MAX_TASKS` entries) is exhausted.
pub const NO_MEMORY: i32 = Status::NoMemory as i32;
pub const FAULT: i32 = Status::Fault as i32;
pub const INVALID: i32 = Status::Invalid as i32;
pub const DEADLOCK: i32 = Status::Deadlock as i32;
pub const UNSUPPORTED: i32 = Status::Unsupported as i32;
pub const TIMED_OUT: i32 = Status::TimedOut as i32;
pub const NOT_RECOVERABLE: i32 = Status::NotRecoverable as i32;

// ── The word state machine (pure; host-tested) ───────────────────────────

/// A native word let go with `FUTEX_OWNER_DIED` still set. The name is one no thread is given.
pub const NOT_RECOVERABLE_WORD: u32 = FUTEX_TID_MASK | FUTEX_OWNER_DIED;

#[inline]
pub const fn not_recoverable(word: u32) -> bool {
    word & !FUTEX_WAITERS == NOT_RECOVERABLE_WORD
}

/// What `LOCK_PI` / `TRYLOCK_PI` does with the word it read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LockWord {
    /// No owner: `cmpxchg(word -> new)` takes it. `FUTEX_OWNER_DIED`
    /// is kept (user space reports `EOWNERDEAD` from it), `FUTEX_WAITERS`
    /// is not (the caller adds it back if a `pi_state` still has waiters).
    Take { new: u32 },
    /// The caller's own name is in the word: `EDEADLK`.
    SelfOwned,
    /// Owned by `owner`. `marked` is the word with `FUTEX_WAITERS` set, the
    /// value written before the caller sleeps (equal to the word when the
    /// bit is already there).
    Owned { owner: PiName, marked: u32 },
}

/// Decide `LOCK_PI` on `word` for the thread named `mine` (Linux
/// `futex_lock_pi_atomic`).
#[inline]
pub const fn lock_word(word: u32, mine: PiName) -> LockWord {
    match word_owner(word) {
        None => LockWord::Take { new: mine.raw() | (word & FUTEX_OWNER_DIED) },
        Some(owner) if owner.raw() == mine.raw() => LockWord::SelfOwned,
        Some(owner) => LockWord::Owned { owner, marked: word | FUTEX_WAITERS },
    }
}

/// The word an owner whose name no longer gives a task leaves behind:
/// taken over by `mine` when the word says `FUTEX_OWNER_DIED` (the bit
/// kept, `FUTEX_WAITERS` kept), else `None` (`NoTask`).
#[inline]
pub const fn takeover_word(word: u32, mine: PiName) -> Option<u32> {
    if word & FUTEX_OWNER_DIED == 0 {
        return None;
    }
    Some(mine.raw() | (word & (FUTEX_OWNER_DIED | FUTEX_WAITERS)))
}

/// `UNLOCK_PI`'s owner check: the caller's name must be the word's.
#[inline]
pub const fn may_unlock(word: u32, mine: PiName) -> bool {
    match word_owner(word) {
        Some(owner) => owner.raw() == mine.raw(),
        None => false,
    }
}

/// Takeover from an [`PiBucket::owner_ended`] owner: `FUTEX_OWNER_DIED` set, `FUTEX_WAITERS` kept.
#[inline]
pub const fn ended_takeover_word(word: u32, mine: PiName) -> u32 {
    mine.raw() | (word & FUTEX_WAITERS) | FUTEX_OWNER_DIED
}

/// The word the robust exit leaves when nobody waits on the `pi_state`:
/// `FUTEX_OWNER_DIED`, no TID, `FUTEX_WAITERS` kept (Linux
/// `handle_futex_death`).
#[inline]
pub const fn death_word(word: u32) -> u32 {
    (word & FUTEX_WAITERS) | FUTEX_OWNER_DIED
}

// ── The pi_state pool ────────────────────────────────────────────────────

/// One contended PI word: the graph object its waiters block on. Static
/// storage (never unmapped); recycled only after a grace period once it has
/// no waiters, so a walk inside a QSBR read section never sees it reused.
#[repr(C)]
pub struct PiState {
    /// First field: `rcu_free` recovers the entry from the head's address.
    rcu: core::cell::UnsafeCell<crate::qsbr::RcuHead>,
    waiters: PiWaiters,
    /// The bucket key ([`PiBucket::key_rec`]), written under the key's lock
    /// when the state is created; read by the owner-exit hook.
    key: [AtomicU64; 2],
    /// The owner exited and the state was handed to its top waiter
    /// ([`exit_handover`]), which has not yet written its TID into the
    /// word: the state, not the word, names the owner until it does (Linux
    /// `fixup_pi_state_owner`). [`NO_HEIR`], [`HEIR`] or [`HEIR_MARKS`], under the key's lock.
    heir: AtomicU8,
}

// SAFETY: the `RcuHead` is touched only by `call_rcu` once per retirement;
// the rest is atomics and the graph's own object.
unsafe impl Sync for PiState {}

const NO_HEIR: u8 = 0;
const HEIR: u8 = 1;
/// The owner's robust walk could not reach the word: the heir writes `FUTEX_OWNER_DIED` with its name.
const HEIR_MARKS: u8 = 2;

impl PiState {
    const fn new() -> Self {
        PiState {
            rcu: core::cell::UnsafeCell::new(crate::qsbr::RcuHead::new()),
            waiters: PiWaiters::new(EdgeKind::FutexPi),
            key: [AtomicU64::new(0), AtomicU64::new(0)],
            heir: AtomicU8::new(NO_HEIR),
        }
    }

    /// The bucket key the state was created under (`[0, 0]`: none).
    pub fn key_rec(&self) -> [u64; 2] {
        [self.key[0].load(Ordering::Relaxed), self.key[1].load(Ordering::Relaxed)]
    }

    fn has_heir(&self) -> bool {
        self.heir.load(Ordering::Relaxed) != NO_HEIR
    }

    /// The graph object, for diagnostics and ktests.
    pub fn waiters(&self) -> &PiWaiters {
        &self.waiters
    }
}

/// Pool size: one `pi_state` per task at most (a task waits on one word at
/// a time; a word needs a `pi_state` only while someone waits). 0 when
/// `FUTEX_PI` is n, so nothing is reserved.
pub const POOL_LEN: usize = if ENABLED { azos_limits::MAX_TASKS } else { 0 };

static POOL: [PiState; POOL_LEN] = [const { PiState::new() }; POOL_LEN];

/// Free stack: `head` is the last freed index + 1 (0 = empty), `NEXT[i]`
/// links it; `bump` hands out never-used entries first. O(1) both ways.
struct Free {
    head: u32,
    bump: u32,
}
static FREE: SpinLock<Free> = SpinLock::new(Free { head: 0, bump: 0 });
static NEXT: [AtomicU32; POOL_LEN] = [const { AtomicU32::new(0) }; POOL_LEN];
static IN_USE: AtomicU32 = AtomicU32::new(0);

fn alloc() -> Option<PiStateId> {
    let mut f = FREE.lock();
    let i = if f.head != 0 {
        let i = f.head - 1;
        f.head = NEXT[i as usize].load(Ordering::Relaxed);
        i
    } else if (f.bump as usize) < POOL_LEN {
        f.bump += 1;
        f.bump - 1
    } else {
        return None;
    };
    drop(f);
    IN_USE.fetch_add(1, Ordering::Relaxed);
    PiStateId::from_raw(i + 1)
}

fn free_now(i: usize) {
    let mut f = FREE.lock();
    NEXT[i].store(f.head, Ordering::Relaxed);
    f.head = i as u32 + 1;
    drop(f);
    IN_USE.fetch_sub(1, Ordering::Relaxed);
}

unsafe fn rcu_free(h: *mut crate::qsbr::RcuHead) {
    let base = POOL.as_ptr() as usize;
    free_now((h as usize - base) / core::mem::size_of::<PiState>());
}

/// A state with nothing behind it goes: no waiter, no heir still to write the
/// word. What leaves one behind otherwise is a call that made it and then did
/// not block on it, and every such call would pin an entry of the pool for good.
fn retire_idle(b: &mut dyn PiBucket) {
    if cfg!(feature = "pi-state-leak-canary") {
        return;
    }
    if state_of(*b.pi_slot()).is_some_and(|p| !p.waiters.has_waiters() && !p.has_heir()) {
        retire(b.pi_slot());
    }
}

/// The heir of an exited owner exited itself before it wrote the word, and
/// nobody else waits: nobody will hand the state on, and the word decides again.
fn drop_exited_heir(b: &mut dyn PiBucket) {
    let Some(p) = state_of(*b.pi_slot()) else { return };
    if p.has_heir() && !p.waiters.has_waiters() && waitgraph::owner_exited(&p.waiters) {
        retire(b.pi_slot());
    }
}

/// The slot drops the state now; the entry is reused after a grace period.
fn retire(slot: &mut u32) {
    let Some(id) = PiStateId::from_raw(*slot) else { return };
    *slot = 0;
    let i = id.raw() as usize - 1;
    // No waiters: drop the owner too, so the graph keeps no stale edge.
    POOL[i].waiters.set_owner(None);
    POOL[i].heir.store(NO_HEIR, Ordering::Relaxed);
    // SAFETY: the entry left its slot just now and is retired once; it
    // returns to the free stack only from `rcu_free`.
    unsafe { crate::qsbr::call_rcu(POOL[i].rcu.get(), rcu_free) };
}

fn state_of(slot: u32) -> Option<&'static PiState> {
    PiStateId::from_raw(slot).and_then(|id| POOL.get(id.raw() as usize - 1))
}

/// `pi_state` entries in use (ktest, diagnostics). Relaxed.
pub fn states_in_use() -> u32 {
    IN_USE.load(Ordering::Relaxed)
}

// ── Hooks installed at boot ──────────────────────────────────────────────

static OPS: SetOnce<&'static dyn PiFutexOps> = SetOnce::new();
static TABLE: SetOnce<&'static dyn PiTable> = SetOnce::new();
/// Runtime canary `futex-pi-no-edge`.
static CANARY_NO_EDGE: AtomicBool = AtomicBool::new(false);
/// Gate canary `futex-pi-no-edge`: [`block_commit`] drops the walk, so a
/// PI waiter never boosts the owner (the inversion program measures the
/// inversion; Linux's same binary does not).
pub fn canary_no_edge() {
    CANARY_NO_EDGE.store(true, Ordering::Relaxed);
}

/// What N9's PI dispatcher calls after `LockPiStep::Block`, with the bucket
/// lock dropped: `waitgraph::block_commit`, unless the `futex-pi-no-edge`
/// canary is armed (the waiter stays enqueued, the owner is never boosted).
pub fn block_commit(p: PendingBlock) -> Result<(), WaitError> {
    if CANARY_NO_EDGE.load(Ordering::Relaxed) {
        return Ok(());
    }
    waitgraph::block_commit(p)
}

// ── The implementation ───────────────────────────────────────────────────

/// N10's [`PiFutexOps`]. Boot registers `&PI_FUTEX`.
pub struct PiFutex;
pub static PI_FUTEX: PiFutex = PiFutex;

/// A raced `cmpxchg` on the word: re-read and decide again.
const RETRY: i32 = i32::MIN;
/// The graph refused the owner the word named: it has exited ([`attach`]). No
/// re-read under the lock can change that; the caller lets the exit finish.
const OWNER_EXITED: i32 = i32::MIN + 1;

impl PiFutex {
    fn prepare(&self, b: &mut dyn PiBucket, me: TaskId, try_only: bool) -> LockPiStep {
        let Some(mine) = b.name_of(me) else { return LockPiStep::Err(-NO_TASK) };
        drop_exited_heir(b);
        loop {            let w = match b.read_word() {
                Ok(w) => w,
                Err(UserFault) => return LockPiStep::Err(-FAULT),
            };
            if b.robust() && not_recoverable(w) {
                return LockPiStep::Err(-NOT_RECOVERABLE);
            }
            // An owner that exited: the state names its heir until the heir
            // writes its TID (`exit_handover`); the word is not trusted.
            let heir = state_of(*b.pi_slot()).filter(|p| p.has_heir()).and_then(|p| p.waiters.owner());
            let (owner, marked) = match heir {
                Some(h) if h == me => match fixup_heir(b, w, mine) {
                    Ok(true) => return LockPiStep::Acquired,
                    Ok(false) => continue,
                    Err(e) => return LockPiStep::Err(e),
                },
                Some(_) if try_only => return LockPiStep::Err(-AGAIN),
                Some(h) => (h, w | FUTEX_WAITERS),
                None => match lock_word(w, mine) {
                    LockWord::SelfOwned => return LockPiStep::Err(-DEADLOCK),
                    LockWord::Take { new } => {
                        let ps = state_of(*b.pi_slot());
                        let busy = ps.is_some_and(|p| p.waiters.has_waiters());
                        let new = if busy { new | FUTEX_WAITERS } else { new };
                        match b.cmpxchg_word(w, new) {
                            Err(UserFault) => return LockPiStep::Err(-FAULT),
                            Ok(v) if v != w => continue,
                            Ok(_) => {}
                        }
                        match ps {
                            Some(p) if busy => p.waiters.set_owner(Some(me)),
                            Some(_) => retire(b.pi_slot()),
                            None => {}
                        }
                        return LockPiStep::Acquired;
                    }
                    LockWord::Owned { owner, marked } => match b.owner_task(owner) {
                        Some(t) if t == me => return LockPiStep::Err(-DEADLOCK),
                        Some(t) => (t, marked),
                        // The owner is gone: an OWNER_DIED word is taken over.
                        // An owner mid-exit is not re-installed (its exit is
                        // about to hand the word over): retry after it.
                        None => {
                            let new = match takeover_word(w, mine) {
                                Some(n) => n,
                                None if b.owner_exiting(owner) => return LockPiStep::Retry,
                                None if b.owner_ended(owner) => ended_takeover_word(w, mine),
                                None => return LockPiStep::Err(-b.no_owner()),
                            };
                            match b.cmpxchg_word(w, new) {
                                Err(UserFault) => return LockPiStep::Err(-FAULT),
                                Ok(v) if v != w => continue,
                                Ok(_) => {}
                            }
                            if let Some(p) = state_of(*b.pi_slot()) {
                                if p.waiters.has_waiters() {
                                    p.waiters.set_owner(Some(me));
                                } else {
                                    retire(b.pi_slot());
                                }
                            }
                            return LockPiStep::Acquired;
                        }
                    },
                },
            };
            if try_only {
                return LockPiStep::Err(-AGAIN);
            }
            match attach(b, me, owner, w, marked) {
                Ok(Some(p)) => return LockPiStep::Block(p),
                Ok(None) => continue,
                Err(OWNER_EXITED) => return LockPiStep::Retry,
                Err(e) => return LockPiStep::Err(e),
            }
        }
    }

    /// `from` gives the word up (UNLOCK_PI, `died` false; the robust exit,
    /// `died` true), `seen` being the word it owns. With waiters, the top
    /// one is handed the word in the kernel; else the word becomes
    /// `idle_word` (0, or the robust exit's [`death_word`]) and the state
    /// retires. The word is written first, so a fault leaves the graph
    /// untouched (Linux `wake_futex_pi`). `Err(RETRY)` on a raced word.
    fn give_up(
        &self,
        b: &mut dyn PiBucket,
        from: TaskId,
        seen: u32,
        died: bool,
        idle_word: u32,
    ) -> Result<Option<TaskId>, i32> {
        let ps = state_of(*b.pi_slot());
        let top = match ps {
            Some(p) if p.waiters.has_waiters() => waitgraph::top_waiter(&p.waiters).map(|(t, _)| (p, t)),
            _ => None,
        };
        let new = match top {
            Some((_, t)) => {
                let Some(name) = b.name_of(t) else { return Err(-NO_TASK) };
                handover_word(name, died)
            }
            None => idle_word,
        };
        match b.cmpxchg_word(seen, new) {
            Err(UserFault) => return Err(-FAULT),
            Ok(v) if v != seen => return Err(RETRY),
            Ok(_) => {}
        }
        let Some((p, t)) = top else {
            retire(b.pi_slot());
            return Ok(None);
        };
        let _ = waitgraph::release(from, &p.waiters);
        waitgraph::unblock(t, &p.waiters, UnblockReason::Acquired);
        p.waiters.set_owner(Some(t));
        if !p.waiters.has_waiters() {
            retire(b.pi_slot());
        }
        Ok(Some(t))
    }

    /// The owner lets the marked word `seen` go unrepaired. One sleeper at a time is woken, each by the one before it
    /// ([`heir_declines`]), so the unlock costs the same with any number of them.
    fn close(&self, b: &mut dyn PiBucket, seen: u32) -> Result<Option<TaskId>, i32> {
        match b.cmpxchg_word(seen, NOT_RECOVERABLE_WORD) {
            Err(UserFault) => Err(-FAULT),
            Ok(v) if v != seen => Err(RETRY),
            Ok(_) => Ok(state_of(*b.pi_slot()).and_then(|ps| hand_on(b, ps, HEIR))),
        }
    }
}

/// The word the heir of an exited owner writes over `w`, the word it saw:
/// `TID | FUTEX_WAITERS`, plus `FUTEX_OWNER_DIED` when `w` carries it, or the
/// words are [`PiBucket::robust`] or the walk could not write it (Linux `fixup_pi_state_owner`).
pub const fn heir_word(w: u32, mine: PiName, robust: bool) -> u32 {
    handover_word(mine, robust || w & FUTEX_OWNER_DIED != 0)
}

/// The heir of an exited owner (`exit_handover`) writes its TID into the
/// word it saw, `w`: [`heir_word`]. `Ok(false)`: the word moved, re-read.
/// Under the key's lock.
fn fixup_heir(b: &mut dyn PiBucket, w: u32, mine: PiName) -> Result<bool, i32> {
    let unmarked = state_of(*b.pi_slot()).is_some_and(|p| p.heir.load(Ordering::Relaxed) == HEIR_MARKS);
    let new = heir_word(w, mine, b.robust() || unmarked);
    match b.cmpxchg_word(w, new) {
        Err(UserFault) => Err(-FAULT),
        Ok(v) if v != w => Ok(false),
        Ok(_) => {
            if let Some(p) = state_of(*b.pi_slot()) {
                p.heir.store(NO_HEIR, Ordering::Relaxed);
            }
            retire_idle(b);
            Ok(true)
        }
    }
}

/// `FUTEX_CMP_REQUEUE_PI`'s proxy lock (Linux `futex_proxy_trylock_atomic`),
/// under the table lock, on the PI word `to` (`b`): take it for the top
/// requeue-PI waiter `top` when it is free and no `pi_state` holds it
/// (no waiters, no heir of an exited owner pending). The word becomes
/// `top's name | (OWNER_DIED kept)`, plus `FUTEX_WAITERS` when `more` waiters are
/// being requeued behind it (their own `LOCK_PI` will block on it).
/// `Ok(true)`: the top wakes owning the word. `Ok(false)`: the word is
/// owned (or names the top already: its own `LOCK_PI` answers `EDEADLK`)
/// or the top has no name, so it is requeued like the rest. `Err(Fault)`: the word faulted.
pub fn proxy_lock(b: &mut dyn PiBucket, top: TaskId, more: bool) -> Result<bool, i32> {
    let Some(name) = b.name_of(top) else { return Ok(false) };
    loop {
        let w = b.read_word().map_err(|_| -FAULT)?;
        let ps = state_of(*b.pi_slot());
        if ps.is_some_and(|p| p.has_heir() || p.waiters.has_waiters()) {
            return Ok(false);
        }
        let LockWord::Take { new } = lock_word(w, name) else { return Ok(false) };
        let new = if more { new | FUTEX_WAITERS } else { new };
        match b.cmpxchg_word(w, new) {
            Err(UserFault) => return Err(-FAULT),
            Ok(v) if v != w => continue,
            Ok(_) => {}
        }
        // A state with nobody on it is dropped, as `LOCK_PI`'s take does.
        if ps.is_some() {
            retire(b.pi_slot());
        }
        return Ok(true);
    }
}

/// Enqueue `me` on the key's `pi_state` (made now if the key has none),
/// owned by `owner`, the word's owner; `w` is the word as read, `marked`
/// the same with `FUTEX_WAITERS`. Under the key's lock. `Ok(None)`: the
/// word moved, re-read. `Err(OWNER_EXITED)`: `owner` has exited. The tail `LOCK_PI` and
/// the proxy enqueue share (Linux `attach_to_pi_owner`, then the enqueue of
/// `__rt_mutex_start_proxy_lock`).
fn attach(b: &mut dyn PiBucket, me: TaskId, owner: TaskId, w: u32, marked: u32) -> Result<Option<PendingBlock>, i32> {
    let ps = match state_of(*b.pi_slot()) {
        Some(p) => p,
        None => {
            let Some(id) = alloc() else { return Err(-NO_MEMORY) };
            *b.pi_slot() = id.raw();
            let p = &POOL[id.raw() as usize - 1];
            let k = b.key_rec();
            p.key[0].store(k[0], Ordering::Relaxed);
            p.key[1].store(k[1], Ordering::Relaxed);
            p.heir.store(NO_HEIR, Ordering::Relaxed);
            p.waiters.set_owner(Some(owner));
            p
        }
    };
    if ps.waiters.owner() != Some(owner) {
        ps.waiters.set_owner(Some(owner));
    }
    if marked != w {
        match b.cmpxchg_word(w, marked) {
            Err(UserFault) => {
                // Nothing waits on a state made just now: give it back
                // (the caller faults the page in and retries).
                if !ps.waiters.has_waiters() {
                    retire(b.pi_slot());
                }
                return Err(-FAULT);
            }
            Ok(v) if v != w => return Ok(None),
            Ok(_) => {}
        }
    }
    match waitgraph::block_prepare(me, &ps.waiters) {
        Ok(p) => Ok(Some(p)),
        Err(WaitError::NoOwner) => Err(OWNER_EXITED),
        Err(e) => Err(-(e.status() as i32)),
    }
}

/// `FUTEX_CMP_REQUEUE_PI`'s proxy enqueue (Linux
/// `rt_mutex_start_proxy_lock`), under the table lock, on the PI word `to`
/// (`b`): enqueue the sleeping requeue-PI waiter `waiter` on the word's
/// graph object on its behalf and walk (boost the owner chain) at once;
/// lock order the table, then the graph. The waiter is not woken: the
/// handover that makes it the owner (`UNLOCK_PI`, the owner's exit), a
/// signal or its timeout does, and it finishes its own lock with
/// [`PiFutexOps::lock_pi_finish`] (Linux `rt_mutex_wait_proxy_lock`).
/// `false` when it cannot wait here and must be woken to run its own
/// `LOCK_PI`: the word is free or names the waiter, its owner is gone or
/// mid-exit, the word faulted, no state is free, or the edge would close a
/// cycle or pass `PI_MAX_DEPTH` (its `LOCK_PI` answers `EDEADLK`). O(W + PI_MAX_DEPTH).
pub fn proxy_enqueue(b: &mut dyn PiBucket, waiter: TaskId) -> bool {
    let queued = proxy_enqueue_on(b, waiter);
    if !queued {
        retire_idle(b);
    }
    queued
}

fn proxy_enqueue_on(b: &mut dyn PiBucket, waiter: TaskId) -> bool {
    let Some(name) = b.name_of(waiter) else { return false };
    drop_exited_heir(b);
    loop {
        let Ok(w) = b.read_word() else { return false };
        let heir = state_of(*b.pi_slot()).filter(|p| p.has_heir()).and_then(|p| p.waiters.owner());
        let (owner, marked) = match heir {
            Some(h) if h == waiter => return false,
            Some(h) => (h, w | FUTEX_WAITERS),
            None => match lock_word(w, name) {
                LockWord::Owned { owner, marked } => match b.owner_task(owner) {
                    Some(t) if t != waiter => (t, marked),
                    _ => return false,
                },
                _ => return false,
            },
        };
        match attach(b, waiter, owner, w, marked) {
            // The `futex-pi-no-edge` wrapper; a cycle dequeued it again and
            // `proxy_enqueue` gives a state made for it back.
            Ok(Some(p)) => return block_commit(p).is_ok(),
            Ok(None) => continue,
            Err(_) => return false,
        }
    }
}

/// The state a slot names (host suites, which script the graph's handover).
#[cfg(not(target_os = "none"))]
pub fn state_by_id(id: PiStateId) -> &'static PiState {
    &POOL[id.raw() as usize - 1]
}

/// The `pi_state` whose graph object is `obj`, if `obj` is one of the pool.
pub fn state_of_waiters(obj: &PiWaiters) -> Option<(PiStateId, &'static PiState)> {
    let first = POOL.first()?;
    let base = &first.waiters as *const PiWaiters as usize;
    let a = obj as *const PiWaiters as usize;
    let size = core::mem::size_of::<PiState>();
    if a < base || (a - base) % size != 0 {
        return None;
    }
    let i = (a - base) / size;
    let p = POOL.get(i)?;
    PiStateId::from_raw(i as u32 + 1).map(|id| (id, p))
}

/// Runtime canary `futex-pi-exit-silent`: the owner-exit hook leaves the
/// state as the graph left it (no heir; the waiters sleep on).
static CANARY_EXIT_SILENT: AtomicBool = AtomicBool::new(false);

/// Arm the `futex-pi-exit-silent` canary (boot only).
pub fn canary_exit_silent() {
    CANARY_EXIT_SILENT.store(true, Ordering::Relaxed);
}

/// The graph's [`OwnerDiedHook`] for `EdgeKind::FutexPi`, under the key's
/// lock (N9's table finds it from [`PiState::key_rec`]): the owner of
/// `obj` exited still holding the word with waiters (Linux
/// `exit_pi_state_list`), and the graph has detached it. The top waiter
/// becomes the owner in the state and is returned for the table to wake;
/// it writes its own TID ([`heir_word`]: `OWNER_DIED` if the robust
/// walk marked the word or the words are native) when it runs (`lock_pi_finish`), so the dead task's address space is never needed. A
/// word the robust walk already handed over is never seen here: its state
/// names the new owner, so the graph did not list it under the dead task.
pub fn exit_handover(b: &mut dyn PiBucket, obj: &PiWaiters) -> Option<TaskId> {
    if CANARY_EXIT_SILENT.load(Ordering::Relaxed) {
        return None;
    }
    let (id, ps) = state_of_waiters(obj)?;
    if *b.pi_slot() != id.raw() || ps.waiters.owner().is_some() {
        return None;
    }
    hand_on(b, ps, HEIR)
}

/// The top waiter becomes the owner in the state, and is returned for the table to wake. An `OWNER_DIED` still owed stays owed.
fn hand_on(b: &mut dyn PiBucket, ps: &PiState, heir: u8) -> Option<TaskId> {
    let Some((t, _)) = waitgraph::top_waiter(&ps.waiters) else {
        retire(b.pi_slot());
        return None;
    };
    if let Some(from) = ps.waiters.owner() {
        let _ = waitgraph::release(from, &ps.waiters);
    }
    waitgraph::unblock(t, &ps.waiters, UnblockReason::OwnerDied);
    ps.waiters.set_owner(Some(t));
    ps.heir.fetch_max(heir, Ordering::Relaxed);
    Some(t)
}

/// [`PiFutexOps::owner_died`] when the word cannot be reached (no frame for its page). A state that names `dead` is proof
/// enough that it held the lock. `None`: nobody waits, and the word is left to the walk.
pub fn owner_died_unreached(b: &mut dyn PiBucket, dead: TaskId) -> Option<TaskId> {
    let ps = state_of(*b.pi_slot()).filter(|p| p.waiters.owner() == Some(dead) && p.waiters.has_waiters())?;
    hand_on(b, ps, HEIR_MARKS)
}

/// The heir `me` answers its caller an error, for it cannot reach the word to write its name or the word is
/// [`not_recoverable`]: the lock is not its, and goes on.
pub fn heir_declines(b: &mut dyn PiBucket, me: TaskId) -> Option<TaskId> {
    let ps = state_of(*b.pi_slot()).filter(|p| p.has_heir() && p.waiters.owner() == Some(me))?;
    hand_on(b, ps, HEIR)
}

impl PiFutexOps for PiFutex {
    fn lock_pi_prepare(&self, b: &mut dyn PiBucket, me: TaskId, try_only: bool) -> LockPiStep {
        let step = self.prepare(b, me, try_only);
        if !matches!(step, LockPiStep::Block(_)) {
            retire_idle(b);
        }
        step
    }

    fn lock_pi_finish(&self, b: &mut dyn PiBucket, me: TaskId, timed_out: bool) -> i32 {
        let Some(mine) = b.name_of(me) else { return -NO_TASK };
        // Ownership is decided on the word alone: a handover wrote it.
        let w = match b.read_word() {
            Ok(w) => w,
            Err(UserFault) => return -FAULT,
        };
        if may_unlock(w, mine) {
            // A handover took this task off the graph and made it the owner.
            // A word that names it otherwise was written by user space: its
            // edge goes all the same, or it would boost the old owner for good
            // and corrupt the waiter list of the next object it blocks on.
            if !cfg!(feature = "pi-keep-edge-canary") {
                if let Some(ps) = state_of(*b.pi_slot()).filter(|p| p.waiters.owner() != Some(me)) {
                    waitgraph::unblock(me, &ps.waiters, UnblockReason::Acquired);
                    ps.heir.store(NO_HEIR, Ordering::Relaxed);
                    if ps.waiters.has_waiters() {
                        ps.waiters.set_owner(Some(me));
                    } else {
                        retire(b.pi_slot());
                    }
                }
            }
            return 0;
        }
        // The owner exited and the graph handed the state to this task:
        // it owns the lock whatever woke it; it writes its TID now.
        let heir = state_of(*b.pi_slot()).is_some_and(|p| p.has_heir() && p.waiters.owner() == Some(me));
        if heir && b.robust() && not_recoverable(w) {
            return -NOT_RECOVERABLE;
        }
        if heir {
            let mut w = w;
            loop {
                match fixup_heir(b, w, mine) {
                    Ok(true) => return 0,
                    Ok(false) => match b.read_word() {
                        Ok(v) => w = v,
                        Err(UserFault) => return -FAULT,
                    },
                    Err(e) => return e,
                }
            }
        }
        if let Some(ps) = state_of(*b.pi_slot()) {
            let why = if timed_out { UnblockReason::Timeout } else { UnblockReason::Interrupted };
            waitgraph::unblock(me, &ps.waiters, why);
            if !ps.waiters.has_waiters() {
                retire(b.pi_slot());
            }
        }
        if timed_out { -TIMED_OUT } else { -INTERRUPTED }
    }

    fn lock_pi_leave(&self, b: &mut dyn PiBucket, me: TaskId) {
        if let Some(ps) = state_of(*b.pi_slot()) {
            waitgraph::unblock(me, &ps.waiters, UnblockReason::ObjectGone);
        }
        retire_idle(b);
    }

    fn unlock_pi(&self, b: &mut dyn PiBucket, me: TaskId) -> Result<Option<TaskId>, i32> {
        let Some(mine) = b.name_of(me) else { return Err(-NOT_OWNER) };
        loop {
            let w = b.read_word().map_err(|_| -FAULT)?;
            if !may_unlock(w, mine) {
                return Err(-NOT_OWNER);
            }
            let gone = if b.robust() && w & FUTEX_OWNER_DIED != 0 { self.close(b, w) } else { self.give_up(b, me, w, false, 0) };
            match gone {
                Err(RETRY) => continue,
                r => return r,
            }
        }
    }

    fn cmp_requeue_pi(
        &self,
        _from: &mut dyn PiBucket,
        _to: &mut dyn PiBucket,
        _cmpval: u32,
        _nr_requeue: u32,
    ) -> Result<(u32, u32), i32> {
        // The table runs requeue-PI (`azos_sched::futex::cmp_requeue_pi`
        // with `proxy_lock`): this seam cannot reach `from`'s rows.
        Err(-UNSUPPORTED)
    }

    fn owner_died(&self, b: &mut dyn PiBucket, dead: TaskId) -> Result<Option<TaskId>, i32> {
        // No name: the word is left to the robust walk's own update.
        let Some(name) = b.name_of(dead) else { return Err(-NO_TASK) };
        loop {
            let w = b.read_word().map_err(|_| -FAULT)?;
            if !may_unlock(w, name) {
                return Ok(None);
            }
            match self.give_up(b, dead, w, true, death_word(w)) {
                Err(RETRY) => continue,
                r => return r,
            }
        }
    }
}

/// Install N10's implementation. Called once at boot when `FUTEX_PI` is y;
/// N9's dispatcher reads [`ops`] and returns `Unsupported` while it is `None`.
pub fn register(ops: &'static dyn PiFutexOps) {
    if ENABLED {
        OPS.put(ops);
    }
}

/// The registered implementation, if any. Any context. O(1).
pub fn ops() -> Option<&'static dyn PiFutexOps> {
    if !ENABLED {
        return None;
    }
    OPS.get()
}

// ── The system-call seam (N9 implements PiTable) ─────────────────────────

/// A decoded PI `futex` operation (the Linux personality decodes, N9's
/// table runs it under the key's bucket lock).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PiCmd {
    /// `FUTEX_LOCK_PI` / `FUTEX_LOCK_PI2`: absolute deadline in timer
    /// ticks (`None`: wait forever).
    Lock { deadline: Option<u64> },
    /// `FUTEX_TRYLOCK_PI`.
    TryLock,
    /// `FUTEX_UNLOCK_PI`.
    Unlock,
}

/// The words a PI call's word is written in: how its bucket reads and
/// writes owner names. Chosen by the entry the call came through, never by
/// the word.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Names {
    /// The native names of the caller's thread table ([`crate::pi_names`]).
    Native,
    /// The ids a personality runtime gives its threads, each set by the
    /// thread itself, looked through in the caller's process.
    Foreign,
    /// The in-kernel Linux personality's TIDs, of the caller's process only.
    LinuxTid,
    /// Any kernel TID: words of kernel memory that kernel tasks share (the
    /// boot smokes). No system call path chooses it.
    KernelTid,
}

impl Names {
    /// [`PiBucket::no_owner`] in these words: a native name is the
    /// process's handle on a thread, stale when it gives none; a personality's
    /// id that gives none is `NoTask` (Linux ESRCH).
    pub const fn no_owner(self) -> i32 {
        match self {
            Names::Native => NAME_STALE,
            _ => NO_TASK,
        }
    }
}

/// The futex table's PI entry points. **Implemented by N9** on its table:
/// find the key of `uaddr` in the caller's process (or `proc_id`'s), lock
/// its bucket, run [`PiFutexOps`] (on `Block`: drop the lock,
/// [`block_commit`], sleep to the deadline, relock, `lock_pi_finish`,
/// restart on `Interrupted`), wake what the ops return after unlocking.
pub trait PiTable: Sync {
    /// One PI `futex` call by the current task on a word in `names`' words.
    /// Returns 0 or `-errno`.
    fn call(&self, uaddr: u64, cmd: PiCmd, names: Names) -> i64;
    /// The robust-list walk of the exiting task `dead` (process `proc_id`)
    /// found the PI word at `uaddr`: [`PiFutexOps::owner_died`] under the
    /// bucket lock, then wake the new owner. `Some(woke)` once the word was
    /// decided there; `None` when it was left untouched (no such key, an
    /// `Err` from `owner_died`), so the walk writes `FUTEX_OWNER_DIED` itself.
    fn owner_died(&self, proc_id: u32, uaddr: u64, dead: TaskId) -> Option<bool>;
}

/// Install N9's table. Boot, once.
pub fn register_table(t: &'static dyn PiTable) {
    if ENABLED {
        TABLE.put(t);
    }
}

/// The PI `futex` entry of a word keyed by the caller's process:
/// `Unsupported` while `FUTEX_PI` is n or nothing is registered.
pub fn sys_futex_pi(uaddr: u64, cmd: PiCmd, names: Names) -> i64 {
    match (ops(), TABLE.get()) {
        (Some(_), Some(t)) if ENABLED => t.call(uaddr, cmd, names),
        _ => -(UNSUPPORTED as i64),
    }
}

/// The robust exit's PI word: `None` when PI futexes are off or not
/// registered or the word was left untouched (the walk keeps its own word
/// update), else whether a waiter was handed the word.
pub fn robust_owner_died(proc_id: u32, uaddr: u64, dead: TaskId) -> Option<bool> {
    match (ops(), TABLE.get()) {
        (Some(_), Some(t)) if ENABLED => t.owner_died(proc_id, uaddr, dead),
        _ => None,
    }
}
