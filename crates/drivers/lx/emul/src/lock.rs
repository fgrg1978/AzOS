// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! Locks and wait objects for one cooperative thread.
//!
//! Exclusion between block points is free. A lock keeps the state Linux
//! observes (`spin_is_locked`, the saved interrupt flag, the mutex owner)
//! and reports a self-deadlock or a bad unlock. Mutex, semaphore, completion
//! and wait queue are the channel a task blocks on: the state lives here and
//! the sleep is [`crate::Env`]. All types are `Cell` inside and `!Sync`.

use core::cell::Cell;

/// Task that holds a lock. 0 is the loop (softirq / timer context).
pub type TaskId = u32;

/// Lock misuse detected at run time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockError {
    /// Already held by the caller (would spin or sleep forever on Linux).
    Deadlock,
    /// Must wait, but the caller is not a task (no stack to park). On a contended [`Mutex::lock`] this only means "held by someone else".
    WouldBlock,
    /// Unlock of a lock that is not held.
    NotHeld,
    /// Mutex unlock by a task that does not own it.
    NotOwner,
    /// Sleeping primitive in atomic context, reported even if the lock is free.
    Atomic,
    /// No such kernel thread (never existed, or already reaped).
    NoTask,
}

/// Saved interrupt state from `lock_irqsave` (Linux's `unsigned long flags`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "the saved flags must be passed back to unlock_irqrestore"]
pub struct IrqFlags(bool);

/// Local interrupt-enable flag. IRQs are messages handled by the loop, so this only keeps `irqs_disabled()` truthful and detects a missing restore.
#[derive(Debug)]
pub struct IrqState {
    enabled: Cell<bool>,
}

impl Default for IrqState {
    fn default() -> Self {
        Self::new()
    }
}

impl IrqState {
    /// Interrupts start enabled, as in a Linux process context.
    pub const fn new() -> Self {
        IrqState { enabled: Cell::new(true) }
    }

    /// `local_irq_save`: disable and return the previous state.
    pub fn save(&self) -> IrqFlags {
        IrqFlags(self.enabled.replace(false))
    }

    /// `local_irq_restore`.
    pub fn restore(&self, flags: IrqFlags) {
        self.enabled.set(flags.0);
    }

    /// `local_irq_enable`.
    pub fn enable(&self) {
        self.enabled.set(true);
    }

    /// `local_irq_disable`.
    pub fn disable(&self) {
        self.enabled.set(false);
    }

    /// `irqs_disabled()`.
    pub fn disabled(&self) -> bool {
        !self.enabled.get()
    }
}

/// `spinlock_t` as a held flag plus a deadlock counter.
#[derive(Debug, Default)]
pub struct SpinLock {
    held: Cell<bool>,
    deadlocks: Cell<u32>,
}

impl SpinLock {
    /// `spin_lock_init`.
    pub const fn new() -> Self {
        SpinLock { held: Cell::new(false), deadlocks: Cell::new(0) }
    }

    fn take(&self) -> Result<(), LockError> {
        if self.held.replace(true) {
            self.deadlocks.set(self.deadlocks.get() + 1);
            return Err(LockError::Deadlock);
        }
        Ok(())
    }

    /// `spin_lock`. Re-lock is a self-deadlock (one hart) and is reported.
    pub fn lock(&self) -> Result<(), LockError> {
        self.take()
    }

    /// `spin_trylock`.
    pub fn try_lock(&self) -> bool {
        !self.held.replace(true)
    }

    /// `spin_unlock`.
    pub fn unlock(&self) -> Result<(), LockError> {
        if !self.held.replace(false) {
            return Err(LockError::NotHeld);
        }
        Ok(())
    }

    /// `spin_lock_irqsave`. On deadlock the interrupt state is unchanged.
    pub fn lock_irqsave(&self, irq: &IrqState) -> Result<IrqFlags, LockError> {
        self.take()?;
        Ok(irq.save())
    }

    /// `spin_unlock_irqrestore`.
    pub fn unlock_irqrestore(&self, irq: &IrqState, flags: IrqFlags) -> Result<(), LockError> {
        self.unlock()?;
        irq.restore(flags);
        Ok(())
    }

    /// `spin_is_locked`.
    pub fn is_locked(&self) -> bool {
        self.held.get()
    }

    /// Self-deadlocks detected on this lock.
    pub fn deadlocks(&self) -> u32 {
        self.deadlocks.get()
    }
}

/// `struct mutex` with an owner, so recursion, contention and a foreign unlock differ.
#[derive(Debug, Default)]
pub struct Mutex {
    owner: Cell<Option<TaskId>>,
}

impl Mutex {
    /// `mutex_init`.
    pub const fn new() -> Self {
        Mutex { owner: Cell::new(None) }
    }

    /// One attempt at `mutex_lock` by `me`. Contended is [`LockError::WouldBlock`] ([`crate::Env::mutex_lock`] sleeps on it); already owned by `me` is [`LockError::Deadlock`].
    pub fn lock(&self, me: TaskId) -> Result<(), LockError> {
        match self.owner.get() {
            None => {
                self.owner.set(Some(me));
                Ok(())
            }
            Some(o) if o == me => Err(LockError::Deadlock),
            Some(_) => Err(LockError::WouldBlock),
        }
    }

    /// `mutex_trylock`: true if acquired (same polarity as Linux).
    pub fn try_lock(&self, me: TaskId) -> bool {
        if self.owner.get().is_some() {
            return false;
        }
        self.owner.set(Some(me));
        true
    }

    /// `mutex_unlock` by `me`, without waking a waiter.
    pub(crate) fn unlock(&self, me: TaskId) -> Result<(), LockError> {
        match self.owner.get() {
            None => Err(LockError::NotHeld),
            Some(o) if o != me => Err(LockError::NotOwner),
            Some(_) => {
                self.owner.set(None);
                Ok(())
            }
        }
    }

    /// `mutex_is_locked`.
    pub fn is_locked(&self) -> bool {
        self.owner.get().is_some()
    }

    /// Current owner.
    pub fn owner(&self) -> Option<TaskId> {
        self.owner.get()
    }

    /// Hand the mutex to a waiter at unlock time.
    pub(crate) fn hand_to(&self, id: TaskId) {
        self.owner.set(Some(id));
    }
}

/// `done` after `complete_all`: later waits succeed and `complete` does not change it. Half of `u32::MAX`, far from any real count.
pub const COMPLETION_ALL: u32 = u32::MAX / 2;

/// `struct completion`: a counted event.
#[derive(Debug, Default)]
pub struct Completion {
    done: Cell<u32>,
}

impl Completion {
    /// `init_completion`.
    pub const fn new() -> Self {
        Completion { done: Cell::new(0) }
    }

    /// `reinit_completion`.
    pub fn reinit(&self) {
        self.done.set(0);
    }

    /// `complete`: one waiter. Saturates at [`COMPLETION_ALL`].
    pub(crate) fn complete(&self) {
        let d = self.done.get();
        if d < COMPLETION_ALL {
            self.done.set(d + 1);
        }
    }

    /// `complete_all`: every present and future waiter, until `reinit`.
    pub(crate) fn complete_all(&self) {
        self.done.set(COMPLETION_ALL);
    }

    /// `try_wait_for_completion`. After `complete_all`, always succeeds and consumes nothing.
    pub fn try_wait(&self) -> bool {
        match self.done.get() {
            0 => false,
            COMPLETION_ALL => true,
            d => {
                self.done.set(d - 1);
                true
            }
        }
    }

    /// `completion_done`: true if a wait would not block.
    pub fn is_done(&self) -> bool {
        self.done.get() != 0
    }

    /// Raw `done` count.
    pub fn done(&self) -> u32 {
        self.done.get()
    }
}

/// `wait_queue_head_t`. Waiters are the tasks blocked on its address; this only counts wake-ups.
#[derive(Debug, Default)]
pub struct WaitQueueHead {
    wakes: Cell<u32>,
}

impl WaitQueueHead {
    /// `init_waitqueue_head`.
    pub const fn new() -> Self {
        WaitQueueHead { wakes: Cell::new(0) }
    }

    pub(crate) fn note_wake(&self) {
        self.wakes.set(self.wakes.get().wrapping_add(1));
    }

    /// `wake_up` calls made on this queue.
    pub fn wakes(&self) -> u32 {
        self.wakes.get()
    }
}

/// `struct semaphore` (counting).
#[derive(Debug, Default)]
pub struct Semaphore {
    count: Cell<u32>,
}

impl Semaphore {
    /// `sema_init`.
    pub const fn new(count: u32) -> Self {
        Semaphore { count: Cell::new(count) }
    }

    /// `down_trylock`. Returns true when acquired; Linux returns 0 on success, and the C shim inverts it.
    pub fn down_trylock(&self) -> bool {
        let c = self.count.get();
        if c == 0 {
            return false;
        }
        self.count.set(c - 1);
        true
    }

    /// `up` with no waiter to hand the unit to. Saturates rather than wrapping.
    pub(crate) fn up(&self) {
        self.count.set(self.count.get().saturating_add(1));
    }

    /// Current count.
    pub fn count(&self) -> u32 {
        self.count.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn irqsave_restores_the_previous_state() {
        let irq = IrqState::new();
        let a = SpinLock::new();
        let b = SpinLock::new();
        let fa = a.lock_irqsave(&irq).unwrap();
        assert!(irq.disabled() && a.is_locked());
        let fb = b.lock_irqsave(&irq).unwrap();
        b.unlock_irqrestore(&irq, fb).unwrap();
        assert!(irq.disabled(), "inner restore must keep IRQs off");
        a.unlock_irqrestore(&irq, fa).unwrap();
        assert!(!irq.disabled());
        assert!(!a.is_locked());
    }

    #[test]
    fn relocking_a_held_spinlock_is_a_deadlock_report() {
        let irq = IrqState::new();
        let l = SpinLock::new();
        let f = l.lock_irqsave(&irq).unwrap();
        assert_eq!(l.lock_irqsave(&irq), Err(LockError::Deadlock));
        assert_eq!(l.lock(), Err(LockError::Deadlock));
        assert_eq!(l.deadlocks(), 2);
        assert!(!l.try_lock());
        l.unlock_irqrestore(&irq, f).unwrap();
        assert!(!irq.disabled(), "a failed relock must not have clobbered the saved state");
    }

    #[test]
    fn unlock_of_a_free_spinlock_is_reported() {
        let irq = IrqState::new();
        let l = SpinLock::new();
        assert_eq!(l.unlock(), Err(LockError::NotHeld));
        let f = irq.save();
        assert_eq!(l.unlock_irqrestore(&irq, f), Err(LockError::NotHeld));
        assert!(irq.disabled(), "a failed unlock does not restore");
    }

    #[test]
    fn mutex_owner_rules() {
        let m = Mutex::new();
        assert_eq!(m.unlock(1), Err(LockError::NotHeld));
        m.lock(1).unwrap();
        assert_eq!(m.owner(), Some(1));
        assert_eq!(m.lock(1), Err(LockError::Deadlock));
        assert_eq!(m.lock(2), Err(LockError::WouldBlock));
        assert!(!m.try_lock(2));
        assert_eq!(m.unlock(2), Err(LockError::NotOwner));
        assert!(m.is_locked());
        m.unlock(1).unwrap();
        assert!(m.try_lock(2));
        m.unlock(2).unwrap();
        assert!(!m.is_locked());
    }

    #[test]
    fn completion_counts_like_linux() {
        let c = Completion::new();
        assert!(!c.try_wait());
        c.complete();
        c.complete();
        assert_eq!(c.done(), 2);
        assert!(c.try_wait());
        assert!(c.try_wait());
        assert!(!c.try_wait());
        assert!(!c.is_done());
    }

    #[test]
    fn complete_all_releases_everyone_until_reinit() {
        let c = Completion::new();
        c.complete();
        c.complete_all();
        for _ in 0..1000 {
            assert!(c.try_wait());
        }
        c.complete();
        assert_eq!(c.done(), COMPLETION_ALL, "complete after complete_all saturates");
        c.reinit();
        assert!(!c.try_wait());
    }

    #[test]
    fn completion_count_saturates_below_the_all_sentinel() {
        let c = Completion::new();
        c.done.set(COMPLETION_ALL - 1);
        c.complete();
        c.complete();
        assert_eq!(c.done(), COMPLETION_ALL);
    }

    #[test]
    fn semaphore_counts() {
        let s = Semaphore::new(2);
        assert!(s.down_trylock());
        assert!(s.down_trylock());
        assert!(!s.down_trylock());
        s.up();
        assert_eq!(s.count(), 1);
        let full = Semaphore::new(u32::MAX);
        full.up();
        assert_eq!(full.count(), u32::MAX);
    }
}
