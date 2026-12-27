// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Priority-inheriting lock for threads of this process (`FUTEX_OP_PI_*`). The kernel mints the owner's name and looks it up here only. An uncontended take or drop does not enter the kernel.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_abi::error::Status;

pub use azos_abi::syscall_nr::FUTEX_PI_OWNER_DIED as OWNER_DIED;
use azos_abi::syscall_nr::FUTEX_PI_OWNER_MASK as OWNER;

/// This thread's name in a native PI word. An unlock with another thread's is refused. A lock with it takes the word for that thread.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PiSelf(u32);

impl PiSelf {
    /// The kernel writes the caller's name when it takes a free word, so one trylock on a private word learns it. Keep the answer for the thread's life.
    pub fn learn() -> Result<PiSelf, Status> {
        let w = AtomicU32::new(0);
        crate::futex_trylock_pi(&w)?;
        // Nobody else can see the word, so the kernel keeps no state for it.
        Ok(PiSelf(w.load(Ordering::Relaxed) & OWNER))
    }

    pub const fn name(self) -> u32 {
        self.0
    }
}

pub struct PiLock {
    word: AtomicU32,
}

impl Default for PiLock {
    fn default() -> Self {
        Self::new()
    }
}

impl PiLock {
    pub const fn new() -> Self {
        PiLock { word: AtomicU32::new(0) }
    }

    pub fn word(&self) -> u32 {
        self.word.load(Ordering::Relaxed)
    }

    /// Whether the word the caller holds says its previous owner ended holding it: the data the lock guards may be half-written. [`PiLock::mark_consistent`] clears the mark. An unlock that leaves it makes the lock answer `NotRecoverable` for good.
    pub fn owner_died(&self) -> bool {
        self.word() & OWNER_DIED != 0
    }

    /// The caller holds the lock and says that what it guards is whole again. `NotOwner` when the word does not hold `me`.
    pub fn mark_consistent(&self, me: PiSelf) -> Result<(), Status> {
        if self.word() & OWNER != me.0 {
            return Err(Status::NotOwner);
        }
        self.word.fetch_and(!OWNER_DIED, Ordering::Relaxed);
        Ok(())
    }

    fn take(&self, me: PiSelf) -> bool {
        !cfg!(feature = "pi-lock-no-fast-path-canary")
            && self.word.compare_exchange(0, me.0, Ordering::Acquire, Ordering::Relaxed).is_ok()
    }

    /// Sleep while another thread holds it. That thread runs at least at this one's attribute until it lets go, and a holder that ended holding it hands the word to its top waiter, with [`PiLock::owner_died`] true.
    /// `Deadlock` when `me` holds it already, or the wait would close a cycle of owners or put `me` behind more than Kconfig `PI_MAX_DEPTH` of them. `NotRecoverable` when an owner told of a dead one let the lock go without
    /// [`PiLock::mark_consistent`].
    pub fn lock(&self, me: PiSelf) -> Result<(), Status> {
        if self.take(me) {
            return Ok(());
        }
        crate::futex_lock_pi(&self.word, azos_abi::invoke::WAIT_FOREVER)
    }

    /// Take the lock if nobody holds it (`Again` otherwise).
    pub fn try_lock(&self, me: PiSelf) -> Result<(), Status> {
        if self.take(me) {
            return Ok(());
        }
        crate::futex_trylock_pi(&self.word)
    }

    /// Let the lock go. Its top waiter, if any, gets it. `NotOwner` when the word does not hold `me`.
    pub fn unlock(&self, me: PiSelf) -> Result<(), Status> {
        if !cfg!(feature = "pi-lock-no-fast-path-canary")
            && self.word.compare_exchange(me.0, 0, Ordering::Release, Ordering::Relaxed).is_ok()
        {
            return Ok(());
        }
        crate::futex_unlock_pi(&self.word)
    }
}

/// A value the threads of this process share under a [`PiLock`]: whoever holds it runs at least at the attribute of
/// every thread waiting for it. A thread that ends while it holds the cell leaves the value half-changed, and nobody
/// gets it again: every later use is [`PiLost::HolderDied`], the waiters' included.
#[repr(C)]
pub struct PiCell<T> {
    pi: PiLock,
    /// Never contended: only the holder of `pi` takes it, so it costs one uncontended exchange each way.
    data: crate::Lock<T>,
}

/// Why [`PiCell::with`] did not run.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PiLost {
    /// A thread ended in the middle of a change. The cell is closed for good.
    HolderDied,
    /// The lock refused: `Deadlock` when the caller holds the cell already.
    Lock(Status),
    /// The change ran, and the lock did not let go of `me`.
    Unlock(Status),
}

impl<T> PiCell<T> {
    pub const fn new(v: T) -> Self {
        PiCell { pi: PiLock::new(), data: crate::Lock::new(v) }
    }

    /// Run `f` on the value as thread `me`.
    pub fn with<R>(&self, me: PiSelf, f: impl FnOnce(&mut T) -> R) -> Result<R, PiLost> {
        match self.pi.lock(me) {
            Ok(()) => {}
            Err(Status::NotRecoverable) => return Err(PiLost::HolderDied),
            Err(e) => return Err(PiLost::Lock(e)),
        }
        if self.pi.owner_died() && !cfg!(feature = "pi-cell-dead-holder-canary") {
            // Let go unrepaired: the kernel answers `NotRecoverable` to every waiter and every later lock.
            let _ = self.pi.unlock(me);
            return Err(PiLost::HolderDied);
        }
        let r = f(&mut self.data.lock());
        self.pi.unlock(me).map_err(PiLost::Unlock)?;
        Ok(r)
    }
}

/// A condition variable for a [`PiLock`] (`FUTEX_OP_PI_WAIT_REQUEUE` and `FUTEX_OP_PI_REQUEUE`).
/// A signal moves its waiters onto the lock instead of waking them to fight for it: the one that wakes owns the lock already, the rest wait on it at their own attribute, so the holder runs at the highest of them.
/// Every call is made with the lock held, and the `waiters` count is only changed by them or by a waiter's return, so the lock's own release and acquire order it.
pub struct PiCondvar {
    seq: AtomicU32,
    waiters: AtomicU32,
}

impl Default for PiCondvar {
    fn default() -> Self {
        Self::new()
    }
}

impl PiCondvar {
    pub const fn new() -> Self {
        PiCondvar { seq: AtomicU32::new(0), waiters: AtomicU32::new(0) }
    }

    /// Let `lock` go, sleep until a signal, and take it again. A spurious return is `Ok`: the caller checks its condition.
    /// `timeout_ns` is relative, `WAIT_FOREVER` for none. `Ok` and `TimedOut` return with the caller holding `lock`; any other error returns with it NOT held (`NotOwner`: it never was, and nothing changed).
    /// With [`PiLock::owner_died`] still true it is `NotRecoverable` at once, to every waiter too: nobody could hold the lock to signal.
    pub fn wait(&self, lock: &PiLock, me: PiSelf, timeout_ns: u64) -> Result<(), Status> {
        if lock.word() & (OWNER | OWNER_DIED) == me.0 | OWNER_DIED {
            let moved = self.broadcast(lock);
            lock.unlock(me)?;
            return moved.and(Err(Status::NotRecoverable));
        }
        self.waiters.fetch_add(1, Ordering::Relaxed);
        let seen = self.seq.load(Ordering::Relaxed);
        if let Err(e) = lock.unlock(me) {
            self.waiters.fetch_sub(1, Ordering::Relaxed);
            return Err(e);
        }
        let slept = crate::futex_wait_requeue_pi(&self.seq, seen, timeout_ns, &lock.word);
        let held = match slept {
            Ok(true) => Ok(()),
            _ => lock.lock(me),
        };
        self.waiters.fetch_sub(1, Ordering::Relaxed);
        held?;
        match slept {
            Ok(_) | Err(Status::Again | Status::Interrupted) => Ok(()),
            Err(Status::TimedOut) => Err(Status::TimedOut),
            Err(e) => Err(lock.unlock(me).err().unwrap_or(e)),
        }
    }

    /// Wake the top waiter, which owns `lock` once the caller lets it go. The caller holds `lock`.
    pub fn signal(&self, lock: &PiLock) -> Result<(), Status> {
        self.requeue(lock, 0)
    }

    /// Move every waiter onto `lock`, the top first. The caller holds `lock`.
    pub fn broadcast(&self, lock: &PiLock) -> Result<(), Status> {
        self.requeue(lock, u32::MAX)
    }

    fn requeue(&self, lock: &PiLock, more: u32) -> Result<(), Status> {
        if self.waiters.load(Ordering::Relaxed) == 0 {
            return Ok(());
        }
        let next = self.seq.fetch_add(1, Ordering::Release).wrapping_add(1);
        crate::futex_cmp_requeue_pi(&self.seq, more, &lock.word, next).map(|_| ())
    }
}
