// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host stand-in for `azos_sync`. The real `SpinLock` is RV64 `sstatus` asm. Poison is recovered so one panicked test does not hang the binary.

use std::ops::{Deref, DerefMut};
#[cfg(not(kani))]
use std::sync::{Mutex, MutexGuard};

#[cfg(not(kani))]
pub struct SpinLock<T> {
    inner: Mutex<T>,
}

#[cfg(not(kani))]
std::thread_local! {
    static NEXT_SPINS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Model a known wait on the next observed acquisition by this host thread.
#[cfg(not(kani))]
pub fn set_next_lock_spins(spins: usize) {
    NEXT_SPINS.with(|next| next.set(spins));
}

/// Kani explores one thread, so the lock is a plain cell: the proofs assume
/// every access is linearized, which is what a real lock provides.
#[cfg(kani)]
pub struct SpinLock<T> {
    inner: core::cell::UnsafeCell<T>,
}
#[cfg(kani)]
unsafe impl<T: Send> Sync for SpinLock<T> {}
#[cfg(kani)]
pub struct Guard<'a, T> {
    inner: &'a mut T,
}
#[cfg(kani)]
impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.inner
    }
}
#[cfg(kani)]
impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.inner
    }
}
#[cfg(kani)]
pub type SpinLockGuard<'a, T> = Guard<'a, T>;
#[cfg(kani)]
pub type IrqSaveGuard<'a, T> = Guard<'a, T>;
#[cfg(kani)]
impl<T> SpinLock<T> {
    pub const fn new(data: T) -> Self {
        Self { inner: core::cell::UnsafeCell::new(data) }
    }
    pub fn lock(&self) -> Guard<'_, T> {
        Guard { inner: unsafe { &mut *self.inner.get() } }
    }
    pub fn lock_irqsave(&self) -> Guard<'_, T> {
        self.lock()
    }
    pub fn lock_irqsave_observed(&self, _spin: impl FnMut()) -> Guard<'_, T> {
        self.lock()
    }
    pub fn try_lock(&self) -> Option<Guard<'_, T>> {
        Some(self.lock())
    }
    pub fn try_lock_irqsave(&self) -> Option<Guard<'_, T>> {
        self.try_lock()
    }
}

// Same guarantees the real guard offers, expressed over std's guard.
#[cfg(not(kani))]
pub struct Guard<'a, T> {
    inner: MutexGuard<'a, T>,
    _cs: PreemptGuard,
}

/// The real crate has two guard types (plain and IRQ-saving). On the host
/// there are no interrupts to save, so both alias one implementation.
#[cfg(not(kani))]
pub type SpinLockGuard<'a, T> = Guard<'a, T>;
#[cfg(not(kani))]
pub type IrqSaveGuard<'a, T> = Guard<'a, T>;

#[cfg(not(kani))]
impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.inner
    }
}

#[cfg(not(kani))]
impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

#[cfg(not(kani))]
impl<T> SpinLock<T> {
    pub const fn new(data: T) -> Self {
        Self { inner: Mutex::new(data) }
    }

    pub fn lock(&self) -> Guard<'_, T> {
        Guard { inner: self.inner.lock().unwrap_or_else(|e| e.into_inner()), _cs: critical_section() }
    }

    /// No interrupts on the host — identical to `lock()`.
    pub fn lock_irqsave(&self) -> Guard<'_, T> {
        self.lock()
    }

    pub fn lock_irqsave_observed(&self, mut spin: impl FnMut()) -> Guard<'_, T> {
        for _ in 0..NEXT_SPINS.with(|next| next.replace(0)) { spin(); }
        self.lock_irqsave()
    }

    pub fn try_lock(&self) -> Option<Guard<'_, T>> {
        match self.inner.try_lock() {
            Ok(g) => Some(Guard { inner: g, _cs: critical_section() }),
            Err(std::sync::TryLockError::Poisoned(e)) => {
                Some(Guard { inner: e.into_inner(), _cs: critical_section() })
            }
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    pub fn try_lock_irqsave(&self) -> Option<Guard<'_, T>> {
        self.try_lock()
    }

}

/// Mutual exclusion only. No priority inheritance: there is no scheduler here. A PI test belongs in `tests/host/sync-tests`.
pub mod kmutex {
    use super::{Guard, SpinLock};

    pub struct Mutex<T> {
        inner: SpinLock<T>,
    }

    pub type MutexGuard<'a, T> = Guard<'a, T>;

    impl<T> Mutex<T> {
        pub const fn new(data: T) -> Self {
            Self { inner: SpinLock::new(data) }
        }
        pub fn lock(&self) -> Guard<'_, T> {
            self.inner.lock()
        }
        pub fn lock_checked(&self) -> Result<Guard<'_, T>, core::convert::Infallible> {
            Ok(self.lock())
        }
        pub fn try_lock(&self) -> Option<Guard<'_, T>> {
            self.inner.try_lock()
        }
    }
}

pub mod spinlock {
    pub use super::{Guard, IrqSaveGuard, SpinLock, SpinLockGuard};

    std::thread_local! {
        static MASKED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// No interrupts on the host: this thread only remembers that it is inside.
    pub fn irqs_masked<R>(f: impl FnOnce() -> R) -> R {
        let was = MASKED.replace(true);
        let r = f();
        MASKED.set(was);
        r
    }

    /// Host tests only: this thread is inside [`irqs_masked`].
    pub fn masked() -> bool {
        MASKED.get()
    }
}

/// The real `lockdep`'s calls the driver crates make
/// (`crates/core/sync/src/lockdep.rs`). The host has no scheduler and no
/// lockdep: they check nothing.
pub mod lockdep {
    pub const ON: bool = false;
    /// The log-flush task's lockdep printer (the flusher reads it).
    pub const DRAIN_IN_LOG: bool = false;
    pub fn might_sleep(_what: &'static str) {}
    pub fn might_wait_device(_what: &'static str) {}

    std::thread_local! {
        static HEARD: std::cell::RefCell<Option<Vec<(&'static str, &'static str)>>> = const { std::cell::RefCell::new(None) };
    }

    /// Run `f` and answer what its thread told lockdep: `(class, call)`, in order.
    pub fn heard(f: impl FnOnce()) -> Vec<(&'static str, &'static str)> {
        HEARD.with(|h| *h.borrow_mut() = Some(Vec::new()));
        f();
        HEARD.with(|h| h.borrow_mut().take()).unwrap_or_default()
    }

    /// The real one's surface (`lockdep_order.rs`), with no graph behind it.
    pub struct OrderClass(&'static str);

    pub static SHOOT: OrderClass = OrderClass("shoot");
    pub static SECTION: OrderClass = OrderClass("section");
    pub static PARK: OrderClass = OrderClass("park");

    impl OrderClass {
        pub const fn raw() -> Self { OrderClass("raw") }
        fn say(&self, call: &'static str) {
            HEARD.with(|h| if let Some(v) = h.borrow_mut().as_mut() { v.push((self.0, call)); });
        }
        pub fn acquire<T>(&self, _word: &T) { self.say("acquire"); }
        pub fn acquired<T>(&self, _word: &T) { self.say("acquired"); }
        pub fn release<T>(&self, _word: &T) { self.say("release"); }
        pub fn enter(&self) { self.say("enter"); }
        pub fn hold(&self) { self.say("hold"); }
        pub fn leave(&self) { self.say("leave"); }
        pub fn wait(&self) { self.say("wait"); }
    }
}

/// The real `Claim`'s surface (`crates/core/sync/src/claim.rs`): one owner
/// at a time over std primitives (a thread that finds it owned waits for the
/// release). No scheduler, so no holder is counted for a panic path.
pub mod claim {
    use std::cell::UnsafeCell;
    use std::sync::{Condvar, Mutex};

    pub struct Claim<T> {
        busy: Mutex<bool>,
        released: Condvar,
        data: UnsafeCell<T>,
    }

    // SAFETY: `data` is only reached through a `ClaimGuard`, and `busy`
    // admits one guard at a time.
    unsafe impl<T: Send> Sync for Claim<T> {}

    pub struct ClaimGuard<'a, T> {
        claim: &'a Claim<T>,
    }

    impl<T> Claim<T> {
        pub const fn new(data: T) -> Self {
            Self { busy: Mutex::new(false), released: Condvar::new(), data: UnsafeCell::new(data) }
        }
        pub fn acquire(&self) -> ClaimGuard<'_, T> {
            let mut b = self.busy.lock().unwrap_or_else(|e| e.into_inner());
            while *b {
                b = self.released.wait(b).unwrap_or_else(|e| e.into_inner());
            }
            *b = true;
            ClaimGuard { claim: self }
        }
        pub fn try_acquire(&self) -> Option<ClaimGuard<'_, T>> {
            let mut b = self.busy.lock().unwrap_or_else(|e| e.into_inner());
            if *b { return None; }
            *b = true;
            Some(ClaimGuard { claim: self })
        }
    }

    impl<T> std::ops::Deref for ClaimGuard<'_, T> {
        type Target = T;
        fn deref(&self) -> &T {
            // SAFETY: this guard is the one owner.
            unsafe { &*self.claim.data.get() }
        }
    }

    impl<T> std::ops::DerefMut for ClaimGuard<'_, T> {
        fn deref_mut(&mut self) -> &mut T {
            // SAFETY: as in `deref`.
            unsafe { &mut *self.claim.data.get() }
        }
    }

    impl<T> Drop for ClaimGuard<'_, T> {
        fn drop(&mut self) {
            *self.claim.busy.lock().unwrap_or_else(|e| e.into_inner()) = false;
            self.claim.released.notify_one();
        }
    }
}

/// The real counters of bounded sleeps (`crates/core/sync/src/waitstat.rs`).
#[path = "../../../../../../crates/core/sync/src/waitstat.rs"]
pub mod waitstat;

// The real file: atomics only.
#[path = "../../../../../../crates/core/sync/src/once_obj.rs"]
pub mod once_obj;

/// The sleep and wake seam, verbatim: a host suite installs a fake.
#[path = "../../../../../../crates/core/sync/src/wait_seam.rs"]
pub mod wait_seam;

/// The real `WaitQueue`'s `wait_if`/`wake_all` surface. The host has no
/// scheduler to block on, so `wait_if` yields the thread when the condition
/// still holds (the caller re-checks in a loop, exactly as it must against
/// the real queue's spurious returns); `wake_all` has nobody to wake.
pub mod waitqueue {
    pub struct WaitQueue;

    impl WaitQueue {
        pub const fn new() -> Self { WaitQueue }
        pub fn wait_if(&self, should_sleep: impl Fn() -> bool) {
            if should_sleep() { std::thread::yield_now(); }
        }
        /// As `wait_if`: the host has no timer to bound a sleep with.
        pub fn wait_if_for(&self, _site: crate::waitstat::Site, should_sleep: impl Fn() -> bool) {
            self.wait_if(should_sleep);
        }
        pub fn wait_or_nap(&self, site: crate::waitstat::Site, should_sleep: impl Fn() -> bool) {
            self.wait_if_for(site, should_sleep);
        }
        pub fn wait_if_for_ns(&self, _site: crate::waitstat::Site, _max_ns: u64, should_sleep: impl Fn() -> bool) {
            if should_sleep() { std::thread::yield_now(); }
        }
        /// As the real one: no sleep for a caller that is no task. A sleep is counted ([`sleeps`]) and yields.
        pub fn wait_if_up_to(&self, _ns: u64, should_sleep: impl Fn() -> bool) {
            let tid = caller_tid();
            if tid == 0 || tid & 1 << 31 != 0 || !should_sleep() {
                return;
            }
            SLEEPS.with(|s| s.set(s.get() + 1));
            std::thread::yield_now();
        }
        pub fn wake_all(&self) -> usize { 0 }
    }

    std::thread_local! {
        static TID: std::cell::Cell<u32> = const { std::cell::Cell::new(u32::MAX) };
        static SLEEPS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    /// Host tests: the sleeps of [`WaitQueue::wait_if_up_to`] on this thread.
    pub fn sleeps() -> u32 { SLEEPS.with(|s| s.get()) }

    /// No scheduler: the real one's pre-registration answer, `u32::MAX`,
    /// until a test thread gives itself a task id ([`set_caller_tid`]).
    pub fn caller_tid() -> u32 { TID.with(|t| t.get()) }

    /// Host tests only: the task id this thread answers to, for code that
    /// registers it with a waker (the block request layer's sleepers).
    pub fn set_caller_tid(tid: u32) { TID.with(|t| t.set(tid)) }
}

/// The PI futex entry the native futex calls reach (`vdso_notify`):
/// no PI futexes on the host, so every call answers `Unsupported` as the kernel
/// does with nothing registered.
pub mod pi_futex {
    use std::sync::Mutex;

    pub const ENABLED: bool = true;
    pub const FUTEX_TID_MASK: u32 = 0x3FFF_FFFF;
    /// Mirrors the kernel's owner name: 0 and past the owner field are none.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct PiName(u32);
    impl PiName {
        pub const fn new(raw: u32) -> Option<PiName> {
            if raw == 0 || raw > FUTEX_TID_MASK { None } else { Some(PiName(raw)) }
        }
        pub const fn raw(self) -> u32 { self.0 }
    }
    /// What a PI call asks.
    pub enum PiCmd {
        Lock { deadline: Option<u64> },
        TryLock,
        Unlock,
    }
    /// The words a PI call's owner names are in.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Names {
        Native,
        Foreign,
        LinuxTid,
        KernelTid,
    }
    /// A user word that cannot be read or written.
    pub struct UserFault;
    static CALLS: Mutex<Vec<(u64, Names)>> = Mutex::new(Vec::new());
    pub fn sys_futex_pi(uaddr: u64, _cmd: PiCmd, names: Names) -> i64 {
        CALLS.lock().unwrap_or_else(|e| e.into_inner()).push((uaddr, names));
        -38
    }
    /// Test-only: the `(word, names)` of every PI call since the last take.
    pub fn shim_take_pi_calls() -> Vec<(u64, Names)> {
        core::mem::take(&mut *CALLS.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// The PI owner names (`pi_names.rs`): a thread's foreign name, recorded.
pub mod pi_names {
    use std::sync::Mutex;

    pub struct ThreadNames;
    pub static NAMES: ThreadNames = ThreadNames;
    static NAMED: Mutex<Vec<(u32, u32)>> = Mutex::new(Vec::new());
    impl ThreadNames {
        pub fn reset(&self, _task: u32) {}
        pub fn form(&self, _group: usize, _leader: u32) {}
        pub fn join(&self, _group: usize, _member: usize, _task: u32) -> Option<crate::pi_futex::PiName> { None }
        pub fn leave(&self, _group: usize, _member: usize) {}
        pub fn dissolve(&self, _group: usize) {}
        pub fn set_foreign(&self, t: u32, name: Option<crate::pi_futex::PiName>) {
            NAMED.lock().unwrap_or_else(|e| e.into_inner()).push((t, name.map_or(0, |n| n.raw())));
        }
    }
    /// Test-only: the `(task, name)` of every name set since the last take.
    pub fn shim_take_named() -> Vec<(u32, u32)> {
        core::mem::take(&mut *NAMED.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// The surface of `pi_owner` the claims and the SPI buses name. The host has no
/// wait graph: a claim takes and gives its busy bit and nobody lends anything;
/// `PiOwner` is one owner word with no wait (a caller that finds it owned is
/// answered `Busy`).
pub mod pi_owner {
    use std::sync::atomic::{AtomicU32, Ordering};

    #[derive(Clone, Copy, Default)]
    pub struct ClaimWait;

    pub struct ClaimPi;

    impl ClaimPi {
        pub const fn new() -> Self { ClaimPi }
        pub fn has_waiters(&self) -> bool { false }
        pub fn try_take(&self, take: impl FnOnce() -> bool, owner: &AtomicU32, me: u32, _w: &mut ClaimWait) -> bool {
            if !take() { return false; }
            owner.store(me, Ordering::SeqCst);
            true
        }
        pub fn lend(&self, _owner: &AtomicU32, _me: u32, _w: &mut ClaimWait) {}
        pub fn leave(&self, _w: &mut ClaimWait) {}
        pub fn release(&self, owner: &AtomicU32, free: impl FnOnce()) -> Whole {
            owner.store(0, Ordering::SeqCst);
            free();
            Whole
        }
    }

    /// The guard a release returns: nothing is preempted here.
    pub struct Whole;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum OwnError { Busy, TimedOut }

    pub struct PiOwner(AtomicU32);

    impl PiOwner {
        pub const fn new() -> Self { PiOwner(AtomicU32::new(0)) }
        pub fn owner(&self) -> u32 { self.0.load(Ordering::SeqCst) }
        pub fn has_waiters(&self) -> bool { false }
        pub fn own(&self, _bound_ns: u64, _may_sleep: bool, _now_ns: &dyn Fn() -> u64) -> Result<(), OwnError> {
            self.0.compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst).map(|_| ()).map_err(|_| OwnError::Busy)
        }
        pub fn disown(&self) { self.0.store(0, Ordering::SeqCst); }
    }
}

/// The real `preempt::critical_section` surface. The host has no preemption
/// counter; the guard is a unit (threads stay preemptible, which only makes
/// the lock-free code under test face more interleavings, never fewer).
pub mod preempt {
    std::thread_local! {
        pub static RESCHED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    pub fn need_resched() -> bool { RESCHED.get() }

    std::thread_local! {
        static DEPTH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }
    pub struct PreemptGuard;
    pub fn critical_section() -> PreemptGuard {
        DEPTH.with(|d| d.set(d.get() + 1));
        PreemptGuard
    }
    impl Drop for PreemptGuard {
        fn drop(&mut self) {
            DEPTH.with(|d| d.set(d.get() - 1));
        }
    }
    /// The real answer's depth half: no interrupts to mask on the host.
    pub fn may_block() -> bool {
        DEPTH.with(|d| d.get()) == 0
    }
    /// A spin guard is live on this thread.
    pub fn disabled() -> bool {
        DEPTH.with(|d| d.get()) != 0
    }
    /// No interrupts to mask on the host.
    pub fn irqs_enabled() -> bool { true }
}

/// The `held` surface the `fat-pi-io-probe` count reads. The host has no
/// `Mutex` table: a test says how many this thread holds ([`set_held`]).
pub mod held {
    std::thread_local! {
        static HELD: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
    /// Host tests only: how many `Mutex`es this thread answers as holding.
    pub fn set_held(n: usize) { HELD.with(|h| h.set(n)) }
    pub fn held_by(_tid: u32) -> u32 { HELD.with(|h| h.get()) as u32 }
    /// Distinct non-zero stand-in addresses, outermost first.
    pub fn held_addrs(_tid: u32, out: &mut [usize]) -> usize {
        let n = HELD.with(|h| h.get()).min(out.len());
        for (i, o) in out[..n].iter_mut().enumerate() { *o = 0x1000 + i; }
        n
    }
}
pub use preempt::{critical_section, PreemptGuard};

impl azos_rings::NoPreempt for PreemptGuard {}
impl<T> azos_rings::NoPreempt for Guard<'_, T> {}

/// The real `scope::IrqOff` surface. The host has no interrupts to mask; the
/// token counts as a section that may not block, as the kernel's does.
pub mod scope {
    pub struct IrqOff(crate::preempt::PreemptGuard);
    impl IrqOff {
        #[must_use = "interrupts are restored the instant the token is dropped"]
        pub fn new() -> Self {
            IrqOff(crate::preempt::critical_section())
        }
    }
}
