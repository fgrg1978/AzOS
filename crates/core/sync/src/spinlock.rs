// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// Queued or test-and-test-and-set, by Kconfig `SPINLOCK_IMPL`.
/// The word is 32 bits: riscv64 has no sub-word AMO or CAS without Zabha.
/// `lock_irqsave` disables local interrupts first. An IRQ handler that takes the same lock deadlocks otherwise.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering};
use azos_arch::{CasOrder, Interrupts, InterruptState, SpinWait, ARCH};
use crate::preempt::{critical_section, PreemptGuard};

const UNLOCKED: u32 = 0;
const LOCKED: u32 = 1;
// `SpinWait::tas_acquire32`'s contract: 0 free, 1 held.
const _: () = assert!(UNLOCKED == 0 && LOCKED == 1);


/// `repr(C)`, word first. The unlock is an `asm!` byte store and cannot fold a field offset, so the word's address is the lock's.
#[repr(C)]
pub struct SpinLock<T> {
    locked: AtomicU32,
    #[cfg(feature = "lockdep")]
    class: crate::lockdep::LockClass,
    data: UnsafeCell<T>,
}

// Safety: SpinLock provides exclusive access via lock/unlock.
unsafe impl<T: Send> Send for SpinLock<T> {}
unsafe impl<T: Send> Sync for SpinLock<T> {}

/// Runs `f` with this CPU's interrupts off, for a raw lock an interrupt of this CPU also takes.
pub fn irqs_masked<R>(f: impl FnOnce() -> R) -> R {
    let was = ARCH.disable_all();
    let r = f();
    ARCH.restore(was);
    r
}

impl<T> SpinLock<T> {
    #[cfg_attr(feature = "lockdep", track_caller)]
    pub const fn new(data: T) -> Self {
        Self {
            locked: AtomicU32::new(UNLOCKED),
            #[cfg(feature = "lockdep")]
            class: crate::lockdep::LockClass::here(crate::lockdep::Kind::Spin),
            data: UnsafeCell::new(data),
        }
    }

    #[cfg(feature = "lockdep")]
    #[inline(always)]
    #[track_caller]
    fn ld_acquire(&self, irqsave: bool) {
        crate::lockdep::acquire(&self.class, self as *const Self as usize,
            crate::lockdep::Kind::Spin, irqsave, core::panic::Location::caller());
    }

    #[cfg(feature = "lockdep")]
    #[inline(always)]
    #[track_caller]
    fn ld_acquired(&self, irqsave: bool) {
        crate::lockdep::acquired(&self.class, self as *const Self as usize,
            crate::lockdep::Kind::Spin, irqsave, core::panic::Location::caller());
    }

    #[inline(always)]
    fn acquire_spin(&self) {
        if crate::qspinlock::ON {
            ARCH.qlock_acquire32(&self.locked);
        } else {
            ARCH.tas_acquire32(&self.locked);
        }
        #[cfg(feature = "lockdep")]
        crate::lockdep::taken(self as *const Self as usize, crate::lockdep::Kind::Spin);
    }

    /// A swap would wipe a queued lock's pending bit or tail, and must not pass a waiter. Queued trylock is a CAS of 0 to `LOCKED`.
    #[inline(always)]
    fn try_acquire(&self) -> bool {
        if crate::qspinlock::ON {
            crate::qspinlock::try_acquire(&self.locked)
        } else {
            ARCH.swap32(&self.locked, LOCKED, CasOrder::Acquire) == UNLOCKED
        }
    }

    /// An IRQ handler that shares this lock must use `lock_irqsave`. This one leaves interrupts alone.
    #[cfg_attr(any(feature = "lat-trace", feature = "lockdep"), track_caller)]
    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        // Preemption off before the spin. After the CAS, the tick can deschedule the holder and a higher-priority task spins on a lock whose owner cannot run.
        let _preempt = critical_section();
        #[cfg(feature = "lockdep")]
        self.ld_acquire(false);
        self.acquire_spin();
        SpinLockGuard { lock: self, _preempt }
    }

    /// `arrive` runs after the preemption count and lockdep, immediately before the spin.
    #[cfg(feature = "ktest")]
    #[cfg_attr(any(feature = "lat-trace", feature = "lockdep"), track_caller)]
    pub fn lock_marked(&self, arrive: impl FnOnce()) -> SpinLockGuard<'_, T> {
        let _preempt = critical_section();
        #[cfg(feature = "lockdep")]
        self.ld_acquire(false);
        arrive();
        self.acquire_spin();
        SpinLockGuard { lock: self, _preempt }
    }

    #[cfg(any(test, feature = "ktest"))]
    pub fn word_addr(&self) -> usize {
        &self.locked as *const AtomicU32 as usize
    }

    #[cfg(feature = "lockdep")]
    pub fn lockdep_key(&self) -> u32 {
        self.class.key()
    }

    /// `paired` is the second lock of a pair. Lockdep checks the level order.
    #[cfg_attr(any(feature = "lat-trace", feature = "lockdep"), track_caller)]
    #[inline(always)]
    pub(crate) fn lock_level(&self, _level: u8, _paired: bool) -> SpinLockGuard<'_, T> {
        let _preempt = critical_section();
        #[cfg(feature = "lockdep")]
        crate::lockdep::acquire_level(&self.class, self as *const Self as usize,
            crate::lockdep::Kind::Spin, false, _level, _paired, core::panic::Location::caller());
        self.acquire_spin();
        SpinLockGuard { lock: self, _preempt }
    }

    #[cfg_attr(any(feature = "lat-trace", feature = "lockdep"), track_caller)]
    pub fn lock_irqsave(&self) -> IrqSaveGuard<'_, T> {
        self.irqsave_with(|| self.acquire_spin())
    }

    /// Same IRQ and queue discipline as `lock_irqsave`; observe each busy wait.
    #[cfg_attr(any(feature = "lat-trace", feature = "lockdep"), track_caller)]
    pub fn lock_irqsave_observed(&self, mut spin: impl FnMut()) -> IrqSaveGuard<'_, T> {
        self.irqsave_with(|| {
            if crate::qspinlock::ON {
                let old = ARCH.qlock_start32(&self.locked);
                if old != UNLOCKED {
                    crate::qspinlock::slow_observed(&self.locked, old, &mut spin);
                }
            } else {
                while ARCH.swap32(&self.locked, LOCKED, CasOrder::Acquire) != UNLOCKED {
                    ARCH.wait_while32_observed(&self.locked, LOCKED, &mut spin);
                }
            }
            #[cfg(feature = "lockdep")]
            crate::lockdep::taken(self as *const Self as usize, crate::lockdep::Kind::Spin);
        })
    }

    #[inline(always)]
    #[cfg_attr(any(feature = "lat-trace", feature = "lockdep"), track_caller)]
    fn irqsave_with(&self, acquire: impl FnOnce()) -> IrqSaveGuard<'_, T> {
        // The ISA owns the enable bit (`sstatus.SIE`, `DAIF.I` with the opposite polarity). This file owns only the order around it.
        let prev_sstatus = ARCH.disable_all();

        // Interrupts are already off, so the count cannot race a tick, but it still has to precede the spin.
        let _preempt = critical_section();
        #[cfg(feature = "lockdep")]
        self.ld_acquire(true);
        acquire();
        IrqSaveGuard {
            lock: self,
            prev_sstatus,
            #[cfg(feature = "lat-trace")]
            site: core::panic::Location::caller(),
            _preempt,
        }
    }

    /// Interrupts stay off until the caller restores them. Re-enabling while holding the guard drops the preemption exclusion the other forms give.
    #[cfg_attr(any(feature = "lat-trace", feature = "lockdep"), track_caller)]
    #[inline(always)]
    pub fn lock_irqs_off(&self) -> IrqsOffGuard<'_, T> {
        debug_assert!(!ARCH.interrupts_enabled(), "lock_irqs_off with interrupts on");
        #[cfg(feature = "lockdep")]
        self.ld_acquire(true);
        self.acquire_spin();
        IrqsOffGuard { lock: self, _here: core::marker::PhantomData }
    }

    /// Before a caller's own wait, a loop over `try_lock`: the order is checked as [`lock`](Self::lock) checks it.
    #[inline(always)]
    #[cfg_attr(feature = "lockdep", track_caller)]
    pub fn will_wait(&self) {
        #[cfg(feature = "lockdep")]
        crate::lockdep::check(&self.class, self as *const Self as usize,
            crate::lockdep::Kind::Spin, core::panic::Location::caller());
    }

    #[cfg_attr(any(feature = "lat-trace", feature = "lockdep"), track_caller)]
    pub fn try_lock(&self) -> Option<SpinLockGuard<'_, T>> {
        // Dropped on failure, which may pay a deferred reschedule. Legal: task context, no lock held.
        let _preempt = critical_section();
        if self.try_acquire() {
            #[cfg(feature = "lockdep")]
            self.ld_acquired(false);
            Some(SpinLockGuard { lock: self, _preempt })
        } else {
            None
        }
    }

    #[cfg_attr(any(feature = "lat-trace", feature = "lockdep"), track_caller)]
    pub fn try_lock_irqsave(&self) -> Option<IrqSaveGuard<'_, T>> {
        let prev_sstatus = ARCH.disable_all();

        let _preempt = critical_section();
        if self.try_acquire() {
            #[cfg(feature = "lockdep")]
            self.ld_acquired(true);
            Some(IrqSaveGuard {
                lock: self,
                prev_sstatus,
                #[cfg(feature = "lat-trace")]
                site: core::panic::Location::caller(),
                _preempt,
            })
        } else {
            // Drop the count before restoring interrupts, so a deferred reschedule sees SIE still off and waits.
            drop(_preempt);
            ARCH.restore(prev_sstatus);
            None
        }
    }

    /// # Safety
    /// No concurrent access, or a panic path that accepts a torn read racing a holder.
    pub unsafe fn get_mut_unchecked(&self) -> &mut T {
        &mut *self.data.get()
    }

    #[inline(always)]
    fn release(&self) {
        #[cfg(feature = "lockdep")]
        crate::lockdep::release(self as *const Self as usize, crate::lockdep::Kind::Spin);
        ARCH.order_device_writes(true);
        self.unlock_word();
    }

    /// Queued unlock clears only the locked byte. The pending bit and the tail belong to the waiters.
    #[inline(always)]
    fn unlock_word(&self) {
        if crate::qspinlock::ON {
            ARCH.unlock_low_byte32(&self.locked);
        } else {
            self.locked.store(UNLOCKED, Ordering::Release);
        }
    }
}

pub struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
    /// Last. `Drop` runs, then fields drop in order, so the lock is released before preemption returns.
    _preempt: PreemptGuard,
}

impl<T> core::ops::Deref for SpinLockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> core::ops::DerefMut for SpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.release();
    }
}

/// Unlock, then restore interrupts, so an IRQ that fires on re-enable sees the lock free.
pub struct IrqSaveGuard<'a, T> {
    lock: &'a SpinLock<T>,
    prev_sstatus: InterruptState,
    #[cfg(feature = "lat-trace")]
    site: &'static core::panic::Location<'static>,
    /// Last, after the saved interrupt state: release, restore SIE, then preemption. SIE has to be back before a deferred tick can fire.
    _preempt: PreemptGuard,
}

impl<T> core::ops::Deref for IrqSaveGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> core::ops::DerefMut for IrqSaveGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for IrqSaveGuard<'_, T> {
    fn drop(&mut self) {
        #[cfg(feature = "lockdep")]
        crate::lockdep::irqsave_release(self.lock as *const SpinLock<T> as usize);
        self.lock.release();
        #[cfg(feature = "lat-trace")]
        azos_arch::lat_hook::irq_restore_at(self.prev_sstatus.0, self.site);
        ARCH.restore(self.prev_sstatus);
    }
}

/// Drops the lock only. Interrupt state and the preemption count stay the caller's.
pub struct IrqsOffGuard<'a, T> {
    lock: &'a SpinLock<T>,
    /// Neither `Send` nor `Sync`: the interrupts it counts on are this CPU's.
    _here: core::marker::PhantomData<*mut ()>,
}

impl<T> core::ops::Deref for IrqsOffGuard<'_, T> {
    type Target = T;
    #[inline(always)]
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> core::ops::DerefMut for IrqsOffGuard<'_, T> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for IrqsOffGuard<'_, T> {
    #[inline(always)]
    fn drop(&mut self) {
        self.lock.release();
    }
}

/// Not inlined, fixed name: the disassembly is the uncontended acquire for this `SPINLOCK_IMPL`, with no preemption count and no lockdep.
#[cfg(feature = "ktest")]
#[inline(never)]
#[no_mangle]
pub fn azos_spin_acquire_release(l: &SpinLock<u64>) {
    if crate::qspinlock::ON {
        ARCH.qlock_acquire32(&l.locked);
    } else {
        ARCH.tas_acquire32(&l.locked);
    }
    l.unlock_word();
}
