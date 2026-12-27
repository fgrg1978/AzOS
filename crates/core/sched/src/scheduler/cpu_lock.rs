// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `CPU_LOCKS[cpu]`: how it is taken, tried and given back, and what lockdep hears of it.

use super::*;

static CPU_ORDER: OrderClass = OrderClass::raw();

/// Disables interrupts before the spin. Releases the lock, then restores interrupts, so a pending IRQ sees the lock free.
/// The only way to take `CPU_LOCKS`. A plain spin on the same lock deadlocks: the IRQ would spin for the holder it preempted. `do_schedule` runs from task context and from the timer ISR.
pub(super) struct CpuLockGuard {
    cpu: usize,
    prev_sstatus: azos_arch::InterruptState,
}

impl CpuLockGuard {
    pub(super) fn acquire(cpu: usize) -> Self {
        let prev_sstatus = azos_arch::ARCH.disable_all();

        cpu_lock_spin(cpu);
        CpuLockGuard { cpu, prev_sstatus }
    }

    /// Never spins: the tick and the way to idle look at another CPU's queue only when it is free.
    pub(super) fn try_acquire(cpu: usize) -> Option<Self> {
        let prev_sstatus = azos_arch::ARCH.disable_all();
        if !cpu_lock_try(cpu) {
            azos_arch::ARCH.restore(prev_sstatus);
            return None;
        }
        Some(CpuLockGuard { cpu, prev_sstatus })
    }

    /// The CPU whose lock this guard holds: what a token of that lock is minted from.
    #[inline(always)]
    pub(super) fn cpu(&self) -> usize {
        self.cpu
    }
}

impl Drop for CpuLockGuard {
    fn drop(&mut self) {
        cpu_lock_free(self.cpu);
        azos_arch::ARCH.restore(self.prev_sstatus);
    }
}

/// Test-and-set, then spin on a plain load, so waiters send no AMO traffic.
#[inline(always)]
fn cpu_lock_spin(cpu: usize) {
    CPU_ORDER.acquire(&CPU_LOCKS[cpu]);
    while CPU_LOCKS[cpu].swap(1, Ordering::Acquire) != 0 {
        while CPU_LOCKS[cpu].load(Ordering::Relaxed) != 0 {
            core::hint::spin_loop();
        }
    }
}

/// Take `CPU_LOCKS[cpu]` if nobody holds it. Interrupts are masked.
#[inline(always)]
pub(super) fn cpu_lock_try(cpu: usize) -> bool {
    let free = CPU_LOCKS[cpu].swap(1, Ordering::Acquire) == 0;
    if free {
        CPU_ORDER.acquired(&CPU_LOCKS[cpu]);
    }
    free
}

#[inline(always)]
pub(super) fn cpu_lock_free(cpu: usize) {
    CPU_ORDER.release(&CPU_LOCKS[cpu]);
    CPU_LOCKS[cpu].store(0, Ordering::Release);
}

/// `CPU_LOCKS[cpu]` when interrupts are already masked. Skips the save and restore [`CpuLockGuard`] does, twice per switch.
pub(super) struct CpuLockIrqsOff {
    cpu: usize,
}

impl CpuLockIrqsOff {
    #[inline(always)]
    pub(super) fn acquire(cpu: usize) -> Self {
        cpu_lock_spin(cpu);
        CpuLockIrqsOff { cpu }
    }

    #[inline(always)]
    pub(super) fn cpu(&self) -> usize {
        self.cpu
    }
}

impl Drop for CpuLockIrqsOff {
    #[inline(always)]
    fn drop(&mut self) {
        cpu_lock_free(self.cpu);
    }
}

/// Raw lock families this boot has waited for, by name, and their lockdep keys. No task runs without the first four.
/// A boot may cap no Domain and count no pressure, so the last two are used here once.
#[cfg(feature = "ktest")]
pub fn ktest_raw_orders() -> [(&'static str, u32); 6] {
    use crate::{domain::domain_cbs, psi};
    let irq = azos_arch::ARCH.disable_all();
    domain_cbs::Pool::new().set(0, 0);
    psi::Cell::<psi::NoIrq>::new().reset();
    azos_arch::ARCH.restore(irq);
    [
        ("no shootdown waits for POOL_LOCK", POOL_ORDER.key()),
        ("no shootdown waits for CPU_LOCKS", CPU_ORDER.key()),
        ("no shootdown waits for DONATION_LOCKS", DONATION_ORDER.key()),
        ("no shootdown waits for a timer heap's lock", timer_sleepers::ORDER.key()),
        ("no shootdown waits for a Domain's CPU ceiling", domain_cbs::ORDER.key()),
        ("no shootdown waits for a CPU pressure cell", psi::ORDER.key()),
    ]
}

/// Canary `lockdep-raw-shoot`: what a shootdown under `POOL_LOCK` tells lockdep. None is sent: another CPU may spin on the lock.
#[cfg(feature = "ktest")]
pub fn ktest_shoot_under_pool_lock() {
    use azos_sync::lockdep::SHOOT;
    let _pool = PoolGuard::acquire();
    SHOOT.enter();
    SHOOT.leave();
}
