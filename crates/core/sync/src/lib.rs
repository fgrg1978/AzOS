// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

pub mod spinlock;
pub mod qspinlock;
pub mod held;
pub mod claim;
pub mod once_obj;
pub mod waitqueue;
pub mod wait_seam;
/// Bounded sleeps that expired with no wake.
pub mod waitstat;
pub mod preempt_core;
pub mod preempt;
pub mod isr_depth;
pub mod lockdep;
pub mod scope;
pub mod qsbr;
pub mod qsbr_core;
pub use azos_sched_core::pi_attr;
pub mod pi_heap;
pub mod waitgraph;
pub mod kmutex;
pub mod pi_owner;
pub mod pi_futex;
pub mod pi_names;

pub use spinlock::{SpinLock, SpinLockGuard, IrqSaveGuard, IrqsOffGuard};
pub use preempt::{critical_section, PreemptGuard};
pub use waitqueue::WaitQueue;

// Each of these masks preemption until it drops.
impl azos_rings::NoPreempt for PreemptGuard {}
impl<T> azos_rings::NoPreempt for spinlock::SpinLockGuard<'_, T> {}
impl<T> azos_rings::NoPreempt for spinlock::IrqSaveGuard<'_, T> {}
