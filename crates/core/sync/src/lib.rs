// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

pub mod spinlock;
pub mod qspinlock;
/// Per-task counts of the sleeping locks held (the panic policy's check).
pub mod held;
/// Ownership of a resource across a device wait.
pub mod claim;
pub mod once_obj;
pub mod waitqueue;
/// How drivers and the network stack sleep until a deadline and are woken.
pub mod wait_seam;
/// Counters of bounded sleeps that ended by expiry with no wake (lost-wake evidence).
pub mod waitstat;
/// Pure decision logic behind `preempt`. Host-tested in `tests/host/sync-tests`.
pub mod preempt_core;
pub mod preempt;
/// Per-hart interrupt-context depth — see the module docs.
pub mod isr_depth;
/// Lockdep-lite (Kconfig LOCKDEP) — see the module docs.
pub mod lockdep;
pub mod scope;
/// QSBR read-copy-update (Kconfig RCU_QSBR) — see the module docs.
pub mod qsbr;
/// Pure logic behind `qsbr`. Host-tested in `tests/host/sync-tests`.
pub mod qsbr_core;
pub use azos_sched_core::pi_attr;
pub mod pi_heap;
pub mod waitgraph;
pub mod kmutex;
pub mod pi_owner;
pub mod pi_futex;
/// The names a PI futex word gives its owner, looked up in the caller's process.
pub mod pi_names;

pub use spinlock::{SpinLock, SpinLockGuard, IrqSaveGuard, IrqsOffGuard};
pub use preempt::{critical_section, PreemptGuard};
pub use waitqueue::WaitQueue;
