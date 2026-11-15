// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The scheduler's in-kernel tests (Kconfig KTEST), one file per test group.

mod tid_stamp;
mod unswitched;
mod hotplug;
mod timer_record;
mod pi_boost;
mod fair_tree;
mod percpu_accessor;
// arch-only: TPIDR_EL0 is aarch64's EL0-writable thread pointer (see tpidr.rs).
#[cfg(target_arch = "aarch64")]
mod tpidr;
mod user_state;
mod sched_class;
#[cfg(feature = "personality-linux")]
mod sig_stale_slot;
mod donation_stale_slot;
