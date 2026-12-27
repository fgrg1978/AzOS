// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Scheduler tests built with Kconfig `KTEST`.

mod tid_stamp;
mod ring_owner_ended;
mod unswitched;
mod hotplug;
mod tick_rate;
mod timer_record;
mod pi_boost;
mod slot_pool;
mod stack_restart;
mod fair_tree;
mod resv_balance;
mod rt_lend;
mod rt_lend_caller;
mod rt_lend_search;
mod fair_wake;
mod domain_runnable;
mod cpu_pressure;
mod async_lend;
mod port_lend;
mod slice_timer;
mod steady;
mod doorbell;
mod idle_word;
mod wake_place;
mod qos_slice;
mod domain_share;
mod domain_cap;
mod domain_cap_resv;
#[cfg(feature = "energy")]
mod asym_eas;
mod percpu_accessor;
mod wake_counts;
// arch-only: TPIDR_EL0 is aarch64's EL0-writable thread pointer (see tpidr.rs).
#[cfg(target_arch = "aarch64")]
mod tpidr;
mod user_state;
mod user_window;
mod sched_class;
mod class_cover;
mod class_order;
#[cfg(feature = "personality-linux")]
mod sig_stale_slot;
mod donation_stale_slot;
