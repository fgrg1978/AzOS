// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each kernel task has a placement class, fixed from Kconfig. An unknown class does not build.
//! [`pin`] maps that class onto the CPUs this boot has. No task is created on a hardcoded CPU.

use azos_percpu::place::Place;

/// Skip this boot's real-time CPUs: the cluster, `RCU_NOCBS_CPUS`, and `isolcpus`.
pub fn pin(p: Place) -> i8 {
    azos_percpu::place::pin_avoiding(p, azos_sync::qsbr::rt_cpus())
}

/// The boot CPU, by its class: for tasks that must share one CPU.
pub fn boot() -> i8 {
    pin(Place::Boot)
}

pub const NET_POLL: Place = Place::of_kconfig(azos_limits::TASK_NET_POLL_PLACE);
pub const AUTORUN: Place = Place::of_kconfig(azos_limits::TASK_AUTORUN_PLACE);
pub const SYS_WDT: Place = Place::of_kconfig(azos_limits::TASK_SYS_WDT_PLACE);
pub const OTA_RECV: Place = Place::of_kconfig(azos_limits::TASK_OTA_RECV_PLACE);
/// Where a driver's effect loops run (`azos_ext_api::EffectLoop`).
pub const EFFECT_LOOPS: Place = Place::of_kconfig(azos_limits::TASK_CONTROL_PLACE);
