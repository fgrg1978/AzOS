// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Hardware side of the thermal framework.
//!
//! Zones, trips, step-wise cooling, the floors, degrade and the record ring
//! live in `azos_energy::thermal`. Turning an OPP into a clock lives in
//! `azos_energy::opp`. A board shows up here as a [`sensor::SensorBank`] plus
//! an [`azos_energy::opp::OppActuator`] ([`sensor::Joined`]). Board code is
//! [`jh7110`], [`soc`], [`rpi`], [`k1`], [`k1_soc`], [`x86_sensor`] and [`x86`].
//! [`dt`] turns `thermal-zones` into that policy. [`runtime`] is what the
//! kernel thermal task (`kernel/src/boot/thermal.rs`) ticks. `fake` stands in
//! on QEMU, which has neither a sensor nor a clock.
//!
//! An x86_64 probe that finds no sensor (QEMU, a hypervisor) builds no zone.
//! The framework then stays idle (invariant I4).

#![cfg_attr(target_os = "none", no_std)]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod dt;
#[cfg(feature = "fake")]
pub mod fake;
pub mod jh7110;
pub mod k1;
pub mod k1_soc;
pub mod rpi;
pub mod runtime;
pub mod sensor;
pub mod soc;
pub mod x86;
pub mod x86_sensor;
