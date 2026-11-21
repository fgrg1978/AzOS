// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Interface names and levels a package's `[api]` is checked against
//! ([`crate::Device::api`]).
//!
//! The ring-3 installer (`userspace/services/pkgd`) and the kernel boot apply
//! (`kernel/src/boot/pkg_apply.rs`) both judge from this table. Kernel-hosted
//! levels come from `<Name>Idl::LEVEL`. `Decisions`, `Names`, `Packages` and
//! `Terminal` live in crates the kernel does not link, so their levels are
//! copied into [`USER_SERVED`]. `pkgd` (at compile time) and the host suite
//! compare that copy with the libraries.

use azos_devif as d;

/// Length of [`device_api`].
pub const COUNT: usize = 17;

/// Levels copied from the ring-3 libraries the kernel does not link.
pub const USER_SERVED: UserServed = UserServed { decisions: 1, names: 1, packages: 2, terminal: 2 };

/// The four levels in [`USER_SERVED`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UserServed {
    /// `azos_decisions::DecisionsIdl::LEVEL`.
    pub decisions: u32,
    /// `azos_names::NamesIdl::LEVEL`.
    pub names: u32,
    /// `azos_packages::PackagesIdl::LEVEL`.
    pub packages: u32,
    /// `azos_term::TerminalIdl::LEVEL`.
    pub terminal: u32,
}

/// Every interface this device serves, sorted by name.
pub fn device_api() -> [(&'static str, u32); COUNT] {
    let u = USER_SERVED;
    [
        ("Block", d::BlockIdl::LEVEL as u32),
        ("Behavior", d::families::BehaviorIdl::LEVEL as u32),
        ("Config", d::families::ConfigIdl::LEVEL as u32),
        ("Decisions", u.decisions),
        ("Entropy", d::EntropyIdl::LEVEL as u32),
        ("Flight", d::families::FlightIdl::LEVEL as u32),
        ("Gpio", d::GpioIdl::LEVEL as u32),
        ("I2c", d::I2cIdl::LEVEL as u32),
        ("LinkKey", d::LinkKeyIdl::LEVEL as u32),
        ("Motor", d::MotorIdl::LEVEL as u32),
        ("Names", u.names),
        ("Ota", d::families::OtaIdl::LEVEL as u32),
        ("Packages", u.packages),
        ("Power", d::PowerIdl::LEVEL as u32),
        ("Pwm", d::PwmIdl::LEVEL as u32),
        ("Sensor", d::SensorIdl::LEVEL as u32),
        ("Terminal", u.terminal),
    ]
}
