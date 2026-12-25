// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Both admission paths use this interface table. `pkgd` checks [`USER_SERVED`] against its linked IDLs at compile time.

use azos_devif as d;

/// Length of [`device_api`].
pub const COUNT: usize = 18;

/// Levels copied from the ring-3 libraries the kernel does not link.
pub const USER_SERVED: UserServed = UserServed { decisions: 1, names: 1, packages: 5, terminal: 2 };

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
        ("Behavior", d::families::BehaviorIdl::LEVEL as u32),
        ("Block", d::BlockIdl::LEVEL as u32),
        ("Config", d::families::ConfigIdl::LEVEL as u32),
        ("Decisions", u.decisions),
        ("EnergyPolicy", d::EnergyPolicyIdl::LEVEL as u32),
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
