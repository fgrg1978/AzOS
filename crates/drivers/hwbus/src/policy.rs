// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The binding decision: which driver a device gets, and whether it gets one.
//!
//! Pure: the tables, the policy and the topology's device rows in, a verdict
//! out. Nothing here touches hardware.
//!
//! # Order
//!
//! 0. A device a `boot` native entry names (the console UART, the interrupt
//!    controller, the PCI host: hardware the kernel booted on) is bound to
//!    that driver. No policy and no row can unbind the kernel's own console.
//! 1. A topology row whose selector names the device, if there is one (the
//!    first in file order): it may refuse the device, name the native driver to
//!    use instead of the table's choice, or only admit it.
//! 2. The native table, in table order.
//! 3. With feature `foreign`, the foreign driver environment's table, in
//!    table order. A native entry always beats a foreign one for the same
//!    device; the environment's build refuses ids in both tables, so this
//!    only orders overlapping *classes*.
//!
//! # Policy
//!
//! [`Policy::Auto`] binds what the tables match. [`Policy::TopologyOnly`]
//! detects everything and binds only what a row admits: a device the tables
//! match but no row admits is [`Verdict::NotAdmitted`], which the kernel
//! records as a decision ("detected, not admitted").
//!
//! # Foreign drivers and bus masters
//!
//! A foreign driver is never handed a device that may master the bus
//! ([`Device::may_master_bus`]: every PCI function and virtio transport, and
//! a device-tree node with DMA properties or a `compatible` not known to be
//! a peripheral). Its registers point DMA at memory, and a ring-3 sandbox
//! does not contain that. Whatever a row says, such a binding is
//! `Refusal::ForeignBusMaster`, recorded like any other refusal.

use crate::device::Device;
use crate::pattern::Pattern;
use crate::bus::Rules;

/// Kconfig `HWBUS_AUTOBIND`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Policy {
    /// Bind every device a table matches.
    Auto,
    /// Bind only the devices the signed topology admits.
    TopologyOnly,
}

impl Policy {
    /// The policy of this build (Kconfig `HWBUS_AUTOBIND`).
    pub const BUILD: Policy = if azos_limits::HWBUS_AUTOBIND_TOPOLOGY {
        Policy::TopologyOnly
    } else {
        Policy::Auto
    };

    /// What the policy admits without a row. The `policy-canary` feature
    /// makes the topology-only build admit like `Auto`, so the host rows that
    /// pin the policy fail with it on.
    const fn admits_unlisted(self) -> bool {
        match self {
            Policy::Auto => true,
            Policy::TopologyOnly => cfg!(feature = "policy-canary"),
        }
    }
}

/// One `[device.*]` row of the topology.
#[derive(Clone, Copy, Debug)]
pub struct Row<'a> {
    pub select: Pattern<'a>,
    /// `false`: the device is detected and never bound.
    pub admit: bool,
    /// The native driver to bind instead of the table's choice.
    pub driver: Option<&'a str>,
}

/// Who a device is handed to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Choice<'a> {
    /// An in-kernel driver, by the name its id file gave it.
    Native(&'a str),
    /// A foreign environment's class server (ring 3) and the module the id
    /// came from.
    #[cfg(feature = "foreign")]
    Foreign { class: &'static str, module: &'static str },
}

/// Why a detected device was not admitted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// The policy is topology-only and no row admits it.
    NoRow,
    /// A row refuses it.
    Row,
    /// Its driver is a foreign one and the device may master the bus.
    #[cfg(feature = "foreign")]
    ForeignBusMaster,
    /// One server per device ([`Rules::foreign_per_device`]): another device
    /// of its foreign class already has the class's one server.
    #[cfg(feature = "foreign")]
    ClassServed,
    /// The module list of its foreign class is longer than one server is
    /// handed, so the kernel refused the list whole and the class's server
    /// drives nothing.
    #[cfg(feature = "foreign")]
    ModuleList,
}

impl Refusal {
    /// The `why` of its `DeviceAdmission` decision record.
    pub const fn code(self) -> u64 {
        match self {
            Refusal::NoRow => 1,
            Refusal::Row => 2,
            #[cfg(feature = "foreign")]
            Refusal::ForeignBusMaster => 3,
            #[cfg(feature = "foreign")]
            Refusal::ClassServed => 4,
            #[cfg(feature = "foreign")]
            Refusal::ModuleList => 5,
        }
    }

    /// The reason, as the console says it.
    pub const fn text(self) -> &'static str {
        match self {
            Refusal::NoRow => "no topology row admits it",
            Refusal::Row => "a topology row refuses it",
            #[cfg(feature = "foreign")]
            Refusal::ForeignBusMaster => "it may master the bus, and no foreign driver is given a DMA master",
            #[cfg(feature = "foreign")]
            Refusal::ClassServed => "another device of its class has the class's one server (one server per device)",
            #[cfg(feature = "foreign")]
            Refusal::ModuleList => "its class's module list is longer than one server is handed: refused whole",
        }
    }
}

/// What [`decide`] says about one device.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict<'a> {
    Bind(Choice<'a>),
    /// Detected, a driver exists (`natural`), and it was not admitted, for
    /// `why` (`natural` possibly `None` when a row refuses it).
    NotAdmitted { natural: Option<Choice<'a>>, why: Refusal },
    /// No table names it and no row gives it a driver.
    Unmatched,
}

/// The table's choice for `dev`, native first.
pub fn natural<'t>(dev: &Device, rules: &Rules<'t>) -> Option<Choice<'t>> {
    let native = rules.native.iter().find(|e| dev.matches(&e.pattern)).map(|e| Choice::Native(e.driver));
    #[cfg(feature = "foreign")]
    let native = native.or_else(|| {
        rules
            .foreign
            .iter()
            .find(|e| dev.matches(&e.pattern))
            .map(|e| Choice::Foreign { class: e.class, module: e.module })
    });
    native
}

/// The binding decision for `dev`.
pub fn decide<'t>(dev: &Device, rules: &Rules<'t>) -> Verdict<'t> {
    match decide_driver(dev, rules) {
        // Gate canary, never in a real build: a bus master is handed to a foreign driver.
        #[cfg(feature = "foreign")]
        Verdict::Bind(c @ Choice::Foreign { .. }) if dev.may_master_bus() && !cfg!(feature = "linux-dma-master-canary") => {
            Verdict::NotAdmitted { natural: Some(c), why: Refusal::ForeignBusMaster }
        }
        v => v,
    }
}

/// [`decide`] before the bus-master rule: the driver the rows and tables give.
fn decide_driver<'t>(dev: &Device, rules: &Rules<'t>) -> Verdict<'t> {
    // What the kernel booted on is bound to its driver, whatever the rows say.
    if let Some(e) = rules.native.iter().find(|e| e.boot && dev.matches(&e.pattern)) {
        return Verdict::Bind(Choice::Native(e.driver));
    }
    let nat = natural(dev, rules);
    match rules.rows.iter().find(|r| dev.matches(&r.select)) {
        Some(r) if !r.admit => Verdict::NotAdmitted { natural: nat, why: Refusal::Row },
        Some(r) => match (r.driver, nat) {
            (Some(name), _) => Verdict::Bind(Choice::Native(name)),
            (None, Some(c)) => Verdict::Bind(c),
            (None, None) => Verdict::Unmatched,
        },
        None => match nat {
            None => Verdict::Unmatched,
            Some(c) if rules.policy.admits_unlisted() => Verdict::Bind(c),
            Some(c) => Verdict::NotAdmitted { natural: Some(c), why: Refusal::NoRow },
        },
    }
}
