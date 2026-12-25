// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which driver a device gets. Tables, policy and topology rows in, a verdict out. Nothing here touches hardware.
//! A `boot` native entry binds first (the console, the interrupt controller, the PCI host). No row can unbind it. Then the first matching topology row, which may refuse, name a native driver, or only admit. Then the native table.
//! [`Policy::Auto`] binds table matches. [`Policy::TopologyOnly`] binds only what a signed row admits. Anything matched but not admitted is [`Verdict::NotAdmitted`].

use crate::device::Device;
use crate::pattern::Pattern;
use crate::bus::Rules;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Policy {
    Auto,
    TopologyOnly,
}

impl Policy {
    pub const BUILD: Policy = if azos_limits::HWBUS_AUTOBIND_TOPOLOGY {
        Policy::TopologyOnly
    } else {
        Policy::Auto
    };

    /// What this policy admits with no row. `policy-canary` makes topology-only admit like `Auto`, so the host rows that pin the policy fail.
    const fn admits_unlisted(self) -> bool {
        match self {
            Policy::Auto => true,
            Policy::TopologyOnly => cfg!(feature = "policy-canary"),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Row<'a> {
    pub select: Pattern<'a>,
    /// `false`: the device is detected and never bound.
    pub admit: bool,
    /// The native driver to bind instead of the table's choice.
    pub driver: Option<&'a str>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Choice<'a> {
    Native(&'a str),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// The policy is topology-only and no row admits it.
    NoRow,
    /// A row refuses it.
    Row,
}

impl Refusal {
    /// The `why` of its `DeviceAdmission` decision record.
    pub const fn code(self) -> u64 {
        match self {
            Refusal::NoRow => 1,
            Refusal::Row => 2,
        }
    }

    pub const fn text(self) -> &'static str {
        match self {
            Refusal::NoRow => "no topology row admits it",
            Refusal::Row => "a topology row refuses it",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict<'a> {
    Bind(Choice<'a>),
    /// Detected, not admitted, for `why`. `natural` may be `None` when a row refuses it.
    NotAdmitted { natural: Option<Choice<'a>>, why: Refusal },
    /// No table names it and no row gives it a driver.
    Unmatched,
}

/// The table's choice for `dev`.
pub fn natural<'t>(dev: &Device, rules: &Rules<'t>) -> Option<Choice<'t>> {
    rules.native.iter().find(|e| dev.matches(&e.pattern)).map(|e| Choice::Native(e.driver))
}

pub fn decide<'t>(dev: &Device, rules: &Rules<'t>) -> Verdict<'t> {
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
