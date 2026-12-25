// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a kernel can say of one defect on one core. An ISA's tables give the answer and `M` names what closes it.

use crate::isa::ExtPolicy;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict<M> {
    /// Choice `n`: not examined, nothing done.
    Off,
    /// The core does not have the defect. The string says how that is known.
    NotAffected(&'static str),
    Mitigated(M),
    /// Exposed, and nothing in the tree closes it.
    Vulnerable(&'static str),
    /// No table covers the core. What was done, if anything, is a guess: read it as [`Verdict::Vulnerable`].
    Unknown(&'static str),
}

/// The word the boot line prints for a method.
pub trait Label {
    fn label(self) -> &'static str;
}

impl Label for &'static str {
    fn label(self) -> &'static str { self }
}

impl<M: Label> Verdict<M> {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Off => "off",
            Verdict::NotAffected(_) => "not-affected",
            Verdict::Mitigated(m) => m.label(),
            Verdict::Vulnerable(_) => "vulnerable",
            Verdict::Unknown(_) => "unknown",
        }
    }
}

impl<M> Verdict<M> {
    /// Why the core may be exposed; `None` when it is not, or nobody asked.
    pub const fn open(&self) -> Option<&'static str> {
        match self {
            Verdict::Vulnerable(why) | Verdict::Unknown(why) => Some(*why),
            Verdict::Off | Verdict::NotAffected(_) | Verdict::Mitigated(_) => None,
        }
    }
}

/// A `require`d choice the core leaves open: the boot stops.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Refusal {
    /// Boot-line name of the defect.
    pub name: &'static str,
    /// Kconfig symbol of the choice.
    pub symbol: &'static str,
    pub why: &'static str,
}

/// The first of `(name, symbol, policy, verdict)` that is `require`d and open.
pub fn refusal<M>(checks: impl IntoIterator<Item = (&'static str, &'static str, ExtPolicy, Verdict<M>)>) -> Option<Refusal> {
    checks.into_iter().filter(|c| c.2 == ExtPolicy::Require).find_map(|(name, symbol, _, v)| v.open().map(|why| Refusal { name, symbol, why }))
}

/// A CPU needs more than the boot CPU's plan, which is the one applied: a bit of [`open_mask`] no row uses.
pub const BEYOND_PLAN: u64 = 1 << 63;

/// One bit for each row that is open, in order.
pub fn open_mask<M>(rows: impl IntoIterator<Item = (&'static str, Verdict<M>)>) -> u64 {
    rows.into_iter().enumerate().fold(0, |m, (i, (_, v))| m | (v.open().is_some() as u64) << i)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Joins {
    /// No more exposed than the boot CPU.
    Same,
    /// It runs, and is said to be.
    Exposed,
    /// A `require`d choice is open on it.
    Refused,
}

/// May a CPU open to `open` join a boot CPU open to `boot`? The system is as exposed as the worst of them.
pub const fn joins(open: u64, required_open: bool, boot: u64) -> Joins {
    if required_open {
        Joins::Refused
    } else if open & !boot != 0 {
        Joins::Exposed
    } else {
        Joins::Same
    }
}
