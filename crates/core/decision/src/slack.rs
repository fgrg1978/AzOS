// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The slack of a decision: the smallest change in one input that would have
//! flipped its outcome, in a unit the rule names. A refusal's slack is how
//! much more the input would have had to give ("3 pages over the budget"), an
//! admission's how much worse it could have been.
//!
//! Stored in the full form of the record ([`crate::ProvenanceRecord::slack`],
//! with `slack_unit`) only with Kconfig `DECISION_SLACK` (cargo feature
//! `decision-slack`); without it every [`Slack::of`] is [`Slack::NONE`]
//! and the sites compile to the call they made before. The margin is
//! saturated to 32 bits. A refusal's slack is never an input of the verdict:
//! the replay tool recomputes it from the record's numbers and holds the
//! stored one to it.

/// Built in (Kconfig `DECISION_SLACK`).
pub const ON: bool = cfg!(feature = "decision-slack");

/// What the margin counts.
pub mod unit {
    pub const NONE: u8 = 0;
    pub const PAGES: u8 = 1;
    pub const BYTES: u8 = 2;
    pub const US: u8 = 3;
    pub const NS: u8 = 4;
}

/// The suffix `why` prints after the margin.
pub const fn unit_name(u: u8) -> &'static str {
    match u {
        unit::PAGES => "pg",
        unit::BYTES => "B",
        unit::US => "us",
        unit::NS => "ns",
        _ => "?",
    }
}

/// A margin and its unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Slack {
    pub unit: u8,
    pub margin: u32,
}

impl Slack {
    pub const NONE: Slack = Slack { unit: unit::NONE, margin: 0 };

    /// A slack of `margin` (saturated to 32 bits) in `unit`, whatever the
    /// build: what the replay tool computes.
    pub const fn new(unit: u8, margin: u64) -> Slack {
        Slack { unit, margin: if margin > u32::MAX as u64 { u32::MAX } else { margin as u32 } }
    }

    /// [`Slack::new`] where the build records slack, [`Slack::NONE`] where it
    /// does not: what a decision site passes.
    #[inline(always)]
    pub const fn of(unit: u8, margin: u64) -> Slack {
        if ON { Slack::new(unit, margin) } else { Slack::NONE }
    }
}
