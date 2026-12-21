// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Smallest change in one input that would have flipped the outcome, in the rule's unit.
//! Stored only with `decision-slack`. Replay recomputes it from the record and checks the stored value. It never feeds the verdict.

pub const ON: bool = cfg!(feature = "decision-slack");

pub mod unit {
    pub const NONE: u8 = 0;
    pub const PAGES: u8 = 1;
    pub const BYTES: u8 = 2;
    pub const US: u8 = 3;
    pub const NS: u8 = 4;
}

pub const fn unit_name(u: u8) -> &'static str {
    match u {
        unit::PAGES => "pg",
        unit::BYTES => "B",
        unit::US => "us",
        unit::NS => "ns",
        _ => "?",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Slack {
    pub unit: u8,
    pub margin: u64,
}

impl Slack {
    pub const NONE: Slack = Slack { unit: unit::NONE, margin: 0 };

    /// Margin in `unit` on every build. Replay uses this.
    pub const fn new(unit: u8, margin: u64) -> Slack {
        Slack { unit, margin }
    }

    /// [`Slack::new`] when `ON`, otherwise [`Slack::NONE`]. A decision site passes this.
    #[inline(always)]
    pub const fn of(unit: u8, margin: u64) -> Slack {
        if ON { Slack::new(unit, margin) } else { Slack::NONE }
    }
}
