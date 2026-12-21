// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Writes an OPP to a clock, and to a regulator when the SoC has one. The governor and the thermal path only pick an index.
//!
//! A board with no clock control uses [`NoActuator`], which refuses. The decision is still recorded, and thermal degrades instead of capping a clock it cannot move. [`Dvfs`] remembers the current OPP, skips a request that changes nothing, and counts refusals. It does not own the actuator. The caller passes that object in. One mailbox may also be the temperature reader.

use crate::model::{EnergyModel, Opp, MAX_DOMAINS};

/// Why an actuator did not apply an OPP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActuateError {
    /// This board has no way to change the domain's clock.
    Unsupported,
    /// The clock or the firmware refused the rate (out of its range, busy).
    Refused,
    /// The transport failed (a mailbox that never answered, a bus error); the code is the transport's own.
    Fault(i32),
}

/// Something that can put a performance domain at an operating point.
pub trait OppActuator {
    /// Run `domain` at `opp`. On `Ok` the clock was requested at `opp.freq_khz`, and the supply is at the matching voltage when the board has one. A failure leaves the domain where it was.
    fn set_opp(&mut self, domain: usize, opp: &Opp) -> Result<(), ActuateError>;
}

/// The actuator of a board that cannot change its clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoActuator;

impl OppActuator for NoActuator {
    fn set_opp(&mut self, _domain: usize, _opp: &Opp) -> Result<(), ActuateError> {
        Err(ActuateError::Unsupported)
    }
}

/// What a [`Dvfs::set`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    /// The domain already ran at this OPP: nothing was sent.
    Unchanged,
    /// The actuator moved the domain.
    Changed,
}

/// Sentinel in the per-domain current-OPP table: not known yet.
const UNKNOWN: u8 = u8::MAX;

/// The current OPP of each domain, and what the actuator did.
pub struct Dvfs {
    cur: [u8; MAX_DOMAINS],
    changed: u32,
    refused: u32,
}

impl Dvfs {
    /// No domain OPP is known yet. The first [`Dvfs::set`] on a domain always reaches the actuator, unless [`Dvfs::assume`] already recorded where firmware left it.
    pub const fn new() -> Self {
        Self { cur: [UNKNOWN; MAX_DOMAINS], changed: 0, refused: 0 }
    }

    /// Record that `domain` comes out of firmware already at OPP `idx`.
    pub fn assume(&mut self, domain: usize, idx: usize) {
        if let Some(c) = self.cur.get_mut(domain) {
            *c = idx.min(UNKNOWN as usize - 1) as u8;
        }
    }

    /// The OPP `domain` runs at, if known.
    pub fn current(&self, domain: usize) -> Option<usize> {
        match self.cur.get(domain) {
            Some(&c) if c != UNKNOWN => Some(c as usize),
            _ => None,
        }
    }

    /// Put `domain` on OPP `idx` through `act`. `Err(Refused)` when the model has no such domain or index. Otherwise the actuator's own answer.
    pub fn set<A: OppActuator>(
        &mut self,
        act: &mut A,
        model: &EnergyModel,
        domain: usize,
        idx: usize,
    ) -> Result<Applied, ActuateError> {
        let opp = *model
            .domains()
            .get(domain)
            .and_then(|d| d.opps().get(idx))
            .ok_or(ActuateError::Refused)?;
        if self.current(domain) == Some(idx) {
            return Ok(Applied::Unchanged);
        }
        match act.set_opp(domain, &opp) {
            Ok(()) => {
                self.cur[domain] = idx as u8;
                self.changed += 1;
                Ok(Applied::Changed)
            }
            Err(e) => {
                self.refused += 1;
                Err(e)
            }
        }
    }

    /// Requests the actuator applied.
    pub fn changed(&self) -> u32 {
        self.changed
    }

    /// Requests the actuator refused.
    pub fn refused(&self) -> u32 {
        self.refused
    }
}

impl Default for Dvfs {
    fn default() -> Self {
        Self::new()
    }
}

// The governor picks an OPP in the tick. A mailbox or an I2C rail must not run there, so the board task applies later and acknowledges. A choice still open past the deadline is overdue ([`apply_overdue`]): apply stopped, or the clock refused. Having no actuator is not a clock failure.

/// What became of the governor's choice for one domain at one apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GovApply {
    /// The domain runs at the governor's choice.
    Applied,
    /// The domain runs below the choice: the heat capped it (the thermal framework's cap).
    Capped,
    /// The domain runs above the choice: the deadline or safety floor the apply step put on it held it up.
    Raised,
    /// The board has no way to move this domain's clock ([`ActuateError::Unsupported`]): the choice is recorded, never applied.
    NoActuator,
    /// The actuator refused or failed: the choice did not reach the clock.
    Unapplied(ActuateError),
}

/// Classify `r` for an apply of `target`. `target` may sit below the governor's `want` (heat) or above it (a floor).
pub fn check_applied(want: usize, target: usize, r: Result<Applied, ActuateError>) -> GovApply {
    match r {
        Err(_) if cfg!(feature = "apply-canary") => GovApply::Applied,
        Err(ActuateError::Unsupported) => GovApply::NoActuator,
        Err(e) => GovApply::Unapplied(e),
        Ok(_) => match target.cmp(&want) {
            core::cmp::Ordering::Equal => GovApply::Applied,
            core::cmp::Ordering::Less => GovApply::Capped,
            core::cmp::Ordering::Greater => GovApply::Raised,
        },
    }
}

impl GovApply {
    /// The choice reached the clock (at it, or at the cap or floor the apply step put on it).
    pub const fn reached(self) -> bool {
        matches!(self, GovApply::Applied | GovApply::Capped | GovApply::Raised)
    }

    /// Record code: 0 applied, 1 capped, 2 raised, 3 no actuator, 4 refused, 5 transport fault. Overdue is [`APPLY_OVERDUE`], a separate number.
    pub const fn code(self) -> u32 {
        match self {
            GovApply::Applied => 0,
            GovApply::Capped => 1,
            GovApply::Raised => 2,
            GovApply::NoActuator => 3,
            GovApply::Unapplied(ActuateError::Refused | ActuateError::Unsupported) => 4,
            GovApply::Unapplied(ActuateError::Fault(_)) => 5,
        }
    }
}

/// [`GovApply::code`]'s number for a choice no apply step answered by the deadline.
pub const APPLY_OVERDUE: u32 = 6;

/// True when `decided` is still unanswered once `deadline` has passed. `acked` is the last answer, whatever the outcome. A refusal shows up in that answer, not as overdue.
pub fn apply_overdue(decided: u8, acked: u8, since: u64, now: u64, deadline: u64) -> bool {
    if cfg!(feature = "apply-overdue-canary") {
        return false;
    }
    decided != acked && now.saturating_sub(since) > deadline
}

/// The edge between reaching the clock and missing it. A clock that keeps refusing leaves one record. Later repeats are only counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyRecord {
    /// Nothing to record.
    None,
    /// The choice stopped reaching the clock.
    Lost,
    /// The choice reaches the clock again.
    Back,
}

/// `was_lost`: the last outcome did not reach the clock.
pub fn apply_record(was_lost: bool, now: GovApply) -> ApplyRecord {
    match now {
        GovApply::Unapplied(_) if !was_lost => ApplyRecord::Lost,
        n if n.reached() && was_lost => ApplyRecord::Back,
        _ => ApplyRecord::None,
    }
}
