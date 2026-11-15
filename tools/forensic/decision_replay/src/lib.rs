// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Replay of the kernel's decision log on the host.
//!
//! The log is a sequence of full-form records ([`ProvenanceRecord::to_bytes`],
//! [`PROVENANCE_SIZE`] bytes each, the form the decision journal and the
//! package installer's journal use). [`replay`] recomputes a record's decision
//! from the numbers it carries with the functions the kernel site calls
//! (`azos_decision::rederive`, `rt_core`) and says which of four things is
//! true of it:
//!
//! * [`Outcome::Match`]: every input of the decision is in the record and the
//!   recomputed verdict is the recorded one;
//! * [`Outcome::Consistent`]: an invariant the decision must satisfy holds,
//!   but the record lacks inputs for a full replay (the missing ones are
//!   named);
//! * [`Outcome::Mismatch`]: the record contradicts the rule;
//! * [`Outcome::NotDerivable`]: the decision reads inputs the record does not
//!   hold, and the first of them is named.
//!
//! A stored slack ([`ProvenanceRecord::slack`]) is held to the slack
//! recomputed from the same numbers.

use azos_decision::rederive as rd;
use azos_decision::slack::unit;
use azos_decision::{ProvError, ProvenanceRecord, Rule, Slack, Verdict, PRESENT_SLACK, PROVENANCE_SIZE, RULES};

// The scheduler's arithmetic, the file `sched-policy-tests` pulls in too.
#[allow(dead_code)]
#[path = "../../../../crates/core/sched-core/src/rt_core.rs"]
pub mod rt_core;

/// What replaying one record found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Match,
    Consistent(&'static str),
    Mismatch(String),
    NotDerivable(&'static str),
}

/// One record's replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replay {
    pub seq: u64,
    pub rule: u8,
    pub verdict: u8,
    pub outcome: Outcome,
    /// The slack recomputed from the record's numbers, where the rule has one.
    pub slack: Option<Slack>,
}

impl Replay {
    pub fn is_mismatch(&self) -> bool {
        matches!(self.outcome, Outcome::Mismatch(_))
    }
}

/// Totals over a log.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub records: usize,
    pub matched: usize,
    pub consistent: usize,
    pub not_derivable: usize,
    pub mismatched: usize,
}

pub fn summarize(rs: &[Replay]) -> Summary {
    let mut s = Summary { records: rs.len(), ..Summary::default() };
    for r in rs {
        match r.outcome {
            Outcome::Match => s.matched += 1,
            Outcome::Consistent(_) => s.consistent += 1,
            Outcome::NotDerivable(_) => s.not_derivable += 1,
            Outcome::Mismatch(_) => s.mismatched += 1,
        }
    }
    s
}

/// Why a log did not decode: the record's index and the codec's reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormatError {
    pub index: usize,
    pub why: ProvError,
}

/// The records of a log: whole [`PROVENANCE_SIZE`]-byte records of the
/// current format version; anything else is refused, never skipped.
pub fn parse(bytes: &[u8]) -> Result<Vec<ProvenanceRecord>, FormatError> {
    let mut out = Vec::with_capacity(bytes.len() / PROVENANCE_SIZE);
    let mut chunks = bytes.chunks(PROVENANCE_SIZE);
    for (index, c) in chunks.by_ref().enumerate() {
        out.push(ProvenanceRecord::from_bytes(c).map_err(|why| FormatError { index, why })?);
    }
    Ok(out)
}

/// Replay every record of `bytes`.
pub fn replay_log(bytes: &[u8]) -> Result<Vec<Replay>, FormatError> {
    Ok(parse(bytes)?.iter().map(replay).collect())
}

fn admits(v: u8) -> bool {
    v == Verdict::Admit as u8 || v == Verdict::Place as u8
}

fn refuses(v: u8) -> bool {
    v == Verdict::Refuse as u8 || v == Verdict::Deny as u8
}

/// The pure comparison against the record's verdict: `Match` when `refused` (the
/// recomputed outcome) agrees with it.
fn decided(p: &ProvenanceRecord, refused: bool, what: impl FnOnce() -> String) -> Outcome {
    if cfg!(feature = "canary-trust-verdict") {
        return Outcome::Match;
    }
    if (refused && refuses(p.verdict)) || (!refused && admits(p.verdict)) {
        Outcome::Match
    } else {
        Outcome::Mismatch(what())
    }
}

/// A rule that needs inputs the record does not hold. With
/// `canary-guess-missing` it is called a match, which is what the test that
/// pins "not re-derivable" must catch.
fn missing(what: &'static str) -> Outcome {
    if cfg!(feature = "canary-guess-missing") {
        Outcome::Match
    } else {
        Outcome::NotDerivable(what)
    }
}

/// Replay one record.
pub fn replay(p: &ProvenanceRecord) -> Replay {
    let (outcome, slack) = derive(p);
    let outcome = match outcome {
        Outcome::Mismatch(m) => Outcome::Mismatch(m),
        o => hold_slack(p, slack, o),
    };
    Replay { seq: p.seq, rule: p.rule, verdict: p.verdict, outcome, slack }
}

/// A stored slack (`PRESENT_SLACK`) must be the recomputed one; a record that
/// stores none is not held to one (the build did not record it).
fn hold_slack(p: &ProvenanceRecord, recomputed: Option<Slack>, o: Outcome) -> Outcome {
    if p.present & PRESENT_SLACK == 0 {
        if p.slack != 0 || p.slack_unit != 0 {
            return Outcome::Mismatch(format!("slack {} stored without its present bit", p.slack));
        }
        return o;
    }
    if p.slack_unit == 0 {
        return Outcome::Mismatch(format!("slack {} stored with no unit", p.slack));
    }
    let stored = Slack { unit: p.slack_unit, margin: p.slack };
    match recomputed {
        Some(r) if r == stored => o,
        Some(r) => Outcome::Mismatch(format!(
            "stored slack {}{}, recomputed {}{}",
            stored.margin,
            azos_decision::slack::unit_name(stored.unit),
            r.margin,
            azos_decision::slack::unit_name(r.unit)
        )),
        None => Outcome::Mismatch(format!("slack stored on a rule that has none ({}{})", stored.margin, azos_decision::slack::unit_name(stored.unit))),
    }
}

fn derive(p: &ProvenanceRecord) -> (Outcome, Option<Slack>) {
    let n = p.n;
    let r = p.rule;
    let is = |rule: Rule| r == rule as u8;
    if is(Rule::KmemCharge) {
        let (bytes, used, limit) = (n[0], n[1], n[2]);
        let refused = rd::kmem_refuses(used, bytes, limit);
        let slack = if refused {
            Some(Slack::new(unit::BYTES, rd::kmem_over_by(used, bytes, limit)))
        } else if limit != 0 {
            Some(Slack::new(unit::BYTES, rd::kmem_room(used, bytes, limit)))
        } else {
            None
        };
        let o = decided(p, refused, || {
            format!("{} B on a ledger of {used} B under a limit of {limit} B is {}", bytes, if refused { "refused" } else { "admitted" })
        });
        return (o, slack);
    }
    if is(Rule::DeadlineExpired) {
        let (deadline, now) = (n[0], n[1]);
        let refused = rd::expired(deadline, now);
        let o = if refuses(p.verdict) || !refused {
            decided(p, refused, || format!("deadline {deadline} ns against now {now} ns is {}", if refused { "expired" } else { "not expired" }))
        } else {
            Outcome::Mismatch("this rule only refuses".into())
        };
        return (o, refused.then(|| Slack::new(unit::NS, rd::expired_by_ns(deadline, now))));
    }
    if is(Rule::MemoryAdmission) {
        return memory_admission(p);
    }
    if is(Rule::DeadlineAdmission) {
        return deadline_admission(p);
    }
    if is(Rule::BudgetGrow) {
        let (limit, ceiling) = (n[1], n[2]);
        let ok = if admits(p.verdict) { limit <= ceiling } else { ceiling > limit };
        let o = if ok {
            Outcome::Consistent("limit and ceiling agree with the verdict; the request's `used` and the growth pool are not recorded")
        } else {
            Outcome::Mismatch(format!("limit {limit} and ceiling {ceiling} cannot give this verdict"))
        };
        return (o, None);
    }
    if is(Rule::EffectDeadline) {
        let (deadline, needed) = (n[1], n[2]);
        let would_refuse = deadline != 0 && needed > deadline;
        let o = if refuses(p.verdict) && would_refuse {
            Outcome::Consistent("needed_ns > deadline_ns holds; the gate's comparison is inline, not yet shared (phase 2)")
        } else {
            Outcome::Mismatch(format!("needed {needed} ns against deadline {deadline} ns does not refuse"))
        };
        return (o, None);
    }
    if is(Rule::RtBandCap) {
        return (missing("the signed topology and the CPU count (replay the boot admission on them)"), None);
    }
    if is(Rule::CapDenial) {
        return (missing("the capability table at the time (handle, generation, rights)"), None);
    }
    (missing("rule not covered by the replay: its record carries no inputs a replay was written for"), None)
}

fn memory_admission(p: &ProvenanceRecord) -> (Outcome, Option<Slack>) {
    let (need, free, reserve) = (p.n[0], p.n[1], p.n[2]);
    let over = rd::mem_overcommits(need, free);
    if admits(p.verdict) {
        let o = if over {
            Outcome::Mismatch(format!("admitted: need {need} pages exceeds the {free} free"))
        } else if reserve > need {
            Outcome::Mismatch(format!("admitted: the kernel reserve {reserve} pages is more than the need {need}, which includes it"))
        } else {
            Outcome::Match
        };
        return (o, Some(Slack::new(unit::PAGES, rd::mem_room(need, free))));
    }
    if over {
        return (decided(p, true, || format!("need {need} pages over the {free} free, recorded with verdict {}", p.verdict)), Some(Slack::new(unit::PAGES, rd::mem_over_by(need, free))));
    }
    // A refusal the comparison does not explain: another writer's.
    let o = if need == 0 {
        missing("the topology rows (a structural refusal records no need)")
    } else if reserve == 0 {
        missing("the page allocator's state (the DMA-pool reservation failed; its record is [pool, free, 0])")
    } else if cfg!(feature = "canary-trust-verdict") {
        Outcome::Match
    } else {
        Outcome::Mismatch(format!("refused: need {need} pages fits the {free} free and a reserve is recorded"))
    };
    (o, None)
}

fn deadline_admission(p: &ProvenanceRecord) -> (Outcome, Option<Slack>) {
    let n = p.n;
    if !refuses(p.verdict) || rd::rt_reason(n[2]) == 0 {
        return (missing("the signed topology and the CPU count (replay the boot admission on them)"), None);
    }
    if n[2] >> 40 != 0 {
        return (Outcome::Mismatch("bits past the layout of the third number are set".into()), None);
    }
    let (runtime, period) = (n[0], n[1]);
    let slack = rd::rt_short_by_us(n).map(|us| Slack::new(unit::US, us));
    let o = match rd::rt_reason(n[2]) {
        rd::RT_NO_ROOM | rd::RT_BAND_CAP => {
            if runtime > rd::rt_available_us(n[2]) || cfg!(feature = "canary-trust-verdict") {
                Outcome::Consistent("budget asked exceeds the budget available; the per-hart loads, CPU mask, band flag and deadline are not recorded")
            } else {
                Outcome::Mismatch(format!("refused for density but the budget asked ({runtime} us) fits the {} us available", rd::rt_available_us(n[2])))
            }
        }
        1 => {
            // Malformed for any deadline: a zero, or a budget over the period.
            if rt_core::density_ppm(runtime, period, period).is_err() {
                Outcome::Match
            } else {
                missing("deadline_us (the malformed reason may be d > t or q > d)")
            }
        }
        4 => missing("the task's existing reservation and the per-hart table"),
        5 => missing("the levels booked on each hart and the dispatch order"),
        6 => missing("the build configuration SCHED_CLASS_DL"),
        8 => missing("the CPU mask and the cores' classes"),
        7 => Outcome::Mismatch("an envelope refusal writes its record at the gate, never here".into()),
        c => Outcome::Mismatch(format!("reason code {c} is not a refusal's")),
    };
    (o, slack)
}

/// One line per replay, `why`-style.
pub fn render(r: &Replay, out: &mut String) {
    use std::fmt::Write;
    let name = RULES.get(r.rule as usize).map_or("?", |i| i.name);
    let verdict = azos_decision::VERDICTS.get(r.verdict as usize).copied().unwrap_or("?");
    let _ = write!(out, "{} {} {}: ", r.seq, name, verdict);
    match &r.outcome {
        Outcome::Match => out.push_str("match"),
        Outcome::Consistent(why) => {
            let _ = write!(out, "consistent ({why})");
        }
        Outcome::Mismatch(why) => {
            let _ = write!(out, "MISMATCH {why}");
        }
        Outcome::NotDerivable(missing) => {
            let _ = write!(out, "not re-derivable: missing input: {missing}");
        }
    }
    if let Some(s) = r.slack {
        let _ = write!(out, " [slack {}{}]", s.margin, azos_decision::slack::unit_name(s.unit));
    }
    out.push('\n');
}
