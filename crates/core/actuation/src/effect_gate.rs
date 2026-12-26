// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A device op runs only after its record is committed on this CPU's queue.
//! [`crate::logger::QUEUE_SAFETY_RESERVE`] slots stay for the safety records (e-stop, release, latch).

#[cfg(not(feature = "effect-issue-before-commit-canary"))]
use core::sync::atomic::AtomicU32;
use core::sync::atomic::Ordering;

use azos_abi::ipc_msg::LABEL_AGENT;
use azos_decision::{Rule, Verdict};

use crate::logger::{self, LOG_PAYLOAD_BYTES};
use crate::safe_state;
use crate::logger::EffectCommit;

pub use crate::kind::*;

/// No restriction (`Envelope::Full`).
pub const ENVELOPE_FULL: u8 = 0;

/// Percent cap for a [`KIND_MOTOR`], [`KIND_ESC`] or [`KIND_OUTPUT`] effect at each envelope level. Numbers live here so the gate links no robot domain.
pub const ENVELOPE_DUTY_CAP_PCT: [u32; 4] = [100, 70, 30, 0];

/// Label of the data task `tid` works on, and the meet of the envelopes of the kinds in it.
pub type ProvenanceProbe = fn(tid: u32) -> (u32, u8);

azos_common::ro_hook! {
    static PROVENANCE: ProvenanceProbe;
}

/// Boot, once. Unset, no effect is held to a label.
pub fn set_provenance_probe(f: ProvenanceProbe) {
    PROVENANCE.set(f);
}

/// Who the task of an effect is when the effect is judged.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Standing {
    /// The level its Domain's row sets for the kind.
    Row(u8),
    /// No task, a live task seeded from no row, or a row that sets no level for the kind: held to nothing.
    NoRow,
    /// The task has ended.
    Gone,
    /// The task ended and its slot went to another one while it was looked at.
    Reissued,
}

/// The third number of a [`Why::Ended`] receipt.
pub const ENDED_GONE: u64 = 1;
pub const ENDED_REISSUED: u64 = 2;

/// Asked for every kind: a task that has ended has no level for any.
pub type EnvelopeProbe = fn(tid: u32, kind: u8) -> Standing;

azos_common::ro_hook! {
    static ENVELOPE: EnvelopeProbe;
}

/// Boot, once. Unset, no effect is held to a row and no task has ended.
pub fn set_envelope_probe(f: EnvelopeProbe) {
    ENVELOPE.set(f);
}

/// Host tests: the hook is process-wide.
#[cfg(not(target_os = "none"))]
pub fn clear_envelope_probe_for_test() {
    ENVELOPE.clear_for_tests();
}

const fn row_kind(kind: u8) -> bool {
    matches!(kind, KIND_STORAGE_DELETE | KIND_NET_EGRESS | KIND_CONFIG_WRITE | KIND_OTA_APPLY | KIND_RT_TIME)
}

/// Not recorded and not refusable when nothing restricts it and no agent's data is in it.
const fn bare_kind(kind: u8) -> bool {
    row_kind(kind) || kind == KIND_MACHINE_POWER
}

/// [`ENVELOPE_FULL`] for a kind no row holds, with no probe, or when the row-canary asks the gate to ignore rows.
/// The level of `e`'s row. `Err`: its task has ended, and the number says how.
fn row_level(e: &Effect) -> Result<u8, u64> {
    #[cfg(feature = "envelope-row-canary")]
    {
        let _ = e;
        return Ok(ENVELOPE_FULL);
    }
    #[cfg(not(feature = "envelope-row-canary"))]
    {
        match ENVELOPE.get().map_or(Standing::NoRow, |f| f(e.tid, e.kind)) {
            Standing::Row(level) if row_kind(e.kind) => Ok(level),
            Standing::Row(_) | Standing::NoRow => Ok(ENVELOPE_FULL),
            Standing::Gone => Err(ENDED_GONE),
            Standing::Reissued => Err(ENDED_REISSUED),
        }
    }
}

fn within(e: &Effect, meet: u8) -> bool {
    use azos_common::envelope::{rt_permitted, ConfigOp, DeleteOp, DestClass, OtaOp};
    let level = (meet as usize).min(ENVELOPE_DUTY_CAP_PCT.len() - 1);
    match e.kind {
        KIND_MOTOR | KIND_ESC | KIND_OUTPUT => e.a1 <= ENVELOPE_DUTY_CAP_PCT[level],
        KIND_STORAGE_DELETE => DeleteOp::from_u8(e.subject as u8).is_some_and(|op| op.permitted(level as u8)),
        KIND_NET_EGRESS => DestClass::from_u8(e.a1 as u8).is_some_and(|c| c.permitted(level as u8)),
        KIND_CONFIG_WRITE => ConfigOp::from_u8(e.subject as u8).is_some_and(|op| op.permitted(level as u8)),
        KIND_OTA_APPLY => OtaOp::from_u8(e.subject as u8).is_some_and(|op| op.permitted(level as u8)),
        KIND_RT_TIME => rt_permitted(level as u8, e.a0),
        KIND_MACHINE_POWER => level == ENVELOPE_FULL as usize,
        _ => level < ENVELOPE_DUTY_CAP_PCT.len() - 1,
    }
}

/// Kconfig `EFFECT_IRREVERSIBLE_DURABLE`. The canary turns it on in a build that has it off.
const fn irreversible_durable() -> bool {
    cfg!(feature = "effect-irreversible-durable") || cfg!(feature = "irreversible-off-canary")
}

/// [`Class::Irreversible`] for an unlink, a cut, a rename-over, a snapshot drop or the OTA switch when `EFFECT_IRREVERSIBLE_DURABLE` is on. A stop is the caller's [`Class::Safe`].
pub const fn class_of(kind: u8, subject: u16) -> Class {
    use azos_common::envelope::{DeleteOp, OtaOp};
    let irreversible = match kind {
        KIND_STORAGE_DELETE => {
            subject == DeleteOp::Unlink as u16
                || subject == DeleteOp::Truncate as u16
                || subject == DeleteOp::Replace as u16
                || subject == DeleteOp::SnapshotDrop as u16
        }
        KIND_OTA_APPLY => subject == OtaOp::Switch as u16,
        _ => false,
    };
    if irreversible && irreversible_durable() {
        Class::Irreversible
    } else {
        Class::Reversible
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Effect {
    pub kind: u8,
    pub class: Class,
    /// The wheel, for [`KIND_MOTOR`].
    pub subject: u16,
    pub tid: u32,
    /// Kind-specific pair. A motor: direction and duty percent.
    pub a0: u32,
    pub a1: u32,
}

impl Effect {
    /// kind, class, subject, tid, `a0`, `a1`. Bytes 16..20 hold the permit id ([`azos_abi::permit`]) and are written zero.
    pub fn payload(&self) -> [u8; LOG_PAYLOAD_BYTES] {
        let mut p = [0u8; LOG_PAYLOAD_BYTES];
        p[0] = self.kind;
        p[1] = self.class as u8;
        p[2..4].copy_from_slice(&self.subject.to_le_bytes());
        p[4..8].copy_from_slice(&self.tid.to_le_bytes());
        p[8..12].copy_from_slice(&self.a0.to_le_bytes());
        p[12..16].copy_from_slice(&self.a1.to_le_bytes());
        p
    }

    /// `None` for a class byte this build does not know, and for a permit id: no id is served yet, so a record that carries one is refused, never read as if it carried none.
    pub fn from_payload(p: &[u8; LOG_PAYLOAD_BYTES]) -> Option<Effect> {
        let class = match p[1] {
            0 => Class::Safe,
            1 => Class::Reversible,
            2 => Class::Irreversible,
            _ => return None,
        };
        let tail = [p[16], p[17], p[18], p[19]];
        if !cfg!(feature = "effect-permit-ignored-canary") && azos_abi::permit::permit_check_tail(tail).is_err() {
            return None;
        }
        let word = |o: usize| u32::from_le_bytes([p[o], p[o + 1], p[o + 2], p[o + 3]]);
        Some(Effect {
            kind: p[0],
            class,
            subject: u16::from_le_bytes([p[2], p[3]]),
            tid: word(4),
            a0: word(8),
            a1: word(12),
        })
    }
}

/// Deadline and inverse ops. None of it is in the record payload.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Timing {
    /// Longest from request to commit. 0: neither checked nor watched.
    pub deadline_ns: u64,
    /// What one driver call costs the caller.
    pub placement_ns: u64,
    /// Accepted command to effect committed.
    pub commit_ns: u64,
    /// Op that drives the device to its safe state. 0: the effect cannot be watched.
    pub safe_op: u8,
    /// Op that undoes this effect. 0: none declared.
    pub compensate_op: u8,
}

impl Timing {
    pub const NONE: Timing = Timing { deadline_ns: 0, placement_ns: 0, commit_ns: 0, safe_op: 0, compensate_op: 0 };

    pub const fn needed_ns(&self) -> u64 {
        self.placement_ns.saturating_add(self.commit_ns)
    }

    const fn watched(&self) -> bool {
        self.deadline_ns != 0 && self.safe_op != 0
    }
}

/// Second number of the refusal's decision record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Why {
    /// This CPU's recorder queue is at its effect limit.
    RingFull = 1,
    /// Placement latency plus `commit_ns` is longer than the deadline (`Rule::EffectDeadline`).
    Deadline = 2,
    /// An earlier miss left the device in its safe state until a stop lands (`Rule::SafeState`).
    Held = 3,
    /// The watch table is full, or the device is outside its range.
    NoWatch = 4,
    /// The meet of the envelopes the effect's data passed through does not allow it (`Rule::ProvenanceMeet`).
    Provenance = 5,
    /// The Domain's row for this kind does not allow it.
    Envelope = 6,
    /// Every queue's writer handle stayed held, so the record was not committed even if a queue had room.
    RecorderBusy = 7,
    /// The record could not be made durable: the caller may not block, the flush or its fsync failed, or there is no recorder.
    NotDurable = 8,
    /// The task the effect is for has ended: it has no envelope, and its number may be another task's.
    Ended = 9,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Refusal {
    /// Decision-record id, or 0 when this build does not write them. The refusal still happened.
    pub receipt: u64,
    pub why: Why,
}

/// Issued with no recorder record: a safe effect past the stop limit, or a safe or reversible one with no recorder. Each power of two warns.
#[cfg(not(feature = "effect-issue-before-commit-canary"))]
static UNRECORDED: AtomicU32 = AtomicU32::new(0);

#[cfg(not(feature = "effect-issue-before-commit-canary"))]
fn unrecorded(e: &Effect) {
    let n = UNRECORDED.fetch_add(1, Ordering::Relaxed) + 1;
    if n.is_power_of_two() {
        azos_records::kwarn!(
            "[SAFETY] effect gate: {} effect(s) issued without a record (last: kind {} wheel {} tid {})",
            n, e.kind, e.subject, e.tid);
    }
}

/// `at` for `RingFull` is the queue index in bits 32.. and the length in bits 0..31, for `Envelope` the level that refused, for `Ended` how the task ended ([`ENDED_GONE`]). One site, so [`issue`] and [`dry_run`] name the same record.
// REQ: SC-GATE-005 SC-GATE-006 SC-GATE-007
fn refusal_parts(e: &Effect, t: &Timing, why: Why, at: u64) -> (Rule, u32, [u64; 3]) {
    let effect = (e.kind as u64) << 8 | e.class as u64;
    match why {
        Why::Deadline => (Rule::EffectDeadline, e.tid, [effect, t.deadline_ns, t.needed_ns()]),
        Why::Held => {
            let (subject, n) = safe_state::held_parts(e);
            (Rule::SafeState, subject, n)
        }
        Why::Provenance => {
            let (label, meet) = provenance(e.tid);
            (Rule::ProvenanceMeet, e.tid, [label.count_ones() as u64, label as u64, meet as u64])
        }
        Why::Envelope => {
            let level = at;
            let n = match e.kind {
                KIND_STORAGE_DELETE => (Rule::EnvelopeDelete, [e.subject as u64, e.a0 as u64, level]),
                KIND_CONFIG_WRITE => {
                    (Rule::EnvelopeConfig, [e.subject as u64, e.a0 as u64 | (e.a1 as u64) << 32, level])
                }
                KIND_OTA_APPLY => (Rule::EnvelopeOta, [e.subject as u64, e.a0 as u64, level]),
                KIND_RT_TIME => (
                    Rule::EnvelopeRtTime,
                    [e.a0 as u64, azos_common::envelope::rt_ceiling_ppm(level as u8) as u64, level],
                ),
                _ => (Rule::EnvelopeEgress, [e.a0 as u64, e.a1 as u64, level]),
            };
            (n.0, e.tid, n.1)
        }
        Why::NoWatch => (Rule::EffectRecord, e.tid, [effect, why as u64, logger::logger_ring_len() as u64]),
        Why::RingFull | Why::RecorderBusy | Why::NotDurable | Why::Ended => (Rule::EffectRecord, e.tid, [effect, why as u64, at]),
    }
}

// REQ: SC-GATE-003
fn refuse(e: &Effect, t: &Timing, why: Why, at: u64) -> Refusal {
    let (rule, subject, n) = refusal_parts(e, t, why, at);
    Refusal { receipt: azos_decision::record_receipt(rule, Verdict::Refuse, subject, n), why }
}

/// `(0, 0)` without a probe.
fn provenance(tid: u32) -> (u32, u8) {
    match PROVENANCE.get() {
        Some(f) => f(tid),
        None => (0, 0),
    }
}

// REQ: SC-GATE-001
/// Record, then run `op`, for a kind a provider serves. `false`: `op` did not run.
pub fn issue_served(e: &Effect, op: &mut dyn FnMut() -> bool) -> bool {
    // A stop is never refused, whether or not a provider serves the kind yet.
    #[cfg(not(feature = "unserved-safe-canary"))]
    if e.class == Class::Safe {
        return issue(e, &Timing::NONE, || ((), op())).is_ok();
    }
    if crate::effect::admit_kind(e.kind, e.class, e.subject as u32, e.tid).is_err() {
        return false;
    }
    issue(e, &Timing::NONE, || ((), op())).is_ok()
}

// REQ: SC-GATE-004
/// The record's publish is a release store. Without this, the op's MMIO store is not ordered after it on aarch64 or riscv64.
#[cfg(not(feature = "effect-issue-before-commit-canary"))]
#[inline(always)]
fn device_order() {
    #[cfg(not(feature = "effect-wmb-canary"))]
    {
        azos_arch_api::mmio::wmb();
        #[cfg(not(target_os = "none"))]
        WMB_CALLS.fetch_add(1, Ordering::Relaxed);
    }
}

/// The record's commit, without its receipt: the receipt is [`receipt_after_op`]'s, written once the op has run.
fn commit_for_op(payload: [u8; logger::LOG_PAYLOAD_BYTES], refusable: bool) -> EffectCommit {
    #[cfg(not(feature = "receipt-before-op-canary"))]
    {
        logger::commit_effect_record_unreceipted(payload, refusable)
    }
    #[cfg(feature = "receipt-before-op-canary")]
    {
        logger::commit_effect_record(payload, refusable)
    }
}

/// The receipt of an effect whose record committed and whose op landed. A refused or failed op, and one that is still running, leave none: "the device stopped" or "the device moved" is a statement about the device.
fn receipt_after_op(payload: &[u8; logger::LOG_PAYLOAD_BYTES], committed: bool, landed: bool) {
    #[cfg(not(feature = "receipt-before-op-canary"))]
    if committed && landed {
        logger::note_effect_receipt(payload);
    }
    #[cfg(feature = "receipt-before-op-canary")]
    let _ = (payload, committed, landed);
}

/// The receipt of a move, before its op. "Nothing moved since" is a statement a stop's receipt is checked against: the move that is about to run must already be on the table, or a stop noted in the middle of it reads as the last word while the device turns.
/// An op that then does not land leaves a move receipt: a stop's receipt is refused a little more often, never wrongly granted.
fn receipt_before_move(payload: &[u8; logger::LOG_PAYLOAD_BYTES], committed: bool) {
    #[cfg(not(any(feature = "receipt-before-op-canary", feature = "move-receipt-after-op-canary")))]
    if committed {
        logger::note_effect_receipt(payload);
    }
    #[cfg(any(feature = "receipt-before-op-canary", feature = "move-receipt-after-op-canary"))]
    let _ = (payload, committed);
}

/// A move's receipt under `move-receipt-after-op-canary`: written once the op has run, as a stop's is.
fn receipt_after_move(payload: &[u8; logger::LOG_PAYLOAD_BYTES], committed: bool, landed: bool) {
    #[cfg(feature = "move-receipt-after-op-canary")]
    receipt_after_op(payload, committed, landed);
    #[cfg(not(feature = "move-receipt-after-op-canary"))]
    let _ = (payload, committed, landed);
}

/// Host suites: how many times the gate fenced between a record and its op.
#[cfg(not(target_os = "none"))]
pub static WMB_CALLS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The tighter of the data's meet and the Domain's row, the tightest there is for a task that has ended. A cached admission is stale once this rises.
pub fn level_of(tid: u32, kind: u8) -> u8 {
    let e = Effect { kind, class: Class::Reversible, subject: 0, tid, a0: 0, a1: 0 };
    provenance(tid).1.max(row_level(&e).unwrap_or(azos_common::envelope::LEVELS - 1))
}

/// Queue the record, or refuse, for a device write the caller runs next. [`Class::Safe`] is never refused.
/// This returns once the record is queued or the effect is refused. It cannot see the write that follows.
/// `tests/host/soc-tests` goes red under `effect-after-write-canary`, which makes every manager write first.
/// SoC `subject` is a different space from wheel numbers. `safe_state::MAX_KINDS` is `KIND_MOTOR + 1`, so `held` and `can_drive` are false for kinds 2..6.
pub fn record(e: &Effect) -> Result<(), Refusal> {
    issue(e, &Timing::NONE, || ((), true))
}

/// Record the operator's RC override. Never refused, flushed, or judged here: recorded down to the stop limit, otherwise counted unrecorded.
/// The driving loop holds it to the halt rule, the envelope and a held wheel. `true` when the record was queued.
pub fn record_unrefused(e: &Effect) -> bool {
    let refusable = cfg!(feature = "unrefused-refusable-canary");
    let committed = matches!(logger::commit_effect_record(e.payload(), refusable), EffectCommit::Committed(_));
    #[cfg(not(feature = "effect-issue-before-commit-canary"))]
    if !committed {
        unrecorded(e);
    }
    committed
}

// REQ: SC-GATE-001 SC-GATE-002 SC-GATE-003 SC-GATE-005 SC-GATE-006 SC-GATE-007 SC-REC-003
/// Commit the record, then run `op`. On refusal `op` does not run.
/// `op` returns `(result, device took it)`. A failed reversible op is undone by `t.compensate_op`.
pub fn issue<R>(e: &Effect, t: &Timing, op: impl FnOnce() -> (R, bool)) -> Result<R, Refusal> {
    issue_told(e, t, op).map(|(r, _)| r)
}

/// [`issue`], and with the result: is the effect's record committed? A stop that found the queue full ran without one.
pub fn issue_told<R>(e: &Effect, t: &Timing, op: impl FnOnce() -> (R, bool)) -> Result<(R, bool), Refusal> {
    // Gate canary (host suites only, feature `effect-issue-before-commit-canary`): the op first, the record after. `actuation-tests` must go red under it.
    #[cfg(feature = "effect-issue-before-commit-canary")]
    {
        let (r, _) = op();
        let committed = matches!(logger::commit_effect_record(e.payload(), false), EffectCommit::Committed(_));
        let _ = t;
        return Ok((r, committed));
    }
    #[cfg(not(feature = "effect-issue-before-commit-canary"))]
    {
        let payload = e.payload();
        match judge(e, t).map_err(|(why, at)| refuse(e, t, why, at))? {
            Route::Safe => {
                let committed = matches!(commit_for_op(payload, false), EffectCommit::Committed(_));
                device_order();
                // A stop never lifts a held device. Only the operator's release does.
                let (r, landed) = op();
                receipt_after_op(&payload, committed, landed);
                // After the op: a stop never waits for the console.
                if !committed {
                    unrecorded(e);
                }
                Ok((r, committed))
            }
            Route::Bare => {
                // Nothing holds it: not recorded, not refusable.
                let (r, _) = op();
                Ok((r, false))
            }
            Route::Durable => {
                let mut committed = false;
                match logger::commit_effect_record_durable(payload) {
                    logger::DurableCommit::Durable => committed = true,
                    logger::DurableCommit::Full { queue, queued } => {
                        return Err(refuse(e, t, Why::RingFull, (queue as u64) << 32 | queued as u64));
                    }
                    logger::DurableCommit::Busy => return Err(refuse(e, t, Why::RecorderBusy, 0)),
                    logger::DurableCommit::NotDurable => {
                        if !cfg!(feature = "irreversible-ignores-failure-canary") {
                            return Err(refuse(e, t, Why::NotDurable, 0));
                        }
                    }
                    logger::DurableCommit::Inactive => {
                        if !cfg!(feature = "irreversible-inactive-canary") {
                            return Err(refuse(e, t, Why::NotDurable, 0));
                        }
                        unrecorded(e);
                    }
                }
                device_order();
                receipt_before_move(&payload, true);
                let (r, landed) = op();
                receipt_after_move(&payload, true, landed);
                Ok((r, committed))
            }
            Route::Recorded { watched } => {
                let ticket = if watched {
                    match safe_state::arm(e, t.deadline_ns, t.safe_op) {
                        Some(k) => Some(k),
                        None => return Err(refuse(e, t, Why::NoWatch, 0)),
                    }
                } else {
                    None
                };
                let mut committed = false;
                match commit_for_op(payload, true) {
                    EffectCommit::Committed(_) => committed = true,
                    EffectCommit::Full { queue, queued } => {
                        if let Some(k) = ticket {
                            safe_state::cancel(k);
                        }
                        return Err(refuse(e, t, Why::RingFull, (queue as u64) << 32 | queued as u64));
                    }
                    EffectCommit::Busy => {
                        if let Some(k) = ticket {
                            safe_state::cancel(k);
                        }
                        return Err(refuse(e, t, Why::RecorderBusy, 0));
                    }
                    EffectCommit::Inactive => {}
                }
                device_order();
                receipt_before_move(&payload, committed);
                let (r, ok) = op();
                receipt_after_move(&payload, committed, ok);
                if let Some(k) = ticket {
                    safe_state::complete(k);
                }
                if !ok {
                    safe_state::compensate(e, t.compensate_op);
                }
                // Out of the watched window: a slow console line would spend the op's deadline, and the device would be held for it.
                if !committed {
                    unrecorded(e);
                }
                Ok((r, committed))
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Route {
    /// Recorded when there is room, never refused.
    Safe,
    /// A row-held kind or a power op nothing restricts and no agent's data reached. Not recorded, not refusable.
    Bare,
    /// Queued first. Watched when it declares a deadline a safe state can serve.
    Recorded { watched: bool },
    /// On the medium before the op, on every row.
    Durable,
}

/// No side effect. Watch and queue slots are taken later, in `issue`. A refusal comes with its `at` ([`refusal_parts`]).
fn judge(e: &Effect, t: &Timing) -> Result<Route, (Why, u64)> {
    match e.class {
        Class::Safe => Ok(Route::Safe),
        Class::Reversible | Class::Irreversible => {
            let (label, meet) = provenance(e.tid);
            // The tighter of the row and the provenance meet wins. A tie is the data's.
            // After the label: that of a task ending meanwhile may already be taken from it.
            let row = row_level(e).map_err(|how| (Why::Ended, how))?;
            let level = meet.max(row);
            if level != 0 && !within(e, level) {
                return Err(if meet >= row { (Why::Provenance, 0) } else { (Why::Envelope, row as u64) });
            }
            let irreversible = e.class == Class::Irreversible;
            let agent = label & LABEL_AGENT != 0 && !cfg!(feature = "agent-bare-canary");
            if bare_kind(e.kind)
                && level == ENVELOPE_FULL
                && !agent
                && (!irreversible || cfg!(feature = "irreversible-full-row-canary"))
            {
                return Ok(Route::Bare);
            }
            if safe_state::held(e.kind, e.subject) {
                return Err((Why::Held, 0));
            }
            if t.deadline_ns != 0 && t.needed_ns() > t.deadline_ns {
                return Err((Why::Deadline, 0));
            }
            if irreversible {
                return Ok(Route::Durable);
            }
            Ok(Route::Recorded { watched: t.watched() && safe_state::can_drive(e.kind) })
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Receipt {
    pub rule: Rule,
    pub verdict: Verdict,
    pub numbers: [u64; 3],
    /// The refusal's reason; `None` for an admission.
    pub why: Option<Why>,
}

/// Admitted receipt. `numbers` are the effect, the route (0 stop, 1 bare, 2 recorded, 3 recorded and watched, 4 durable) and 0.
pub const ADMIT_RULE: Rule = Rule::EffectRecord;

/// The receipt [`issue`] would give right now: no record, watch, decision or device op.
/// A later queue fill or a tighter envelope changes the real call. A writer handle held by another CPU (`RecorderBusy`) reads as room.
pub fn dry_run(e: &Effect, t: &Timing) -> Receipt {
    let effect = (e.kind as u64) << 8 | e.class as u64;
    let admit = |route: u64| Receipt {
        rule: ADMIT_RULE, verdict: Verdict::Admit, numbers: [effect, route, 0], why: None,
    };
    let refuse = |why: Why, at: u64| {
        let (rule, _, numbers) = refusal_parts(e, t, why, at);
        Receipt { rule, verdict: Verdict::Refuse, numbers, why: Some(why) }
    };
    // Canary: the dry run queues the record a real call would.
    #[cfg(feature = "dry-run-records-canary")]
    let _ = logger::commit_effect_record(e.payload(), true);
    #[cfg(feature = "dry-run-skips-judge-canary")]
    if e.class == Class::Reversible {
        return admit(2);
    }
    match judge(e, t) {
        Err((why, at)) => refuse(why, at),
        Ok(Route::Safe) => admit(0),
        Ok(Route::Bare) => admit(1),
        Ok(Route::Recorded { watched }) => {
            if watched && !safe_state::room(e) {
                return refuse(Why::NoWatch, 0);
            }
            match logger::effect_room() {
                logger::EffectRoom::Full { queue, queued } => refuse(Why::RingFull, (queue as u64) << 32 | queued as u64),
                _ => admit(2 + watched as u64),
            }
        }
        Ok(Route::Durable) => match logger::effect_room() {
            logger::EffectRoom::Full { queue, queued } => refuse(Why::RingFull, (queue as u64) << 32 | queued as u64),
            logger::EffectRoom::Inactive if !cfg!(feature = "irreversible-inactive-canary") => {
                refuse(Why::NotDurable, 0)
            }
            _ => admit(4),
        },
    }
}
