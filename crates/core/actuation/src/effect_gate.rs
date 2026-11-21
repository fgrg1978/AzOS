// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Write-ahead receipts: [`issue`] runs the device op only after its record is
//! committed to this CPU's flight-recorder queue. A record with no effect (a
//! stop between the two) is the only other state, and it is harmless. The op
//! is a closure, so nothing issues without committing.
//!
//! [`Class::Safe`] (stop, brake, coast) is never refused. Its record uses the
//! safety reserve down to [`crate::logger::STOP_KEEPS_FREE`]; past that the
//! effect still runs and is counted unrecorded (a warning at each power of
//! two). [`Class::Reversible`] is refused when the queue holds
//! [`crate::logger::ORDINARY_QUEUE_LIMIT`] records; the
//! [`crate::logger::QUEUE_SAFETY_RESERVE`] slots above stay for safety records.
//! Nothing is evicted; durability is the flusher's. [`Class::Irreversible`]
//! (Kconfig `EFFECT_IRREVERSIBLE_DURABLE`) is an unlink, a cut, a rename-over,
//! a snapshot drop, or the OTA slot switch: [`logger::commit_effect_record_durable`]
//! makes the record durable before the op, on every row including `full`, and
//! the effect is refused ([`Why::NotDurable`]) when that fails or there is no
//! recorder. With the option off those effects are reversible. With no recorder
//! a safe or reversible effect still runs, counted unrecorded.
//!
//! A reversible effect may carry a [`Timing`]. [`issue`] refuses one whose
//! placement plus `commit_ns` cannot fit its deadline (`Rule::EffectDeadline`)
//! and one whose device is held (`Rule::SafeState`). An admitted effect is
//! watched ([`crate::safe_state`]); a miss drives the safe op, a failed op the
//! `compensate` op. A stop is not watched. Only the kinds [`class_of`] names
//! are irreversible.
//!
//! Provenance ([`set_provenance_probe`]): a reversible effect is held to the
//! meet of every principal its data passed through, tighter than the issuer's
//! own envelope. The gate never rewrites an effect. `Full` restricts nothing;
//! `Cautious` and `Slow` refuse a motor whose duty (`a1`) exceeds
//! [`ENVELOPE_DUTY_CAP_PCT`]; `Contained` admits no reversible effect. A
//! refusal is `Rule::ProvenanceMeet` (`[contributors, label, meet]`). A stop
//! is never refused. No probe or an empty label changes nothing. A label
//! holding [`LABEL_AGENT`] never takes the unrecorded `full` path.
//!
//! [`KIND_STORAGE_DELETE`], [`KIND_NET_EGRESS`], [`KIND_CONFIG_WRITE`],
//! [`KIND_OTA_APPLY`], and [`KIND_RT_TIME`] are also held to the Domain's
//! `[envelope.NAME]` row ([`set_envelope_probe`]). The tighter of the row and
//! the meet decides. No row answers [`ENVELOPE_FULL`]. A `full` row with no
//! meet records nothing, except [`Class::Irreversible`] and an agent's effect.
//! Wire: delete `subject` is `DeleteOp`, `a0` the volume; egress `subject` is
//! the port, `a0` the address, `a1` the `DestClass` (first packet only);
//! config `subject` is `ConfigOp`, `a0`/`a1` the key's first eight bytes; ota
//! `subject` is `OtaOp`, `a0` the slot; rt `a0` is density in ppm against
//! `RT_CEILING_PPM`.
//!
//! A refusal is a decision record whose id is the receipt. The issue path
//! writes one recorder record and no decision record.

#[cfg(not(feature = "effect-issue-before-commit-canary"))]
use core::sync::atomic::AtomicU32;
use core::sync::atomic::Ordering;

use azos_abi::ipc_msg::LABEL_AGENT;
use azos_decision::{Rule, Verdict};

use crate::logger::{self, LOG_PAYLOAD_BYTES};
use crate::safe_state;
use crate::logger::EffectCommit;

pub use crate::kind::*;

/// The envelope level that holds nothing back (`Envelope::Full`).
pub const ENVELOPE_FULL: u8 = 0;

/// The most a [`KIND_MOTOR`] effect's duty percent (`a1`) may be at each
/// envelope level, `Full` to `Contained`. These are the degrade policy's
/// speed ceilings (`azos_degrade_policy`: 100, 70, 30, 0 percent), kept here
/// as numbers because the gate is generic and links no robot domain.
pub const ENVELOPE_DUTY_CAP_PCT: [u32; 4] = [100, 70, 30, 0];

/// The seam to the kernel's provenance tables: for a task, the label of the
/// data it works on and the meet of the envelopes of the kinds in it
/// (`azos_ipc::endpoint::label::provenance_of`).
pub type ProvenanceProbe = fn(tid: u32) -> (u32, u8);

azos_common::ro_hook! {
    static PROVENANCE: ProvenanceProbe;
}

/// Install the provenance probe (boot, once). Unset, no effect is held to
/// anything but its own record and deadline.
pub fn set_provenance_probe(f: ProvenanceProbe) {
    PROVENANCE.set(f);
}

/// The seam to the signed topology's `[envelope.NAME]` rows: the level of the
/// row that holds effects of `kind` ([`KIND_STORAGE_DELETE`] or
/// [`KIND_NET_EGRESS`], [`KIND_CONFIG_WRITE`], [`KIND_OTA_APPLY`] or
/// [`KIND_RT_TIME`]) for the Domain `tid` runs in, [`ENVELOPE_FULL`] when
/// there is no such row. Installed by the kernel (`gate::install`); this file
/// links no topology.
pub type EnvelopeProbe = fn(tid: u32, kind: u8) -> u8;

azos_common::ro_hook! {
    static ENVELOPE: EnvelopeProbe;
}

/// Install the envelope probe (boot, once). Unset, no storage delete or
/// network egress is held to a row.
pub fn set_envelope_probe(f: EnvelopeProbe) {
    ENVELOPE.set(f);
}

/// Host tests: forget the installed envelope probe (hooks are process-wide
/// there).
#[cfg(not(target_os = "none"))]
pub fn clear_envelope_probe_for_test() {
    ENVELOPE.clear_for_tests();
}

/// Is `kind` one of those held to an `[envelope.NAME]` row?
const fn row_kind(kind: u8) -> bool {
    matches!(kind, KIND_STORAGE_DELETE | KIND_NET_EGRESS | KIND_CONFIG_WRITE | KIND_OTA_APPLY | KIND_RT_TIME)
}

/// The level of the Domain's row for `e`: [`ENVELOPE_FULL`] for a kind no row
/// holds, with no probe, or when the row-canary asks the gate to ignore rows.
fn row_level(e: &Effect) -> u8 {
    #[cfg(feature = "envelope-row-canary")]
    {
        let _ = e;
        return ENVELOPE_FULL;
    }
    #[cfg(not(feature = "envelope-row-canary"))]
    {
        if !row_kind(e.kind) {
            return ENVELOPE_FULL;
        }
        match ENVELOPE.get() {
            Some(f) => f(e.tid, e.kind),
            None => ENVELOPE_FULL,
        }
    }
}

/// Does the envelope level `meet` let `e` through? A motor effect fits when
/// its duty is at or below the level's ceiling; a delete when its op is at or
/// below the level's most destructive op, a first packet when its destination
/// class is within the level's reach (`azos_common::envelope`); every other
/// kind when the level is below `Contained`.
fn within(e: &Effect, meet: u8) -> bool {
    use azos_common::envelope::{rt_permitted, ConfigOp, DeleteOp, DestClass, OtaOp};
    let level = (meet as usize).min(ENVELOPE_DUTY_CAP_PCT.len() - 1);
    match e.kind {
        KIND_MOTOR | KIND_ESC => e.a1 <= ENVELOPE_DUTY_CAP_PCT[level],
        KIND_STORAGE_DELETE => DeleteOp::from_u8(e.subject as u8).is_some_and(|op| op.permitted(level as u8)),
        KIND_NET_EGRESS => DestClass::from_u8(e.a1 as u8).is_some_and(|c| c.permitted(level as u8)),
        KIND_CONFIG_WRITE => ConfigOp::from_u8(e.subject as u8).is_some_and(|op| op.permitted(level as u8)),
        KIND_OTA_APPLY => OtaOp::from_u8(e.subject as u8).is_some_and(|op| op.permitted(level as u8)),
        KIND_RT_TIME => rt_permitted(level as u8, e.a0),
        _ => level < ENVELOPE_DUTY_CAP_PCT.len() - 1,
    }
}

/// Kconfig `EFFECT_IRREVERSIBLE_DURABLE`. The canary turns it on in a build
/// that has it off.
const fn irreversible_durable() -> bool {
    cfg!(feature = "effect-irreversible-durable") || cfg!(feature = "irreversible-off-canary")
}

/// The class of an effect of `kind` with `subject` as its op: [`Class::Irreversible`]
/// for an unlink, a cut below a file's size, a rename over an existing file,
/// a snapshot drop and the OTA slot switch when the build has `EFFECT_IRREVERSIBLE_DURABLE`, [`Class::Reversible`] for every
/// other effect the envelope rows hold. (A stop is [`Class::Safe`], the
/// caller's call.)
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

/// One physical effect, as the record describes it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Effect {
    pub kind: u8,
    pub class: Class,
    /// The device: the wheel for [`KIND_MOTOR`].
    pub subject: u16,
    /// The task that asked.
    pub tid: u32,
    /// The kind's two arguments (a motor: direction and duty percent).
    pub a0: u32,
    pub a1: u32,
}

impl Effect {
    /// The 20-byte payload of the effect's [`logger::LOG_FLAG_EFFECT`] record:
    /// kind, class, subject (u16), tid, `a0`, `a1`, then bytes 16..20: written
    /// zero, ignored when read.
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

    /// The reader's half of [`Effect::payload`]: `None` for a class byte this
    /// build does not know. Bytes 16..20 are not read.
    pub fn from_payload(p: &[u8; LOG_PAYLOAD_BYTES]) -> Option<Effect> {
        let class = match p[1] {
            0 => Class::Safe,
            1 => Class::Reversible,
            2 => Class::Irreversible,
            _ => return None,
        };
        if cfg!(feature = "canary-effect-tail-compared") && p[16..20] != [0; 4] {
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

/// What an effect declares about its own timing and its device's inverse ops
/// (nothing of it is in the record's payload). Resolved by the effect's host
/// (`motor_host.rs`) from the op's IDL contract and the topology's
/// `[device.*]` row.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Timing {
    /// The op's `#[deadline_ns]`: the longest from request to commit.
    /// 0: none declared, the effect is neither checked nor watched.
    pub deadline_ns: u64,
    /// The driver's placement latency: what one call costs from the caller's
    /// side in the host the driver is placed in.
    pub placement_ns: u64,
    /// The device row's `commit_ns`: accepted command to effect committed.
    pub commit_ns: u64,
    /// The op that drives the device to its safe state (a code of the kind's
    /// driver, `safe_state::register`); 0: none, the effect cannot be watched.
    pub safe_op: u8,
    /// The op that undoes this effect; 0: none declared.
    pub compensate_op: u8,
}

impl Timing {
    /// An effect that declares nothing.
    pub const NONE: Timing = Timing { deadline_ns: 0, placement_ns: 0, commit_ns: 0, safe_op: 0, compensate_op: 0 };

    /// What the device needs between the request and the effect.
    pub const fn needed_ns(&self) -> u64 {
        self.placement_ns.saturating_add(self.commit_ns)
    }

    /// Is the effect watched for a missed deadline?
    const fn watched(&self) -> bool {
        self.deadline_ns != 0 && self.safe_op != 0
    }
}

/// Why an effect was refused (the second number of its decision record).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Why {
    /// The recorder's queue on this CPU is at its effect limit.
    RingFull = 1,
    /// The device cannot commit within the effect's deadline: placement
    /// latency plus `commit_ns` is longer (`Rule::EffectDeadline`).
    Deadline = 2,
    /// The device missed an earlier deadline and sits in its safe state until
    /// a stop lands (`Rule::SafeState`).
    Held = 3,
    /// The watch table is full, or the device is outside its range: an
    /// effect that cannot be watched is not issued.
    NoWatch = 4,
    /// The meet of the envelopes of the principals the effect's data passed
    /// through does not allow it (`Rule::ProvenanceMeet`).
    Provenance = 5,
    /// The Domain's `[envelope.NAME]` row for the effect's kind does not allow
    /// it (`Rule::EnvelopeDelete`, `Rule::EnvelopeEgress`, `Rule::EnvelopeConfig`,
    /// `Rule::EnvelopeOta`, `Rule::EnvelopeRtTime`).
    Envelope = 6,
    /// Every recorder queue's writer handle stayed held by other CPUs: the
    /// record could not be committed, though a queue may have had room.
    RecorderBusy = 7,
    /// An irreversible effect's record could not be made durable: the caller
    /// may not block, the flush or its fsync failed, or there is no recorder.
    NotDurable = 8,
}

/// A refused effect's receipt.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Refusal {
    /// The refusal's decision record id (`Rule::EffectRecord`,
    /// `Rule::EffectDeadline`, `Rule::SafeState`, `Rule::ProvenanceMeet` or
    /// one of the five `Rule::Envelope*` rules, by [`Why`]); 0 when
    /// decision records are off in this build (the refusal still happened).
    pub receipt: u64,
    pub why: Why,
}

/// Effects issued without a recorder record since boot: a safe effect whose
/// queue was past its stop limit, or a safe or reversible one with no recorder. The target
/// is 0 in a normal run, so each power of two is a warning.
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

/// The rule, subject and numbers of the decision record that refuses `e` for
/// `why`, so [`issue`] and [`dry_run`] name the same record. `at` is the
/// refusing queue's index (bits 32..) and length (bits 0..31) for `RingFull`.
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
            let level = row_level(e) as u64;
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
        Why::RingFull | Why::RecorderBusy | Why::NotDurable => (Rule::EffectRecord, e.tid, [effect, why as u64, at]),
    }
}

/// Write the refusal record of `e` and return its receipt (`at`: see
/// [`refusal_parts`]).
fn refuse(e: &Effect, t: &Timing, why: Why, at: u64) -> Refusal {
    let (rule, subject, n) = refusal_parts(e, t, why, at);
    Refusal { receipt: azos_decision::record_receipt(rule, Verdict::Refuse, subject, n), why }
}

/// The label of the data behind `e` and the meet of its envelopes; `(0, 0)`
/// without a probe.
fn provenance(tid: u32) -> (u32, u8) {
    match PROVENANCE.get() {
        Some(f) => f(tid),
        None => (0, 0),
    }
}

/// Issue an effect of a kind the robot provider owns (a payload actuator, an
/// ESC channel) with no deadline and no safe-state entry: its record is
/// committed, then `op` runs. `false` when no provider serves `kind` or the
/// gate refused it; `op` did not run then. `op` returns whether the device
/// took the effect.
pub fn issue_served(e: &Effect, op: &mut dyn FnMut() -> bool) -> bool {
    // A stop is never refused, whether or not a provider serves the kind yet:
    // the Safe arm of `issue` records and runs it.
    #[cfg(not(feature = "unserved-safe-canary"))]
    if e.class == Class::Safe {
        return issue(e, &Timing::NONE, || ((), op())).is_ok();
    }
    if crate::effect::admit_kind(e.kind, e.class, e.subject as u32, e.tid).is_err() {
        return false;
    }
    issue(e, &Timing::NONE, || ((), op())).is_ok()
}

/// The record's publish is a release store to RAM; the op's MMIO store that
/// follows is not ordered after it on aarch64 or riscv64 without this.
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

/// Host suites: how many times the gate fenced between a record and its op.
#[cfg(not(target_os = "none"))]
pub static WMB_CALLS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The envelope level that holds task `tid`'s next effect of `kind`: the
/// data's meet or the Domain's row, the tighter. What [`issue`] compares
/// against the effect's reach; a cached admission is good only while this
/// does not rise.
pub fn level_of(tid: u32, kind: u8) -> u8 {
    let e = Effect { kind, class: Class::Reversible, subject: 0, tid, a0: 0, a1: 0 };
    provenance(tid).1.max(row_level(&e))
}

/// Commit `e`'s record, or refuse it, for a device write the caller runs next.
/// A [`Class::Safe`] effect is never refused. Returns once the record is queued
/// or the effect is refused; it cannot see the write that follows (the rows
/// under `effect-after-write-canary` write first).
///
/// [`Why::Held`] cannot fire for SoC kinds: their `subject` is a provider/op
/// wire word, and the safe-state tables stop at `safe_state::MAX_KINDS`
/// (`KIND_MOTOR + 1`), below every SoC kind.
pub fn record(e: &Effect) -> Result<(), Refusal> {
    issue(e, &Timing::NONE, || ((), true))
}

/// Commit a record nothing may refuse or delay: the operator's RC override.
/// [`Route::Safe`] whatever `e.class` says: recorded down to the stop limit,
/// otherwise counted unrecorded. Never a refusal, a decision record, or a
/// flush. The driving loop still holds it to halt, the envelope, and a held
/// wheel. `true`: recorded.
pub fn record_unrefused(e: &Effect) -> bool {
    let refusable = cfg!(feature = "unrefused-refusable-canary");
    let committed = matches!(logger::commit_effect_record(e.payload(), refusable), EffectCommit::Committed(_));
    #[cfg(not(feature = "effect-issue-before-commit-canary"))]
    if !committed {
        unrecorded(e);
    }
    committed
}

/// Issue `e`: commit its record, then run `op`, or refuse without running it.
/// `op` returns its result and whether the device took the effect. A failed
/// reversible op is undone by `t.compensate_op`. Order: held, deadline, watch,
/// record, `op`, then complete or compensate.
pub fn issue<R>(e: &Effect, t: &Timing, op: impl FnOnce() -> (R, bool)) -> Result<R, Refusal> {
    // Gate canary (host suites only, feature `effect-issue-before-commit-canary`):
    // the op first, the record after. `actuation-tests` must go red under it.
    #[cfg(feature = "effect-issue-before-commit-canary")]
    {
        let (r, _) = op();
        let _ = logger::commit_effect_record(e.payload(), false);
        let _ = t;
        return Ok(r);
    }
    #[cfg(not(feature = "effect-issue-before-commit-canary"))]
    {
        let payload = e.payload();
        match judge(e, t).map_err(|why| refuse(e, t, why, 0))? {
            Route::Safe => {
                if !matches!(logger::commit_effect_record(payload, false), EffectCommit::Committed(_)) {
                    unrecorded(e);
                }
                device_order();
                // A stop never lifts a held device (`safe_state`): only the
                // operator's release does, in this gate and in the device
                // layer, where a stop at the held value passes.
                let (r, _) = op();
                Ok(r)
            }
            Route::Bare => {
                // Nothing holds it: not recorded, not refusable.
                let (r, _) = op();
                Ok(r)
            }
            Route::Durable => {
                match logger::commit_effect_record_durable(payload) {
                    logger::DurableCommit::Durable => {}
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
                let (r, _) = op();
                Ok(r)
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
                match logger::commit_effect_record(payload, true) {
                    EffectCommit::Committed(_) => {}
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
                    EffectCommit::Inactive => unrecorded(e),
                }
                device_order();
                let (r, ok) = op();
                if let Some(k) = ticket {
                    safe_state::complete(k);
                }
                if !ok {
                    safe_state::compensate(e, t.compensate_op);
                }
                Ok(r)
            }
        }
    }
}

/// How an admitted effect travels through [`issue`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Route {
    /// A stop: recorded when there is room, never refused.
    Safe,
    /// A row-held kind that nothing restricts and no agent's data reached:
    /// not recorded, not refusable.
    Bare,
    /// A reversible effect: its record is queued first, and it is watched
    /// against its deadline when it declares one a safe state can serve.
    Recorded { watched: bool },
    /// An irreversible effect: its record is on the medium before the op,
    /// on every row.
    Durable,
}

/// The admission rules, in order, with no side effect: the provenance meet
/// and the Domain's row, the device held in its safe state, the deadline.
/// [`issue`] runs them and [`dry_run`] reports them; the two checks that
/// need a resource (a watch slot, a queue slot) come after, in `issue`, and
/// are probed by `dry_run` without taking it.
fn judge(e: &Effect, t: &Timing) -> Result<Route, Why> {
    match e.class {
        Class::Safe => Ok(Route::Safe),
        Class::Reversible | Class::Irreversible => {
            let (label, meet) = provenance(e.tid);
            // Row and provenance both hold: the tighter level decides, a tie is the data's.
            let row = row_level(e);
            let level = meet.max(row);
            if level != 0 && !within(e, level) {
                return Err(if meet >= row { Why::Provenance } else { Why::Envelope });
            }
            let irreversible = e.class == Class::Irreversible;
            let agent = label & LABEL_AGENT != 0 && !cfg!(feature = "agent-bare-canary");
            if row_kind(e.kind)
                && level == ENVELOPE_FULL
                && !agent
                && (!irreversible || cfg!(feature = "irreversible-full-row-canary"))
            {
                return Ok(Route::Bare);
            }
            if safe_state::held(e.kind, e.subject) {
                return Err(Why::Held);
            }
            if t.deadline_ns != 0 && t.needed_ns() > t.deadline_ns {
                return Err(Why::Deadline);
            }
            if irreversible {
                return Ok(Route::Durable);
            }
            Ok(Route::Recorded { watched: t.watched() && safe_state::can_drive(e.kind) })
        }
    }
}

/// What the gate answers a dry run: the decision record the real call would
/// write (a refusal) or the verdict it would pass with.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Receipt {
    pub rule: Rule,
    pub verdict: Verdict,
    pub numbers: [u64; 3],
    /// The refusal's reason; `None` for an admission.
    pub why: Option<Why>,
}

/// The rule an admitted effect's receipt names: `numbers` are the effect, the
/// route (0 stop, 1 bare, 2 recorded, 3 recorded and watched, 4 durable) and 0.
pub const ADMIT_RULE: Rule = Rule::EffectRecord;

/// The receipt [`issue`] would give `e` now, with no state change. Runs
/// [`judge`], then looks for the watch slot and queue room `issue` would take.
/// A stop is admitted. A queue or envelope that changes afterwards changes the
/// real call. A writer handle held on another CPU (`RecorderBusy`) reads as room.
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
        Err(why) => refuse(why, 0),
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
