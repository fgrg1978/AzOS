// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Write-ahead receipts (innovation B1): the effect gate issues a device op
//! only AFTER the record that describes it is committed to the flight
//! recorder (its CPU's queue). Every effect that reached a device therefore has a
//! record; a record without an effect (the machine stopped between the two)
//! is the only other state a stop can leave, and it is harmless.
//!
//! [`issue`] takes the device op as a closure and runs it itself, so the order
//! is structural: there is no call that issues without committing.
//!
//! # Classes
//!
//! * [`Class::Safe`]: the effect moves a device toward its safe state (stop,
//!   brake, coast). It is NEVER refused: a task entitled to drive must always
//!   be able to stop, and a full queue must not make the machine unstoppable
//!   (`motor_host.rs`, `motor.rs`). Its record uses the safety reserve (owner
//!   decision 16-10: a stop is always recorded), down to the last
//!   [`crate::logger::STOP_KEEPS_FREE`] slots, which stay for the safety
//!   records proper so a loop of stops cannot fill the e-stop's slots. Past
//!   that limit the effect still goes ahead and its record is lost, counted
//!   as unrecorded (a warning at each power of two). The one place the promise
//!   gives way, on purpose, and it gives way toward safety.
//! * [`Class::Reversible`]: the record must be queued. A queue holding
//!   [`crate::logger::ORDINARY_QUEUE_LIMIT`] records REFUSES the effect with a
//!   receipt; the [`crate::logger::QUEUE_SAFETY_RESERVE`] slots above stay for
//!   the safety records (e-stop, release, latch). Nothing is evicted from a
//!   queue, so a committed record leaves RAM only when the flusher wrote it.
//!   Durability is the flusher's, a flush interval later.
//! * [`Class::Irreversible`] (Kconfig `EFFECT_IRREVERSIBLE_DURABLE`): an
//!   unlink, a cut below a file's size, a rename over an existing file, a
//!   snapshot drop and the OTA slot switch, which no later
//!   effect undoes. Its record is made DURABLE before the op: queued as a
//!   reversible one is, then the caller flushes and waits for the fsync that
//!   covers it ([`logger::commit_effect_record_durable`]). It is recorded on
//!   every envelope row, `full` included, and is refused when the record
//!   cannot be queued or made durable (a queue at its limit after the
//!   caller's own drain, a flush that failed, a caller that may not block):
//!   the caller of an unlink sees the refusal, the medium is untouched. Cost:
//!   one flush and fsync per such effect, on the non-real-time path only.
//!   With no recorder (the logger is off: no medium opened) it is refused the
//!   same way, [`Why::NotDurable`]: an unlink must not leave no record because
//!   the record had nowhere to go.
//!   With the option off nothing is irreversible: these effects are
//!   reversible, held to their row and, on a `full` row, not recorded.
//!
//! # Deadline and safe state (innovation B2)
//!
//! A reversible effect may carry a [`Timing`]: the op's declared deadline, the
//! driver's placement latency and the device row's `commit_ns`. [`issue`]
//! refuses an effect whose placement latency plus commit time cannot fit its
//! deadline (`Rule::EffectDeadline`, with a receipt) before anything is
//! recorded or issued, and a device held in its safe state takes stops only
//! (`Rule::SafeState` receipt). An admitted effect is watched until its op
//! returns ([`crate::safe_state`]): a miss drives the device to its declared
//! safe state, run by the kernel. An op that reports failure is undone by the
//! row's `compensate` op (`Rule::Compensation`). A stop is never refused by
//! any of this and is not watched.
//!
//! No motor or SoC effect is irreversible (a duty, a direction, a clock): only
//! the storage and update kinds [`class_of`] names are.
//!
//! With no recorder (the logger is off: no medium opened) a safe or reversible
//! effect goes ahead and is counted as unrecorded: the boot says "console is
//! the record" on such a board.
//!
//! # Provenance (innovation B4)
//!
//! A reversible effect is held to the envelope of every principal the data
//! behind it passed through, not only to the issuer's own. The kernel keeps a
//! label per task (the set of principal kinds in the request it is serving
//! and in the answers it has read, `azos_ipc::endpoint::label`) and the
//! envelope each kind is held to (the most restrictive `envelope` of any
//! SCHED.TOML class that declares it); [`set_provenance_probe`] is the seam
//! that reads both, installed by the kernel. [`issue`] asks it for the label
//! of `e.tid` and the MEET of the label's envelopes (the most restrictive),
//! and applies that level before anything else:
//!
//! * `Full` (0): no restriction.
//! * `Cautious` (1), `Slow` (2): the effect must fit the level's ceiling. The
//!   gate admits or refuses, it never rewrites an effect, so a motor effect
//!   whose duty percent (`a1`) is above [`ENVELOPE_DUTY_CAP_PCT`] is refused
//!   and its issuer retries lower; any other kind has no magnitude to compare
//!   and passes.
//! * `Contained` (3): no reversible effect at all.
//!
//! So a value the LLM brain (the companion) touched is held to the companion's slow envelope even
//! when a fully rated planner (an envelope `full` class) issues the effect: the
//! planner's label carries the companion's kind. A refusal is
//! `Rule::ProvenanceMeet` (numbers `[contributors, label, meet]`) with a
//! receipt, and a stop is never refused. Without a probe, or with an empty
//! label, nothing changes.
//!
//! A label holding an agent ([`LABEL_AGENT`]) never takes the unrecorded
//! `full` path of the row kinds below: an agent's effect has a record or is
//! refused, even when its class's envelope is `full`.
//!
//! # Storage and network envelopes
//!
//! Two more kinds are held to the Domain's `[envelope.NAME]` row of the signed
//! topology, the row of the scheduler class the Domain's task was seeded from:
//! [`KIND_STORAGE_DELETE`] (row kind `delete`) and [`KIND_NET_EGRESS`] (row
//! kind `egress`). The device layer that owns the effect asks the gate before
//! it acts, through a hook the kernel installs (`azos_fs`'s delete gate, the
//! socket layer's egress gate; `gate::install`), so those crates do not
//! depend on this one.
//!
//! * `storage_delete`: `subject` is the op (`azos_common::envelope::DeleteOp`:
//!   a truncate to below the file's size, a rename over an existing file, an
//!   unlink, the drop of an azvol snapshot), `a0` the volume (the VFS mount
//!   index, or the first four bytes of a bare azvol's uuid).
//! * `net_egress`: the Domain's first packet to a destination that is not this
//!   node, by connect, or by `sendto` to a destination the socket has not yet
//!   cleared (the socket layer caches that per socket). `subject` is the
//!   destination port, `a0` the address (IPv4; IPv6 its last four bytes), `a1`
//!   the destination class (`azos_common::envelope::DestClass`). It is the
//!   first packet the Domain starts: the replies of an accepted TCP stream
//!   are not gated.
//!
//! The row's level is a ceiling per op and per class
//! (`DeleteOp::permitted`, `DestClass::permitted`); the provenance meet
//! applies to them too, the more restrictive of the two deciding. A refusal is
//! `Rule::EnvelopeDelete` or `Rule::EnvelopeEgress` (numbers
//! `[op, volume, level]` and `[dest, class, level]`) with a receipt, or
//! `Rule::ProvenanceMeet` when the meet is the binding limit. The probe
//! ([`set_envelope_probe`]) answers [`ENVELOPE_FULL`] for a Domain with no
//! row, a task seeded from no row, or no topology, so the kernel's own work
//! (OTA, package apply, the log's rotation) and every image whose rows say
//! `full` behave as before, except that an irreversible effect
//! ([`Class::Irreversible`]) is recorded durably under `full` too, the
//! kernel's own unlinks and OTA switch included.
//!
//! **Cost.** A delete or egress held by no envelope (level `full`, no meet)
//! adds the probe and nothing else: no record, no queue slot, so a full queue
//! cannot refuse an unlink on a dev image. The exception is an effect of
//! [`Class::Irreversible`] (every delete op, the OTA switch, with
//! `EFFECT_IRREVERSIBLE_DURABLE`): it is recorded durably under every row. An
//! agent's effect, and one held by a restriction that lets it through, take
//! the ordinary reversible path: its
//! record is committed first, and a queue at its limit refuses it
//! ([`Why::RingFull`]), as for any reversible effect.
//!
//! # Configuration, update and real-time-time envelopes
//!
//! Three more kinds are held to a row the same way, from the sites that
//! cannot depend on this crate (`azos_common::envelope::asked`, installed by
//! `envelope.rs`):
//!
//! * [`KIND_CONFIG_WRITE`] (row kind `config`): a write of a configuration key.
//!   `subject` is the op (`ConfigOp`: a tuning key, a key that arms or disarms
//!   a guard, a key that opens a way in or changes what boots), `a0` and `a1`
//!   the first eight bytes of the key.
//! * [`KIND_OTA_APPLY`] (row kind `ota`): a step of applying an update,
//!   staging into the inactive slot or switching the boot record to it
//!   (`OtaOp`). `subject` is the op, `a0` the slot.
//! * [`KIND_RT_TIME`] (row kind `rt_time`): a real-time reservation
//!   (`rt::reserve`). `a0` is its density in parts per million of a hart; the
//!   row's level is the most one reservation may take
//!   (`azos_common::envelope::RT_CEILING_PPM`).
//!
//! A refusal is `Rule::EnvelopeConfig`, `Rule::EnvelopeOta` or
//! `Rule::EnvelopeRtTime` (numbers `[op, key, level]`, `[op, slot, level]` and
//! `[asked_ppm, ceiling_ppm, level]`) with a receipt, or `Rule::ProvenanceMeet`
//! when the data's meet is the binding limit. Cost and the `full` fast path are
//! the delete and egress kinds'.
//!
//! # The receipt
//!
//! A refusal is a decision record (`azos_decision`; `Rule::EffectRecord` for a
//! full queue or watch table, see [`Why`] for the others) and its id is the
//! receipt: `why <id>` shows the effect, the reason and how many records were
//! queued. The refusal path and the B2 miss and compensation paths
//! ([`crate::safe_state`]) are the only places that write a decision record;
//! the issue path writes one recorder record and nothing else.
//!
//! # Cost on the issue path
//!
//! A reversible effect adds to the device op: one clock read and an
//! interrupts-off section with four atomic read-modify-writes (its CPU
//! queue's writer handle taken and given back, the number, the held count),
//! two sequentially consistent stores of the queue's writing flag, a 40-byte
//! slot store and the head's release, and, past the flush watermark only, a
//! wake of the log flusher. The number and the held count are two cache lines
//! every CPU's pushes share. No lock, no I/O, no
//! allocation. Kconfig `EFFECT_WRITE_AHEAD` off: the gate is not installed and
//! the op pays none of it.
//!
//! A reversible effect with a declared deadline adds the watch ([`crate::safe_state`]):
//! two clock reads, one compare-and-swap to claim a slot and one to release
//! it, four stores. Its admission is two loads and a compare. A stop pays
//! none of it but one load (the held mask) after its op.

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
/// `why`: the one place they are decided, so the refusal [`issue`] writes and
/// the receipt [`dry_run`] returns are the same record. `at` is the refusing
/// queue's index (bits 32..) and length (bits 0..31) for `RingFull`.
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
// REQ: SC-GATE-003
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

// REQ: SC-GATE-001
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

// REQ: SC-GATE-004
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

/// Commit `e`'s record, or refuse it, for a device write the CALLER runs next:
/// [`issue`] with an op that does nothing. A framework manager that owns its
/// register write (`azos_soc`) cannot hand it over as a closure across its
/// own sink trait, so the order is kept by the manager: it calls this, and
/// only on `Ok` does it write. A [`Class::Safe`] effect is never refused.
///
/// # What is and is not enforced here
///
/// This function enforces that the record is queued (or the effect is
/// refused) when it returns; it cannot see the write that follows. That the
/// write does not come first is the manager's property, and it is tested there
/// (`tests/host/soc-tests`, the rows that go red under the feature
/// `effect-after-write-canary`, which makes every manager write first).
///
/// # No safe-state entry can alias these kinds
///
/// A [`Class::Reversible`] effect is refused with [`Why::Held`] when
/// `safe_state::held(kind, subject)` is set. For the SoC kinds `subject` is the
/// framework's wire word (provider index in the high byte, op in the low one),
/// a different space from the motor's wheel numbers, so a held bit of that
/// space would refuse a clock change for the wrong reason. It cannot exist:
/// the safe-state tables are sized to the kinds that have a safe state
/// (`safe_state::MAX_KINDS`, which is `KIND_MOTOR + 1` and checked at compile
/// time to be below every SoC kind), so `held` is false and `can_drive` is
/// false for kinds 2..6, and no watch is ever armed for them.
pub fn record(e: &Effect) -> Result<(), Refusal> {
    issue(e, &Timing::NONE, || ((), true))
}

/// Commit the record of an effect a human commands, which nothing may refuse
/// or delay: the operator's RC override, which drives in place of the command
/// channel (`azos_safety_core::enforce`). The admission of [`Route::Safe`],
/// whatever `e.class` says: recorded while the queue has room down to the stop
/// limit, otherwise lost and counted as unrecorded; never a refusal, a
/// decision record or a flush. The judge's rules are not applied: the loop
/// that drives from the override holds it to the halt rule, the envelope and a
/// held wheel on every write. `true`: recorded.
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
/// Issue `e`: commit its record, then run `op` (the device write) and return
/// its result; or refuse, without running `op`.
///
/// `op` returns its result and whether the device took the effect (`false`:
/// it failed). A reversible effect whose op failed is undone by
/// `t.compensate_op`. Order, for a reversible effect: a held device is
/// refused, then the deadline admission, then the watch is armed, then the
/// record is committed, then `op` runs, then the watch is taken down (or the
/// miss handled) and a failure compensated.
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
            // The Domain's own row (storage delete, network egress) and
            // the data's provenance hold an effect together: the more
            // restrictive level decides, and a tie is the data's.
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

/// "Would you admit this effect?": the receipt [`issue`] would give `e` right
/// now, with no effect and no state change: no record queued, no watch armed,
/// no decision record written, nothing issued. It runs [`judge`], the code
/// `issue` runs, then looks for the watch slot and the queue room `issue`
/// would take. A stop is admitted, as `issue` never refuses one.
///
/// The answer holds for the moment it is asked: a queue that fills or an
/// envelope that tightens afterwards changes the real call's. The one thing
/// it cannot see is a recorder writer handle held by another CPU at that
/// instant (`RecorderBusy`), which reads as room.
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
