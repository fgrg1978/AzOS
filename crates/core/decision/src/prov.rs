// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The provenance record: a [`crate::Record`] plus the fields that
//! say WHO and WHAT the decision was about (owner plan, Phase 0 hook).
//!
//! Three forms, one meaning:
//!
//! * the full form, [`ProvenanceRecord`], [`SIZE`] bytes, little-endian, what
//!   a reader on the host or a future network sink exchanges
//!   ([`ProvenanceRecord::to_bytes`] / [`ProvenanceRecord::from_bytes`]);
//! * the word form, [`WORDS`] 64-bit words ([`ProvenanceRecord::to_words`] /
//!   [`ProvenanceRecord::from_words`]), what the journal stores and the
//!   `Decisions` interface carries (its replies are seven words at most, so
//!   the interface splits it in three);
//! * the compact form of the durable refusal receipt, a group of 20-byte
//!   flight-recorder payloads ([`ProvenanceRecord::to_compact`],
//!   [`ProvenanceRecord::from_compact`]).
//!
//! **The compact layout (version [`COMPACT_VERSION`], asserted below and in the
//! host tests).** Four payloads, a fifth when the subject has an image hash,
//! all pushed together. Every payload starts with its code, the rule, the
//! verdict and `version << 4 | part`, then the receipt id (the low 32 bits of
//! `seq`), so a reader pairs the parts of one decision whatever landed
//! between them. Part 0 (code [`COMPACT_BASE_CODE`]) carries the subject and
//! the first number, parts 1 and 2 the second and the third number (each whole,
//! 64 bits) with the boot (`session_id`, low 32 bits) and the topology row,
//! part 3 the clock and the high half of `seq`, and part 4 the
//! `image_hash_prefix`. NOT durable, because there is no room: `cap_slot` and
//! `parent_cap` (128 bits each), `node_id`, the `slack` with its unit and the high
//! half of `session_id`. The slack is derived from the numbers the receipt keeps
//! whole, so a replay of a receipt recomputes it.
//!
//! **Versions.** Each byte form names its own layout: the full form in its byte
//! [`OFF_VERSION`] ([`FULL_VERSION`]), the compact form in every payload's
//! high nibble ([`COMPACT_VERSION`]). They change apart (a full-form field the
//! compact form does not carry leaves the receipt as it was), and a reader of
//! either refuses a version it does not know.
//!
//! **Sources today.** `rule`, `verdict`, `subject` and `n` are
//! real. `seq` is the decision's id (the sequence number every record
//! claims, ring on or off) and `clock_ns` the kernel clock when it was
//! written (0 when no clock was installed). Every
//! other field is reserved until L4 / Phase 9 and stays 0 until a call site
//! has the value: the kernel keeps no image hash per task (it hashes at exec
//! and keeps the profile), no durable refusal site holds a raw capability
//! (`Rule::CapDenial` is a `Deny`, ring only) and none of the boot admissions
//! names the offending topology row.
use core::fmt;

/// Size of the full form. Asserted.
pub const SIZE: usize = 112;

/// Flight-recorder payload code of the compact base (the receipt).
pub const COMPACT_BASE_CODE: u8 = 0x1B;
/// Flight-recorder payload code of the compact parts after the first.
pub const COMPACT_EXT_CODE: u8 = 0x1C;
/// The compact layout's version, in the high nibble of every payload's byte 3.
pub const COMPACT_VERSION: u8 = 2;
/// Payloads of one compact receipt, at most (the image part is optional).
pub const COMPACT_PARTS_MAX: usize = 5;
const PART_N1: u8 = 1;
const PART_N2: u8 = 2;
const PART_CLOCK: u8 = 3;
const PART_IMAGE: u8 = 4;
/// The flight recorder's payload size (`azos_actuation::logger::LOG_PAYLOAD_BYTES`,
/// asserted equal there).
pub const COMPACT_BYTES: usize = 20;

/// A capability slot named across domains, as the warrant records carry it:
/// the owning domain's key (`azos_sched::domain::Key`) in the high 32 bits, the
/// slot in bits 16..32 and its generation in the low 16. 0 names nothing (a
/// root warrant's parent).
pub const fn warrant_ref(domain_key: u32, slot: u16, generation: u16) -> u64 {
    (domain_key as u64) << 32 | (slot as u64) << 16 | generation as u64
}

/// One decision with its provenance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(C)]
pub struct ProvenanceRecord {
    pub rule: u8,
    pub verdict: u8,
    /// What [`Self::slack`] counts ([`crate::slack::unit`]); 0 = the record
    /// carries no slack.
    pub slack_unit: u8,
    /// The task id, or a CPU/row count: per rule (`RuleInfo::subject`).
    pub subject: u32,
    /// The decision's id: the sequence number it claimed when it was written
    /// (0: none, the record was never stored).
    pub seq: u64,
    /// The raw 128-bit capability slot the decision was about, as two LE
    /// words (low first). Reserved until L4 / Phase 9: 0.
    pub cap_slot: [u64; 2],
    /// The capability it was derived from. Reserved until L4 / Phase 9: 0.
    pub parent_cap: [u64; 2],
    /// The topology row. 0 = none known (row ids are 1-based on the wire).
    pub topology_row_id: u32,
    /// The node of a distributed system (`azos_rpc`'s journal sets it).
    pub node_id: u32,
    /// The first 8 bytes of the subject's image SHA-256, big-endian as a
    /// number. 0 = unknown (the kernel keeps none per task today).
    pub image_hash_prefix: u64,
    /// The boot/session the record belongs to. Reserved until Phase 9: 0.
    pub session_id: u64,
    pub n: [u64; 3],
    /// The kernel clock when the decision was written, in nanoseconds of
    /// TAI-based monotonic time (`crate::set_clock` plus `crate::set_tai_offset`:
    /// time since boot until PTP or NTP has set the offset); 0 = no clock
    /// installed.
    pub clock_ns: u64,
    /// The margin of the decision, in [`Self::slack_unit`]: for a refusal how
    /// much more the inputs would have had to give for it to be an admission,
    /// for an admission how much worse they could have been (`crate::slack`).
    /// 0 with `slack_unit` 0: none. Written only with Kconfig
    /// `DECISION_SLACK`, and only on the durable path (the journal and the
    /// sink's full form). The ring and the compact receipt do not carry it: a
    /// receipt keeps the numbers whole, so its slack is recomputed.
    pub slack: u64,
}
const _: () = assert!(core::mem::size_of::<ProvenanceRecord>() == SIZE);
const _: () = assert!(core::mem::align_of::<ProvenanceRecord>() == 8);
const _: () = assert!(COMPACT_BYTES == 20);

/// Why a record did not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProvError {
    /// Fewer bytes than the form needs.
    Short,
    /// The full form's version byte is not [`FULL_VERSION`].
    Version(u8),
    /// The compact payload's code byte is not the base / extension code, or
    /// its layout version is not [`COMPACT_VERSION`].
    Code(u8),
    /// A part belongs to another decision than the head.
    Mismatch,
    /// A part the layout requires is missing (a receipt cut by a reset).
    Incomplete,
}

// Wire offsets of the full form. Written out, not `offset_of!`, so a reader
// in another language has them; the test checks them against the struct.
pub const OFF_RULE: usize = 0;
pub const OFF_VERDICT: usize = 1;
pub const OFF_VERSION: usize = 2;
pub const OFF_SLACK_UNIT: usize = 3;
pub const OFF_SUBJECT: usize = 4;
pub const OFF_SEQ: usize = 8;
pub const OFF_CAP_SLOT: usize = 16;
pub const OFF_PARENT_CAP: usize = 32;
pub const OFF_TOPOLOGY_ROW: usize = 48;
pub const OFF_NODE: usize = 52;
pub const OFF_IMAGE: usize = 56;
pub const OFF_SESSION: usize = 64;
pub const OFF_N: usize = 72;
pub const OFF_CLOCK: usize = 96;
pub const OFF_SLACK: usize = 104;

/// The full form's version, byte [`OFF_VERSION`]: the layout of the other
/// bytes. `from_bytes` refuses another, so a log written under a layout this
/// reader does not know is never read as the current one.
pub const FULL_VERSION: u8 = 1;

/// Words of the word form.
pub const WORDS: usize = 14;

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn get32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
fn get64(b: &[u8], at: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(a)
}

impl ProvenanceRecord {
    /// A record with the reserved fields at 0.
    pub const fn new(rule: u8, verdict: u8, subject: u32, n: [u64; 3]) -> Self {
        Self {
            rule,
            verdict,
            slack_unit: 0,
            subject,
            seq: 0,
            cap_slot: [0; 2],
            parent_cap: [0; 2],
            topology_row_id: 0,
            node_id: 0,
            image_hash_prefix: 0,
            session_id: 0,
            n,
            clock_ns: 0,
            slack: 0,
        }
    }

    /// The ring's record, widened. The warrant rules (`Rule::CapDerive`,
    /// `Rule::CapRevoke`) carry the capability and its parent as packed
    /// references ([`warrant_ref`]) in their first two numbers; those become
    /// `cap_slot` and `parent_cap` (low word) and leave `n[0]`, `n[1]` 0. Every
    /// other provenance field is 0.
    pub fn from_record(r: &crate::Record) -> Self {
        let mut p = Self::new(r.rule, r.verdict, r.subject, r.n);
        p.seq = r.seq;
        p.clock_ns = crate::ticks_to_tai_ns(r.ts);
        if r.rule == crate::Rule::CapDerive as u8 || r.rule == crate::Rule::CapRevoke as u8 {
            p.cap_slot = [r.n[0], 0];
            p.parent_cap = [r.n[1], 0];
            p.n[0] = 0;
            p.n[1] = 0;
        }
        p
    }

    pub fn to_bytes(&self) -> [u8; SIZE] {
        let mut b = [0u8; SIZE];
        b[OFF_RULE] = self.rule;
        b[OFF_VERDICT] = self.verdict;
        b[OFF_VERSION] = FULL_VERSION;
        b[OFF_SLACK_UNIT] = self.slack_unit;
        put32(&mut b, OFF_SUBJECT, self.subject);
        put64(&mut b, OFF_SEQ, self.seq);
        for i in 0..2 {
            put64(&mut b, OFF_CAP_SLOT + 8 * i, self.cap_slot[i]);
            put64(&mut b, OFF_PARENT_CAP + 8 * i, self.parent_cap[i]);
        }
        put32(&mut b, OFF_TOPOLOGY_ROW, self.topology_row_id);
        put32(&mut b, OFF_NODE, self.node_id);
        put64(&mut b, OFF_IMAGE, self.image_hash_prefix);
        put64(&mut b, OFF_SESSION, self.session_id);
        for i in 0..3 {
            put64(&mut b, OFF_N + 8 * i, self.n[i]);
        }
        put64(&mut b, OFF_CLOCK, self.clock_ns);
        put64(&mut b, OFF_SLACK, self.slack);
        b
    }

    /// The word form: `[rule | verdict << 8 | slack_unit << 16 | subject << 32,
    /// seq, clock_ns, n0, n1, n2, image_hash_prefix, topology_row_id | node_id << 32,
    /// session_id, cap_slot lo, hi, parent_cap lo, hi, slack]`.
    pub const fn to_words(&self) -> [u64; WORDS] {
        [
            self.rule as u64 | (self.verdict as u64) << 8 | (self.slack_unit as u64) << 16 | (self.subject as u64) << 32,
            self.seq,
            self.clock_ns,
            self.n[0],
            self.n[1],
            self.n[2],
            self.image_hash_prefix,
            self.topology_row_id as u64 | (self.node_id as u64) << 32,
            self.session_id,
            self.cap_slot[0],
            self.cap_slot[1],
            self.parent_cap[0],
            self.parent_cap[1],
            self.slack,
        ]
    }

    /// The record a word form means ([`Self::to_words`] undone).
    pub const fn from_words(w: &[u64; WORDS]) -> Self {
        Self {
            rule: w[0] as u8,
            verdict: (w[0] >> 8) as u8,
            slack_unit: (w[0] >> 16) as u8,
            subject: (w[0] >> 32) as u32,
            seq: w[1],
            cap_slot: [w[9], w[10]],
            parent_cap: [w[11], w[12]],
            slack: w[13],
            topology_row_id: w[7] as u32,
            node_id: (w[7] >> 32) as u32,
            image_hash_prefix: w[6],
            session_id: w[8],
            n: [w[3], w[4], w[5]],
            clock_ns: w[2],
        }
    }

    /// Decode the full form.
    pub fn from_bytes(b: &[u8]) -> Result<Self, ProvError> {
        if b.len() < SIZE {
            return Err(ProvError::Short);
        }
        if b[OFF_VERSION] != FULL_VERSION {
            return Err(ProvError::Version(b[OFF_VERSION]));
        }
        Ok(Self {
            rule: b[OFF_RULE],
            verdict: b[OFF_VERDICT],
            slack_unit: b[OFF_SLACK_UNIT],
            subject: get32(b, OFF_SUBJECT),
            seq: get64(b, OFF_SEQ),
            cap_slot: [get64(b, OFF_CAP_SLOT), get64(b, OFF_CAP_SLOT + 8)],
            parent_cap: [get64(b, OFF_PARENT_CAP), get64(b, OFF_PARENT_CAP + 8)],
            topology_row_id: get32(b, OFF_TOPOLOGY_ROW),
            node_id: get32(b, OFF_NODE),
            image_hash_prefix: get64(b, OFF_IMAGE),
            session_id: get64(b, OFF_SESSION),
            n: [get64(b, OFF_N), get64(b, OFF_N + 8), get64(b, OFF_N + 16)],
            clock_ns: get64(b, OFF_CLOCK),
            slack: get64(b, OFF_SLACK),
        })
    }

    /// Is this a safety refusal ([`crate::Rule::is_safety`]), or the report that
    /// the recorder lost one? The recorder admits it into its safety reserve.
    pub fn is_safety(&self) -> bool {
        let lost = if self.is_recorder_loss_report() { self.n[0] as u8 } else { self.rule };
        crate::rule_code_is_safety(lost)
    }

    /// Is this a [`crate::Rule::RefusalLimited`] report of denial records a
    /// task's per-window bound held back ([`crate::LIMITED_BY_WINDOW`])? The
    /// subject is the denial kind code.
    pub fn is_window_report(&self) -> bool {
        self.rule == crate::Rule::RefusalLimited as u8 && self.n[2] == crate::LIMITED_BY_WINDOW
    }

    /// Is this a [`crate::Rule::RefusalLimited`] report of refusals the
    /// recorder could not take ([`crate::LIMITED_BY_RECORDER`])?
    pub fn is_recorder_loss_report(&self) -> bool {
        self.rule == crate::Rule::RefusalLimited as u8 && self.n[2] == crate::LIMITED_BY_RECORDER
    }

    /// The compact payloads of this record: four, and a fifth when it has an
    /// `image_hash_prefix`. The recorder queues them as one unit.
    pub fn to_compact(&self) -> Compact {
        let mut c = Compact { len: 0, parts: [[0; COMPACT_BYTES]; COMPACT_PARTS_MAX] };
        let (mut n0, mut n1, mut n2) = (self.n[0], self.n[1], self.n[2]);
        if cfg!(feature = "compact-saturate-canary") {
            n0 = n0.min(u32::MAX as u64);
            n1 = n1.min(u32::MAX as u64);
            n2 &= (1 << 40) - 1;
        }
        let mut me = *self;
        if cfg!(feature = "compact-identity-canary") {
            me.seq = 0;
            me.session_id = 0;
            me.clock_ns = 0;
        }
        let me = &me;
        let key = me.seq as u32;
        let mut head = part_header(COMPACT_BASE_CODE, me, 0, key);
        put32(&mut head, 8, me.subject);
        put64(&mut head, 12, n0);
        c.push(head);
        let mut p = part_header(COMPACT_EXT_CODE, me, PART_N1, key);
        put64(&mut p, 8, n1);
        put32(&mut p, 16, me.session_id as u32);
        c.push(p);
        let mut p = part_header(COMPACT_EXT_CODE, me, PART_N2, key);
        put64(&mut p, 8, n2);
        put32(&mut p, 16, me.topology_row_id);
        c.push(p);
        let mut p = part_header(COMPACT_EXT_CODE, me, PART_CLOCK, key);
        put64(&mut p, 8, me.clock_ns);
        put32(&mut p, 16, (me.seq >> 32) as u32);
        c.push(p);
        if me.image_hash_prefix != 0 {
            let mut p = part_header(COMPACT_EXT_CODE, me, PART_IMAGE, key);
            put64(&mut p, 8, me.image_hash_prefix);
            c.push(p);
        }
        c
    }

    /// Decode the compact form: the payloads of ONE receipt, in any order (the
    /// first with [`COMPACT_BASE_CODE`] is the head). A payload that is not
    /// that receipt's is [`ProvError::Mismatch`]; the head and parts 1..=3 are
    /// required ([`ProvError::Incomplete`]), the image part is not. The
    /// fields the compact form does not carry come back 0.
    pub fn from_compact(parts: &[&[u8]]) -> Result<Self, ProvError> {
        let mut head = None;
        for b in parts {
            if b.len() < COMPACT_BYTES {
                return Err(ProvError::Short);
            }
            if b[0] != COMPACT_BASE_CODE && b[0] != COMPACT_EXT_CODE {
                return Err(ProvError::Code(b[0]));
            }
            if b[3] >> 4 != COMPACT_VERSION {
                return Err(ProvError::Code(b[0]));
            }
            if b[0] == COMPACT_BASE_CODE && head.is_none() {
                head = Some(*b);
            }
        }
        let head = head.ok_or(ProvError::Incomplete)?;
        let (rule, verdict, key) = (head[1], head[2], get32(head, 4));
        let mut p = Self::new(rule, verdict, get32(head, 8), [get64(head, 12), 0, 0]);
        let mut seen = 0u8;
        let mut seq_hi = 0u64;
        for b in parts {
            if b[0] == COMPACT_BASE_CODE {
                if core::ptr::eq(b.as_ptr(), head.as_ptr()) {
                    continue;
                }
                return Err(ProvError::Mismatch);
            }
            if b[1] != rule || b[2] != verdict || get32(b, 4) != key {
                return Err(ProvError::Mismatch);
            }
            let part = b[3] & 0xF;
            match part {
                PART_N1 => {
                    p.n[1] = get64(b, 8);
                    p.session_id = get32(b, 16) as u64;
                }
                PART_N2 => {
                    p.n[2] = get64(b, 8);
                    p.topology_row_id = get32(b, 16);
                }
                PART_CLOCK => {
                    p.clock_ns = get64(b, 8);
                    seq_hi = get32(b, 16) as u64;
                }
                PART_IMAGE => p.image_hash_prefix = get64(b, 8),
                _ => return Err(ProvError::Code(b[0])),
            }
            seen |= 1 << part;
        }
        if seen & 0b1110 != 0b1110 {
            return Err(ProvError::Incomplete);
        }
        p.seq = seq_hi << 32 | key as u64;
        Ok(p)
    }

    /// Is this a run-time reservation's refusal (`Rule::DeadlineAdmission`,
    /// `Verdict::Refuse`, a reason in bits 32..40 of the third number)? The
    /// rule has two writers whose names share a table row, split at `|`: the
    /// boot admission (first) and this (second).
    fn is_rt_refusal(&self) -> bool {
        self.rule == crate::Rule::DeadlineAdmission as u8
            && self.verdict == crate::Verdict::Refuse as u8
            && self.n[2] >> 32 != 0
    }

    /// The receipt a refused use of a receipt-conditioned warrant lacked, if
    /// this is that record ([`crate::receipt`]); a word that does not decode
    /// prints as plain numbers.
    fn receipt_refusal(&self) -> Option<crate::receipt::Refusal> {
        if self.rule == crate::Rule::ReceiptCaveat as u8 {
            crate::receipt::Refusal::decode(self.n[0])
        } else {
            None
        }
    }

    /// The name this record's writer uses out of a `boot|run-time` pair.
    fn alt(&self, s: &'static str) -> &'static str {
        match s.split_once('|') {
            Some((boot, run)) => {
                if self.is_rt_refusal() {
                    run
                } else {
                    boot
                }
            }
            None => s,
        }
    }

    /// One line, as `why list` and the recovery console print it. The provenance fields are
    /// printed only when set, so a record without any reads as a plain line.
    pub fn write_line(&self, w: &mut impl fmt::Write) -> fmt::Result {
        let Some(info) = crate::RULES.get(self.rule as usize) else {
            return write!(w, "{} rule={}\n", self.seq, self.rule);
        };
        let verdict = crate::VERDICTS.get(self.verdict as usize).copied().unwrap_or("?");
        write!(w, "{} {} {} {}={}", self.seq, info.name, verdict, self.alt(info.subject), self.subject)?;
        if let Some(r) = self.receipt_refusal() {
            r.write_numbers(self.n[1], self.n[2], w)?;
        } else {
            for (k, v) in info.fields.iter().zip(self.n) {
                let k = self.alt(k);
                // "-": not used by the rule. "?name": printed when not zero.
                if let Some(opt) = k.strip_prefix('?') {
                    if v != 0 {
                        write!(w, " {}={}", opt, v)?;
                    }
                } else if k != "-" {
                    write!(w, " {}={}", k, v)?;
                }
            }
        }
        if self.cap_slot != [0; 2] {
            write!(w, " cap={:016x}{:016x}", self.cap_slot[1], self.cap_slot[0])?;
        }
        if self.parent_cap != [0; 2] {
            write!(w, " parent={:016x}{:016x}", self.parent_cap[1], self.parent_cap[0])?;
        }
        if self.topology_row_id != 0 {
            write!(w, " row={}", self.topology_row_id)?;
        }
        if self.image_hash_prefix != 0 {
            write!(w, " image={:016x}", self.image_hash_prefix)?;
        }
        if self.node_id != 0 {
            write!(w, " node={}", self.node_id)?;
        }
        if self.slack_unit != 0 {
            write!(w, " slack={}{}", self.slack, crate::slack::unit_name(self.slack_unit))?;
        }
        if self.session_id != 0 {
            write!(w, " session={}", self.session_id)?;
        }
        if self.clock_ns != 0 {
            write!(w, " clock={}", self.clock_ns)?;
        }
        let yes = self.verdict == crate::Verdict::Admit as u8 || self.verdict == crate::Verdict::Place as u8;
        write!(w, " rejected=\"{}\"\n", if yes { info.rejected_if_yes } else { info.rejected_if_no })
    }

    /// The chain `why` prints, one fact a line: what decided (the rule and
    /// its verdict), about whom, the numbers it compared (by name), the
    /// alternative it rejected, then the provenance that is known (`-` where
    /// no call site has the value yet, see the module doc) and the clock.
    ///
    /// A run-time reservation's refusal (`Rule::DeadlineAdmission`,
    /// `Verdict::Refuse`, a reason in bits 32..40; the boot admission has
    /// none) packs its third number (`rt_core::refusal_numbers`):
    /// the budget still available below bit 32, the reason above; the chain
    /// prints them apart and names the reason ([`crate::REFUSAL_REASONS`]).
    pub fn write_chain(&self, w: &mut impl fmt::Write) -> fmt::Result {
        let Some(info) = crate::RULES.get(self.rule as usize) else {
            return write!(w, "decision {}: unknown rule {}\n", self.seq, self.rule);
        };
        let verdict = crate::VERDICTS.get(self.verdict as usize).copied().unwrap_or("?");
        write!(w, "decision {}: {} {}\n", self.seq, info.name, verdict)?;
        write!(w, "  rule      {}\n", info.name)?;
        write!(w, "  verdict   {}\n", verdict)?;
        write!(w, "  subject   {}={}\n", self.alt(info.subject), self.subject)?;
        write!(w, "  numbers  ")?;
        if let Some(r) = self.receipt_refusal() {
            r.write_numbers(self.n[1], self.n[2], w)?;
        } else if self.is_rt_refusal() {
            let reason = (self.n[2] >> 32) as usize;
            write!(
                w,
                " runtime_us={} period_us={} available_us={} reason={}({})",
                self.n[0],
                self.n[1],
                self.n[2] as u32,
                reason,
                crate::REFUSAL_REASONS.get(reason).copied().unwrap_or("?"),
            )?;
        } else {
            let mut any = false;
            for (k, v) in info.fields.iter().zip(self.n) {
                let k = self.alt(k);
                if let Some(opt) = k.strip_prefix('?') {
                    if v != 0 {
                        write!(w, " {}={}", opt, v)?;
                        any = true;
                    }
                } else if k != "-" {
                    write!(w, " {}={}", k, v)?;
                    any = true;
                }
            }
            if !any {
                write!(w, " -")?;
            }
        }
        write!(w, "\n")?;
        let yes = self.verdict == crate::Verdict::Admit as u8 || self.verdict == crate::Verdict::Place as u8;
        write!(w, "  rejected  {}\n", if yes { info.rejected_if_yes } else { info.rejected_if_no })?;
        let hex128 = |w: &mut dyn fmt::Write, name: &str, v: [u64; 2]| -> fmt::Result {
            if v == [0; 2] {
                write!(w, "  {:<9} -\n", name)
            } else {
                write!(w, "  {:<9} {:016x}{:016x}\n", name, v[1], v[0])
            }
        };
        hex128(w, "cap", self.cap_slot)?;
        hex128(w, "parent", self.parent_cap)?;
        if self.topology_row_id == 0 {
            write!(w, "  row       -\n")?;
        } else {
            write!(w, "  row       {}\n", self.topology_row_id)?;
        }
        if self.image_hash_prefix == 0 {
            write!(w, "  image     -\n")?;
        } else {
            write!(w, "  image     {:016x}\n", self.image_hash_prefix)?;
        }
        if self.clock_ns == 0 {
            write!(w, "  clock     -\n")
        } else {
            write!(w, "  clock     {} ns ({}.{:06} s)\n", self.clock_ns, self.clock_ns / 1_000_000_000, self.clock_ns % 1_000_000_000 / 1000)
        }
    }
}

/// The compact payloads of one receipt ([`ProvenanceRecord::to_compact`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Compact {
    len: usize,
    parts: [[u8; COMPACT_BYTES]; COMPACT_PARTS_MAX],
}

impl Compact {
    fn push(&mut self, p: [u8; COMPACT_BYTES]) {
        self.parts[self.len] = p;
        self.len += 1;
    }

    /// The payloads, head first.
    pub fn as_slice(&self) -> &[[u8; COMPACT_BYTES]] {
        &self.parts[..self.len]
    }
}

/// The key every payload of a compact receipt carries (rule, verdict, low half
/// of the receipt id), for a reader that groups a recorder's records by it; the
/// payload's part number. `None`: not a compact payload of this version.
pub fn compact_key(b: &[u8]) -> Option<((u8, u8, u32), u8)> {
    if b.len() < COMPACT_BYTES || (b[0] != COMPACT_BASE_CODE && b[0] != COMPACT_EXT_CODE) || b[3] >> 4 != COMPACT_VERSION {
        return None;
    }
    Some(((b[1], b[2], get32(b, 4)), b[3] & 0xF))
}

fn part_header(code: u8, p: &ProvenanceRecord, part: u8, key: u32) -> [u8; COMPACT_BYTES] {
    let mut b = [0u8; COMPACT_BYTES];
    b[0] = code;
    b[1] = p.rule;
    b[2] = p.verdict;
    b[3] = COMPACT_VERSION << 4 | part;
    put32(&mut b, 4, key);
    b
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::string::String;

    fn full() -> ProvenanceRecord {
        ProvenanceRecord {
            rule: 4,
            verdict: 3,
            slack_unit: 2,
            subject: 0x0A0B_0C0D,
            seq: 0x1111_2222_3333_4444,
            cap_slot: [0x01, 0x02],
            parent_cap: [0x03, 0x04],
            topology_row_id: 0x55,
            node_id: 0x66,
            slack: 0x1234_5678_9ABC,
            image_hash_prefix: 0x7777_8888_9999_AAAA,
            session_id: 0xBBBB,
            n: [0xC1, 0xC2, 0xC3],
            clock_ns: 0xDDDD_EEEE,
        }
    }

    /// **Canary.** Change `SIZE` or add a field: the const assert does not
    /// compile (a build error is the red).
    #[test]
    fn round_trip_every_field() {
        let p = full();
        assert_eq!(ProvenanceRecord::from_bytes(&p.to_bytes()), Ok(p));
    }

    /// Each field at its documented offset. **Canary.** Swap two `put*` calls
    /// in `to_bytes`: the offset the assertion names goes red.
    #[test]
    fn fields_sit_at_their_offsets() {
        let b = full().to_bytes();
        assert_eq!((b[OFF_RULE], b[OFF_VERDICT]), (4, 3));
        assert_eq!(get32(&b, OFF_SUBJECT), 0x0A0B_0C0D);
        assert_eq!(get64(&b, OFF_SEQ), 0x1111_2222_3333_4444);
        assert_eq!((get64(&b, OFF_CAP_SLOT), get64(&b, OFF_CAP_SLOT + 8)), (1, 2));
        assert_eq!((get64(&b, OFF_PARENT_CAP), get64(&b, OFF_PARENT_CAP + 8)), (3, 4));
        assert_eq!(get32(&b, OFF_TOPOLOGY_ROW), 0x55);
        assert_eq!(get32(&b, OFF_NODE), 0x66);
        assert_eq!(get64(&b, OFF_SLACK), 0x1234_5678_9ABC);
        assert_eq!(b[OFF_VERSION], FULL_VERSION);
        assert_eq!(b[OFF_SLACK_UNIT], 2);
        assert_eq!(get64(&b, OFF_IMAGE), 0x7777_8888_9999_AAAA);
        assert_eq!(get64(&b, OFF_SESSION), 0xBBBB);
        assert_eq!((get64(&b, OFF_N), get64(&b, OFF_N + 8), get64(&b, OFF_N + 16)), (0xC1, 0xC2, 0xC3));
        assert_eq!(get64(&b, OFF_CLOCK), 0xDDDD_EEEE);
        assert_eq!(core::mem::offset_of!(ProvenanceRecord, clock_ns), OFF_CLOCK);
        // The wire offsets are the struct's.
        assert_eq!(core::mem::offset_of!(ProvenanceRecord, seq), OFF_SEQ);
        assert_eq!(core::mem::offset_of!(ProvenanceRecord, cap_slot), OFF_CAP_SLOT);
        assert_eq!(core::mem::offset_of!(ProvenanceRecord, parent_cap), OFF_PARENT_CAP);
        assert_eq!(core::mem::offset_of!(ProvenanceRecord, topology_row_id), OFF_TOPOLOGY_ROW);
        assert_eq!(core::mem::offset_of!(ProvenanceRecord, image_hash_prefix), OFF_IMAGE);
        assert_eq!(core::mem::offset_of!(ProvenanceRecord, n), OFF_N);
        assert_eq!(core::mem::offset_of!(ProvenanceRecord, slack), OFF_SLACK);
        assert_eq!(core::mem::offset_of!(ProvenanceRecord, node_id), OFF_NODE);
    }

    /// **Canary.** Drop the length test in `from_bytes`: the short inputs
    /// index out of range or decode, red.
    #[test]
    fn a_short_record_is_refused() {
        let b = full().to_bytes();
        assert_eq!(ProvenanceRecord::from_bytes(&b[..SIZE - 1]), Err(ProvError::Short));
        assert_eq!(ProvenanceRecord::from_bytes(&[1]), Err(ProvError::Short));
        assert_eq!(ProvenanceRecord::from_bytes(&[]), Err(ProvError::Short));
    }

    fn slices(c: &Compact) -> std::vec::Vec<&[u8]> {
        c.as_slice().iter().map(|p| &p[..]).collect()
    }

    /// The split: what the compact form carries and what it drops.
    /// **Canary.** Move `topology_row_id` to bytes 12..16 of part 2: the
    /// round trip goes red.
    #[test]
    fn the_compact_split() {
        let mut p = full();
        p.session_id = 0xBBBB; // a boot counter fits 32 bits
        let c = p.to_compact();
        assert_eq!(c.as_slice().len(), 5, "four parts and the image");
        assert_eq!(c.as_slice()[0][0], COMPACT_BASE_CODE);
        assert_eq!(c.as_slice()[1][0], COMPACT_EXT_CODE);
        let q = ProvenanceRecord::from_compact(&slices(&c)).unwrap();
        // Carried, every number whole:
        assert_eq!((q.rule, q.verdict, q.subject, q.seq, q.clock_ns, q.session_id), (4, 3, 0x0A0B_0C0D, p.seq, 0xDDDD_EEEE, 0xBBBB));
        assert_eq!((q.image_hash_prefix, q.topology_row_id, q.n), (p.image_hash_prefix, 0x55, p.n));
        // Dropped, by design (do not fit 20 bytes):
        assert_eq!((q.cap_slot, q.parent_cap, q.node_id, q.slack, q.slack_unit), ([0; 2], [0; 2], 0, 0, 0));
    }

    /// No image part when there is no image; the order of the parts does not
    /// matter to the reader.
    #[test]
    fn no_image_part_without_an_image() {
        let mut p = ProvenanceRecord::new(1, 1, 7, [5, 6, 7]);
        p.seq = 9;
        let c = p.to_compact();
        assert_eq!(c.as_slice().len(), 4);
        let mut v = slices(&c);
        v.reverse();
        let q = ProvenanceRecord::from_compact(&v).unwrap();
        assert_eq!((q.rule, q.verdict, q.subject, q.n, q.seq), (1, 1, 7, [5, 6, 7], 9));
    }

    /// **Canary.** Drop the `Mismatch` test: a part of another decision
    /// attaches, red. Drop the `Incomplete` test: a cut receipt decodes with
    /// zeros for the numbers it lost.
    #[test]
    fn the_compact_decoder_refuses_what_does_not_belong() {
        let mut a = ProvenanceRecord::new(1, 1, 7, [1, 2, 3]);
        a.seq = 5;
        let mut b = a;
        b.seq = 6;
        let (ca, cb) = (a.to_compact(), b.to_compact());
        let mixed: std::vec::Vec<&[u8]> = std::vec![&ca.as_slice()[0][..], &ca.as_slice()[1][..], &cb.as_slice()[2][..], &ca.as_slice()[3][..]];
        assert_eq!(ProvenanceRecord::from_compact(&mixed), Err(ProvError::Mismatch));
        let cut: std::vec::Vec<&[u8]> = slices(&ca)[..3].to_vec();
        assert_eq!(ProvenanceRecord::from_compact(&cut), Err(ProvError::Incomplete));
        assert_eq!(ProvenanceRecord::from_compact(&slices(&ca)[1..]), Err(ProvError::Incomplete));
        let mut bad = ca.as_slice()[0];
        bad[0] = 0x1A;
        assert_eq!(ProvenanceRecord::from_compact(&[&bad[..]]), Err(ProvError::Code(0x1A)));
        let mut v1 = ca.as_slice()[0];
        v1[3] = 1 << 4;
        assert!(matches!(ProvenanceRecord::from_compact(&[&v1[..]]), Err(ProvError::Code(_))));
        assert_eq!(ProvenanceRecord::from_compact(&[&ca.as_slice()[0][..19]]), Err(ProvError::Short));
    }

    /// The layout: the numbers sit whole at their bytes.
    #[test]
    fn the_compact_layout() {
        let mut p = ProvenanceRecord::new(3, 1, 0xAABB_CCDD, [u64::MAX, 0x1_0000_0001, 0x1_2345_6789]);
        p.seq = 0x2_0000_0007;
        let c = p.to_compact();
        let b = c.as_slice();
        assert_eq!(&b[0][0..8], &[COMPACT_BASE_CODE, 3, 1, COMPACT_VERSION << 4, 7, 0, 0, 0]);
        assert_eq!(&b[0][8..12], &0xAABB_CCDDu32.to_le_bytes());
        assert_eq!(&b[0][12..20], &u64::MAX.to_le_bytes());
        assert_eq!(&b[1][8..16], &0x1_0000_0001u64.to_le_bytes());
        assert_eq!(&b[2][8..16], &0x1_2345_6789u64.to_le_bytes());
        assert_eq!(&b[3][16..20], &2u32.to_le_bytes(), "the high half of the receipt id");
        assert_eq!(compact_key(&b[2]), Some(((3, 1, 7), 2)));
    }

    /// The line: unchanged for a record without provenance, longer with it.
    /// **Canary.** Print `row` always: the first assertion goes red.
    #[test]
    fn the_line_shows_provenance_only_when_set() {
        let mut s = String::new();
        let mut p = ProvenanceRecord::new(4, 3, 9, [1, 2, 0]);
        p.seq = 12;
        p.write_line(&mut s).unwrap();
        assert!(s.starts_with("12 cap-denial deny tid=9 kind=1 reason=2 rejected="), "{s}");
        for k in [" cap=", " parent=", " row=", " image=", " node=", " slack=", " session="] {
            assert!(!s.contains(k), "{k} printed for a record without it: {s}");
        }
        p.cap_slot = [0xAB, 0x1];
        p.topology_row_id = 3;
        p.image_hash_prefix = 0xFEED;
        s.clear();
        p.write_line(&mut s).unwrap();
        assert!(s.contains(" cap=0000000000000001") && s.contains("00000000000000ab"), "{s}");
        assert!(s.contains(" row=3 image=000000000000feed rejected="), "{s}");
        p.clock_ns = 1234;
        s.clear();
        p.write_line(&mut s).unwrap();
        assert!(s.contains(" image=000000000000feed clock=1234 rejected="), "{s}");
    }

    /// A warrant record widens into the provenance fields. **Canary.** Skip
    /// the rule test in `from_record`: `cap_slot` stays 0 and this goes red.
    #[test]
    fn a_warrant_record_fills_cap_slot_and_parent() {
        let r = crate::Record {
            seq: 3,
            rule: crate::Rule::CapDerive as u8,
            verdict: crate::Verdict::Admit as u8,
            subject: 9,
            n: [warrant_ref(9, 4, 2), warrant_ref(7, 1, 5), 0],
            ts: 0,
        };
        let p = ProvenanceRecord::from_record(&r);
        assert_eq!(p.cap_slot, [warrant_ref(9, 4, 2), 0]);
        assert_eq!(p.parent_cap, [warrant_ref(7, 1, 5), 0]);
        assert_eq!(p.n, [0, 0, 0]);
        let mut s = String::new();
        p.write_line(&mut s).unwrap();
        assert!(s.contains(" cap=") && s.contains(" parent=") && s.contains("cap-derive admit domain=9"), "{s}");
    }

    /// The chain of a refused run-time reservation names the rule, the numbers
    /// by name, the reason and the budget that was available apart, and `-`
    /// for the provenance no call site has yet. **Canary.** Print the third
    /// number whole (drop the `n[2] >> 32` test): the reason line goes red.
    #[test]
    fn the_chain_of_a_refused_reservation() {
        let mut p = ProvenanceRecord::new(crate::Rule::DeadlineAdmission as u8, crate::Verdict::Refuse as u8, 7, [500, 1000, 2 << 32 | 40]);
        p.seq = 12;
        p.clock_ns = 3_000_001_000;
        let mut s = String::new();
        p.write_chain(&mut s).unwrap();
        for want in [
            "decision 12: deadline-admission refuse\n",
            "  rule      deadline-admission\n",
            "  verdict   refuse\n",
            "  subject   tid=7\n",
            "  numbers   runtime_us=500 period_us=1000 available_us=40 reason=2(no-room)\n",
            "  rejected  run the rows (or the task): some row cannot meet its deadline on these CPUs\n",
            "  cap       -\n",
            "  parent    -\n",
            "  row       -\n",
            "  image     -\n",
            "  clock     3000001000 ns (3.000001 s)\n",
        ] {
            assert!(s.contains(want), "missing {want:?} in:\n{s}");
        }
    }

    /// A boot refusal of the same rule has no packed reason: its numbers print
    /// through the rule's table. The provenance prints where it is set.
    #[test]
    fn the_chain_of_a_boot_refusal_and_of_a_warrant() {
        let mut s = String::new();
        ProvenanceRecord::new(crate::Rule::DeadlineAdmission as u8, crate::Verdict::Refuse as u8, 2, [0, 5, 0])
            .write_chain(&mut s)
            .unwrap();
        assert!(s.contains("  subject   cpus=2\n") && s.contains("  numbers   placed=0 rows=5\n"), "{s}");
        s.clear();
        // A refusal that names its row (`DeadlineRefusal::record_row`: row 3).
        ProvenanceRecord::new(crate::Rule::DeadlineAdmission as u8, crate::Verdict::Refuse as u8, 2, [0, 5, 4])
            .write_chain(&mut s)
            .unwrap();
        assert!(s.contains("  numbers   placed=0 rows=5 row+1=4\n"), "{s}");
        s.clear();
        let mut p = ProvenanceRecord::new(crate::Rule::CapDerive as u8, crate::Verdict::Admit as u8, 9, [0, 0, 77]);
        p.cap_slot = [0xAB, 0x1];
        p.parent_cap = [0x5, 0];
        p.topology_row_id = 3;
        p.image_hash_prefix = 0xFEED;
        p.write_chain(&mut s).unwrap();
        assert!(s.contains("  cap       000000000000000100000000000000ab\n"), "{s}");
        assert!(s.contains("  parent    00000000000000000000000000000005\n"), "{s}");
        assert!(s.contains("  row       3\n") && s.contains("  image     000000000000feed\n"), "{s}");
        assert!(s.contains("  numbers   expiry_ns=77\n"), "{s}");
        s.clear();
        ProvenanceRecord::new(99, 0, 0, [0; 3]).write_chain(&mut s).unwrap();
        assert!(s.contains("unknown rule 99"), "{s}");
    }
}
