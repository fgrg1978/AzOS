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
//! `image_hash_prefix`. NOT durable, because there is no room: `warrant`,
//! `parent`, `signer`, `site`, `slack`, `cites`, `node_id`, `present` and the
//! high half of `session_id`. The full form's version ([`FULL_VERSION`]) and the
//! compact one change apart: a full-form field the receipt does not carry
//! leaves the receipt as it was.
//!
//! **Absent is explicit.** `present` says which groups of fields a writer
//! captured ([`PRESENT_CLOCK`] and the bits after it), so a reader tells "not
//! captured" from "captured as 0". A field whose bit is clear is 0 in every
//! form. `rule`, `verdict`, `subject`, `seq` and `n` are always real.
//!
//! **Versions.** Each byte form names its own, `major.minor`: the full form
//! in byte [`OFF_VERSION`] (major in the low nibble, minor in the high one:
//! byte 1 is 1.0), the compact form in every payload's high nibble of byte 3
//! (major in its low two bits, minor in its high two: 1 is 1.0). A reader decodes any minor of its major: it skips
//! the bytes past the length it knows, ignores the reserved ones, and leaves
//! out a compact part it does not know unless the part's number has
//! [`PART_CRITICAL`], which refuses the receipt. Another major is refused with
//! [`ProvError::Version`].
use core::fmt;

/// Size of the full form. Asserted.
pub const SIZE: usize = 152;

/// `present` bits: which groups of fields the writer captured.
pub const PRESENT_CLOCK: u16 = 1 << 0;
/// `slack`, `slack_unit`.
pub const PRESENT_SLACK: u16 = 1 << 1;
/// `warrant`, `parent`.
pub const PRESENT_AUTHORITY: u16 = 1 << 2;
/// `topology_row_id`, `signer`.
pub const PRESENT_ROW: u16 = 1 << 3;
/// `image_hash_prefix`.
pub const PRESENT_IMAGE: u16 = 1 << 4;
/// `session_id`.
pub const PRESENT_BOOT: u16 = 1 << 5;
/// `cite_count`, `cites`.
pub const PRESENT_CITES: u16 = 1 << 6;
/// `site`.
pub const PRESENT_SITE: u16 = 1 << 7;

/// Flight-recorder payload code of the compact base (the receipt).
pub const COMPACT_BASE_CODE: u8 = 0x1B;
/// Flight-recorder payload code of the compact parts after the first.
pub const COMPACT_EXT_CODE: u8 = 0x1C;
/// The compact layout's major.
pub const COMPACT_MAJOR: u8 = 1;
/// The compact layout's minor.
pub const COMPACT_MINOR: u8 = 0;
/// The compact layout's version, in the high nibble of every payload's byte 3.
pub const COMPACT_VERSION: u8 = COMPACT_MINOR << 2 | COMPACT_MAJOR;
/// Set in the number of a compact part a later minor adds that a reader must
/// understand (it would change what the receipt says): one it does not know
/// refuses the receipt. Clear: the reader leaves the part out.
pub const PART_CRITICAL: u8 = 8;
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

/// A cited input sample, as the kernel resolved it when the decision read it
/// (not the issuer's reference: a stamp can be overwritten after the decision).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(C)]
pub struct Cite {
    pub stream: u16,
    pub pad0: u16,
    pub generation: u32,
    pub seq: u32,
    pub pad1: u32,
    pub ts_ns: u64,
}
/// Bytes of one [`Cite`] on the wire.
pub const CITE_SIZE: usize = 24;
const _: () = assert!(core::mem::size_of::<Cite>() == CITE_SIZE);

/// One decision with its provenance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct ProvenanceRecord {
    pub rule: u8,
    pub verdict: u8,
    /// [`FULL_VERSION`].
    pub version: u8,
    /// The unit of `slack` ([`crate::slack::unit`]; 0 none).
    pub slack_unit: u8,
    /// The task id, or a CPU/row count: per rule (`RuleInfo::subject`).
    pub subject: u32,
    /// The decision's id: the sequence number it claimed when it was written
    /// (0: none, the record was never stored).
    pub seq: u64,
    /// The kernel clock when the decision was written, in nanoseconds of
    /// TAI-based monotonic time (`crate::set_clock` plus `crate::set_tai_offset`:
    /// time since boot until PTP or NTP has set the offset); 0 = no clock
    /// installed.
    pub clock_ns: u64,
    pub n: [u64; 3],
    /// The margin of the comparison, in `slack_unit`: for a refusal how much
    /// more the inputs would have had to give for it to be an admission
    /// (`crate::slack`). Set with [`PRESENT_SLACK`] by the sites that compute
    /// one, only with Kconfig `DECISION_SLACK`; the ring and the compact
    /// receipt do not carry it (a receipt keeps the numbers whole, so its slack
    /// is recomputed).
    pub slack: u64,
    /// The capability the decision was about, as [`warrant_ref`]; 0 none.
    pub warrant: u64,
    /// The capability it was derived from, as [`warrant_ref`]; 0 a root or none.
    pub parent: u64,
    /// The first 8 bytes of the subject's image SHA-256, big-endian as a
    /// number. 0 = unknown.
    pub image_hash_prefix: u64,
    /// The boot the record belongs to: the log file serial today, the boot
    /// anchor's first bytes once the log is integrity-chained.
    pub session_id: u64,
    /// The topology row. 0 = none known (row ids are 1-based on the wire).
    pub topology_row_id: u32,
    /// The node of a distributed system. 0 = local.
    pub node_id: u32,
    /// The 1-based topology signer that signed the row or the package; 0 none.
    pub signer: u16,
    /// Which groups of fields were captured (`PRESENT_*`).
    pub present: u16,
    /// Cited samples the decision judged (all of them; two are kept).
    pub cite_count: u8,
    /// Which writer of the rule wrote this record; 0 none.
    pub site: u8,
    /// 0. A reader refuses another value in this version.
    pub reserved: u16,
    pub cites: [Cite; 2],
}
const _: () = assert!(core::mem::size_of::<ProvenanceRecord>() == SIZE);
const _: () = assert!(core::mem::align_of::<ProvenanceRecord>() == 8);
const _: () = assert!(COMPACT_BYTES == 20);
const _: () = assert!(COMPACT_MAJOR < 4 && COMPACT_MINOR < 4 && FULL_MAJOR < 16 && FULL_MINOR < 16);

impl Default for ProvenanceRecord {
    fn default() -> Self {
        Self::new(0, 0, 0, [0; 3])
    }
}

/// Why a record did not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProvError {
    /// Fewer bytes than the form needs.
    Short,
    /// The compact payload's code byte is not the base / extension code.
    Code(u8),
    /// A form of another major: refused before anything in it is decoded.
    /// `form` names the form, the versions are `(major, minor)`.
    Version { form: &'static str, reader: (u8, u8), record: (u8, u8) },
    /// A compact part this reader does not know with [`PART_CRITICAL`] set.
    Critical(u8),
    /// A part belongs to another decision than the head.
    Mismatch,
    /// A part the layout requires is missing (a receipt cut by a reset).
    Incomplete,
    /// The reserved bytes are not 0.
    Reserved,
}

// Wire offsets of the full form. Written out, not `offset_of!`, so a reader
// in another language has them; the test checks them against the struct.
pub const OFF_RULE: usize = 0;
pub const OFF_VERDICT: usize = 1;
pub const OFF_VERSION: usize = 2;
pub const OFF_SLACK_UNIT: usize = 3;
pub const OFF_SUBJECT: usize = 4;
pub const OFF_SEQ: usize = 8;
pub const OFF_CLOCK: usize = 16;
pub const OFF_N: usize = 24;
pub const OFF_SLACK: usize = 48;
pub const OFF_WARRANT: usize = 56;
pub const OFF_PARENT: usize = 64;
pub const OFF_IMAGE: usize = 72;
pub const OFF_SESSION: usize = 80;
pub const OFF_TOPOLOGY_ROW: usize = 88;
pub const OFF_NODE: usize = 92;
pub const OFF_SIGNER: usize = 96;
pub const OFF_PRESENT: usize = 98;
pub const OFF_CITE_COUNT: usize = 100;
pub const OFF_SITE: usize = 101;
pub const OFF_RESERVED: usize = 102;
pub const OFF_CITES: usize = 104;

/// The full form's major.
pub const FULL_MAJOR: u8 = 1;
/// The full form's minor.
pub const FULL_MINOR: u8 = 0;
/// The full form's version, byte [`OFF_VERSION`].
pub const FULL_VERSION: u8 = FULL_MINOR << 4 | FULL_MAJOR;

/// The surface name of the full form, in a [`ProvError::Version`].
pub const FULL_FORM: &str = "decision/full";
/// The surface name of the compact form, in a [`ProvError::Version`].
pub const COMPACT_FORM: &str = "decision/compact";

/// Words of the word form: the full form's bytes as little-endian words.
pub const WORDS: usize = SIZE / 8;
const _: () = assert!(WORDS == 19 && SIZE % 8 == 0);

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn get16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn get32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
fn get64(b: &[u8], at: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(a)
}

impl Cite {
    fn put(&self, b: &mut [u8], at: usize) {
        put16(b, at, self.stream);
        put16(b, at + 2, self.pad0);
        put32(b, at + 4, self.generation);
        put32(b, at + 8, self.seq);
        put32(b, at + 12, self.pad1);
        put64(b, at + 16, self.ts_ns);
    }
    fn get(b: &[u8], at: usize) -> Self {
        Self {
            stream: get16(b, at),
            pad0: get16(b, at + 2),
            generation: get32(b, at + 4),
            seq: get32(b, at + 8),
            pad1: get32(b, at + 12),
            ts_ns: get64(b, at + 16),
        }
    }
}

impl ProvenanceRecord {
    /// A record with every group not captured.
    pub const fn new(rule: u8, verdict: u8, subject: u32, n: [u64; 3]) -> Self {
        Self {
            rule,
            verdict,
            version: FULL_VERSION,
            slack_unit: 0,
            subject,
            seq: 0,
            clock_ns: 0,
            n,
            slack: 0,
            warrant: 0,
            parent: 0,
            image_hash_prefix: 0,
            session_id: 0,
            topology_row_id: 0,
            node_id: 0,
            signer: 0,
            present: 0,
            cite_count: 0,
            site: 0,
            reserved: 0,
            cites: [Cite { stream: 0, pad0: 0, generation: 0, seq: 0, pad1: 0, ts_ns: 0 }; 2],
        }
    }

    /// The ring's record, widened. The warrant rules (`Rule::CapDerive`,
    /// `Rule::CapRevoke`) carry the capability and its parent as packed
    /// references ([`warrant_ref`]) in their first two numbers; those become
    /// `warrant` and `parent` and leave `n[0]`, `n[1]` 0. Every other group
    /// is not captured.
    pub fn from_record(r: &crate::Record) -> Self {
        let mut p = Self::new(r.rule, r.verdict, r.subject, r.n);
        p.seq = r.seq;
        p.set_clock(crate::ticks_to_tai_ns(r.ts));
        if r.rule == crate::Rule::CapDerive as u8 || r.rule == crate::Rule::CapRevoke as u8 {
            p.set_authority(r.n[0], r.n[1]);
            p.n[0] = 0;
            p.n[1] = 0;
        }
        p
    }

    /// Store the clock and mark it captured; 0 (no clock installed) is not.
    pub fn set_clock(&mut self, ns: u64) {
        self.clock_ns = ns;
        if ns != 0 {
            self.present |= PRESENT_CLOCK;
        }
    }

    pub fn set_authority(&mut self, warrant: u64, parent: u64) {
        self.warrant = warrant;
        self.parent = parent;
        self.present |= PRESENT_AUTHORITY;
    }

    pub fn set_row(&mut self, topology_row_id: u32, signer: u16) {
        self.topology_row_id = topology_row_id;
        self.signer = signer;
        self.present |= PRESENT_ROW;
    }

    pub fn set_image(&mut self, prefix: u64) {
        self.image_hash_prefix = prefix;
        self.present |= PRESENT_IMAGE;
    }

    pub fn set_boot(&mut self, session_id: u64) {
        self.session_id = session_id;
        self.present |= PRESENT_BOOT;
    }

    pub fn set_site(&mut self, site: u8) {
        self.site = site;
        self.present |= PRESENT_SITE;
    }

    pub fn set_slack(&mut self, unit: u8, slack: u64) {
        self.slack_unit = unit;
        self.slack = slack;
        self.present |= PRESENT_SLACK;
    }

    pub fn to_bytes(&self) -> [u8; SIZE] {
        let mut b = [0u8; SIZE];
        b[OFF_RULE] = self.rule;
        b[OFF_VERDICT] = self.verdict;
        b[OFF_VERSION] = FULL_VERSION;
        b[OFF_SLACK_UNIT] = self.slack_unit;
        put32(&mut b, OFF_SUBJECT, self.subject);
        put64(&mut b, OFF_SEQ, self.seq);
        put64(&mut b, OFF_CLOCK, self.clock_ns);
        for i in 0..3 {
            put64(&mut b, OFF_N + 8 * i, self.n[i]);
        }
        put64(&mut b, OFF_SLACK, self.slack);
        put64(&mut b, OFF_WARRANT, self.warrant);
        put64(&mut b, OFF_PARENT, self.parent);
        put64(&mut b, OFF_IMAGE, self.image_hash_prefix);
        put64(&mut b, OFF_SESSION, self.session_id);
        put32(&mut b, OFF_TOPOLOGY_ROW, self.topology_row_id);
        put32(&mut b, OFF_NODE, self.node_id);
        put16(&mut b, OFF_SIGNER, self.signer);
        put16(&mut b, OFF_PRESENT, self.present);
        b[OFF_CITE_COUNT] = self.cite_count;
        b[OFF_SITE] = self.site;
        put16(&mut b, OFF_RESERVED, self.reserved);
        for i in 0..2 {
            self.cites[i].put(&mut b, OFF_CITES + CITE_SIZE * i);
        }
        b
    }

    /// The word form: the full form's bytes as little-endian words, so word
    /// `k` is bytes `8k..8k+8` of [`Self::to_bytes`].
    pub fn to_words(&self) -> [u64; WORDS] {
        const _: () = assert!(
            OFF_SUBJECT == 4 && OFF_SEQ == 8 && OFF_CLOCK == 16 && OFF_N == 24 && OFF_SLACK == 48
                && OFF_WARRANT == 56 && OFF_PARENT == 64 && OFF_IMAGE == 72 && OFF_SESSION == 80
                && OFF_TOPOLOGY_ROW == 88 && OFF_NODE == 92 && OFF_SIGNER == 96 && OFF_PRESENT == 98
                && OFF_CITE_COUNT == 100 && OFF_SITE == 101 && OFF_RESERVED == 102 && OFF_CITES == 104
                && CITE_SIZE == 24
        );
        let mut w = [0u64; WORDS];
        w[0] = self.rule as u64
            | (self.verdict as u64) << 8
            | (FULL_VERSION as u64) << 16
            | (self.slack_unit as u64) << 24
            | (self.subject as u64) << 32;
        w[1] = self.seq;
        w[2] = self.clock_ns;
        w[3] = self.n[0];
        w[4] = self.n[1];
        w[5] = self.n[2];
        w[6] = self.slack;
        w[7] = self.warrant;
        w[8] = self.parent;
        w[9] = self.image_hash_prefix;
        w[10] = self.session_id;
        w[11] = if cfg!(feature = "prov-words-swap-canary") {
            self.node_id as u64 | (self.topology_row_id as u64) << 32
        } else {
            self.topology_row_id as u64 | (self.node_id as u64) << 32
        };
        w[12] = self.signer as u64
            | (self.present as u64) << 16
            | (self.cite_count as u64) << 32
            | (self.site as u64) << 40
            | (self.reserved as u64) << 48;
        for (i, c) in self.cites.iter().enumerate() {
            let at = 13 + 3 * i;
            w[at] = c.stream as u64 | (c.pad0 as u64) << 16 | (c.generation as u64) << 32;
            w[at + 1] = c.seq as u64 | (c.pad1 as u64) << 32;
            w[at + 2] = c.ts_ns;
        }
        w
    }

    /// The record a word form means ([`Self::to_words`] undone). Not
    /// validated: the words are the journal's own, written by this build.
    pub fn from_words(w: &[u64; WORDS]) -> Self {
        let mut b = [0u8; SIZE];
        for (k, v) in w.iter().enumerate() {
            put64(&mut b, 8 * k, *v);
        }
        let mut p = Self::decode(&b);
        p.reserved = 0;
        p
    }

    fn decode(b: &[u8]) -> Self {
        Self {
            rule: b[OFF_RULE],
            verdict: b[OFF_VERDICT],
            version: b[OFF_VERSION],
            slack_unit: b[OFF_SLACK_UNIT],
            subject: get32(b, OFF_SUBJECT),
            seq: get64(b, OFF_SEQ),
            clock_ns: get64(b, OFF_CLOCK),
            n: [get64(b, OFF_N), get64(b, OFF_N + 8), get64(b, OFF_N + 16)],
            slack: get64(b, OFF_SLACK),
            warrant: get64(b, OFF_WARRANT),
            parent: get64(b, OFF_PARENT),
            image_hash_prefix: get64(b, OFF_IMAGE),
            session_id: get64(b, OFF_SESSION),
            topology_row_id: get32(b, OFF_TOPOLOGY_ROW),
            node_id: get32(b, OFF_NODE),
            signer: get16(b, OFF_SIGNER),
            present: get16(b, OFF_PRESENT),
            cite_count: b[OFF_CITE_COUNT],
            site: b[OFF_SITE],
            reserved: get16(b, OFF_RESERVED),
            cites: [Cite::get(b, OFF_CITES), Cite::get(b, OFF_CITES + CITE_SIZE)],
        }
    }

    /// Decode the full form: its first [`SIZE`] bytes (the rest is a later
    /// minor's). Another major is refused; a reserved field that is not 0 is
    /// refused only at this reader's own minor (a later one may use it).
    pub fn from_bytes(b: &[u8]) -> Result<Self, ProvError> {
        if b.len() < SIZE || (cfg!(feature = "canary-decision-exact-length") && b.len() != SIZE) {
            return Err(ProvError::Short);
        }
        let v = b[OFF_VERSION];
        if !cfg!(feature = "provenance-version-skip-canary") {
            check_version(FULL_FORM, (FULL_MAJOR, FULL_MINOR), (v & 0xF, v >> 4))?;
        }
        let mut p = Self::decode(b);
        if p.reserved != 0 && v >> 4 == FULL_MINOR {
            return Err(ProvError::Reserved);
        }
        // A later minor decodes to this layout: its minor and reserved bytes are not kept.
        p.version = FULL_VERSION;
        p.reserved = 0;
        Ok(p)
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
            compact_version(b)?;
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
                0 => return Err(ProvError::Code(b[0])),
                _ if part & PART_CRITICAL != 0 && !cfg!(feature = "canary-decision-critical-skipped") => {
                    return Err(ProvError::Critical(part))
                }
                _ => continue,
            }
            seen |= 1 << part;
        }
        if seen & 0b1110 != 0b1110 {
            return Err(ProvError::Incomplete);
        }
        p.seq = seq_hi << 32 | key as u64;
        // What the receipt carried is captured; the parts left it as 0 values.
        let (clock, boot, row, image) = (p.clock_ns, p.session_id, p.topology_row_id, p.image_hash_prefix);
        p.set_clock(clock);
        if boot != 0 {
            p.set_boot(boot);
        }
        if row != 0 {
            p.set_row(row, 0);
        }
        if image != 0 {
            p.set_image(image);
        }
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

    fn is_binding(&self) -> bool {
        self.rule == crate::Rule::Placement as u8 && (self.n[0] >> 16) as u8 == crate::PLACEMENT_BOUND
    }

    /// The name this record's writer uses out of a `first|second` pair.
    fn alt(&self, s: &'static str) -> &'static str {
        match s.split_once('|') {
            Some((first, second)) => {
                if self.is_rt_refusal() || self.is_binding() {
                    second
                } else {
                    first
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
        if self.present & PRESENT_AUTHORITY != 0 {
            write!(w, " warrant={:016x} parent={:016x}", self.warrant, self.parent)?;
        }
        if self.topology_row_id != 0 {
            write!(w, " row={}", self.topology_row_id)?;
        }
        if self.signer != 0 {
            write!(w, " signer={}", self.signer)?;
        }
        if self.present & PRESENT_SITE != 0 {
            write!(w, " site={}", self.site)?;
        }
        if self.present & PRESENT_SLACK != 0 {
            write!(w, " slack={}{}", self.slack, crate::slack::unit_name(self.slack_unit))?;
        }
        if self.image_hash_prefix != 0 {
            write!(w, " image={:016x}", self.image_hash_prefix)?;
        }
        if self.node_id != 0 {
            write!(w, " node={}", self.node_id)?;
        }
        if self.session_id != 0 {
            write!(w, " session={}", self.session_id)?;
        }
        if self.clock_ns != 0 {
            write!(w, " clock={}", self.clock_ns)?;
        }
        let yes = self.verdict == crate::Verdict::Admit as u8 || self.verdict == crate::Verdict::Place as u8;
        write!(w, " rejected=\"{}\"\n", self.alt(if yes { info.rejected_if_yes } else { info.rejected_if_no }))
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
        write!(w, "  rejected  {}\n", self.alt(if yes { info.rejected_if_yes } else { info.rejected_if_no }))?;
        let hex = |w: &mut dyn fmt::Write, name: &str, on: bool, v: u64| -> fmt::Result {
            if on {
                write!(w, "  {:<9} {:016x}\n", name, v)
            } else {
                write!(w, "  {:<9} -\n", name)
            }
        };
        let authority = self.present & PRESENT_AUTHORITY != 0;
        hex(w, "warrant", authority, self.warrant)?;
        hex(w, "parent", authority, self.parent)?;
        if self.present & PRESENT_ROW == 0 && self.topology_row_id == 0 {
            write!(w, "  row       -\n")?;
        } else if self.signer == 0 {
            write!(w, "  row       {}\n", self.topology_row_id)?;
        } else if self.topology_row_id == 0 {
            write!(w, "  row       - signer {}\n", self.signer)?;
        } else {
            write!(w, "  row       {} signer {}\n", self.topology_row_id, self.signer)?;
        }
        if self.present & PRESENT_SITE == 0 {
            write!(w, "  site      -\n")?;
        } else {
            write!(w, "  site      {}\n", self.site)?;
        }
        if self.present & PRESENT_SLACK == 0 {
            write!(w, "  slack     -\n")?;
        } else {
            write!(w, "  slack     {}{}\n", self.slack, crate::slack::unit_name(self.slack_unit))?;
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
/// payload's part number. `None`: not a compact payload of this major.
pub fn compact_key(b: &[u8]) -> Option<((u8, u8, u32), u8)> {
    if b.len() < COMPACT_BYTES || (b[0] != COMPACT_BASE_CODE && b[0] != COMPACT_EXT_CODE) || compact_version(b).is_err() {
        return None;
    }
    Some(((b[1], b[2], get32(b, 4)), b[3] & 0xF))
}

fn check_version(form: &'static str, reader: (u8, u8), record: (u8, u8)) -> Result<(), ProvError> {
    let other = if cfg!(feature = "canary-decision-exact-version") { record != reader } else { record.0 != reader.0 };
    if other && !cfg!(feature = "canary-decision-any-major") {
        return Err(ProvError::Version { form, reader, record });
    }
    Ok(())
}

/// A compact payload's version against this reader's.
fn compact_version(b: &[u8]) -> Result<(), ProvError> {
    let v = b[3] >> 4;
    check_version(COMPACT_FORM, (COMPACT_MAJOR, COMPACT_MINOR), (v & 3, v >> 2))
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
        let mut p = ProvenanceRecord::new(4, 3, 0x0A0B_0C0D, [0xC1, 0xC2, 0xC3]);
        p.seq = 0x1111_2222_3333_4444;
        p.slack_unit = 2;
        p.slack = 0x51AC;
        p.warrant = 0x01;
        p.parent = 0x03;
        p.topology_row_id = 0x55;
        p.node_id = 0x66;
        p.signer = 0x77;
        p.image_hash_prefix = 0x7777_8888_9999_AAAA;
        p.session_id = 0xBBBB;
        p.clock_ns = 0xDDDD_EEEE;
        p.present = 0x00FF;
        p.cite_count = 3;
        p.site = 9;
        p.cites[0] = Cite { stream: 1, pad0: 0, generation: 2, seq: 3, pad1: 0, ts_ns: 0xAAAA_BBBB_CCCC };
        p.cites[1] = Cite { stream: 4, pad0: 0, generation: 5, seq: 6, pad1: 0, ts_ns: 0x1234 };
        p
    }

    /// **Canary.** Change `SIZE` or add a field: the const assert does not
    /// compile (a build error is the red).
    #[test]
    fn round_trip_every_field() {
        let p = full();
        assert_eq!(ProvenanceRecord::from_bytes(&p.to_bytes()), Ok(p));
        assert_eq!(ProvenanceRecord::from_words(&p.to_words()), p);
    }

    /// Each field at its documented offset (the table of the design). **Canary.**
    /// Swap two `put*` calls in `to_bytes`: the offset the assertion names goes red.
    #[test]
    fn fields_sit_at_their_offsets() {
        let b = full().to_bytes();
        assert_eq!((b[OFF_RULE], b[OFF_VERDICT], b[OFF_VERSION], b[OFF_SLACK_UNIT]), (4, 3, FULL_VERSION, 2));
        assert_eq!(get32(&b, OFF_SUBJECT), 0x0A0B_0C0D);
        assert_eq!(get64(&b, OFF_SEQ), 0x1111_2222_3333_4444);
        assert_eq!(get64(&b, OFF_CLOCK), 0xDDDD_EEEE);
        assert_eq!((get64(&b, OFF_N), get64(&b, OFF_N + 8), get64(&b, OFF_N + 16)), (0xC1, 0xC2, 0xC3));
        assert_eq!(get64(&b, OFF_SLACK), 0x51AC);
        assert_eq!((get64(&b, OFF_WARRANT), get64(&b, OFF_PARENT)), (1, 3));
        assert_eq!(get64(&b, OFF_IMAGE), 0x7777_8888_9999_AAAA);
        assert_eq!(get64(&b, OFF_SESSION), 0xBBBB);
        assert_eq!((get32(&b, OFF_TOPOLOGY_ROW), get32(&b, OFF_NODE)), (0x55, 0x66));
        assert_eq!((get16(&b, OFF_SIGNER), get16(&b, OFF_PRESENT)), (0x77, 0xFF));
        assert_eq!((b[OFF_CITE_COUNT], b[OFF_SITE], get16(&b, OFF_RESERVED)), (3, 9, 0));
        assert_eq!((get16(&b, OFF_CITES), get32(&b, OFF_CITES + 4), get32(&b, OFF_CITES + 8)), (1, 2, 3));
        assert_eq!(get64(&b, OFF_CITES + 16), 0xAAAA_BBBB_CCCC);
        assert_eq!((get16(&b, OFF_CITES + CITE_SIZE), get64(&b, OFF_CITES + CITE_SIZE + 16)), (4, 0x1234));
        assert_eq!(OFF_CITES + 2 * CITE_SIZE, SIZE);
        // The wire offsets are the struct's.
        let off = core::mem::offset_of;
        assert_eq!(off!(ProvenanceRecord, version), OFF_VERSION);
        assert_eq!(off!(ProvenanceRecord, slack_unit), OFF_SLACK_UNIT);
        assert_eq!(off!(ProvenanceRecord, subject), OFF_SUBJECT);
        assert_eq!(off!(ProvenanceRecord, seq), OFF_SEQ);
        assert_eq!(off!(ProvenanceRecord, clock_ns), OFF_CLOCK);
        assert_eq!(off!(ProvenanceRecord, n), OFF_N);
        assert_eq!(off!(ProvenanceRecord, slack), OFF_SLACK);
        assert_eq!(off!(ProvenanceRecord, warrant), OFF_WARRANT);
        assert_eq!(off!(ProvenanceRecord, parent), OFF_PARENT);
        assert_eq!(off!(ProvenanceRecord, image_hash_prefix), OFF_IMAGE);
        assert_eq!(off!(ProvenanceRecord, session_id), OFF_SESSION);
        assert_eq!(off!(ProvenanceRecord, topology_row_id), OFF_TOPOLOGY_ROW);
        assert_eq!(off!(ProvenanceRecord, node_id), OFF_NODE);
        assert_eq!(off!(ProvenanceRecord, signer), OFF_SIGNER);
        assert_eq!(off!(ProvenanceRecord, present), OFF_PRESENT);
        assert_eq!(off!(ProvenanceRecord, cite_count), OFF_CITE_COUNT);
        assert_eq!(off!(ProvenanceRecord, site), OFF_SITE);
        assert_eq!(off!(ProvenanceRecord, reserved), OFF_RESERVED);
        assert_eq!(off!(ProvenanceRecord, cites), OFF_CITES);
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
        assert_eq!((q.warrant, q.parent, q.node_id, q.signer, q.site, q.slack, q.cite_count), (0, 0, 0, 0, 0, 0, 0));
        assert_eq!(q.present, PRESENT_CLOCK | PRESENT_BOOT | PRESENT_ROW | PRESENT_IMAGE, "what the receipt carried is captured");
    }

    /// No image part when there is no image; the order of the parts does not
    /// matter to the reader.
    #[test]
    fn no_image_part_without_an_image() {
        let mut p = ProvenanceRecord::new(1, 1, 7, [5, 6, 7]);
        p.seq = 9;
        p.warrant = 9; // not durable: does not call for a part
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
        assert!(matches!(ProvenanceRecord::from_compact(&[&v1[..]]), Err(ProvError::Version { record: (1, 0), .. })));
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
        for k in [" warrant=", " parent=", " row=", " signer=", " site=", " slack=", " image=", " node=", " session="] {
            assert!(!s.contains(k), "{k} printed for a record without it: {s}");
        }
        p.set_authority(0xAB, 0x1);
        p.topology_row_id = 3;
        p.image_hash_prefix = 0xFEED;
        s.clear();
        p.write_line(&mut s).unwrap();
        assert!(s.contains(" warrant=00000000000000ab parent=0000000000000001"), "{s}");
        assert!(s.contains(" row=3 image=000000000000feed rejected="), "{s}");
        p.clock_ns = 1234;
        s.clear();
        p.write_line(&mut s).unwrap();
        assert!(s.contains(" image=000000000000feed clock=1234 rejected="), "{s}");
    }

    /// A warrant record widens into the provenance fields. **Canary.** Skip
    /// the rule test in `from_record`: `warrant` stays 0 and this goes red.
    #[test]
    fn a_warrant_record_fills_warrant_and_parent() {
        let r = crate::Record {
            seq: 3,
            rule: crate::Rule::CapDerive as u8,
            verdict: crate::Verdict::Admit as u8,
            subject: 9,
            n: [warrant_ref(9, 4, 2), warrant_ref(7, 1, 5), 0],
            ts: 0,
        };
        let p = ProvenanceRecord::from_record(&r);
        assert_eq!((p.warrant, p.parent), (warrant_ref(9, 4, 2), warrant_ref(7, 1, 5)));
        assert_eq!(p.present & PRESENT_AUTHORITY, PRESENT_AUTHORITY);
        assert_eq!(p.n, [0, 0, 0]);
        let mut s = String::new();
        p.write_line(&mut s).unwrap();
        assert!(s.contains(" warrant=") && s.contains(" parent=") && s.contains("cap-derive admit domain=9"), "{s}");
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
            "  warrant   -\n",
            "  parent    -\n",
            "  row       -\n",
            "  site      -\n",
            "  slack     -\n",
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
        p.set_authority(0xAB, 0x5);
        p.set_row(3, 2);
        p.image_hash_prefix = 0xFEED;
        p.write_chain(&mut s).unwrap();
        assert!(s.contains("  warrant   00000000000000ab\n"), "{s}");
        assert!(s.contains("  parent    0000000000000005\n"), "{s}");
        assert!(s.contains("  row       3 signer 2\n") && s.contains("  image     000000000000feed\n"), "{s}");
        assert!(s.contains("  numbers   expiry_ns=77\n"), "{s}");
        s.clear();
        ProvenanceRecord::new(99, 0, 0, [0; 3]).write_chain(&mut s).unwrap();
        assert!(s.contains("unknown rule 99"), "{s}");
    }
}
