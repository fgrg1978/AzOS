// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Provenance on a [`crate::Record`]: full form ([`SIZE`] bytes), word form ([`WORDS`] words), and a compact receipt of
//! 20-byte payloads. The full and word forms preserve `present`, which distinguishes a captured zero from an absent
//! field. The compact decoder infers presence from nonzero values. Compact keeps each number whole and
//! drops warrant, parent, signer, site, slack, cites, node_id, and the high half of `session_id`.
//! A reader accepts any minor of its major and skips bytes or parts it does not know, unless the part number has
//! [`PART_CRITICAL`]. Another major is [`ProvError::Version`]. The full and compact versions move separately.
use core::fmt;

/// Size of the full form. Asserted.
pub const SIZE: usize = 160;
/// Size of the full form at minor 0, which has no `launch`.
pub const SIZE_MINOR_0: usize = 152;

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
/// `launch`.
pub const PRESENT_LAUNCH: u16 = 1 << 8;

/// Flight-recorder payload code of the compact base (the receipt).
pub const COMPACT_BASE_CODE: u8 = 0x1B;
/// Flight-recorder payload code of the compact parts after the first.
pub const COMPACT_EXT_CODE: u8 = 0x1C;
/// The compact layout's major.
pub const COMPACT_MAJOR: u8 = 1;
/// The compact layout's minor.
pub const COMPACT_MINOR: u8 = 1;
/// The compact layout's version, in the high nibble of every payload's byte 3.
pub const COMPACT_VERSION: u8 = COMPACT_MINOR << 2 | COMPACT_MAJOR;
/// Who caused the decision. Closed list: the renderer sets an element's origin from the capability label it arrived by, never from a claim of the app.
pub mod origin {
    pub const UNSET: u8 = 0;
    pub const USER_TOUCH: u8 = 1;
    pub const USER_KEY: u8 = 2;
    pub const VOICE: u8 = 3;
    pub const APP: u8 = 4;
    pub const AGENT_COMPOSED: u8 = 5;
    pub const EXTERNAL: u8 = 6;
    pub const LAST: u8 = EXTERNAL;
}

/// Sensitivity of the content a record points to. The record itself holds no content.
pub mod tier {
    pub const NONE: u8 = 0;
    pub const ROUTINE: u8 = 1;
    pub const PERSONAL: u8 = 2;
    pub const SECRET: u8 = 3;
    pub const LAST: u8 = SECRET;
}

/// A later minor's part with this bit set refuses the receipt; otherwise the reader skips that part.
pub const PART_CRITICAL: u8 = 8;
/// Payloads of one compact receipt, at most (the image and launch parts are optional).
pub const COMPACT_PARTS_MAX: usize = 6;
const PART_N1: u8 = 1;
const PART_N2: u8 = 2;
const PART_CLOCK: u8 = 3;
const PART_IMAGE: u8 = 4;
const PART_LAUNCH: u8 = 5;
/// Flight-recorder payload size (`azos_actuation::logger::LOG_PAYLOAD_BYTES`, asserted equal there).
pub const COMPACT_BYTES: usize = 20;

/// Bits `warrant_ref` keeps for the slot. A receipt names a capability in 64 bits (domain key 32, slot 16,
/// generation 16): a handle whose slot field is wider could not be named in it without a new layout, and a
/// narrowed slot would name another capability's revocation.
pub const WARRANT_SLOT_BITS: u32 = 16;
const _: () = assert!(WARRANT_SLOT_BITS == u16::BITS);

/// Domain key in the high 32 bits, slot in 16..32, generation in the low 16.
/// 0 names nothing (a root warrant's parent).
pub const fn warrant_ref(domain_key: u32, slot: u16, generation: u16) -> u64 {
    (domain_key as u64) << 32 | (slot as u64) << 16 | generation as u64
}

/// The sample the kernel resolved at decision time. The issuer's stamp can be overwritten later.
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
    /// Sequence claimed at write time. 0 means the record was never stored.
    pub seq: u64,
    /// TAI monotonic nanoseconds (`set_clock` plus `set_tai_offset`), or time since boot until the wall clock is set. 0
    /// means no clock.
    pub clock_ns: u64,
    pub n: [u64; 3],
    /// Comparison margin in `slack_unit`, captured with `DECISION_SLACK`. The ring and compact receipt omit it.
    pub slack: u64,
    /// The capability the decision was about, as [`warrant_ref`]; 0 none.
    pub warrant: u64,
    /// The capability it was derived from, as [`warrant_ref`]; 0 a root or none.
    pub parent: u64,
    /// First 8 bytes of the subject image SHA-256, big-endian. 0 means unknown.
    pub image_hash_prefix: u64,
    /// Which boot: the log file serial, or the boot anchor's first bytes when the log is chained.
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
    pub origin: u8,
    /// Sensitivity of the content the record points to, one of [`tier`].
    pub tier: u8,
    pub cites: [Cite; 2],
    /// The launch the subject was, for equality only ([`crate::launch`]); 0 a subject of no Domain, or one already gone.
    pub launch: u64,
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
    /// The compact payload has an unknown code or uses the wrong code for its part number.
    Code(u8),
    /// Another major, refused before decode. `form` names it; versions are `(major, minor)`.
    Version { form: &'static str, reader: (u8, u8), record: (u8, u8) },
    /// A compact part this reader does not know with [`PART_CRITICAL`] set.
    Critical(u8),
    /// A part belongs to another decision than the head.
    Mismatch,
    /// A part the layout requires is missing (a receipt cut by a reset).
    Incomplete,
    /// `origin` is not in the closed list [`origin`].
    Origin(u8),
    /// `tier` is not in the closed list [`tier`].
    Tier(u8),
}

// Full-form offsets, written out so another language can read them. The test checks them against the struct.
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
pub const OFF_ORIGIN: usize = 102;
pub const OFF_TIER: usize = 103;
pub const OFF_CITES: usize = 104;
pub const OFF_LAUNCH: usize = SIZE_MINOR_0;

/// The full form's major.
pub const FULL_MAJOR: u8 = 1;
/// The full form's minor.
pub const FULL_MINOR: u8 = 1;
/// The full form's version, byte [`OFF_VERSION`].
pub const FULL_VERSION: u8 = FULL_MINOR << 4 | FULL_MAJOR;

/// The surface name of the full form, in a [`ProvError::Version`].
pub const FULL_FORM: &str = "decision/full";
/// The surface name of the compact form, in a [`ProvError::Version`].
pub const COMPACT_FORM: &str = "decision/compact";

/// Words of the word form: the full form's bytes as little-endian words.
pub const WORDS: usize = SIZE / 8;
const _: () = assert!(WORDS == 20 && SIZE % 8 == 0);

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
            origin: 0,
            tier: 0,
            cites: [Cite { stream: 0, pad0: 0, generation: 0, seq: 0, pad1: 0, ts_ns: 0 }; 2],
            launch: 0,
        }
    }

    /// Widen a ring record. `CapDerive` and `CapRevoke` pack [`warrant_ref`]s in `n[0]` and `n[1]`; those move to
    /// `warrant` and `parent`.
    pub fn from_record(r: &crate::Record) -> Self {
        let mut p = Self::new(r.rule, r.verdict, r.subject, r.n);
        p.seq = r.seq;
        p.set_clock(crate::ticks_to_tai_ns(r.ts));
        p.set_launch(r.launch);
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

    /// Store the launch and mark it captured; 0 (none is known) is not.
    pub fn set_launch(&mut self, launch: u64) {
        self.launch = launch;
        if launch != 0 {
            self.present |= PRESENT_LAUNCH;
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
        b[OFF_ORIGIN] = self.origin;
        b[OFF_TIER] = self.tier;
        for i in 0..2 {
            self.cites[i].put(&mut b, OFF_CITES + CITE_SIZE * i);
        }
        put64(&mut b, OFF_LAUNCH, self.launch);
        b
    }

    /// Little-endian words of [`Self::to_bytes`]: word `k` is bytes `8k..8k+8`.
    pub fn to_words(&self) -> [u64; WORDS] {
        const _: () = assert!(
            OFF_SUBJECT == 4 && OFF_SEQ == 8 && OFF_CLOCK == 16 && OFF_N == 24 && OFF_SLACK == 48
                && OFF_WARRANT == 56 && OFF_PARENT == 64 && OFF_IMAGE == 72 && OFF_SESSION == 80
                && OFF_TOPOLOGY_ROW == 88 && OFF_NODE == 92 && OFF_SIGNER == 96 && OFF_PRESENT == 98
                && OFF_CITE_COUNT == 100 && OFF_SITE == 101 && OFF_ORIGIN == 102 && OFF_TIER == 103 && OFF_CITES == 104
                && CITE_SIZE == 24 && OFF_LAUNCH == 152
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
            | (self.origin as u64) << 48
            | (self.tier as u64) << 56;
        for (i, c) in self.cites.iter().enumerate() {
            let at = 13 + 3 * i;
            w[at] = c.stream as u64 | (c.pad0 as u64) << 16 | (c.generation as u64) << 32;
            w[at + 1] = c.seq as u64 | (c.pad1 as u64) << 32;
            w[at + 2] = c.ts_ns;
        }
        w[OFF_LAUNCH / 8] = self.launch;
        w
    }

    /// [`Self::to_words`] undone, version unchecked: the journal wrote these words in this build.
    pub fn from_words(w: &[u64; WORDS]) -> Self {
        let mut b = [0u8; SIZE];
        for (k, v) in w.iter().enumerate() {
            put64(&mut b, 8 * k, *v);
        }
        let mut p = Self::decode(&b);
        p.unset_unknown_labels();
        p
    }

    /// An origin or tier outside its closed list reads as unset, never as a label this reader does not know.
    fn unset_unknown_labels(&mut self) {
        if self.origin > origin::LAST || self.tier > tier::LAST {
            (self.origin, self.tier) = (origin::UNSET, tier::NONE);
        }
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
            origin: b[OFF_ORIGIN],
            tier: b[OFF_TIER],
            cites: [Cite::get(b, OFF_CITES), Cite::get(b, OFF_CITES + CITE_SIZE)],
            launch: get64(b, OFF_LAUNCH),
        }
    }

    /// First [`SIZE`] bytes, or [`SIZE_MINOR_0`] of a minor-0 record, whose launch is not known. Another major is refused; an origin or
    /// tier outside its list is refused only up to this minor.
    pub fn from_bytes(b: &[u8]) -> Result<Self, ProvError> {
        if b.len() < SIZE_MINOR_0 || (cfg!(feature = "canary-decision-exact-length") && b.len() != SIZE) {
            return Err(ProvError::Short);
        }
        let v = b[OFF_VERSION];
        if !cfg!(feature = "provenance-version-skip-canary") {
            check_version(FULL_FORM, (FULL_MAJOR, FULL_MINOR), (v & 0xF, v >> 4))?;
        }
        let own = if v >> 4 == 0 { SIZE_MINOR_0 } else { SIZE };
        let mut whole = [0u8; SIZE];
        whole[..own].copy_from_slice(b.get(..own).ok_or(ProvError::Short)?);
        let mut p = Self::decode(&whole);
        if v >> 4 <= FULL_MINOR {
            if p.origin > origin::LAST {
                return Err(ProvError::Origin(p.origin));
            }
            if p.tier > tier::LAST {
                return Err(ProvError::Tier(p.tier));
            }
        }
        p.version = FULL_VERSION;
        p.unset_unknown_labels();
        Ok(p)
    }

    /// A safety refusal, or a report that the recorder lost one (the lost rule is `n[0]`).
    pub fn is_safety(&self) -> bool {
        let lost = if self.is_recorder_loss_report() { self.n[0] as u8 } else { self.rule };
        crate::rule_code_is_safety(lost)
    }

    /// A [`crate::Rule::RefusalLimited`] report counting denials the per-window bound suppressed. `subject` is the denial kind.
    pub fn is_window_report(&self) -> bool {
        self.rule == crate::Rule::RefusalLimited as u8 && self.n[2] == crate::LIMITED_BY_WINDOW
    }

    /// A [`crate::Rule::RefusalLimited`] report of refusals the recorder could not store.
    pub fn is_recorder_loss_report(&self) -> bool {
        self.rule == crate::Rule::RefusalLimited as u8 && self.n[2] == crate::LIMITED_BY_RECORDER
    }

    /// Four compact payloads, plus an image part when `image_hash_prefix` is set and a launch part when `launch` is. The recorder queues them as one unit.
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
        if me.launch != 0 {
            let mut p = part_header(COMPACT_EXT_CODE, me, PART_LAUNCH, key);
            put64(&mut p, 8, me.launch);
            c.push(p);
        }
        c
    }

    /// Payloads of one receipt, in any order. The head and parts 1..=3 are required; the image and launch parts are not.
    /// A foreign payload is [`ProvError::Mismatch`]. Fields the receipt does not carry come back 0.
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
            if b[0] == COMPACT_BASE_CODE {
                if b[3] & 0xF != 0 {
                    return Err(ProvError::Code(b[0]));
                }
                if head.replace(*b).is_some() {
                    return Err(ProvError::Mismatch);
                }
            }
        }
        let head = head.ok_or(ProvError::Incomplete)?;
        let (rule, verdict, key) = (head[1], head[2], get32(head, 4));
        let mut p = Self::new(rule, verdict, get32(head, 8), [get64(head, 12), 0, 0]);
        let mut seen = 0u16;
        let mut seq_hi = 0u64;
        for b in parts {
            if b[0] == COMPACT_BASE_CODE {
                continue;
            }
            if b[1] != rule || b[2] != verdict || get32(b, 4) != key {
                return Err(ProvError::Mismatch);
            }
            let part = b[3] & 0xF;
            if seen & (1u16 << part) != 0 {
                return Err(ProvError::Mismatch);
            }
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
                PART_LAUNCH => p.launch = get64(b, 8),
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
        let (clock, boot, row, image, launch) = (p.clock_ns, p.session_id, p.topology_row_id, p.image_hash_prefix, p.launch);
        p.set_clock(clock);
        p.set_launch(launch);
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

    /// A run-time reservation refusal: a reason in bits 32..40, so [`Self::alt`] picks the second name of a
    /// `first|second` pair.
    fn is_rt_refusal(&self) -> bool {
        self.rule == crate::Rule::DeadlineAdmission as u8
            && self.verdict == crate::Verdict::Refuse as u8
            && self.n[2] >> 32 != 0
    }

    /// The missing receipt on a [`crate::Rule::ReceiptCaveat`] record. An undecodable word prints as numbers.
    fn receipt_refusal(&self) -> Option<crate::receipt::Refusal> {
        if self.rule == crate::Rule::ReceiptCaveat as u8 {
            crate::receipt::Refusal::decode(self.n[0])
        } else {
            None
        }
    }

    /// The name this record's writer uses out of a `first|second` pair.
    fn alt(&self, s: &'static str) -> &'static str {
        match s.split_once('|') {
            Some((first, second)) => {
                if self.is_rt_refusal() {
                    second
                } else {
                    first
                }
            }
            None => s,
        }
    }

    fn number_fields(&self, info: &crate::RuleInfo) -> [&'static str; 3] {
        if self.rule == crate::Rule::HardeningFallback as u8 && self.subject == crate::Guard::SshKeyUncounted as u32 {
            ["isa", "tries", "code"]
        } else {
            info.fields
        }
    }

    /// One line. Provenance fields are printed only when set.
    pub fn write_line(&self, w: &mut impl fmt::Write) -> fmt::Result {
        let Some(info) = crate::RULES.get(self.rule as usize) else {
            return write!(w, "{} rule={}\n", self.seq, self.rule);
        };
        let verdict = crate::VERDICTS.get(self.verdict as usize).copied().unwrap_or("?");
        write!(w, "{} {} {} {}={}", self.seq, info.name, verdict, self.alt(info.subject), self.subject)?;
        if let Some(r) = self.receipt_refusal() {
            r.write_numbers(self.n[1], self.n[2], w)?;
        } else {
            for (k, v) in self.number_fields(info).iter().zip(self.n) {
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
        if self.launch != 0 {
            write!(w, " launch={:016x}", self.launch)?;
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

    /// The chain `why` prints: rule, verdict, subject, named numbers, the rejected alternative, then known provenance
    /// (`-` where no call site has a value).
    /// A run-time refusal splits `n[2]` into the budget below bit 32 and the reason above it
    /// ([`crate::REFUSAL_REASONS`]).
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
            for (k, v) in self.number_fields(info).iter().zip(self.n) {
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
        hex(w, "launch", self.launch != 0, self.launch)?;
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

/// `(rule, verdict, low half of the receipt id)` and the part number. `None` if this is not a compact payload of this
/// major.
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
        p.present = 0x01FF;
        p.launch = 0x1234_5678_9ABC_DEF0;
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
        assert_eq!((get16(&b, OFF_SIGNER), get16(&b, OFF_PRESENT)), (0x77, 0x1FF));
        assert_eq!((b[OFF_CITE_COUNT], b[OFF_SITE], b[OFF_ORIGIN], b[OFF_TIER]), (3, 9, 0, 0));
        assert_eq!((get16(&b, OFF_CITES), get32(&b, OFF_CITES + 4), get32(&b, OFF_CITES + 8)), (1, 2, 3));
        assert_eq!(get64(&b, OFF_CITES + 16), 0xAAAA_BBBB_CCCC);
        assert_eq!((get16(&b, OFF_CITES + CITE_SIZE), get64(&b, OFF_CITES + CITE_SIZE + 16)), (4, 0x1234));
        assert_eq!((OFF_CITES + 2 * CITE_SIZE, OFF_LAUNCH + 8), (OFF_LAUNCH, SIZE));
        assert_eq!(get64(&b, OFF_LAUNCH), 0x1234_5678_9ABC_DEF0);
        use core::mem::offset_of as off;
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
        assert_eq!(off!(ProvenanceRecord, origin), OFF_ORIGIN);
        assert_eq!(off!(ProvenanceRecord, tier), OFF_TIER);
        assert_eq!(off!(ProvenanceRecord, cites), OFF_CITES);
        assert_eq!(off!(ProvenanceRecord, launch), OFF_LAUNCH);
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
        assert_eq!(c.as_slice().len(), 6, "four parts, the image and the launch");
        assert_eq!(c.as_slice()[0][0], COMPACT_BASE_CODE);
        assert_eq!(c.as_slice()[1][0], COMPACT_EXT_CODE);
        let q = ProvenanceRecord::from_compact(&slices(&c)).unwrap();
        assert_eq!((q.rule, q.verdict, q.subject, q.seq, q.clock_ns, q.session_id), (4, 3, 0x0A0B_0C0D, p.seq, 0xDDDD_EEEE, 0xBBBB));
        assert_eq!((q.image_hash_prefix, q.topology_row_id, q.n, q.launch), (p.image_hash_prefix, 0x55, p.n, p.launch));
        // Dropped, by design (do not fit 20 bytes):
        assert_eq!((q.warrant, q.parent, q.node_id, q.signer, q.site, q.slack, q.cite_count), (0, 0, 0, 0, 0, 0, 0));
        assert_eq!(q.present, PRESENT_CLOCK | PRESENT_BOOT | PRESENT_ROW | PRESENT_IMAGE | PRESENT_LAUNCH, "what the receipt carried is captured");
    }

    /// No image or launch part when there is none; the order of the parts does not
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
        let mut bad_head = ca.as_slice()[0];
        bad_head[3] |= PART_CRITICAL;
        let mut parts = slices(&ca);
        parts[0] = &bad_head;
        assert_eq!(ProvenanceRecord::from_compact(&parts), Err(ProvError::Code(COMPACT_BASE_CODE)));
        let mut head = ca.as_slice()[0];
        let other_major = COMPACT_MAJOR ^ 1;
        head[3] = other_major << 4;
        assert!(matches!(ProvenanceRecord::from_compact(&[&head[..]]), Err(ProvError::Version { record: (m, _), .. }) if m == other_major));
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
        for k in [" warrant=", " parent=", " row=", " signer=", " site=", " slack=", " image=", " launch=", " node=", " session="] {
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
            launch: 0,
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
        let unknown_rule = u8::try_from(crate::RULES.len()).unwrap();
        ProvenanceRecord::new(unknown_rule, 0, 0, [0; 3]).write_chain(&mut s).unwrap();
        assert_eq!(s, std::format!("decision 0: unknown rule {unknown_rule}\n"));
    }
}
