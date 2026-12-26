// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The sealed security log (Kconfig `SEC_LOG`).
//! Each boot starts at `head_0 = SHA-256("azos/seclog/v1" || boot_anchor || nonce)`. After that, `head_i = SHA-256(0x01 || head_{i-1} || canon_i)` over the [canonical bytes](canon).
//! Seal `k` commits `data_k = SHA-256(0x02 || boot_anchor || nonce || k || counter_k || through_k || sink_lost_k || sink_start_k || sink_digest_k || head)`. The anchor is `anchor_k = SHA-256(anchor_{k-1} || data_k)`, a TPM 2.0 `NV_Extend` of a SHA-256 index. The seal carries `anchor_{k-1}`, the boot anchor, and the nonce, so it can be checked and the boot linked without the earlier records.
//! The chain stores the major only. An owner-hierarchy anchor can be replayed, so it does not prove the records were not rewritten. [`FLAG_UNDELETABLE`] does. Forward-only seals are advisory.

#![no_std]
#![forbid(unsafe_code)]

pub mod ack;
#[cfg(feature = "chain")]
pub mod chain;
pub mod lost;
#[cfg(feature = "chain")]
pub mod pass;
pub mod receipt;
pub mod text;
#[cfg(feature = "chain")]
pub mod verify;

pub use azos_rings::region::record::Envelope;
pub use azos_rings::version::{FormatError, Version};

/// Format this crate reads and writes (`major.minor`).
pub const VERSION_OF: Version = Version::new(VERSION as u16, 0);
/// Major of [`VERSION_OF`]. First byte of every canonical record, and of the line's tag.
pub const VERSION: u8 = 1;
/// Name a [`FormatError`] uses for this log.
pub const SURFACE: &str = "seclog";
/// Payload bytes one security-ring slot holds. A seal is the largest kind, so the slot is a seal's size.
pub const PAYLOAD: usize = 208;
/// Slots in a by-class count. The index is the class number. The width stays fixed, so a new class moves no [`Loss`] or [`Held`] byte.
pub const CLASSES: usize = 32;
/// Length of a SHA-256 digest, in bytes.
pub const HASH: usize = 32;
pub type Hash = [u8; HASH];

/// Bytes of one record's canonical form: envelope fields, then payload.
pub const CANON_MAX: usize = CANON_HDR + PAYLOAD;
const CANON_HDR: usize = 1 + 8 + 8 + 1 + 2 + 1 + 1 + 2;

/// Values stored in the envelope's `kind`.
pub mod kind {
    pub const EVENT: u16 = 1;
    pub const ANCHOR: u16 = 2;
    pub const SEAL: u16 = 3;
    pub const LOSS: u16 = 4;
    pub const HELD: u16 = 5;
    pub const SINK_LOSS: u16 = 6;
    pub const IMAGE: u16 = 7;
    /// Kinds 8 to 15, reserved for later minors. A trust-carrying one is written with [`CRITICAL`].
    pub const RESERVED_FIRST: u16 = 8;
    pub const RESERVED_LAST: u16 = 15;
    /// Set on a later minor's kind when that kind carries trust. A reader that does not know the kind refuses it. Clear means fold the record and do not interpret it.
    pub const CRITICAL: u16 = 0x8000;

    pub const fn known(k: u16) -> bool {
        matches!(k, EVENT | ANCHOR | SEAL | LOSS | HELD | SINK_LOSS | IMAGE)
    }
}

/// What a security event is about. Number 3 (screen capture) and number 8 (a debugger attach) have no producer yet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Class {
    Microphone = 1,
    Camera = 2,
    Egress = 4,
    CapDenial = 5,
    ImageLoad = 6,
    Update = 7,
    Login = 9,
    Usb = 10,
    /// The decision layer's rate limit held records back. The drop itself is in the chain.
    Limited = 11,
    /// A defence the build asked for is missing on this board, such as a CPU guard or an undeletable TPM index.
    Hardening = 12,
    /// A safety refusal. Covers e-stop, safe state, a missed effect deadline, or an operation on a safety line.
    Safety = 13,
}

const _: () = assert!((Class::Safety as usize) < CLASSES);

/// Class numbers no producer emits yet. A reader decodes one as [`EventClass::Other`]. The constant is that class number.
pub mod reserved_class {
    pub const PROCESS: u8 = 14;
    pub const FILE: u8 = 15;
    pub const NET: u8 = 16;
    pub const MODULE: u8 = 17;
    pub const AGENT_ACTION: u8 = 18;
    pub const MONITOR: u8 = 19;
    pub const OS_CONTROL: u8 = 20;
    pub const ACCEL: u8 = 21;
    pub const FIRST: u8 = PROCESS;
    pub const LAST: u8 = ACCEL;
}

const _: () = {
    use reserved_class::*;
    assert!(FIRST as usize == Class::Safety as usize + 1);
    assert!(PROCESS + 1 == FILE && FILE + 1 == NET && NET + 1 == MODULE && MODULE + 1 == AGENT_ACTION);
    assert!(AGENT_ACTION + 1 == MONITOR && MONITOR + 1 == OS_CONTROL && OS_CONTROL + 1 == ACCEL);
    assert!((LAST as usize) < CLASSES);
    assert!(kind::RESERVED_FIRST == 8 && kind::RESERVED_LAST == 15 && kind::RESERVED_LAST & kind::CRITICAL == 0);
};

impl Class {
    pub const fn from_u8(v: u8) -> Option<Class> {
        Some(match v {
            1 => Class::Microphone,
            2 => Class::Camera,
            4 => Class::Egress,
            5 => Class::CapDenial,
            6 => Class::ImageLoad,
            7 => Class::Update,
            9 => Class::Login,
            10 => Class::Usb,
            11 => Class::Limited,
            12 => Class::Hardening,
            13 => Class::Safety,
            _ => return None,
        })
    }

    pub const fn name(self) -> &'static str {
        match self {
            Class::Microphone => "microphone",
            Class::Camera => "camera",
            Class::Egress => "egress",
            Class::CapDenial => "cap-denial",
            Class::ImageLoad => "image-load",
            Class::Update => "update",
            Class::Login => "login",
            Class::Usb => "usb",
            Class::Limited => "limited",
            Class::Hardening => "hardening",
            Class::Safety => "safety",
        }
    }

    /// Losing this class would hide what spyware does. Capability denials, and the records that report them, do not.
    pub const fn high_value(self) -> bool {
        !matches!(self, Class::CapDenial | Class::Limited)
    }
}

/// An event's class. Either one this reader knows, or a later minor's number kept with no meaning attached.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EventClass {
    Known(Class),
    Other(u8),
}

impl EventClass {
    pub const fn of(v: u8) -> EventClass {
        match Class::from_u8(v) {
            Some(c) => EventClass::Known(c),
            None => EventClass::Other(v),
        }
    }

    pub const fn code(self) -> u8 {
        match self {
            EventClass::Known(c) => c as u8,
            EventClass::Other(v) => v,
        }
    }

    pub const fn known(self) -> Option<Class> {
        match self {
            EventClass::Known(c) => Some(c),
            EventClass::Other(_) => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            EventClass::Known(c) => c.name(),
            EventClass::Other(_) => "other",
        }
    }

    /// Same test as [`Class::high_value`]. An unknown class counts as high value (see [`Event::high_value`]).
    pub const fn high_value(self) -> bool {
        match self {
            EventClass::Known(c) => c.high_value(),
            EventClass::Other(_) => true,
        }
    }
}

impl From<Class> for EventClass {
    fn from(c: Class) -> EventClass {
        EventClass::Known(c)
    }
}

/// Why this boot's seals were made with no hardware.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Reason {
    /// There is no such reason. The hardware holds the seals.
    Hardware = 0,
    /// The build asked for forward-only seals (Kconfig `SEC_LOG_SEAL_FORWARD`).
    Configured = 1,
    /// Boot found no TPM.
    NoTpm = 2,
    /// An index of another definition holds the anchor's or counter's handle, such as an earlier build's password
    /// index. The kernel neither trusts nor undefines it.
    IndexUnusable = 3,
    /// Defining the indexes failed, or reading them did.
    ReadFailed = 4,
    /// The PCR binding holds no external measurement and the build refuses that, so the indexes were not defined.
    Unmeasured = 5,
    /// An index of the kernel's definition is bound to other PCR values. It stays unusable until reprovisioned.
    BindingChanged = 6,
}

impl Reason {
    pub const fn from_u8(v: u8) -> Option<Reason> {
        Some(match v {
            0 => Reason::Hardware,
            1 => Reason::Configured,
            2 => Reason::NoTpm,
            3 => Reason::IndexUnusable,
            4 => Reason::ReadFailed,
            5 => Reason::Unmeasured,
            6 => Reason::BindingChanged,
            _ => return None,
        })
    }

    pub const fn name(self) -> &'static str {
        match self {
            Reason::Hardware => "hardware",
            Reason::Configured => "configured",
            Reason::NoTpm => "no-tpm",
            Reason::IndexUnusable => "index-unusable",
            Reason::ReadFailed => "read-failed",
            Reason::Unmeasured => "unmeasured",
            Reason::BindingChanged => "binding-changed",
        }
    }
}

/// Where the anchor for a boot's seals is kept.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Backend {
    /// Kernel memory, and each seal is printed. Advisory on the device. It binds whoever kept the console log.
    Forward = 1,
    /// A TPM 2.0 NV index whose type is extend.
    TpmNv = 2,
    /// A monitor outside the kernel, such as a hypervisor or a secure element. Named so this major does not refuse the record. No build emits it yet.
    Monitor = 3,
}

impl Backend {
    pub const fn from_u8(v: u8) -> Option<Backend> {
        match v {
            1 => Some(Backend::Forward),
            2 => Some(Backend::TpmNv),
            3 if !cfg!(feature = "canary-backend-3-unnamed") => Some(Backend::Monitor),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Backend::Forward => "forward-only",
            Backend::TpmNv => "tpm-nv",
            Backend::Monitor => "monitor",
        }
    }
}

/// Hardware holds the value. It was read from the device, or the extend was accepted. Clear means the seal is advisory.
pub const FLAG_HARDWARE: u8 = 1;
/// Read-back differed from the extend. Something else extended the index, and the seal stores that read-back as its anchor.
pub const FLAG_DIVERGED: u8 = 2;
/// The anchor index was created by the platform and cannot be deleted (`TPMA_NV_PLATFORMCREATE`, `TPMA_NV_POLICY_DELETE`).
pub const FLAG_UNDELETABLE: u8 = 4;
/// Flags this reader knows. An unknown flag on an anchor or a seal refuses that record.
pub const FLAGS_KNOWN: u8 = FLAG_HARDWARE | FLAG_DIVERGED | FLAG_UNDELETABLE;

const fn flags_known(f: u8) -> bool {
    cfg!(feature = "canary-trust-claim-skipped") || f & !FLAGS_KNOWN == 0
}

/// A trust claim this reader does not know. That is [`kind::CRITICAL`] on an unknown kind, or an anchor or seal carrying an unknown flag, backend, or reason.
pub fn refused(kind: u16, payload: &[u8]) -> bool {
    let claim = |at: usize| payload.get(at).is_some_and(|&f| !flags_known(f));
    match kind {
        kind::ANCHOR => {
            claim(1)
                || payload.first().is_some_and(|&b| Backend::from_u8(b).is_none())
                || payload.get(2).is_some_and(|&r| Reason::from_u8(r).is_none())
        }
        kind::SEAL => claim(1) || payload.first().is_some_and(|&b| Backend::from_u8(b).is_none()),
        k => !cfg!(feature = "canary-trust-claim-skipped") && !kind::known(k) && k & kind::CRITICAL != 0,
    }
}

fn le64(p: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&p[at..at + 8]);
    u64::from_le_bytes(b)
}

fn le32(p: &[u8], at: usize) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&p[at..at + 4]);
    u32::from_le_bytes(b)
}

fn hash_at(p: &[u8], at: usize) -> Hash {
    let mut h = [0u8; HASH];
    h.copy_from_slice(&p[at..at + HASH]);
    h
}

const SLOTS: usize = if cfg!(feature = "canary-classes-known-only") { Class::Safety as usize + 1 } else { CLASSES };

fn put_classes(p: &mut [u8], at: usize, c: &[u32; CLASSES]) {
    for (i, v) in c.iter().take(SLOTS).enumerate() {
        p[at + 4 * i..at + 4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
}

fn classes_at(p: &[u8], at: usize) -> [u32; CLASSES] {
    let mut c = [0u32; CLASSES];
    for (i, v) in c.iter_mut().take(SLOTS).enumerate() {
        *v = le32(p, at + 4 * i);
    }
    c
}

/// Set when losing this class would hide spyware. A reader that does not know the class still sees the bit.
pub const EVENT_HIGH_VALUE: u8 = 1;

/// [`Event::verdict`] of a request that was admitted (the decision layer's `Verdict::Admit`).
pub const VERDICT_ADMIT: u8 = 0;
/// One that was given a place (`Verdict::Place`). Every other verdict is a refusal.
pub const VERDICT_PLACE: u8 = 2;

/// [`Event::rule`] of a device and its safe state (the decision layer's `Rule::SafeState`), and two causes, in the low byte of the third
/// number: an operation past its deadline, and an output nobody refreshed.
pub const RULE_SAFE_STATE: u8 = 16;
pub const CAUSE_DEADLINE: u8 = 1;
pub const CAUSE_STALE: u8 = 6;

/// What a record draws an urgent seal from (`pass`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Draw {
    /// What was admitted, and a missing defence.
    Common,
    /// A refusal. A program makes as many as it likes.
    Refused,
    /// A safety record that a program can bring about again and again: a refusal, such as of a drive of a held device, and an output
    /// it lets go stale, whether the stop then worked or not.
    RepeatedSafety,
    /// The other safety records: what the operator did, and a device that missed its deadline.
    Safety,
}

impl Draw {
    pub const ALL: [Draw; 4] = [Draw::Common, Draw::Refused, Draw::RepeatedSafety, Draw::Safety];
}

/// One security event. It copies a decision, and the subject's lineage when that subject is a task.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Event {
    /// Id of the decision record. Zero means the decision was stored nowhere else.
    pub id: u64,
    pub subject: u32,
    pub rule: u8,
    pub verdict: u8,
    pub class: EventClass,
    /// [`EVENT_HIGH_VALUE`], or zero. A reader ignores every other bit.
    pub flags: u8,
    pub n: [u64; 3],
    pub image_hash_prefix: u64,
    pub topology_row_id: u32,
    /// Task that created the subject. Zero means the kernel started it, or the subject is not a task.
    pub parent: u32,
    /// The subject's Domain key, index, and generation. Zero means there is none, or the subject is not a task.
    pub domain: u32,
}

impl Event {
    pub const LEN: usize = 60;

    /// Build an event. The flags come from `class`.
    pub fn of(id: u64, subject: u32, rule: u8, verdict: u8, class: Class, n: [u64; 3]) -> Event {
        let flags = if class.high_value() { EVENT_HIGH_VALUE } else { 0 };
        Event { id, subject, rule, verdict, class: class.into(), flags, n, image_hash_prefix: 0, topology_row_id: 0, parent: 0, domain: 0 }
    }

    /// Whether losing this record would hide spyware. A known class decides. An unknown class uses the flag.
    pub const fn high_value(&self) -> bool {
        match self.class {
            EventClass::Known(c) => c.high_value(),
            EventClass::Other(_) => self.flags & EVENT_HIGH_VALUE != 0,
        }
    }

    /// Whether it may spend a seal of the day's urgent budget. A login that was refused may not: anyone who reaches the device makes one,
    /// as often as they like.
    pub const fn urgent(&self) -> bool {
        self.high_value() && !(matches!(self.class, EventClass::Known(Class::Login)) && self.verdict != VERDICT_ADMIT)
    }

    const fn safe_state_by(&self, cause: u8) -> bool {
        self.rule == RULE_SAFE_STATE && self.n[2] as u8 == cause
    }

    pub const fn draw(&self) -> Draw {
        let refused = self.verdict != VERDICT_ADMIT && self.verdict != VERDICT_PLACE;
        match self.class {
            // A write makes an output fresh, so it can go stale again at once.
            EventClass::Known(Class::Safety) if self.safe_state_by(CAUSE_STALE) => Draw::RepeatedSafety,
            // Only the operator lifts the hold that a missed deadline leaves.
            EventClass::Known(Class::Safety) if !refused || self.safe_state_by(CAUSE_DEADLINE) => Draw::Safety,
            EventClass::Known(Class::Safety) => Draw::RepeatedSafety,
            EventClass::Known(Class::Hardening) => Draw::Common,
            _ if refused => Draw::Refused,
            _ => Draw::Common,
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        p[0..8].copy_from_slice(&self.id.to_le_bytes());
        p[8..12].copy_from_slice(&self.subject.to_le_bytes());
        (p[12], p[13], p[14], p[15]) = (self.rule, self.verdict, self.class.code(), self.flags);
        for (i, v) in self.n.iter().enumerate() {
            p[16 + 8 * i..24 + 8 * i].copy_from_slice(&v.to_le_bytes());
        }
        p[40..48].copy_from_slice(&self.image_hash_prefix.to_le_bytes());
        p[48..52].copy_from_slice(&self.topology_row_id.to_le_bytes());
        p[52..56].copy_from_slice(&self.parent.to_le_bytes());
        p[56..60].copy_from_slice(&self.domain.to_le_bytes());
        p
    }

    /// Event stored in the first [`Self::LEN`] bytes. Anything past that belongs to a later minor. `None` when the buffer is shorter.
    pub fn decode(p: &[u8]) -> Option<Event> {
        if p.len() < Self::LEN {
            return None;
        }
        let class = EventClass::of(p[14]);
        if cfg!(feature = "canary-unknown-refused") && class.known().is_none() {
            return None;
        }
        Some(Event {
            id: le64(p, 0),
            subject: le32(p, 8),
            rule: p[12],
            verdict: p[13],
            class,
            flags: p[15],
            n: [le64(p, 16), le64(p, 24), le64(p, 32)],
            image_hash_prefix: le64(p, 40),
            topology_row_id: le32(p, 48),
            parent: le32(p, 52),
            domain: le32(p, 56),
        })
    }
}

/// An image the kernel admitted: full digest, package (zero when the build shipped it), basis, and topology row (1-based, 0 when there is none).
/// Written once per digest in a boot, and before any event names that prefix.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Image {
    pub digest: Hash,
    pub package: Hash,
    pub basis: u8,
    pub topology_row_id: u32,
}

impl Image {
    pub const LEN: usize = 69;

    /// First 8 bytes of the digest, in the order an event's `image_hash_prefix` stores them.
    pub fn prefix(&self) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.digest[..8]);
        u64::from_be_bytes(b)
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        p[0..32].copy_from_slice(&self.digest);
        p[32..64].copy_from_slice(&self.package);
        p[64] = self.basis;
        p[65..69].copy_from_slice(&self.topology_row_id.to_le_bytes());
        p
    }

    pub fn decode(p: &[u8]) -> Option<Image> {
        (p.len() >= Self::LEN).then(|| Image {
            digest: hash_at(p, 0),
            package: hash_at(p, 32),
            basis: p[64],
            topology_row_id: le32(p, 65),
        })
    }
}

/// A boot's identity and its link back: the backend's value and counter at boot, and the nonce the chain starts from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Anchor {
    pub backend: Backend,
    /// [`FLAG_HARDWARE`] when the value and counter were read from hardware, and [`FLAG_UNDELETABLE`] when that applies.
    pub flags: u8,
    pub reason: Reason,
    pub nonce: u64,
    /// Backend counter at boot. Zero when the backend has no counter.
    pub counter: u64,
    pub value: Hash,
}

impl Anchor {
    pub const LEN: usize = 56;

    pub fn hardware(&self) -> bool {
        self.flags & FLAG_HARDWARE != 0
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        (p[0], p[1], p[2]) = (self.backend as u8, self.flags, self.reason as u8);
        p[8..16].copy_from_slice(&self.nonce.to_le_bytes());
        p[16..24].copy_from_slice(&self.counter.to_le_bytes());
        p[24..56].copy_from_slice(&self.value);
        p
    }

    /// `None` when the buffer is short, or it carries a trust claim this reader does not know ([`refused`]).
    pub fn decode(p: &[u8]) -> Option<Anchor> {
        if p.len() < Self::LEN || !flags_known(p[1]) {
            return None;
        }
        Some(Anchor {
            backend: Backend::from_u8(p[0])?,
            flags: p[1],
            reason: Reason::from_u8(p[2])?,
            nonce: le64(p, 8),
            counter: le64(p, 16),
            value: hash_at(p, 24),
        })
    }
}

/// Chain head over every record before `through`, committed as seal number `count` of the boot it names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Seal {
    pub backend: Backend,
    /// [`FLAG_HARDWARE`] when the backend took the commit, plus [`FLAG_DIVERGED`] and [`FLAG_UNDELETABLE`] when those apply.
    pub flags: u8,
    /// How many seals this boot has made, counting this one.
    pub count: u32,
    /// First sequence the head does not cover.
    pub through: u64,
    /// Backend counter after this seal's increment. Zero if no increment was taken.
    pub counter: u64,
    pub nonce: u64,
    pub head: Hash,
    /// Backend value after the commit. With [`FLAG_DIVERGED`] set, this is the read-back.
    pub anchor: Hash,
    /// Backend value before this commit: the previous seal's anchor, or the boot anchor if this is the first.
    pub prev: Hash,
    pub boot_anchor: Hash,
    /// Sink records the kernel has declared lost this boot, up through `through`. The seal's sink-loss records have to add up to this.
    pub sink_lost: u64,
    /// Where the sink started this boot: the end of its first claim from 0, or 0 when it started on the first record. Records before this were never written.
    pub sink_start: u64,
    /// Running digest of those declarations (`chain::declaration`), over each range and its classes. Editing one changes the digest.
    pub sink_digest: Hash,
}

impl Seal {
    pub const LEN: usize = 208;

    pub fn hardware(&self) -> bool {
        self.flags & FLAG_HARDWARE != 0
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        (p[0], p[1]) = (self.backend as u8, self.flags);
        p[4..8].copy_from_slice(&self.count.to_le_bytes());
        p[8..16].copy_from_slice(&self.through.to_le_bytes());
        p[16..24].copy_from_slice(&self.counter.to_le_bytes());
        p[24..32].copy_from_slice(&self.nonce.to_le_bytes());
        p[32..64].copy_from_slice(&self.head);
        p[64..96].copy_from_slice(&self.anchor);
        p[96..128].copy_from_slice(&self.prev);
        p[128..160].copy_from_slice(&self.boot_anchor);
        p[160..168].copy_from_slice(&self.sink_lost.to_le_bytes());
        p[168..176].copy_from_slice(&self.sink_start.to_le_bytes());
        p[176..208].copy_from_slice(&self.sink_digest);
        p
    }

    /// `None` when the buffer is short, or the trust claim is one [`refused`] rejects.
    pub fn decode(p: &[u8]) -> Option<Seal> {
        if p.len() < Self::LEN || !flags_known(p[1]) {
            return None;
        }
        Some(Seal {
            backend: Backend::from_u8(p[0])?,
            flags: p[1],
            count: le32(p, 4),
            through: le64(p, 8),
            counter: le64(p, 16),
            nonce: le64(p, 24),
            head: hash_at(p, 32),
            anchor: hash_at(p, 64),
            prev: hash_at(p, 96),
            boot_anchor: hash_at(p, 128),
            sink_lost: le64(p, 160),
            sink_start: le64(p, 168),
            sink_digest: hash_at(p, 176),
        })
    }
}

/// `count` records from `first` that the sealer never folded ([`kind::LOSS`]) or the sink never wrote ([`kind::SINK_LOSS`]).
/// `by_class` counts the ones whose class is known. Zero means unknown. `sink_alive` means the heartbeat moved inside the stall window, so the loss rests on the sink's claim.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Loss {
    pub first: u64,
    pub count: u64,
    pub by_class: [u32; CLASSES],
    pub sink_alive: bool,
}

impl Loss {
    pub const LEN: usize = 16 + 4 * CLASSES + 1;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        p[0..8].copy_from_slice(&self.first.to_le_bytes());
        p[8..16].copy_from_slice(&self.count.to_le_bytes());
        put_classes(&mut p, 16, &self.by_class);
        p[16 + 4 * CLASSES] = self.sink_alive as u8;
        p
    }

    pub fn decode(p: &[u8]) -> Option<Loss> {
        (p.len() >= Self::LEN).then(|| Loss {
            first: le64(p, 0),
            count: le64(p, 8),
            by_class: classes_at(p, 16),
            sink_alive: p[16 + 4 * CLASSES] != 0,
        })
    }
}

/// Records the rate cap has held back since the previous one of these (Kconfig `SEC_LOG_PER_S`), by class, and the subjects held most since boot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Held {
    pub by_class: [u32; CLASSES],
    pub subjects: [(u32, u32); Held::SUBJECTS],
}

impl Held {
    pub const SUBJECTS: usize = 4;
    pub const LEN: usize = 4 * CLASSES + 8 * Self::SUBJECTS;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut p = [0u8; Self::LEN];
        put_classes(&mut p, 0, &self.by_class);
        for (i, (s, n)) in self.subjects.iter().enumerate() {
            let at = 4 * CLASSES + 8 * i;
            p[at..at + 4].copy_from_slice(&s.to_le_bytes());
            p[at + 4..at + 8].copy_from_slice(&n.to_le_bytes());
        }
        p
    }

    pub fn decode(p: &[u8]) -> Option<Held> {
        (p.len() >= Self::LEN).then(|| Held {
            by_class: classes_at(p, 0),
            subjects: core::array::from_fn(|i| (le32(p, 4 * CLASSES + 8 * i), le32(p, 4 * CLASSES + 8 * i + 4))),
        })
    }
}

const _: () = assert!(
    Event::LEN <= PAYLOAD
        && Image::LEN <= PAYLOAD
        && Anchor::LEN <= PAYLOAD
        && Seal::LEN <= PAYLOAD
        && Loss::LEN <= PAYLOAD
        && Held::LEN <= PAYLOAD
);

/// The CPU as the canonical form and the exported line carry it, one byte: 255 stands for 255 and above.
pub(crate) fn cpu_byte(env: &Envelope) -> u8 {
    u8::try_from(env.cpu).unwrap_or(u8::MAX)
}

/// Write one record's canonical bytes into `out` and return how many were written. A payload longer than [`PAYLOAD`] is cut the way the ring cuts it. The version byte is the major.
pub fn canon(env: &Envelope, payload: &[u8], out: &mut [u8; CANON_MAX]) -> usize {
    let len = (env.len as usize).min(PAYLOAD).min(payload.len());
    out[0] = VERSION;
    out[1..9].copy_from_slice(&env.seq.to_le_bytes());
    out[9..17].copy_from_slice(&env.ts.to_le_bytes());
    out[17] = env.clock;
    out[18..20].copy_from_slice(&env.kind.to_le_bytes());
    (out[20], out[21]) = (cpu_byte(env), env.flags);
    out[22..24].copy_from_slice(&(len as u16).to_le_bytes());
    out[CANON_HDR..CANON_HDR + len].copy_from_slice(&payload[..len]);
    CANON_HDR + len
}
