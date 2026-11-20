// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The sealed security log (Kconfig `SEC_LOG`): the format of its records,
//! the hash chain over them, the seals, the text line `logd` writes and the
//! verifier a forensic tool runs over an exported log.
//!
//! # Where the records are
//!
//! There is one record substrate (`azos_records`): the security records are
//! the records of its security ring, behind the same envelope as the kernel
//! log's and the decisions', and `logd`, the substrate's one sink, writes them
//! to its files as `@security` lines. A record is one of these kinds:
//!
//! * [`kind::EVENT`]: a decision record of a security class ([`Class`]),
//!   copied by `azos_decision` when it is written, with the subject's
//!   lineage: the task that created it and its Domain ([`Event`]).
//! * [`kind::IMAGE`]: an image's full digest, its package and what admitted
//!   it, once per digest a boot, before the first event that names its
//!   prefix ([`Image`]).
//! * [`kind::ANCHOR`]: the boot's identity and its link to what came before
//!   it: the value and counter the seal backend held when the boot started,
//!   a random nonce, and why the boot seals without hardware if it does
//!   ([`Anchor`]).
//! * [`kind::SEAL`]: the head of the chain through a sequence number, the
//!   backend's value before and after it was committed there, and the boot it
//!   belongs to ([`Seal`]).
//! * [`kind::LOSS`]: records the sealer never saw (the ring lapped it, or a
//!   producer never finished one), by class ([`Loss`]).
//! * [`kind::SINK_LOSS`]: records the sealer folded and the sink, `logd`, lost
//!   (it says which, and the kernel counts their classes) ([`Loss`]).
//! * [`kind::HELD`]: records the producers' rate cap held back, by class
//!   ([`Held`]).
//!
//! # The chain
//!
//! Per boot, in sequence order: `head_0 = SHA-256("azos/seclog/v1" ||
//! boot_anchor || nonce)`, `head_i = SHA-256(0x01 || head_{i-1} || canon_i)`,
//! `canon` the record's [canonical bytes](canon) (every envelope field but the
//! source, and the payload). Seal `k` commits `data_k = SHA-256(0x02 ||
//! boot_anchor || nonce || k || counter_k || through_k || sink_lost_k ||
//! sink_start_k || sink_digest_k || head)` to the
//! backend, whose value becomes `anchor_k = SHA-256(anchor_{k-1} || data_k)`:
//! the rule of a TPM 2.0 `NV_Extend` into a SHA-256 index, which the TPM
//! computes itself. Every seal carries `anchor_{k-1}`, the boot anchor and the
//! nonce, so a seal is checked, and its boot linked to the previous one,
//! without the records before it.
//!
//! # Versions
//!
//! The format is [`VERSION_OF`] (`major.minor`, `azos_rings::version`). The
//! chain, the canonical bytes and the tag carry the major only, so a later
//! minor leaves every head and seal as it was; a line's tag is `v<major>` or
//! `v<major>.<minor>`. A reader of a later minor decodes what it knows: an
//! event of a class it does not know is [`EventClass::Other`], and the event
//! says whether it is high value ([`EVENT_HIGH_VALUE`]); a record of a kind
//! it does not know is folded into the chain and named, never read; the
//! bytes past a payload's known length are folded and skipped. The by-class
//! counts have [`CLASSES`] slots whatever the minor, so a class a later minor
//! adds changes no record's length. A record of another major, earlier or
//! later, is refused by name ([`FormatError`]). An anchor
//! or a seal is a trust claim: one with a flag, a backend or a reason this
//! reader does not know is refused, and so is a record of a kind it does not
//! know with [`kind::CRITICAL`] set ([`refused`]).
//!
//! What a seal proves depends on where the anchor lives, and every record
//! says which ([`Backend`], [`FLAG_HARDWARE`], [`FLAG_UNDELETABLE`]). On a TPM
//! the counter (`counter_k`, a `TPM_NT_COUNTER` index the kernel increments
//! once per seal and no one can lower) makes a removed seal or boot visible
//! against the live counter. The anchor index the OS defines itself in the
//! owner hierarchy can be undefined and replayed by anyone who can send owner
//! commands: against that actor the TPM proves no seal was removed, not that
//! no record was rewritten. An index created in the platform hierarchy that
//! can never be deleted ([`FLAG_UNDELETABLE`]) proves both. The forward-only
//! backend keeps the anchor in kernel memory and prints each seal on the
//! console for a receiver off the device; the local seal is advisory.

#![no_std]
#![forbid(unsafe_code)]

pub mod ack;
#[cfg(feature = "chain")]
pub mod chain;
#[cfg(feature = "chain")]
pub mod pass;
pub mod receipt;
pub mod text;
#[cfg(feature = "chain")]
pub mod verify;

pub use azos_rings::region::record::Envelope;
pub use azos_rings::version::{FormatError, Version};

/// The version of the format.
pub const VERSION_OF: Version = Version::new(VERSION as u16, 0);
/// Its major: the first byte of every record's canonical bytes and the
/// number of its line's tag.
pub const VERSION: u8 = 1;
/// The surface a [`FormatError`] of the log names.
pub const SURFACE: &str = "seclog";
/// Payload bytes a security ring slot holds: the largest kind's, a seal's.
pub const PAYLOAD: usize = 208;
/// Class numbers a by-class count covers (index = the class's number):
/// every class of this major, those a later minor adds too. Fixed, so a new
/// class moves no [`Loss`] or [`Held`] byte.
pub const CLASSES: usize = 32;
/// SHA-256 digest bytes.
pub const HASH: usize = 32;
pub type Hash = [u8; HASH];

/// Bytes of a record's canonical form: its envelope fields and payload.
pub const CANON_MAX: usize = CANON_HDR + PAYLOAD;
const CANON_HDR: usize = 1 + 8 + 8 + 1 + 2 + 1 + 1 + 2;

/// The record kinds: the envelope's `kind`.
pub mod kind {
    pub const EVENT: u16 = 1;
    pub const ANCHOR: u16 = 2;
    pub const SEAL: u16 = 3;
    pub const LOSS: u16 = 4;
    pub const HELD: u16 = 5;
    pub const SINK_LOSS: u16 = 6;
    pub const IMAGE: u16 = 7;
    /// Kinds 8 to 15 are reserved for later minors; one that carries trust is
    /// written with [`CRITICAL`].
    pub const RESERVED_FIRST: u16 = 8;
    pub const RESERVED_LAST: u16 = 15;
    /// Set in a kind a later minor adds whose record carries trust (as a
    /// seal does): a reader that does not know the kind refuses it rather
    /// than skip it. Clear: the reader may fold it unread.
    pub const CRITICAL: u16 = 0x8000;

    /// One of the kinds this reader reads.
    pub const fn known(k: u16) -> bool {
        matches!(k, EVENT | ANCHOR | SEAL | LOSS | HELD | SINK_LOSS | IMAGE)
    }
}

/// What a security event is about. Numbers 3 (screen capture) and 8 (a
/// debugger's attach) are reserved for classes that have no producer yet.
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
    /// The decision layer held records of a security rule back (its rate
    /// limit), and says how many: the drop is in the chain.
    Limited = 11,
    /// A defence the build asked for is not there on this board (a CPU
    /// guard, an undeletable TPM index for the OTA floor).
    Hardening = 12,
    /// A safety refusal: an e-stop clear refused, a device held in or driven
    /// to its safe state, a missed effect deadline, a safety-line operation.
    Safety = 13,
}

const _: () = assert!((Class::Safety as usize) < CLASSES);

/// Class numbers reserved for classes no producer emits yet. A reader decodes
/// an event of one as [`EventClass::Other`]; the number is the name's, so two
/// blocks cannot take the same one.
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

    /// A class whose loss hides what spyware does (every class but the
    /// capability denials and the bucket's reports of them).
    pub const fn high_value(self) -> bool {
        !matches!(self, Class::CapDenial | Class::Limited)
    }
}

/// An event's class as a reader takes it: one it knows, or the number of
/// one a later minor added, kept and given no meaning.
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

    /// As [`Class::high_value`]; a class this reader does not know is
    /// taken as one (an event says for itself: [`Event::high_value`]).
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

/// Why a boot seals without hardware.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Reason {
    /// It does not: the hardware holds the seals.
    Hardware = 0,
    /// The build seals forward-only (Kconfig `SEC_LOG_SEAL_FORWARD`).
    Configured = 1,
    /// No TPM answered at boot.
    NoTpm = 2,
    /// The anchor's or the counter's index exists with other attributes, size
    /// or policy, or another password: someone else defined it.
    IndexUnusable = 3,
    /// The indexes could not be defined or read.
    ReadFailed = 4,
}

impl Reason {
    pub const fn from_u8(v: u8) -> Option<Reason> {
        Some(match v {
            0 => Reason::Hardware,
            1 => Reason::Configured,
            2 => Reason::NoTpm,
            3 => Reason::IndexUnusable,
            4 => Reason::ReadFailed,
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
        }
    }
}

/// Where the anchor of a boot's seals lives.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Backend {
    /// Kernel memory, each seal printed on the console: advisory on the
    /// device, binding only for a receiver that kept the console.
    Forward = 1,
    /// A TPM 2.0 NV index of type extend.
    TpmNv = 2,
    /// A monitor outside the kernel's reach (a hypervisor, a secure element)
    /// holds the anchor. Named so a verifier of this major does not refuse
    /// it; no build emits it yet.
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

/// An anchor's or a seal's flag: the value is held by the hardware (read
/// from it, or the extend was accepted). Clear: advisory.
pub const FLAG_HARDWARE: u8 = 1;
/// A seal's flag: the index, read back after the extend, did not hold the
/// value the extend gives: someone else extended it. The seal's anchor is the
/// value read back.
pub const FLAG_DIVERGED: u8 = 2;
/// An anchor's or a seal's flag: the anchor's index was created in the
/// platform hierarchy and can never be deleted (`TPMA_NV_PLATFORMCREATE`,
/// `TPMA_NV_POLICY_DELETE`, a policy nothing satisfies).
pub const FLAG_UNDELETABLE: u8 = 4;
/// The flags this reader knows. Every flag of an anchor or a seal says how
/// far its value is held, so one it does not know refuses the record.
pub const FLAGS_KNOWN: u8 = FLAG_HARDWARE | FLAG_DIVERGED | FLAG_UNDELETABLE;

const fn flags_known(f: u8) -> bool {
    cfg!(feature = "canary-trust-claim-skipped") || f & !FLAGS_KNOWN == 0
}

/// Does the record carry a trust claim this reader does not know: a kind it
/// does not know with [`kind::CRITICAL`] set, or an anchor or a seal with a
/// flag, a backend or a reason it does not know? A verifier refuses it.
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

/// The slots a count is written and read in: all of them.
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

/// An event's flag: its class is one whose loss hides what spyware does
/// ([`Class::high_value`]), so a reader that does not know the class still
/// knows that.
pub const EVENT_HIGH_VALUE: u8 = 1;

/// A security event: the decision record it copies, and the lineage of its
/// subject when the subject is a task.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Event {
    /// The decision record's id (0: it was stored nowhere else).
    pub id: u64,
    pub subject: u32,
    pub rule: u8,
    pub verdict: u8,
    pub class: EventClass,
    /// [`EVENT_HIGH_VALUE`]; the other bits are 0, and a reader ignores them.
    pub flags: u8,
    pub n: [u64; 3],
    pub image_hash_prefix: u64,
    pub topology_row_id: u32,
    /// The task that created the subject, when the record was written (0:
    /// the kernel started it, or the subject is not a task).
    pub parent: u32,
    /// The subject's Domain key, index and generation: what names the Domain
    /// after the task has gone (0: none, or the subject is not a task).
    pub domain: u32,
}

impl Event {
    pub const LEN: usize = 60;

    /// The event, its flags as `class` gives them.
    pub fn of(id: u64, subject: u32, rule: u8, verdict: u8, class: Class, n: [u64; 3]) -> Event {
        let flags = if class.high_value() { EVENT_HIGH_VALUE } else { 0 };
        Event { id, subject, rule, verdict, class: class.into(), flags, n, image_hash_prefix: 0, topology_row_id: 0, parent: 0, domain: 0 }
    }

    /// Is this a record whose loss hides what spyware does? A class this
    /// reader knows says so itself; one it does not, the event's flag.
    pub const fn high_value(&self) -> bool {
        match self.class {
            EventClass::Known(c) => c.high_value(),
            EventClass::Other(_) => self.flags & EVENT_HIGH_VALUE != 0,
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

    /// The event the first [`Self::LEN`] bytes hold (the rest is a later
    /// minor's). `None`: too short.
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

/// An image the kernel admitted an exec of: its full digest, the package
/// that carries it (zero for an image the build shipped), what admitted it
/// (the exec record's basis) and its topology row (1-based, 0 for none).
/// An event names the image by the digest's first 8 bytes; this record,
/// once a digest a boot, before that event, gives the rest.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Image {
    pub digest: Hash,
    pub package: Hash,
    pub basis: u8,
    pub topology_row_id: u32,
}

impl Image {
    pub const LEN: usize = 69;

    /// The digest's first 8 bytes, as an event's `image_hash_prefix` holds them.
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

/// A boot's identity and link: the backend's value and counter when the boot
/// started, and the nonce its chain begins from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Anchor {
    pub backend: Backend,
    /// [`FLAG_HARDWARE`] (the value and counter were read from the hardware),
    /// [`FLAG_UNDELETABLE`].
    pub flags: u8,
    pub reason: Reason,
    pub nonce: u64,
    /// The backend's counter at boot (0 without one).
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

    /// `None`: too short, or a trust claim this reader does not know
    /// ([`refused`]).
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

/// A seal: the chain's head over every record before `through`, committed to
/// the backend as the `count`th seal of the boot whose anchor and nonce it
/// names, and the backend's value before and after.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Seal {
    pub backend: Backend,
    /// [`FLAG_HARDWARE`] (the backend took the commit), [`FLAG_DIVERGED`],
    /// [`FLAG_UNDELETABLE`].
    pub flags: u8,
    /// Seals of this boot, this one included.
    pub count: u32,
    /// The first sequence number the head does not cover.
    pub through: u64,
    /// The backend's counter after this seal's increment (0: none taken).
    pub counter: u64,
    pub nonce: u64,
    pub head: Hash,
    /// The backend's value after the commit (with [`FLAG_DIVERGED`], the value
    /// read back).
    pub anchor: Hash,
    /// The backend's value before it: the previous seal's anchor, or the boot
    /// anchor.
    pub prev: Hash,
    pub boot_anchor: Hash,
    /// Records the kernel has declared the sink lost this boot, through
    /// `through`: what the `sink-loss` records the seal covers must add up to.
    pub sink_lost: u64,
    /// Where the sink started reading this boot (the end of its first claim
    /// from 0; 0 if it started at the boot's first record): the records
    /// before it are gone honestly.
    pub sink_start: u64,
    /// The running digest of those declarations (`chain::declaration`):
    /// each one's range and classes, so one cannot be edited unseen.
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

    /// `None`: too short, or a trust claim this reader does not know
    /// ([`refused`]).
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

/// `count` records from `first` that did not reach where they were going:
/// the sealer never folded them ([`kind::LOSS`]), or the sink never wrote
/// them ([`kind::SINK_LOSS`]); `by_class` counts them by class where the
/// kernel knows it (index 0: class unknown). `sink_alive`, of a sink loss:
/// the sink's heartbeat had moved within the kernel's stall window when it
/// declared the loss, so the loss rests on the sink's claim alone.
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

/// Records the producers' rate cap held back since the last such record, by
/// class (Kconfig `SEC_LOG_PER_S`), and the subjects (tasks) it held back
/// most since boot, with their counts.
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

/// The canonical bytes of a record into `out`; their length. A payload
/// longer than [`PAYLOAD`] is cut there, as the ring cuts it. The version
/// byte is the major: a later minor's records fold as this one's do.
pub fn canon(env: &Envelope, payload: &[u8], out: &mut [u8; CANON_MAX]) -> usize {
    let len = (env.len as usize).min(PAYLOAD).min(payload.len());
    out[0] = VERSION;
    out[1..9].copy_from_slice(&env.seq.to_le_bytes());
    out[9..17].copy_from_slice(&env.ts.to_le_bytes());
    out[17] = env.clock;
    out[18..20].copy_from_slice(&env.kind.to_le_bytes());
    (out[20], out[21]) = (env.cpu, env.flags);
    out[22..24].copy_from_slice(&(len as u16).to_le_bytes());
    out[CANON_HDR..CANON_HDR + len].copy_from_slice(&payload[..len]);
    CANON_HDR + len
}
