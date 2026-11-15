// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The auditor contract's SDK: what an auditor of the sealed security log
//! builds against, the reference auditor (`AUDREF.ELF`), the decision server
//! and a certified vendor's alike.
//!
//! # The read handle
//!
//! The log's ring alone is a kernel object, `MemObj klog.sec`: the record
//! region's last pages, granted `READ|MAP` and never `WRITE`, `DUP` or
//! `TRANSFER` (the minter refuses them). A row holds it when the topology
//! gives it: the decision server's by name, an auditor's by its `auditor`
//! role (for a package row, only under a signer whose ceiling certifies
//! auditors). [`map`] finds and maps it; any number of readers share it, and
//! each keeps its cursor in its own memory ([`Reader`]): the ring is never
//! written by a reader, and a slow reader costs the producers nothing. Data
//! is read with loads, no system call per record.
//!
//! # Versions, each checked in one place
//!
//! | what | where | on a mismatch |
//! |------|-------|---------------|
//! | the region's layout | its header (`REC1`, layout version) | [`map`] / `Region::open` refuse it |
//! | the records' format | the ring's descriptor names its major ([`FORMAT`]) | [`Reader::open`] refuses another major, earlier or later: [`OpenError::Format`] |
//! | this contract | [`CONTRACT_VERSION`] | additions only, each with its version |
//!
//! Within one major a later minor only adds: a class, a record kind, bytes at
//! the end of a record. A reader built earlier keeps reading: an unknown
//! class is [`Class::Other`] (the event says whether it is high value), an
//! unknown kind [`Record::Opaque`], the counts by class have their 32 slots
//! whatever the minor, and a longer record's extra bytes are not looked at.
//! An item that carries trust this reader does not know (an anchor's or a
//! seal's unknown flag, backend or reason, a critical kind) is
//! [`Record::Refused`], never skipped. Every record still folds into the
//! chain unchanged (`azos_seclog::canon` is format-generic).
//!
//! # Its own loss
//!
//! A reader the producers lap is told where and how many
//! ([`Step::Lapped`]). That is the reader's loss, not the system's: the
//! kernel declares the losses of exactly one sink (`logd`, through its page
//! `klog.ack`), and the sealed chain keeps the records whoever reads them.
#![no_std]
#![deny(unsafe_code)]

pub use azos_rings::region::record::{Envelope, Read, Region, Ring, SOURCE_SECURITY};
pub use azos_seclog::{
    kind, Anchor, Event, EventClass as Class, FormatError, Held, Image, Loss, Seal, Version, CLASSES, EVENT_HIGH_VALUE, PAYLOAD,
};

/// The major of this contract: the handle's key, the reader's behaviour and
/// the decoded forms below. It only grows by adding, each addition raising
/// [`CONTRACT_MINOR`].
pub const CONTRACT_VERSION: u32 = 1;
/// The contract's minor: the additions since its major.
pub const CONTRACT_MINOR: u32 = 0;

/// The records' format this reader decodes (`azos_seclog::VERSION_OF`); the
/// security ring's descriptor names its major.
pub const FORMAT: Version = azos_seclog::VERSION_OF;

/// Why a region gives no reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The region holds no security ring.
    NoRing,
    /// The ring's records are of another major than [`FORMAT`]'s: the
    /// refusal names the surface and both versions.
    Format(FormatError),
}

/// What one [`Reader::next`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// A record, copied out; the cursor moved past it.
    Record,
    /// Nothing newer than the cursor.
    Empty,
    /// A producer claimed the record at the cursor and has not finished it:
    /// ask again, or [`Reader::skip`] it for good.
    Pending,
    /// The producers lapped this reader: the `count` records from `from` are
    /// gone from the ring, and the cursor stands at the oldest one left.
    Lapped { from: u64, count: u64 },
    /// A whole slot that held another record than the cursor's: dropped.
    Stale,
}

/// A reader of the security ring: the ring and a cursor of its own.
#[derive(Clone, Copy)]
pub struct Reader {
    ring: Ring,
    cursor: u64,
}

impl Reader {
    /// The reader of `region`'s security ring, at its oldest record. The
    /// ring's format must be of [`FORMAT`]'s major.
    pub fn open(region: &Region) -> Result<Reader, OpenError> {
        let ring = region.ring_of(SOURCE_SECURITY).ok_or(OpenError::NoRing)?;
        let have = Version::new(ring.format() as u16, 0);
        if !cfg!(feature = "canary-audit-format-unchecked") {
            FORMAT.reads(azos_seclog::SURFACE, have).map_err(OpenError::Format)?;
        }
        Ok(Reader { cursor: ring.oldest(), ring })
    }

    /// The ring.
    pub fn ring(&self) -> &Ring {
        &self.ring
    }
    /// The next record this reader reads.
    pub fn cursor(&self) -> u64 {
        self.cursor
    }
    /// Read from record `seq` on (a reader that kept where it stopped).
    pub fn seek(&mut self, seq: u64) {
        self.cursor = seq;
    }

    /// The record at the cursor: its envelope into `env`, its payload into
    /// `payload`.
    pub fn next(&mut self, env: &mut Envelope, payload: &mut [u8; PAYLOAD]) -> Step {
        match self.ring.read(&mut self.cursor, env, payload) {
            Read::Record => Step::Record,
            Read::Empty => Step::Empty,
            Read::Pending => Step::Pending,
            Read::Lost(n) => Step::Lapped { from: self.cursor - n, count: n },
            Read::Stale => Step::Stale,
        }
    }

    /// Give up on the record at the cursor (its producer never finished it).
    pub fn skip(&mut self) {
        self.ring.skip(&mut self.cursor);
    }

    /// One pass over what the ring holds now, oldest first: `f(sequence
    /// number, kind, payload)`. A record a producer has not finished is passed
    /// over, not waited for; the pass reads at most two rings' worth, as the
    /// kernel keeps writing. The cursor does not move.
    pub fn scan(&self, f: &mut dyn FnMut(u64, u16, &[u8])) {
        let (mut c, mut env, mut p) = (self.ring.oldest(), Envelope::default(), [0u8; PAYLOAD]);
        for _ in 0..2 * self.ring.entries() {
            match self.ring.read(&mut c, &mut env, &mut p) {
                Read::Record => f(env.seq, env.kind, &p[..(env.len as usize).min(PAYLOAD)]),
                Read::Empty => return,
                Read::Pending => c += 1,
                Read::Lost(_) | Read::Stale => {}
            }
        }
    }
}

/// One record of the log, decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Record<'a> {
    Event(Event),
    /// An admitted image's full digest, once a digest a boot.
    Image(Image),
    Anchor(Anchor),
    Seal(Seal),
    /// Records the sealer never folded.
    Loss(Loss),
    /// Records the producers' rate cap held back.
    Held(Held),
    /// Records the sealer folded and the one declared sink lost.
    SinkLoss(Loss),
    /// A kind this build does not know, or one whose bytes do not decode as
    /// its kind: kept whole, for the chain and for a newer reader.
    Opaque { kind: u16, bytes: &'a [u8] },
    /// A trust claim this build does not know (an anchor's or a seal's flag,
    /// backend or reason, a kind marked critical): kept whole and refused,
    /// never read as if the claim were not there.
    Refused { kind: u16, bytes: &'a [u8] },
}

/// Decode a record of `kind` whose payload is `payload` (exactly the
/// envelope's `len` bytes).
pub fn decode(kind: u16, payload: &[u8]) -> Record<'_> {
    if azos_seclog::refused(kind, payload) {
        return Record::Refused { kind, bytes: payload };
    }
    let opaque = Record::Opaque { kind, bytes: payload };
    let r = match kind {
        kind::EVENT => Event::decode(payload)
            .filter(|e| !(cfg!(feature = "canary-audit-unknown-class-drop") && e.class.known().is_none()))
            .map(Record::Event),
        kind::IMAGE => Image::decode(payload).map(Record::Image),
        kind::ANCHOR => Anchor::decode(payload).map(Record::Anchor),
        kind::SEAL => Seal::decode(payload).map(Record::Seal),
        kind::LOSS => Loss::decode(payload).map(Record::Loss),
        kind::HELD => Held::decode(payload).map(Record::Held),
        kind::SINK_LOSS => Loss::decode(payload).map(Record::SinkLoss),
        _ => None,
    };
    r.unwrap_or(opaque)
}

/// The security ring the caller's row grants (`MemObj klog.sec`), mapped
/// read-only for the life of the program. `None` when the row holds none, or
/// when what it maps is not a record region of this layout.
#[cfg(feature = "libsys")]
pub fn map() -> Option<Region> {
    use azos_libsys as sys;
    let cap = sys::cap_lookup(sys::ty::SHM.raw(), azos_abi::cap::SHM_KLOG_SEC);
    if cap < 0 {
        return None;
    }
    let mut info = [0u8; sys::SHM_INFO_BYTES];
    if sys::shm_acquire_typed(cap as u32, &mut info) < 0 {
        return None;
    }
    let pages = u32::from_le_bytes([info[0], info[1], info[2], info[3]]) as usize;
    let va = sys::shm_map_typed(cap as u32);
    if va <= 0 {
        return None;
    }
    region_at(va as usize, pages * sys::PAGE_SIZE)
}

#[cfg(feature = "libsys")]
#[allow(unsafe_code)]
fn region_at(va: usize, bytes: usize) -> Option<Region> {
    // SAFETY: a read-only mapping of the kernel's region, held for the life of
    // the program; `open` checks it is one.
    unsafe { Region::open(va as *const u8, bytes) }.ok()
}
