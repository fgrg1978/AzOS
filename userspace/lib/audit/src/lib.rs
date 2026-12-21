// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Readers map `MemObj klog.sec` read-only and keep independent cursors.
//! A slow reader cannot stall producers.
//! Later minors can add kinds, classes or trailing bytes; unknown classes decode as `Class::Other`.
//! Counts keep 32 slots. Every record folds unchanged, including unknown trust claims.
//! Reader loss is distinct from the kernel-declared loss of the `logd` sink.
#![no_std]
#![deny(unsafe_code)]

pub use azos_rings::region::record::{Envelope, Read, Region, Ring, SOURCE_SECURITY};
pub use azos_seclog::{
    kind, Anchor, Event, EventClass as Class, FormatError, Held, Image, Loss, Seal, Version, CLASSES, EVENT_HIGH_VALUE, PAYLOAD,
};

/// This major covers the handle key, reader behaviour and decoded forms.
/// Within it, compatible additions raise [`CONTRACT_MINOR`].
pub const CONTRACT_VERSION: u32 = 1;
pub const CONTRACT_MINOR: u32 = 0;

/// The record format whose major the security ring descriptor names.
pub const FORMAT: Version = azos_seclog::VERSION_OF;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    NoRing,
    /// The ring major differs from [`FORMAT`]; the refusal names both versions.
    Format(FormatError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The record has been copied out and the cursor advanced past it.
    Record,
    Empty,
    /// An unfinished record: retry or permanently skip it with [`Reader::skip`].
    Pending,
    /// `count` records from `from` were lost; the cursor is at the oldest remaining record.
    Lapped { from: u64, count: u64 },
    /// A whole slot that held another record than the cursor's: dropped.
    Stale,
}

#[derive(Clone, Copy)]
pub struct Reader {
    ring: Ring,
    cursor: u64,
}

impl Reader {
    /// Open at the oldest record; the ring major must match [`FORMAT`].
    /// Both earlier and later ring majors are refused.
    pub fn open(region: &Region) -> Result<Reader, OpenError> {
        let ring = region.ring_of(SOURCE_SECURITY).ok_or(OpenError::NoRing)?;
        let have = Version::new(ring.format() as u16, 0);
        if !cfg!(feature = "canary-audit-format-unchecked") {
            FORMAT.reads(azos_seclog::SURFACE, have).map_err(OpenError::Format)?;
        }
        Ok(Reader { cursor: ring.oldest(), ring })
    }

    pub fn ring(&self) -> &Ring {
        &self.ring
    }
    pub fn cursor(&self) -> u64 {
        self.cursor
    }
    pub fn seek(&mut self, seq: u64) {
        self.cursor = seq;
    }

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

    /// Visit held records oldest first with `f(sequence number, kind, payload)`, leaving the cursor in place.
    /// Skip unfinished records and read at most two rings' worth.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Record<'a> {
    Event(Event),
    /// An admitted image's full digest, once a digest a boot.
    Image(Image),
    Anchor(Anchor),
    Seal(Seal),
    /// Records lost before the sealer could fold them.
    Loss(Loss),
    /// Records suppressed by the producers' rate cap.
    Held(Held),
    /// Records the sealer folded and the one declared sink lost.
    SinkLoss(Loss),
    /// Unknown or undecodable kind, kept whole for the chain and newer readers.
    Opaque { kind: u16, bytes: &'a [u8] },
    /// Unknown trust flags, backends, reasons or critical kinds are kept whole and refused.
    Refused { kind: u16, bytes: &'a [u8] },
}

/// Decode `kind` from exactly the envelope’s `len` bytes of `payload`.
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

/// Map `MemObj klog.sec` read-only for the program lifetime. Its grant is READ and MAP only.
/// Return `None` if the row lacks it or the REC1 layout or version is invalid.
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
#[expect(unsafe_code, reason = "The reader opens the kernel mapping from its raw address")]
fn region_at(va: usize, bytes: usize) -> Option<Region> {
    // SAFETY: a read-only mapping of the kernel's region, held for the life of
    // the program; `open` checks it is one.
    unsafe { Region::open(va as *const u8, bytes) }.ok()
}
