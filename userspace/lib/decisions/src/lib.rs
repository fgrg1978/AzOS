// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `Decisions` object: the question "why was this refused" as a typed
//! interface, not a log to grep.
//!
//! Every admission, placement and refusal path in the kernel writes a
//! decision (`azos_decision`): the rule that decided, the verdict, the
//! subject, the numbers it compared, and the provenance known for it. The
//! ones that went down the durable path are kept whole in the kernel's
//! journal and appear in the kernel's admin introspection region as
//! fixed-size binary records (`decisions/records/<n>`).
//! `userspace/services/decisd` serves this interface over the
//! `endpoint.decisions` endpoint its topology row declares; `why` (and any
//! other client holding a call capability on that endpoint) asks it.
//!
//! * [`Decisions::query`] lists decision ids: a [`Filter`] on rule, verdict
//!   and subject, paged by the last id seen. Ids are the kernel's sequence
//!   numbers: unique since boot, they restart at a reset.
//! * [`Decisions::get`] returns one decision. A reply holds seven words and a
//!   [`ProvenanceRecord`] is nineteen, so it comes in [`PARTS`] parts (the
//!   Terminal's `line_chunk` pattern); [`fetch`] asks for all and joins them.
//!
//! * [`Decisions::sealed`] says whether a decision is in the sealed security
//!   log (Kconfig `SEC_LOG`) and which seal of the boot committed it
//!   ([`Mark`]); [`mark`] reads that off the log's own ring.
//!
//! No text is parsed on either side: the filter and the record travel as
//! words, and the chain a human reads is printed from the record by the
//! client ([`ProvenanceRecord::write_chain`]).
//!
//! # Wire form
//!
//! `query` request: the filter as two words ([`Filter::pack`]). Reply word 0
//! is `count | total << 8` (`count` ids follow, at most [`QUERY_IDS`]; `total`
//! is the number of decisions since boot, 56 bits), then the ids, oldest
//! first.
//!
//! `get` request: the id, the part. Part 0 is the first seven words of
//! [`ProvenanceRecord::to_words`]; its word 1 is the id again, and 0 there
//! means the decision is not held (gone from the journal, or never made).
//! Parts 1 and 2 are the id, then the next six words each. A client that reads
//! a later part and finds another id than part 0's had the slot rewritten in
//! between and asks again ([`fetch`]).
//!
//! `sealed` request: the id. The reply is a [`Mark`] ([`Mark::pack`]); all
//! zero is [`Mark::Unavailable`], what a server without the log answers.
//!
//! `resolve` request: a task id and its receipt; reply word 0 the decision's
//! id, 0 when unknown. A caller reads every Domain's decisions: the call right
//! is the record-read authority (neverallow `decision-records-readers`).
#![no_std]
#![forbid(unsafe_code)]

pub use azos_decision::{Filter, Owned, ProvenanceRecord, OWNED_SIZE, PROVENANCE_SIZE, PROVENANCE_WORDS, RULES, VERDICTS, VIEW_ROWS};
pub use azos_idl::{IdlError, MsgDesc, Transport};
use azos_idl::azos_interface;

/// The interface id (ASCII "DECI").
pub const DECISIONS_ID: u32 = 0x4445_4349;
/// Ids in one `query` reply.
pub const QUERY_IDS: usize = 6;
/// Words in one reply: the status takes the eighth.
pub const REPLY_WORDS: usize = 7;
/// Parts of a `get`.
pub const PARTS: u32 = 3;
/// The endpoint a topology row declares for this object.
pub const ENDPOINT: &str = "endpoint.decisions";

const _: () = assert!(REPLY_WORDS == 1 + QUERY_IDS);
// Part 0 takes seven words of the record, every later part the id and six more.
// A twentieth word needs a fourth part.
const _: () = assert!(PROVENANCE_WORDS == REPLY_WORDS + (PARTS as usize - 1) * (REPLY_WORDS - 1));

/// The Decisions interface. A server holds the records; every op reads.
#[azos_interface(id = 0x4445_4349, level = 1, words = 8)]
pub trait Decisions {
    /// The ids of the decisions that pass `filter` ([`Filter::pack`]), oldest
    /// first, after the filter's `after`: word 0 is `count | total << 8`, then
    /// up to [`QUERY_IDS`] ids. More to read: ask again with `after` set to
    /// the last id.
    #[idempotent]
    fn query(&self, filter: [u64; 2]) -> [u64; REPLY_WORDS];
    /// Part `part` ([`PARTS`] of them) of decision `id`.
    #[idempotent]
    fn get(&self, id: u64, part: u32) -> [u64; REPLY_WORDS];
    /// Whether decision `id` is sealed, as a [`Mark`] ([`Mark::pack`]).
    #[idempotent]
    fn sealed(&self, id: u64) -> [u64; REPLY_WORDS];
    /// The decision receipt `id` of task `tid` (`VTP_LAST_DECISION`) names:
    /// word 0 its id, 0 when no longer kept.
    #[idempotent]
    fn resolve(&self, tid: u32, id: u64) -> [u64; REPLY_WORDS];
}

/// Where a decision stands in the sealed security log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    /// The server reads no sealed log: the build seals nothing (Kconfig
    /// `SEC_LOG`), or the server's row is not granted the log's ring
    /// (`DECISD_SEAL_MARK`).
    Unavailable,
    /// The decision is not held.
    NotHeld,
    /// Its rule is not a security rule: the sealed log never carries it.
    NotCarried,
    /// A security record the ring no longer holds, or one the log's rate cap
    /// held back: only the export `logd` wrote can say.
    Gone,
    /// Record `at` of the log, in the chain and not sealed yet.
    Pending { at: u64 },
    /// Record `at` of the log, committed by seal `seal` of this boot (its
    /// `count`) to `backend` ([`azos_seclog::Backend`]); `hardware`: the
    /// backend took the commit, else the seal is advisory.
    Sealed { at: u64, seal: u32, backend: u8, hardware: bool },
}

impl Mark {
    pub const fn pack(self) -> [u64; REPLY_WORDS] {
        let mut w = [0u64; REPLY_WORDS];
        match self {
            Mark::Unavailable => {}
            Mark::NotHeld => w[0] = 1,
            Mark::NotCarried => w[0] = 2,
            Mark::Gone => w[0] = 3,
            Mark::Pending { at } => (w[0], w[1]) = (4, at),
            Mark::Sealed { at, seal, backend, hardware } => {
                (w[0], w[1], w[2], w[3]) = (5, at, seal as u64, backend as u64 | (hardware as u64) << 8)
            }
        }
        w
    }

    /// `None` for a tag this build does not know.
    pub const fn unpack(w: &[u64; REPLY_WORDS]) -> Option<Mark> {
        Some(match w[0] {
            0 => Mark::Unavailable,
            1 => Mark::NotHeld,
            2 => Mark::NotCarried,
            3 => Mark::Gone,
            4 => Mark::Pending { at: w[1] },
            5 => Mark::Sealed { at: w[1], seal: w[2] as u32, backend: w[3] as u8, hardware: w[3] >> 8 & 1 != 0 },
            _ => return None,
        })
    }
}

/// The sealed security log's ring as a server reads it: every record it
/// still holds, oldest first, as `(sequence number, kind, payload)`.
pub trait SecRing {
    fn each(&self, f: &mut dyn FnMut(u64, u16, &[u8]));
}

/// The kernel's ring, read through the auditor contract's reader.
impl SecRing for azos_audit::Reader {
    fn each(&self, f: &mut dyn FnMut(u64, u16, &[u8])) {
        self.scan(f)
    }
}

/// Does a seal through `through` (the first record it does not cover) cover
/// record `at`?
const fn covers(through: u64, at: u64) -> bool {
    if cfg!(feature = "canary-seal-mark-covers-through") {
        through >= at
    } else {
        through > at
    }
}

/// Where decision `p` stands in the log `ring` holds: its record is the
/// event whose id is the decision's, and the first seal after it that covers
/// it is the one that committed it.
pub fn mark(ring: &dyn SecRing, p: &ProvenanceRecord) -> Mark {
    if azos_decision::security_class_of(p.rule, p.n[0]).is_none() {
        return Mark::NotCarried;
    }
    let (mut at, mut sealed) = (None, None);
    ring.each(&mut |seq, kind, payload| match (kind, at) {
        (azos_seclog::kind::EVENT, None) => {
            if azos_seclog::Event::decode(payload).is_some_and(|e| e.id == p.seq) {
                at = Some(seq);
            }
        }
        (azos_seclog::kind::SEAL, Some(a)) if sealed.is_none() => {
            if let Some(s) = azos_seclog::Seal::decode(payload).filter(|s| covers(s.through, a)) {
                sealed = Some(Mark::Sealed { at: a, seal: s.count, backend: s.backend as u8, hardware: s.hardware() });
            }
        }
        _ => {}
    });
    match (at, sealed) {
        (_, Some(m)) => m,
        (Some(at), None) => Mark::Pending { at },
        (None, _) => Mark::Gone,
    }
}

/// Decision `id`'s [`Mark`] from a server; a tag this build does not know
/// reads as [`Mark::Unavailable`].
pub fn seal_mark<C: DecisionsCall>(c: &C, id: u64) -> Result<Mark, IdlError> {
    Ok(Mark::unpack(&c.sealed(id)?).unwrap_or(Mark::Unavailable))
}

/// `query`'s reply word 0.
pub const fn pack_count(count: usize, total: u64) -> u64 {
    count as u64 & 0xff | total << 8
}

/// `(count, total)` out of a `query` reply.
pub const fn unpack_count(w0: u64) -> (usize, u64) {
    ((w0 & 0xff) as usize, w0 >> 8)
}

/// Part `part` of `p` as a reply. `None` for a part past [`PARTS`].
pub fn pack_part(p: &ProvenanceRecord, part: u32) -> Option<[u64; REPLY_WORDS]> {
    let w = p.to_words();
    let mut out = [0u64; REPLY_WORDS];
    match part {
        0 => out.copy_from_slice(&w[..REPLY_WORDS]),
        k if k < PARTS => {
            let from = REPLY_WORDS + (k as usize - 1) * (REPLY_WORDS - 1);
            out[0] = p.seq;
            out[1..].copy_from_slice(&w[from..from + REPLY_WORDS - 1]);
        }
        _ => return None,
    }
    Some(out)
}

/// The record the parts make, `None` if they are not of one decision (an id
/// differs from part 0's, or part 0 says the decision is not held).
pub fn join_parts(parts: &[[u64; REPLY_WORDS]; PARTS as usize]) -> Option<ProvenanceRecord> {
    let id = parts[0][1];
    if id == 0 || parts[1..].iter().any(|q| q[0] != id) {
        return None;
    }
    let mut w = [0u64; PROVENANCE_WORDS];
    w[..REPLY_WORDS].copy_from_slice(&parts[0]);
    for (k, q) in parts[1..].iter().enumerate() {
        let from = REPLY_WORDS + k * (REPLY_WORDS - 1);
        w[from..from + REPLY_WORDS - 1].copy_from_slice(&q[1..]);
    }
    Some(ProvenanceRecord::from_words(&w))
}

/// Decision `id` from a server: both parts, joined. `Ok(None)`: not held (or
/// rewritten twice while asking).
pub fn fetch<C: DecisionsCall>(c: &C, id: u64) -> Result<Option<ProvenanceRecord>, IdlError> {
    // A part read twice that disagrees means the server's slot was rewritten
    // between the calls; the answer is then the new decision or none. Two
    // tries, then give up rather than spin on a busy server.
    for _ in 0..2 {
        let a = c.get(id, 0)?;
        if a[1] == 0 {
            return Ok(None);
        }
        let mut parts = [a; PARTS as usize];
        for (k, q) in parts.iter_mut().enumerate().skip(1) {
            *q = c.get(id, k as u32)?;
        }
        if let Some(p) = join_parts(&parts) {
            return Ok(Some(p));
        }
    }
    Ok(None)
}

/// Up to `out.len()` ids that pass `f`, oldest first, paging through
/// [`Decisions::query`]; how many, and the decisions since boot the server
/// reports.
pub fn list<C: DecisionsCall>(c: &C, f: &Filter, out: &mut [u64]) -> Result<(usize, u64), IdlError> {
    let mut f = *f;
    let (mut n, mut total) = (0, 0);
    while n < out.len() {
        let r = c.query(f.pack())?;
        let (count, t) = unpack_count(r[0]);
        total = t;
        let count = count.min(QUERY_IDS).min(out.len() - n);
        if count == 0 {
            break;
        }
        out[n..n + count].copy_from_slice(&r[1..1 + count]);
        n += count;
        f.after = r[count];
        if count < QUERY_IDS {
            break;
        }
    }
    Ok((n, total))
}

/// What a server answers from: the stored decisions, however it holds them.
/// The kernel's own implementation is `azos_decision`'s free functions;
/// `decisd` reads the admin introspection region; a test uses a vector.
pub trait Source {
    /// Decisions made since boot.
    fn total(&self) -> u64;
    /// The ids that pass `f`, oldest first, into `out`; how many.
    fn query(&self, f: &Filter, out: &mut [u64]) -> usize;
    /// Decision `id`, if held.
    fn lookup(&self, id: u64) -> Option<ProvenanceRecord>;
    /// Where held decision `p` stands in the sealed security log.
    fn sealed(&self, _p: &ProvenanceRecord) -> Mark {
        Mark::Unavailable
    }
    fn resolve(&self, _tid: u32, _id: u64) -> Option<u64> {
        None
    }
}

/// The Decisions object served from a [`Source`].
pub struct Service<S: Source>(pub S);

impl<S: Source> Decisions for Service<S> {
    fn query(&self, filter: [u64; 2]) -> [u64; REPLY_WORDS] {
        let mut ids = [0u64; QUERY_IDS];
        let n = self.0.query(&Filter::unpack(filter), &mut ids);
        let mut out = [0u64; REPLY_WORDS];
        out[0] = pack_count(n, self.0.total());
        out[1..1 + n].copy_from_slice(&ids[..n]);
        out
    }

    fn get(&self, id: u64, part: u32) -> [u64; REPLY_WORDS] {
        match self.0.lookup(id).and_then(|p| pack_part(&p, part)) {
            Some(w) => w,
            None => [0; REPLY_WORDS],
        }
    }

    fn sealed(&self, id: u64) -> [u64; REPLY_WORDS] {
        match self.0.lookup(id) {
            Some(p) => self.0.sealed(&p),
            None => Mark::NotHeld,
        }
        .pack()
    }

    fn resolve(&self, tid: u32, id: u64) -> [u64; REPLY_WORDS] {
        let mut out = [0u64; REPLY_WORDS];
        if id != 0 {
            out[0] = self.0.resolve(tid, id).unwrap_or(0);
        }
        out
    }
}

/// [`Decisions::resolve`]; `Ok(None)` when no longer kept.
pub fn resolve<C: DecisionsCall>(c: &C, tid: u32, id: u64) -> Result<Option<u64>, IdlError> {
    let w = c.resolve(tid, id)?;
    Ok((w[0] != 0).then_some(w[0]))
}
