// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Decision IDs are unique since boot and restart at reset.
//! `query` replies start with `count | total << 8` (56-bit total), followed by IDs oldest first.
//! `get` part 0 holds seven words; its word 1 is the ID, or 0 if absent.
//! Parts 1 and 2 hold the ID and six words each; a changed ID means the slot was rewritten.
//! A zero `sealed` reply means unavailable. `resolve` returns 0 for an unknown receipt.
//! A call right grants access to every Domain's decisions (neverallow `decision-records-readers`).
#![no_std]
#![forbid(unsafe_code)]

pub use azos_decision::{Filter, Owned, ProvenanceRecord, OWNED_SIZE, PROVENANCE_SIZE, PROVENANCE_WORDS, RULES, VERDICTS, VIEW_ROWS};
pub use azos_idl::{IdlError, MsgDesc, Transport};
use azos_idl::azos_interface;

/// The interface id (ASCII "DECI").
pub const DECISIONS_ID: u32 = 0x4445_4349;
pub const QUERY_IDS: usize = 6;
/// Words in one reply: the status takes the eighth.
pub const REPLY_WORDS: usize = 7;
/// The first part carries seven record words, the others six each plus the ID; the last one is not full.
pub const PARTS: u32 = 4;
pub const ENDPOINT: &str = "endpoint.decisions";

const _: () = assert!(REPLY_WORDS == 1 + QUERY_IDS);
const _: () = assert!((PROVENANCE_WORDS - REPLY_WORDS).div_ceil(REPLY_WORDS - 1) == PARTS as usize - 1);

/// The Decisions interface. A server holds the records; every op reads.
#[azos_interface(id = 0x4445_4349, level = 1, words = 8)]
pub trait Decisions {
    /// Pack the filter into two words with [`Filter::pack`]; page with the last returned ID.
    /// Word 0 is count and total, followed by up to [`QUERY_IDS`] IDs in ascending order.
    #[idempotent]
    #[effect(safe)]
    fn query(&self, filter: [u64; 2]) -> [u64; REPLY_WORDS];
    /// Part `part` ([`PARTS`] of them) of decision `id`.
    #[idempotent]
    #[effect(safe)]
    fn get(&self, id: u64, part: u32) -> [u64; REPLY_WORDS];
    /// Whether decision `id` is sealed, as a [`Mark`] ([`Mark::pack`]).
    #[idempotent]
    #[effect(safe)]
    fn sealed(&self, id: u64) -> [u64; REPLY_WORDS];
    /// Resolve task `tid`'s `VTP_LAST_DECISION` receipt; reply word 0 is 0 when no longer held.
    #[idempotent]
    #[effect(safe)]
    fn resolve(&self, tid: u32, id: u64) -> [u64; REPLY_WORDS];
}

/// Where a decision stands in the sealed security log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    /// No sealed log: Kconfig `SEC_LOG` is off or the server lacks `DECISD_SEAL_MARK`.
    Unavailable,
    /// The decision is not held.
    NotHeld,
    /// Its rule is not a security rule: the sealed log never carries it.
    NotCarried,
    /// The live ring may have lost or rate-limited the record; only the `logd` export can resolve the gap.
    Gone,
    /// Record `at` of the log, in the chain and not sealed yet.
    Pending { at: u64 },
    /// Seal count is scoped to this boot; the seal is advisory unless `hardware` (the backend took the commit).
    Sealed { at: u64, seal: u32, backend: u8, hardware: bool },
    /// The event the decision cites was forgotten: its content is gone and its digest stays in the chain.
    Forgotten { at: u64 },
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
            Mark::Forgotten { at } => (w[0], w[1]) = (6, at),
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
            6 => Mark::Forgotten { at: w[1] },
            5 => Mark::Sealed { at: w[1], seal: w[2] as u32, backend: w[3] as u8, hardware: w[3] >> 8 & 1 != 0 },
            _ => return None,
        })
    }
}

/// Held records, oldest first, as `(sequence number, kind, payload)`.
pub trait SecRing {
    fn each(&self, f: &mut dyn FnMut(u64, u16, &[u8]));
}

/// The kernel's ring, read through the auditor contract's reader.
impl SecRing for azos_audit::Reader {
    fn each(&self, f: &mut dyn FnMut(u64, u16, &[u8])) {
        self.scan(f)
    }
}

/// Whether seal `through` covers `at`; `through` is the first record it does not cover.
const fn covers(through: u64, at: u64) -> bool {
    if cfg!(feature = "canary-seal-mark-covers-through") {
        through >= at
    } else {
        through > at
    }
}

/// The first seal covering the security event whose ID matches decision `p`.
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

/// Decision `id`'s mark; unknown tags read as [`Mark::Unavailable`].
pub fn seal_mark<C: DecisionsCall>(c: &C, id: u64) -> Result<Mark, IdlError> {
    Ok(Mark::unpack(&c.sealed(id)?).unwrap_or(Mark::Unavailable))
}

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
            let here = &w[from..PROVENANCE_WORDS.min(from + REPLY_WORDS - 1)];
            out[1..=here.len()].copy_from_slice(here);
        }
        _ => return None,
    }
    Some(out)
}

/// Join parts, or return `None` if IDs differ or part 0 says the decision is absent.
pub fn join_parts(parts: &[[u64; REPLY_WORDS]; PARTS as usize]) -> Option<ProvenanceRecord> {
    let id = parts[0][1];
    if id == 0 || parts[1..].iter().any(|q| q[0] != id) {
        return None;
    }
    let mut w = [0u64; PROVENANCE_WORDS];
    w[..REPLY_WORDS].copy_from_slice(&parts[0]);
    for (k, q) in parts[1..].iter().enumerate() {
        let from = REPLY_WORDS + k * (REPLY_WORDS - 1);
        let here = &mut w[from..PROVENANCE_WORDS.min(from + REPLY_WORDS - 1)];
        here.copy_from_slice(&q[1..=here.len()]);
    }
    Some(ProvenanceRecord::from_words(&w))
}

/// Fetch a decision; `Ok(None)` means absent or rewritten twice while asking.
pub fn fetch<C: DecisionsCall>(c: &C, id: u64) -> Result<Option<ProvenanceRecord>, IdlError> {
    // Retry once if the slot changed between calls, then stop rather than spin.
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

/// Fetch up to `out.len()` matching IDs, oldest first, and the server's total since boot.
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

/// The stored decisions a server reads.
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
