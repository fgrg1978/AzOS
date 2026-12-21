// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Decoded decision and receipt snapshots, with an optional sealed-log ring.
use azos_decisions::{DecisionsIdl, Filter, Mark, MsgDesc, Owned, ProvenanceRecord, SecRing, Service, Source, OWNED_SIZE, PROVENANCE_SIZE};

/// Is `req` a call through a gateway's export-only right?
pub fn export_only(req: &MsgDesc) -> bool {
    if cfg!(feature = "canary-export-unfiltered") {
        return false;
    }
    req.flags & azos_abi::ipc_msg::MSG_BADGED != 0 && req.badge & u64::from(azos_abi::cap::DECISIONS_EXPORT_BADGE) != 0
}

/// Capacity matches the kernel's Kconfig `DECISION_VIEW_ROWS`.
pub const MAX: usize = azos_decisions::VIEW_ROWS;

/// Answers `req` from the view its badge selects. `read(path, size, buf)` packs that admin-region directory's `size`-byte entries into `buf` and returns the bytes written.
pub fn serve<R: SecRing>(svc: &mut Service<BinSource<R>>, req: &MsgDesc, rep: &mut MsgDesc, file: &mut [u8], mut read: impl FnMut(&str, usize, &mut [u8]) -> usize) {
    let export = export_only(req);
    let n = read(if export { "decisions/export" } else { "decisions/records" }, PROVENANCE_SIZE, file);
    svc.0.load(&file[..n]);
    svc.0.set_export_only(export);
    let mut owned = [0u8; MAX * OWNED_SIZE];
    let n = read("decisions/owned", OWNED_SIZE, &mut owned);
    svc.0.load_owned(&owned[..n]);
    let _ = DecisionsIdl::dispatch(svc, req, rep);
}

/// Decoded snapshot, oldest first, and the optional sealed-log ring.
pub struct BinSource<R> {
    recs: [ProvenanceRecord; MAX],
    n: usize,
    owned: [Owned; MAX],
    n_owned: usize,
    export_only: bool,
    ring: Option<R>,
}

const NO_OWNED: Owned = Owned { seq: 0, tid: 0, domain: 0, id: 0 };

impl<R: SecRing> BinSource<R> {
    pub const fn new() -> Self {
        Self { recs: [ProvenanceRecord::new(0, 0, 0, [0; 3]); MAX], n: 0, owned: [NO_OWNED; MAX], n_owned: 0, export_only: false, ring: None }
    }

    /// The records loaded are the export view: a receipt resolves only to one of them.
    pub fn set_export_only(&mut self, on: bool) {
        self.export_only = on;
    }

    /// Read back-to-back `OWNED_SIZE`-byte receipts; skip empty and partial entries and keep up to [`MAX`].
    /// These are the kernel's `decisions/owned/<n>` entries used to resolve receipts.
    pub fn load_owned(&mut self, bytes: &[u8]) -> usize {
        self.n_owned = 0;
        for c in bytes.chunks_exact(OWNED_SIZE) {
            if self.n_owned == MAX {
                break;
            }
            if let Some(o) = Owned::from_bytes(c) {
                self.owned[self.n_owned] = o;
                self.n_owned += 1;
            }
        }
        self.n_owned
    }

    /// The sealed log's ring `sealed` reads.
    pub fn set_ring(&mut self, ring: R) {
        self.ring = Some(ring);
    }

    /// Read back-to-back `PROVENANCE_SIZE`-byte records in oldest-first order.
    /// Ignore a partial tail and keep the newest [`MAX`].
    pub fn load(&mut self, bytes: &[u8]) -> usize {
        let whole = bytes.len() / PROVENANCE_SIZE;
        let skip = whole.saturating_sub(MAX);
        self.n = 0;
        for i in skip..whole {
            if let Ok(p) = ProvenanceRecord::from_bytes(&bytes[i * PROVENANCE_SIZE..(i + 1) * PROVENANCE_SIZE]) {
                // An entry without an ID was never stored.
                if p.seq != 0 {
                    self.recs[self.n] = p;
                    self.n += 1;
                }
            }
        }
        self.n
    }
}

impl<R: SecRing> Source for BinSource<R> {
    /// The newest id held: the records carry no count of their own.
    fn total(&self) -> u64 {
        self.recs[..self.n].iter().map(|p| p.seq).max().unwrap_or(0)
    }

    fn query(&self, f: &Filter, out: &mut [u64]) -> usize {
        let mut k = 0;
        // Sort even if the records arrive reordered, to answer oldest first.
        let mut last = f.after;
        while k < out.len() {
            let next = self.recs[..self.n]
                .iter()
                .filter(|p| p.seq > last && f.matches(p))
                .min_by_key(|p| p.seq);
            let Some(p) = next else { break };
            out[k] = p.seq;
            last = p.seq;
            k += 1;
        }
        k
    }

    fn lookup(&self, id: u64) -> Option<ProvenanceRecord> {
        self.recs[..self.n].iter().find(|p| p.seq == id).copied()
    }

    fn resolve(&self, tid: u32, id: u64) -> Option<u64> {
        let seq = if cfg!(feature = "canary-resolve-any-task") {
            self.owned[..self.n_owned].iter().find(|o| o.id == id).map(|o| o.seq)
        } else {
            self.owned[..self.n_owned].iter().find(|o| o.tid == tid && o.id == id).map(|o| o.seq)
        }?;
        (!self.export_only || self.lookup(seq).is_some()).then_some(seq)
    }

    fn sealed(&self, p: &ProvenanceRecord) -> Mark {
        self.ring.as_ref().map_or(Mark::Unavailable, |r| azos_decisions::mark(r, p))
    }
}
