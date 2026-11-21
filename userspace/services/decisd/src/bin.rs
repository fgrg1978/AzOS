// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The server's [`Source`]: the kernel's decision records decoded.
//!
//! The kernel publishes the decisions it still holds as
//! [`PROVENANCE_SIZE`]-byte `ProvenanceRecord::to_bytes` records, oldest
//! first, the newest `DECISION_VIEW_ROWS` (`decisions/records/<n>` of the admin introspection
//! region); `main.rs` copies them back to back and [`BinSource::load`] decodes
//! them into a fixed table; nothing here reads the tree, so the host
//! suite (`tests/host/decisions-tests`) pulls this file in with `#[path]` and
//! drives it through the generated stubs. The sealed security log's ring,
//! when the row is granted it, is any [`SecRing`] (`main.rs` maps the
//! kernel's; the suite hands its own). The receipts the kernel handed to ring
//! 3 (`decisions/owned/<n>`, [`OWNED_SIZE`] bytes each) are decoded the same
//! way ([`BinSource::load_owned`]) and answer `resolve`.
use azos_decisions::{Filter, Mark, MsgDesc, Owned, ProvenanceRecord, SecRing, Source, OWNED_SIZE, PROVENANCE_SIZE};

/// Is `req` a call through the export-only right (`azos_abi::cap::DECISIONS_EXPORT_BADGE`,
/// the kernel's sticky badge on a gateway's lend right)?
pub fn export_only(req: &MsgDesc) -> bool {
    if cfg!(feature = "canary-export-unfiltered") {
        return false;
    }
    req.flags & azos_abi::ipc_msg::MSG_BADGED != 0 && req.badge & u64::from(azos_abi::cap::DECISIONS_EXPORT_BADGE) != 0
}

/// Records the table holds: the kernel publishes as many (Kconfig
/// `DECISION_VIEW_ROWS`, `kernel/src/boot/inspect_views.rs`).
pub const MAX: usize = azos_decisions::VIEW_ROWS;

/// The decoded snapshot, oldest first, and the sealed log's ring if the row
/// holds it.
pub struct BinSource<R> {
    recs: [ProvenanceRecord; MAX],
    n: usize,
    owned: [Owned; MAX],
    n_owned: usize,
    /// The records loaded are the export view: a receipt resolves only to one of them.
    export_only: bool,
    ring: Option<R>,
}

const NO_OWNED: Owned = Owned { seq: 0, tid: 0, domain: 0, id: 0 };

impl<R: SecRing> BinSource<R> {
    pub const fn new() -> Self {
        Self { recs: [ProvenanceRecord::new(0, 0, 0, [0; 3]); MAX], n: 0, owned: [NO_OWNED; MAX], n_owned: 0, export_only: false, ring: None }
    }

    /// The records loaded are the export view ([`export_only`]).
    pub fn set_export_only(&mut self, on: bool) {
        self.export_only = on;
    }

    /// Replace the receipts with the whole entries in `bytes` (empty ones and
    /// a partial tail skipped, entries past [`MAX`] dropped). The count kept.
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

    /// Replace the snapshot with the whole records in `bytes` (a partial tail
    /// is ignored, records past [`MAX`] are dropped, oldest first). The count
    /// kept.
    pub fn load(&mut self, bytes: &[u8]) -> usize {
        let whole = bytes.len() / PROVENANCE_SIZE;
        // Keep the newest if there are more than the table holds.
        let skip = whole.saturating_sub(MAX);
        self.n = 0;
        for i in skip..whole {
            if let Ok(p) = ProvenanceRecord::from_bytes(&bytes[i * PROVENANCE_SIZE..(i + 1) * PROVENANCE_SIZE]) {
                // A record with no id was never stored: not a decision.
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
        // Ids ascend in the records; sorted anyway, so a reordered set still
        // answers oldest first.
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
