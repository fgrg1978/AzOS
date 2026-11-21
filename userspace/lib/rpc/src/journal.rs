// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Provenance of what a node minted for or over a link.
//!
//! A ring-3 server cannot write the kernel's journal, so each node keeps its own
//! `ProvenanceRecord`s (`to_bytes`). The exporter records the warrant it derived;
//! the importer records the authority its caller was given. Both name the peer
//! (`node_id`) and the shared `session_id`.

use azos_decision::{ProvenanceRecord, Rule, Verdict};

use crate::{NodeId, JOURNAL_CAP};

/// A bounded ring of records, oldest overwritten.
pub struct Journal {
    recs: [ProvenanceRecord; JOURNAL_CAP],
    total: u64,
}

/// All zeros, so an empty journal costs no image bytes.
const BLANK: ProvenanceRecord = ProvenanceRecord { version: 0, ..ProvenanceRecord::new(0, 0, 0, [0; 3]) };

impl Journal {
    /// Empty.
    pub const fn new() -> Journal {
        Journal {
            recs: [BLANK; JOURNAL_CAP],
            total: 0,
        }
    }

    /// Records appended since the start (not the ones still held).
    pub fn total(&self) -> u64 {
        self.total
    }

    /// The records held, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &ProvenanceRecord> {
        let held = (self.total as usize).min(JOURNAL_CAP);
        let first = self.total as usize - held;
        (first..self.total as usize).map(move |i| &self.recs[i % JOURNAL_CAP])
    }

    fn push(&mut self, r: ProvenanceRecord) {
        self.recs[self.total as usize % JOURNAL_CAP] = r;
        self.total += 1;
    }

    /// A warrant or re-minted object: `handle` derived from `parent` for the session with `peer`.
    /// `subject` is the local caller's badge (import) or the session (export). `n` is `[iface, op, expiry ns]` (0 = none).
    #[allow(clippy::too_many_arguments)]
    pub fn derive(&mut self, now: u64, peer: NodeId, session: u32, seq: u64, subject: u32, handle: u32, parent: u32, n: [u64; 3]) {
        let mut r = ProvenanceRecord::new(Rule::CapDerive as u8, Verdict::Admit as u8, subject, n);
        r.seq = seq;
        r.node_id = peer;
        r.set_boot(session as u64);
        r.set_authority(handle as u64, parent as u64);
        r.set_clock(now);
        self.push(r);
    }

    /// Everything minted over the session with `peer` was revoked: `count` handles closed, `calls` abandoned.
    pub fn revoke(&mut self, now: u64, peer: NodeId, session: u32, count: u64, calls: u64) {
        let mut r = ProvenanceRecord::new(Rule::CapRevoke as u8, Verdict::Deny as u8, session, [0, calls, count]);
        r.node_id = peer;
        r.set_boot(session as u64);
        r.set_clock(now);
        self.push(r);
    }

    /// `Rule::RemoteRevoke` once the revocation took effect. `n` is `[iface, handles closed, peer epoch]`;
    /// `notice` matches on both nodes. Written when it runs, and by the withdrawing node when the ack arrives:
    /// the clock is the instant after which no effect remains.
    pub fn remote_revoke(&mut self, now: u64, peer: NodeId, session: u32, notice: u64, n: [u64; 3]) {
        let mut r = ProvenanceRecord::new(Rule::RemoteRevoke as u8, Verdict::Admit as u8, peer, n);
        r.seq = notice;
        r.node_id = peer;
        r.session_id = session as u64;
        r.clock_ns = now;
        self.push(r);
    }

    /// The notice went unanswered for the whole bound: unconfirmed, and the session is broken.
    pub fn remote_revoke_unconfirmed(&mut self, now: u64, peer: NodeId, session: u32, notice: u64, n: [u64; 3]) {
        let mut r = ProvenanceRecord::new(Rule::RemoteRevoke as u8, Verdict::Refuse as u8, peer, n);
        r.seq = notice;
        r.node_id = peer;
        r.session_id = session as u64;
        r.clock_ns = now;
        self.push(r);
    }

    /// A call refused before it crossed or ran. `n` is `[iface, op, status]`.
    pub fn refuse(&mut self, now: u64, peer: NodeId, session: u32, seq: u64, subject: u32, n: [u64; 3]) {
        let mut r = ProvenanceRecord::new(Rule::CapDenial as u8, Verdict::Deny as u8, subject, n);
        r.seq = seq;
        r.node_id = peer;
        r.session_id = session as u64;
        r.clock_ns = now;
        self.push(r);
    }
}
