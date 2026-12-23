// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Bounded provenance records for authority exchanged over a link.

use azos_decision::{ProvenanceRecord, Rule, Verdict};

use crate::{NodeId, JOURNAL_CAP};

pub struct Journal {
    recs: [ProvenanceRecord; JOURNAL_CAP],
    total: u64,
}

const BLANK: ProvenanceRecord = ProvenanceRecord { version: 0, ..ProvenanceRecord::new(0, 0, 0, [0; 3]) };

impl Journal {
    /// All zeros, so a `static` journal adds no bytes to the image.
    pub const fn new() -> Journal {
        Journal {
            recs: [BLANK; JOURNAL_CAP],
            total: 0,
        }
    }

    /// Records appended since startup, including ones the ring has overwritten.
    pub fn total(&self) -> u64 {
        self.total
    }

    pub fn iter(&self) -> impl Iterator<Item = &ProvenanceRecord> {
        let held = (self.total as usize).min(JOURNAL_CAP);
        let first = self.total as usize - held;
        (first..self.total as usize).map(move |i| &self.recs[i % JOURNAL_CAP])
    }

    fn push(&mut self, r: ProvenanceRecord) {
        self.recs[self.total as usize % JOURNAL_CAP] = r;
        self.total += 1;
    }

    /// A warrant or a re-minted object. `handle` was derived from `parent` for the session with `peer`.
    /// `subject` is the caller's badge on import, or the session on export.
    /// `n` is `[iface, op, expiry ns]`. 0 means none.
    #[expect(clippy::too_many_arguments, reason = "The derivation record carries both handles and the peer session metadata")]
    pub fn derive(&mut self, now: u64, peer: NodeId, session: u32, seq: u64, subject: u32, handle: azos_abi::cap::HandleWord, parent: azos_abi::cap::HandleWord, n: [u64; 3]) {
        let mut r = ProvenanceRecord::new(Rule::CapDerive as u8, Verdict::Admit as u8, subject, n);
        r.seq = seq;
        r.node_id = peer;
        r.set_boot(session as u64);
        r.set_authority(handle as u64, parent as u64);
        r.set_clock(now);
        self.push(r);
    }

    pub fn revoke(&mut self, now: u64, peer: NodeId, session: u32, count: u64, calls: u64) {
        let mut r = ProvenanceRecord::new(Rule::CapRevoke as u8, Verdict::Deny as u8, session, [calls, count, azos_decision::numbers::Revoked::Session.code()]);
        r.node_id = peer;
        r.set_boot(session as u64);
        r.set_clock(now);
        self.push(r);
    }

    /// A remote revocation both sides have confirmed. `notice` is the id they share.
    pub fn remote_revoke(&mut self, now: u64, peer: NodeId, session: u32, notice: u64, n: [u64; 3]) {
        let mut r = ProvenanceRecord::new(Rule::RemoteRevoke as u8, Verdict::Admit as u8, peer, n);
        r.seq = notice;
        r.node_id = peer;
        r.session_id = session as u64;
        r.clock_ns = now;
        self.push(r);
    }

    pub fn remote_revoke_unconfirmed(&mut self, now: u64, peer: NodeId, session: u32, notice: u64, n: [u64; 3]) {
        let mut r = ProvenanceRecord::new(Rule::RemoteRevoke as u8, Verdict::Refuse as u8, peer, n);
        r.seq = notice;
        r.node_id = peer;
        r.session_id = session as u64;
        r.clock_ns = now;
        self.push(r);
    }

    pub fn refuse(&mut self, now: u64, peer: NodeId, session: u32, seq: u64, subject: u32, n: [u64; 3]) {
        let mut r = ProvenanceRecord::new(Rule::CapDenial as u8, Verdict::Deny as u8, subject, n);
        r.seq = seq;
        r.node_id = peer;
        r.session_id = session as u64;
        r.clock_ns = now;
        self.push(r);
    }
}
