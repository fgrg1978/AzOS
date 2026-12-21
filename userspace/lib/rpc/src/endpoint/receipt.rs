// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The decision record that answers for one call through a derived copy.

use super::Minted;
use azos_decision::{Rule, Verdict};
use azos_decisions::{fetch, unpack_count, DecisionsCall, Filter, ProvenanceRecord, QUERY_IDS};

/// Pages of one search (each holds [`QUERY_IDS`] ids).
const PAGES: usize = 8;

/// The decision total now (the newest id held when nothing newer is asked for).
pub fn total<C: DecisionsCall>(c: &C) -> Option<u64> {
    let r = c.query(Filter { after: u64::MAX, ..Filter::ANY }.pack()).ok()?;
    Some(unpack_count(r[0]).1)
}

/// One task's receipts, one call at a time. A refusal is written under the task id (`me`).
/// An admitted derive is written under the task's Domain key, which ring 3 cannot read: the first derive record
/// that only this task's copy matches names it, and every later match must carry it.
pub struct Receipts {
    me: u32,
    domain: Option<u32>,
}

impl Receipts {
    pub const fn new(me: u32) -> Self {
        Self { me, domain: None }
    }

    /// The newest after `mark` of the task's own decisions and the derive record of `minted`.
    pub fn find<C: DecisionsCall>(&mut self, c: &C, mark: Option<u64>, minted: Option<Minted>) -> Option<ProvenanceRecord> {
        let mark = mark?;
        let own = newest_of(c, self.me, mark);
        let derive = minted.and_then(|m| self.derive_of(c, mark, m));
        match (own, derive) {
            (Some(a), Some(b)) => Some(if a.seq > b.seq { a } else { b }),
            (a, b) => a.or(b),
        }
    }

    fn derive_of<C: DecisionsCall>(&mut self, c: &C, mark: u64, m: Minted) -> Option<ProvenanceRecord> {
        let mut f = Filter {
            rule: Some(Rule::CapDerive as u8),
            verdict: Some(Verdict::Admit as u8),
            subject: self.domain,
            after: mark,
        };
        let mut found = None;
        for _ in 0..PAGES {
            let r = c.query(f.pack()).ok()?;
            let n = unpack_count(r[0]).0.min(QUERY_IDS);
            for &id in &r[1..1 + n] {
                let Some(p) = fetch(c, id).ok().flatten() else { continue };
                if !is_copy(&p, m) {
                    continue;
                }
                if self.domain.is_some() {
                    return Some(p);
                }
                // Copies in two Domains match: neither is named.
                if found.is_some() {
                    return None;
                }
                found = Some(p);
            }
            if n < QUERY_IDS {
                break;
            }
            f.after = r[n];
        }
        if let Some(p) = found {
            self.domain = Some(p.subject);
        }
        found
    }
}

fn is_copy(p: &ProvenanceRecord, m: Minted) -> bool {
    p.n[2] == m.expiry_ns && p.warrant as u32 == m.copy && (p.warrant >> 32) as u32 == p.subject
}

fn newest_of<C: DecisionsCall>(c: &C, subject: u32, mark: u64) -> Option<ProvenanceRecord> {
    let mut f = Filter { subject: Some(subject), after: mark, ..Filter::ANY };
    let mut newest = 0;
    for _ in 0..PAGES {
        let r = c.query(f.pack()).ok()?;
        let n = unpack_count(r[0]).0.min(QUERY_IDS);
        if n == 0 {
            break;
        }
        newest = r[n];
        f.after = newest;
        if n < QUERY_IDS {
            break;
        }
    }
    if newest == 0 {
        return None;
    }
    fetch(c, newest).ok().flatten()
}
