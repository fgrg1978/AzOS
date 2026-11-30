// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One call at a time. A refusal is under the bridge's task id. An admitted
//! derive is under its Domain, and the expiry (`n[2]`) is a clock reading no other task's derive carries.

use crate::bridge::Host;
use azos_decision::{Rule, Verdict};
use azos_decisions::{DecisionsCall, DecisionsClient, Filter, ProvenanceRecord, QUERY_IDS};
use azos_idl::{IdlError, MsgDesc, Transport};
use core::cell::RefCell;

const PAGES: usize = 8;

struct Dec<'a, H: Host>(RefCell<&'a mut H>);

impl<H: Host> Transport for Dec<'_, H> {
    fn call(&self, msg: &mut MsgDesc) -> azos_idl::Result {
        self.0.borrow_mut().decisions(msg).map_err(|rc| IdlError::Transport(rc as isize))
    }
}

/// The decision total now (the newest id held when nothing newer is asked for).
fn total<C: DecisionsCall>(c: &C) -> Option<u64> {
    let r = c.query(Filter { after: u64::MAX, ..Filter::ANY }.pack()).ok()?;
    Some(azos_decisions::unpack_count(r[0]).1)
}

fn newest_of<C: DecisionsCall>(c: &C, subject: u32, mark: u64) -> Option<ProvenanceRecord> {
    let mut f = Filter { subject: Some(subject), after: mark, ..Filter::ANY };
    let mut newest = 0;
    for _ in 0..PAGES {
        let r = c.query(f.pack()).ok()?;
        let n = azos_decisions::unpack_count(r[0]).0.min(QUERY_IDS);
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
    azos_decisions::fetch(c, newest).ok().flatten()
}

fn derive_of<C: DecisionsCall>(c: &C, mark: u64, expiry_ns: u64) -> Option<ProvenanceRecord> {
    let mut f = Filter {
        rule: Some(Rule::CapDerive as u8),
        verdict: Some(Verdict::Admit as u8),
        after: mark,
        ..Filter::ANY
    };
    for _ in 0..PAGES {
        let r = c.query(f.pack()).ok()?;
        let n = azos_decisions::unpack_count(r[0]).0.min(QUERY_IDS);
        for &id in &r[1..1 + n] {
            if let Some(p) = azos_decisions::fetch(c, id).ok().flatten() {
                if p.n[2] == expiry_ns {
                    return Some(p);
                }
            }
        }
        if n < QUERY_IDS {
            break;
        }
        f.after = r[n];
    }
    None
}

/// Take the decision total before the call.
pub fn mark<H: Host>(host: &mut H) -> u64 {
    total(&DecisionsClient::new(Dec(RefCell::new(host)))).unwrap_or(0)
}

/// Newest after `mark` of the bridge's own decisions (`me`, its task id) and
/// the warrant derive (`expiry_ns`, 0 when none was minted).
pub fn find<H: Host>(host: &mut H, me: u32, mark: u64, expiry_ns: u64) -> Option<ProvenanceRecord> {
    let c = DecisionsClient::new(Dec(RefCell::new(host)));
    let own = newest_of(&c, me, mark);
    let derive = if expiry_ns != 0 { derive_of(&c, mark, expiry_ns) } else { None };
    match (own, derive) {
        (Some(a), Some(b)) => Some(if a.seq > b.seq { a } else { b }),
        (a, b) => a.or(b),
    }
}
