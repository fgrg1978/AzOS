// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the daemon takes from the `[clock]` view: a tree as the kernel builds it (`kernel/src/boot/inspect_views.rs`), given once.

use crate::clock_view::Row;
use azos_inspect::{Class, NodeId, Region, Writer};
use core::sync::atomic::AtomicU64;

const GM_A: [u8; 8] = [0x00, 0x1B, 0x19, 0xFF, 0xFE, 0x00, 0x00, 0x01];
const GM_B: [u8; 8] = [0x00, 0x1B, 0x19, 0xFF, 0xFE, 0x00, 0x00, 0x02];
const OTHER: [u8; 8] = [0xEE; 8];
const LIST_AB: &str = "001b19fffe000001,001b19fffe000002";

fn view(domain: Option<u64>, lists: &[(&str, &str)]) -> Vec<AtomicU64> {
    let words: Vec<AtomicU64> = (0..1024).map(|_| AtomicU64::new(0)).collect();
    let w = Writer::init(Region::from_atomics(&words), Class::Public).unwrap();
    w.rebuild(|b| {
        let c = b.dir(NodeId::ROOT, "clock")?;
        if let Some(d) = domain {
            b.u64(c, "ptp_domain", d)?;
        }
        for (name, list) in lists {
            b.string(c, name, list.len().max(1), list)?;
        }
        Ok(())
    })
    .unwrap();
    words
}

/// **Mutant** `ptpd-masters-unread`: the domain is read and no grandmaster is ever followed.
#[test]
fn view_gives_domain_and_masters() {
    let row = Row::of(&view(Some(7), &[("masters", LIST_AB), ("trusted", "001b19fffe000002")])).expect("a row with a domain");
    assert_eq!(row.domain, 7);
    assert!(row.masters.follows(&GM_A) && row.masters.follows(&GM_B) && !row.masters.follows(&OTHER));
    assert!(!row.masters.trusts(&GM_A) && row.masters.trusts(&GM_B));
}

#[test]
fn no_list_follows_any_master() {
    let row = Row::of(&view(Some(0), &[])).expect("domain 0 is a domain");
    assert_eq!(row.domain, 0);
    assert!(row.masters.follows(&OTHER) && !row.masters.trusts(&OTHER));
}

/// **Mutant** `ptpd-bad-list-is-any`: a list that names nobody readable lets every grandmaster in.
#[test]
fn unreadable_list_follows_none() {
    let row = Row::of(&view(Some(0), &[("masters", "not an identity"), ("trusted", LIST_AB)])).unwrap();
    assert!(!row.masters.follows(&GM_A) && !row.masters.follows(&OTHER) && !row.masters.trusts(&GM_A));
}

#[test]
fn no_domain_is_no_row() {
    assert!(Row::of(&view(None, &[("masters", LIST_AB)])).is_none());
    assert!(Row::of(&view(Some(256), &[])).is_none(), "past a domain number");
    assert!(Row::of(&[]).is_none(), "not a view");
}
