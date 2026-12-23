// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::domain;
use crate::domain_tests::serial;

fn drop_all(keys: &[u32]) {
    for &k in keys {
        while domain::live(k) != 0 {
            domain::leave(k);
        }
    }
}

#[test]
fn nodump_is_marked_and_inherited() {
    let _s = serial();
    let a = domain::create().unwrap();
    assert!(!domain::no_dump(a), "a fresh Domain dumps");
    assert!(!domain::no_dump(domain::NONE));
    let before = domain::create_child(a).unwrap();
    domain::mark_no_dump(a);
    assert!(domain::no_dump(a));
    assert!(!domain::no_dump(before), "a child made before the mark keeps its own state");
    let c = domain::create_child(a).unwrap();
    assert!(domain::no_dump(c), "a child of a nodump Domain is born nodump");
    domain::set_export_decisions(c, true);
    domain::set_security_boundary(c, false);
    assert!(domain::set_trust(c, 3));
    assert!(domain::no_dump(c), "no other setter clears it");
    let g = domain::create_child(c).unwrap();
    assert!(domain::no_dump(g), "and its children too");
    drop_all(&[g, c, before, a]);
}

#[test]
fn reused_slot_drops_nodump() {
    let _s = serial();
    let a = domain::create().unwrap();
    domain::mark_no_dump(a);
    drop_all(&[a]);
    let mut fresh = Vec::new();
    for _ in 0..4 {
        let d = domain::create().unwrap();
        assert!(!domain::no_dump(d), "a root Domain starts without the mark, whatever its slot held");
        fresh.push(d);
    }
    drop_all(&fresh);
}
