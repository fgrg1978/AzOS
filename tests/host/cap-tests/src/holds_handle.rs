// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `CapTable::continues_op` asks again whether a handle is still held, between the steps of a long call, and charges nothing.

use super::*;
use crate::cap::targets::Port;
use crate::cap::{caveat, Caveat, Caveats};

fn held_with(perms: CapPerms, list: &[(u8, u64)]) -> (Box<crate::cap::CapTable>, CapHandle) {
    crate::cap::set_clock(clock);
    let t = Box::new(crate::cap::CapTable::empty());
    let caveats = list.iter().fold(Caveats::NONE, |c, &(k, a)| c.with(Caveat::new(k, a)).expect("a known kind"));
    let h = t.grant_warranted(ty::PORT, perms, 7, CapExt::NONE, Warrant { caveats, ..Warrant::ROOT }).expect("a free slot");
    (t, h)
}

/// The handle, its resource and a right it has: held. Another resource or a right it lacks: not.
#[test]
fn holds_what_it_names() {
    let _g = wguard();
    let (t, h) = held_with(CapPerms::READ, &[]);
    assert!(t.continues_op(Cap::<Port>::from_raw(h), 7, CapPerms::READ, 0));
    assert!(!t.continues_op(Cap::<Port>::from_raw(h), 8, CapPerms::READ, 0), "another resource");
    assert!(!t.continues_op(Cap::<Port>::from_raw(h), 7, CapPerms::WRITE, 0), "a right the handle lacks");
}

/// A handle that was deleted is not held, and neither is the same slot once another capability took it.
#[test]
fn deleted_handle_not_held() {
    let _g = wguard();
    let (t, h) = held_with(CapPerms::READ, &[]);
    assert!(t.delete_raw(h));
    assert!(!t.continues_op(Cap::<Port>::from_raw(h), 7, CapPerms::READ, 0));
    let again = t.grant_warranted(ty::PORT, CapPerms::READ, 7, CapExt::NONE, Warrant::ROOT).expect("a free slot");
    assert!(t.continues_op(Cap::<Port>::from_raw(again), 7, CapPerms::READ, 0));
    assert!(!t.continues_op(Cap::<Port>::from_raw(h), 7, CapPerms::READ, 0), "the old generation names the new occupant");
}

/// A deadline that passes ends the hold.
#[test]
fn deadline_ends_the_hold() {
    let _g = wguard();
    let (t, h) = held_with(CapPerms::READ, &[(caveat::EXPIRY, 5_000_000)]);
    NOW.store(4_000_000, Ordering::SeqCst);
    assert!(t.continues_op(Cap::<Port>::from_raw(h), 7, CapPerms::READ, 0));
    NOW.store(6_000_000, Ordering::SeqCst);
    assert!(!t.continues_op(Cap::<Port>::from_raw(h), 7, CapPerms::READ, 0));
}

/// Asking takes no count of a quota: the one use is still there after any number of asks.
#[test]
fn asking_charges_no_quota() {
    let _g = wguard();
    let (t, h) = held_with(CapPerms::READ, &[(caveat::QUOTA, 1)]);
    for _ in 0..5 {
        assert!(t.continues_op(Cap::<Port>::from_raw(h), 7, CapPerms::READ, 0));
    }
    assert_eq!(t.get(Cap::<Port>::from_raw(h), CapPerms::READ), Ok(7), "the one use survived the asks");
    assert!(!t.continues_op(Cap::<Port>::from_raw(h), 7, CapPerms::READ, 0), "a spent quota is not held");
}
