// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A serve capability is a `READ` endpoint capability whose `OP_MASK` names the serve class: what a table holds of it, the hook that hears one clear, and who may derive one.

use super::*;
use crate::cap::targets::Endpoint;
use crate::cap::{caveat, Caveat, Caveats};

const SERVE: u64 = 1 << 11;
const EP: u32 = 0x0007_0003;

static HEARD: Mutex<Vec<u32>> = Mutex::new(Vec::new());
static HOOKS: std::sync::Once = std::sync::Once::new();

// The hook is the crate's, so it also hears the endpoints of tests that run at the same time.
fn heard_gone(resource: u32) -> bool {
    if resource == EP {
        HEARD.lock().unwrap_or_else(|e| e.into_inner()).push(resource);
    }
    true
}

fn no_flush(_every: bool) {}

/// The hooks recorded for this test alone, the list empty.
fn hooked() -> MutexGuard<'static, ()> {
    // A revoke here is one the sweeps of the other tests would count.
    let g = wguard();
    HOOKS.call_once(|| crate::cap::serving::set_hooks(heard_gone, no_flush));
    HEARD.lock().unwrap_or_else(|e| e.into_inner()).clear();
    g
}

fn heard() -> Vec<u32> {
    HEARD.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn mask(bits: u64) -> Warrant {
    let caveats = Caveats::NONE.with(Caveat::new(caveat::OP_MASK, bits)).expect("a known kind");
    Warrant { caveats, ..Warrant::ROOT }
}

fn table() -> Box<crate::cap::CapTable> {
    crate::cap::set_clock(clock);
    let t = Box::new(crate::cap::CapTable::empty());
    t.set_owner(77);
    t
}

fn put(t: &crate::cap::CapTable, perms: CapPerms, res: u32, w: Warrant) -> CapHandle {
    t.grant_warranted(ty::ENDPOINT, perms, res, CapExt::NONE, w).expect("a free slot and block")
}

#[test]
fn serve_class_needs_a_mask() {
    let t = table();
    put(&t, CapPerms::READ, EP, Warrant::ROOT);
    assert!(t.serves_until(EP).is_none(), "no mask names no per-kind class");
    put(&t, CapPerms::READ, EP, mask(0b111));
    assert!(t.serves_until(EP).is_none(), "a mask without the class");
    put(&t, CapPerms::READ, EP, mask(SERVE | 0b11));
    assert!(t.serves_until(EP).is_some());
}

#[test]
fn serve_needs_the_read_right() {
    let t = table();
    put(&t, CapPerms::WRITE, EP, mask(SERVE));
    assert!(t.serves_until(EP).is_none(), "a sender serves nothing");
}

#[test]
fn serve_is_per_endpoint() {
    let t = table();
    put(&t, CapPerms::READ, EP, mask(SERVE));
    assert!(t.serves_until(EP + 1).is_none());
    assert!(t.serves_until(EP ^ 0x0001_0000).is_none(), "a reused slot is another endpoint");
}

#[test]
fn last_serve_cap_decides() {
    let t = table();
    let (a, b) = (put(&t, CapPerms::READ, EP, mask(SERVE)), put(&t, CapPerms::READ, EP, mask(SERVE | 1)));
    t.delete(Cap::<Endpoint>::from_raw(a));
    assert!(t.serves_until(EP).is_some(), "the other one still holds it");
    t.delete(Cap::<Endpoint>::from_raw(b));
    assert!(t.serves_until(EP).is_none());
}

#[test]
fn last_deadline_ends_the_serve() {
    let _g = wguard();
    let t = table();
    NOW.store(1000, Ordering::SeqCst);
    let until = |expiry_ns, end| {
        let caveats = mask(SERVE).caveats.with(Caveat::new(caveat::EXPIRY, end)).expect("room for one more");
        Warrant { caveats, expiry_ns, ..Warrant::ROOT }
    };
    put(&t, CapPerms::READ, EP, until(5000, 3000));
    assert_eq!(t.serves_until(EP), Some(3000), "the first of its two ends");
    put(&t, CapPerms::READ, EP, until(4000, 9000));
    assert_eq!(t.serves_until(EP), Some(4000), "the capability that lasts longest");
    NOW.store(4000, Ordering::SeqCst);
    assert_eq!(t.serves_until(EP), None, "both are over");
    put(&t, CapPerms::READ, EP, mask(SERVE));
    assert_eq!(t.serves_until(EP), Some(crate::cap::serving::NEVER));
}

#[test]
fn hook_hears_cleared_readers() {
    let _g = hooked();
    let t = table();
    let reader = put(&t, CapPerms::READ, EP, mask(SERVE));
    let sender = put(&t, CapPerms::WRITE, EP + 1, Warrant::ROOT);
    t.delete(Cap::<Endpoint>::from_raw(sender));
    assert!(heard().is_empty(), "a sender is not a serve capability");
    t.delete(Cap::<Endpoint>::from_raw(reader));
    assert_eq!(heard(), [EP]);
}

#[test]
fn hook_hears_a_revoked_reader() {
    let _g = hooked();
    let t = table();
    let reader = put(&t, CapPerms::READ.union(CapPerms::DUP), EP, mask(SERVE));
    t.revoke(Cap::<Endpoint>::from_raw(reader));
    assert_eq!(heard(), [EP]);
}

fn root_cap(t: &crate::cap::CapTable, perms: CapPerms) -> CapHandle {
    put(t, perms.union(CapPerms::DUP), EP, Warrant::ROOT)
}

fn named(bits: u64) -> Caveats {
    Caveats::NONE.with(Caveat::new(caveat::OP_MASK, bits)).expect("a known kind")
}

// A derived copy's parent must resolve through the cap store during a revocation walk.
fn with_root(f: impl FnOnce(&crate::cap::CapTable, u32, CapHandle)) {
    let _g = wguard();
    let task = wtask(44);
    cap_store::with_table(task.tid, |t| f(t, key(&task), root_cap(t, CapPerms::RW)))
        .expect("the creator's table");
}

#[test]
fn root_derives_serve_class() {
    host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    with_root(|t, owner, root| {
        let copy = t.mint_badged_caveated(owner, root, 5, CapPerms::RW, 0, &named(SERVE | 0b11)).expect("the creator's root names the class");
        assert!(t.serves_until(EP).is_some());
        t.delete(Cap::<Endpoint>::from_raw(copy));
        assert!(t.serves_until(EP).is_none(), "the root itself is no serve capability");
    });
}

#[test]
fn copy_cannot_open_serve() {
    host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    with_root(|t, owner, root| {
        let plain = t.mint_badged_caveated(owner, root, 5, CapPerms::RW.union(CapPerms::DUP), 0, &Caveats::NONE).expect("a plain copy");
        assert_eq!(t.mint_badged_caveated(owner, plain, 6, CapPerms::RW, 0, &named(SERVE)), Err(CapError::MissingPerms));
    });
}

#[test]
fn root_without_read_refused() {
    host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    let t = table();
    let root = root_cap(&t, CapPerms::WRITE);
    assert_eq!(t.mint_badged_caveated(77, root, 5, CapPerms::WRITE, 0, &named(SERVE)), Err(CapError::MissingPerms));
}

#[test]
fn root_opens_no_other_class() {
    host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    let t = table();
    let root = root_cap(&t, CapPerms::RW);
    for class in [10u32, 12, 15] {
        assert_eq!(
            t.mint_badged_caveated(77, root, 5, CapPerms::RW, 0, &named(1 << class)),
            Err(CapError::MissingPerms),
            "class {class} stays closed to an unmasked capability"
        );
    }
}
