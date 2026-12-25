// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A task's right found by the endpoint it names, over the real tables. `HOGATE` grants the same call rights on `endpoint.ho_login` and `endpoint.ho_term`.

use super::harness::serial;
use crate::named_cap::lookup;
use azos_abi::cap::{ty, CapHandle, CapPerms};
use azos_abi::error::Status;
use azos_caps::cap_store;
use azos_ipc::endpoint::{destroy_ref, endpoint_named_cap};

const SLOT_GATE: usize = 38;
const SLOT_POOL: usize = 39;
const GATE: u32 = 6711;
const POOL: u32 = 6712;
const LEND: CapPerms = CapPerms::WRITE.union(CapPerms::DELEGATE);

fn row(name: &[u8]) -> Option<usize> {
    azos_topology::get()?.tasks().iter().position(|r| r.name.as_bytes() == name)
}

fn bind() {
    super::subtree_policy::topology();
    for (tid, slot) in [(GATE, SLOT_GATE), (POOL, SLOT_POOL)] {
        ipc_task_pool::shim_bind(tid, slot);
        cap_store::reset(tid);
    }
    azos_caps::cap::senders::set_hooks(azos_ipc::endpoint::sender_delta, azos_ipc::endpoint::flush_notices);
}

/// The right `tid` holds under `h`: the endpoint's packed reference.
fn resource(tid: u32, h: CapHandle) -> u32 {
    cap_store::read_table(tid, |t| t.peek_raw(h).map(|(_, _, r)| r)).flatten().unwrap()
}

/// Grant `GATE` a call right with the same rights on each of `names`, in
/// that order; the handles.
fn grant(names: &[&[u8]]) -> Vec<CapHandle> {
    names.iter().map(|n| endpoint_named_cap(GATE, LEND, n).expect("a call right").raw()).collect()
}

fn done(hs: &[CapHandle]) {
    for &h in hs {
        let _ = destroy_ref(resource(GATE, h));
    }
    cap_store::reset(GATE);
    cap_store::reset(POOL);
}

/// **A right is found by the endpoint it names, not by its rights or its
/// order.** Two call rights with the same rights (WRITE, DUP, TRANSFER) on
/// `ho_login` and `ho_term`, granted in either order: each lookup answers the
/// one on its own endpoint (the login right with `transfer` is no longer the
/// one a rights test mistakes for the job's source).
///
/// **Canary.** Make `held` skip the `ref_is_named` test: whichever right is
/// first answers both names, and one order goes red.
#[test]
fn a_right_is_found_by_its_endpoint_whatever_the_order_or_the_rights() {
    let _g = serial();
    bind();
    let gate = row(b"HOGATE");
    for order in [[&b"ho_login"[..], b"ho_term"], [b"ho_term", b"ho_login"]] {
        let hs = grant(&order);
        let want = |n: &[u8]| hs[order.iter().position(|o| *o == n).unwrap()];
        let call = CapPerms::WRITE;
        assert_eq!(lookup(GATE, gate, b"ho_login", call, CapPerms::READ), Ok(want(b"ho_login")), "{order:?}");
        assert_eq!(lookup(GATE, gate, b"ho_term", call.union(CapPerms::DUP), CapPerms::READ), Ok(want(b"ho_term")), "{order:?}");
        done(&hs);
    }
}

/// **A right the row grants and the task does not hold fails closed**
/// (`CapStale`), told apart from a right the row does not grant (`NotFound`):
/// the terminal server locks its console on the first and opens it on the
/// second. A right that does not fit the rights asked for is not granted.
///
/// **Canary.** Make `lookup` answer `NotFound` for every right not held: the
/// granted-and-missing assertion goes red.
#[test]
fn a_granted_right_not_held_is_told_from_one_not_granted() {
    let _g = serial();
    bind();
    let (gate, plain) = (row(b"HOGATE"), row(b"PLAIN.ELF"));
    assert!(gate.is_some() && plain.is_some());
    assert_eq!(lookup(GATE, gate, b"ho_login", CapPerms::WRITE, CapPerms::READ), Err(Status::CapStale));
    assert_eq!(lookup(GATE, plain, b"ho_login", CapPerms::WRITE, CapPerms::READ), Err(Status::NotFound));
    assert_eq!(lookup(GATE, None, b"ho_login", CapPerms::WRITE, CapPerms::READ), Err(Status::NotFound));
    assert_eq!(lookup(GATE, gate, b"ho_login", CapPerms::READ, CapPerms::NONE), Err(Status::NotFound), "the row grants no READ on it");
    done(&[]);
}

/// An expired capability still sits in the table and is not the answer to a lookup.
#[test]
fn expired_right_is_not_found() {
    use azos_caps::cap::{caveat, Caveat, Caveats, Warrant};
    let _g = serial();
    bind();
    let gate = row(b"HOGATE");
    let live = grant(&[b"ho_login"])[0];
    let ask = || lookup(GATE, gate, b"ho_login", CapPerms::WRITE, CapPerms::READ);
    assert_eq!(ask(), Ok(live));
    let lapsed = cap_store::with_table(GATE, |t| {
        let ((kind, perms, res), ext) = t.peek_raw(live).zip(t.ext_of(live)).expect("live");
        let caveats = Caveats::NONE.with(Caveat::new(caveat::EXPIRY, 0)).expect("an expiry");
        let h = t.grant_warranted(kind, perms, res, ext, Warrant { caveats, ..Warrant::ROOT }).expect("a slot");
        assert!(t.delete_raw(live) && t.peek_raw(h).is_some());
        h
    })
    .expect("a table");
    assert_eq!(ask(), Err(Status::CapStale));
    done(&[lapsed]);
}

/// The endpoints a test made, destroyed when it ends (a panic included), so
/// the pool is whole for the next test.
struct Made(Vec<u32>);

impl Drop for Made {
    fn drop(&mut self) {
        for &r in &self.0 {
            let _ = destroy_ref(r);
        }
        cap_store::reset(GATE);
        cap_store::reset(POOL);
    }
}

/// **No bound on where the pool put an endpoint**: a right on an endpoint
/// past index 15 (the old scan's end) is found.
///
/// **Canary.** Make `held` look only at endpoints below index 16: the right is
/// not found and this goes red.
#[test]
fn a_right_on_an_endpoint_past_index_15_is_found() {
    let _g = serial();
    bind();
    let mut made = Made(Vec::new());
    // Fill the pool's low indices (what the suite's other tests left in use
    // counts), until the next endpoint would land past 15.
    for i in 0.. {
        let c = endpoint_named_cap(POOL, CapPerms::WRITE, format!("hopad{i:02}").as_bytes()).expect("a free endpoint");
        let r = resource(POOL, c.raw());
        if azos_caps::cap::objref::idx(ty::ENDPOINT, r) > 15 {
            let _ = destroy_ref(r);
            break;
        }
        made.0.push(r);
    }
    let hs = grant(&[b"ho_login"]);
    let r = resource(GATE, hs[0]);
    made.0.push(r);
    assert!(azos_caps::cap::objref::idx(ty::ENDPOINT, r) > 15, "the login endpoint is not past index 15 (index {})", azos_caps::cap::objref::idx(ty::ENDPOINT, r));
    assert_eq!(lookup(GATE, row(b"HOGATE"), b"ho_login", CapPerms::WRITE, CapPerms::READ), Ok(hs[0]));
}

/// A kernel-hosted interface is found by its name, whichever device the row grants, so a driver holds no address of its own.
/// **Mutant** `named-cap-interface-unknown`: only named endpoints are found.
#[test]
fn device_found_by_interface() {
    let _g = serial();
    bind();
    let sense = row(b"SENSE.ELF");
    let ask = |need| lookup(GATE, sense, b"i2c", need, CapPerms::NONE);
    assert_eq!(ask(CapPerms::RW), Err(Status::CapStale), "granted, and not held yet");
    let badge = azos_devif::i2c::badge(1, 0x40);
    let h = azos_ipc::endpoint::kernel_endpoint_cap(GATE, CapPerms::RW, azos_devif::key::I2C, badge).expect("the device").raw();
    assert_eq!(ask(CapPerms::RW), Ok(h));
    assert_eq!(ask(CapPerms::EXEC), Err(Status::NotFound), "the row grants no EXEC");
    assert_eq!(lookup(GATE, sense, b"gpio", CapPerms::READ, CapPerms::NONE), Err(Status::NotFound));
    done(&[h]);
}
