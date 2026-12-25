// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::cap::{objref, CapError, CapPerms, CAP_NULL};
use crate::cap_store::{self, CapXfer};
use crate::memobj::*;

const SENDER: u32 = 21;
const RECEIVER: u32 = 22;

struct Hooks;
impl Drop for Hooks {
    fn drop(&mut self) {
        cap_store::__clear_move_hook_for_tests();
        __clear_hooks_for_tests();
    }
}

#[test]
fn full_sender_move_undo() {
    let _g = crate::harness::serial();
    __memobj_reset_for_tests();
    cap_store::reset(SENDER);
    cap_store::reset(RECEIVER);
    cap_store::set_move_hook(memobj_moved);
    let _hooks = Hooks;
    let sender = azos_sched::tid_domain(SENDER).unwrap();
    let receiver = azos_sched::tid_domain(RECEIVER).unwrap();
    let spec = MemSpec::anon(MemPerms::ReadWrite);
    let caps = [0; 2].map(|_| memobj_create_cap(SENDER, 1, &spec).unwrap());
    let objects = caps.map(|c| cap_store::get(SENDER, c, CapPerms::READ).unwrap());
    let xs = caps.map(|c| CapXfer::new(c.raw(), false));
    let mut out = [CAP_NULL; 2];
    // The second object has no place for one more holder, and its mapping goes before it is refused.
    let crowd = RECEIVER + 1..RECEIVER + MAX_MEMOBJ_HOLDERS as u32;
    crowd.clone().for_each(|t| assert!(memobj_acquire_ref(t, objects[1]).is_ok()));
    let space = crate::aspace::create(0x1000).unwrap();
    assert_eq!(memobj_note_mapping_ref(SENDER, objects[1], space, 0x6000_0000, 1, MapAccess::RW), Ok(true));

    assert_eq!(cap_store::move_caps(SENDER, RECEIVER, &xs, false, &mut out), Err(CapError::NoSpace));
    for r in objects {
        let d = memobj_describe_ref(r).unwrap();
        assert_eq!((d.owner_key, d.charge_key), (sender, sender), "owner and frame charge after refusal");
        assert_eq!(memobj_release_ref(RECEIVER, r), Err(MemObjError::Closed), "no receiver reference");
    }
    assert_eq!((azos_sched::shim_charged(SENDER), azos_sched::shim_charged(RECEIVER)), (2, 0));
    assert_eq!((cap_store::occupied(SENDER), cap_store::occupied(RECEIVER)), (2, 0));
    for (cap, r) in caps.into_iter().zip(objects) {
        assert_eq!(cap_store::get(SENDER, cap, CapPerms::READ), Ok(r));
    }

    crowd.for_each(|t| assert_eq!(memobj_release_ref(t, objects[1]), Ok(())));
    assert_eq!(cap_store::move_caps(SENDER, RECEIVER, &xs, false, &mut out), Ok(2));
    assert_eq!((cap_store::occupied(SENDER), cap_store::occupied(RECEIVER)), (0, 2));
    assert_eq!((azos_sched::shim_charged(SENDER), azos_sched::shim_borrowed(RECEIVER)), (2, 0), "until the receiver takes them");
    for (h, r) in out.into_iter().zip(objects) {
        memobj_acquire_ref(RECEIVER, r).expect("taken");
        let d = memobj_describe_ref(r).unwrap();
        assert_eq!((d.owner_key, d.charge_key), (receiver, 0));
        assert_eq!(cap_store::get(RECEIVER, crate::cap::Cap::<crate::cap::targets::Shm>::from_raw(h), CapPerms::READ), Ok(r));
        assert_eq!(memobj_release_ref(SENDER, r), Err(MemObjError::Closed));
        assert_eq!(memobj_release_holder_ref(RECEIVER, r), Ok(()));
    }
    assert_eq!((azos_sched::shim_charged(SENDER), azos_sched::shim_borrowed(RECEIVER)), (0, 0));
}
