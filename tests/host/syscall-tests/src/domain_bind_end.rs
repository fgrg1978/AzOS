// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Included in `typed_ipc`, whose scene it runs in.

use super::*;
use azos_caps::cap::targets::Domain as DomainCap;
use azos_ipc::port::{port_poll_ref, PortCapError, PORT_EVENT_SOURCE_GONE};
use azos_sched::domain;

/// **A Domain that ends while a bind to it is on its way is always told, with its own code.** The bind has resolved the handle; then
/// the Domain ends, and its slot is taken again and ends again, before the binding is stored or before the Domain is looked at.
#[test]
fn bind_across_end_is_told() {
    let _g = serial();
    host_needs!(azos_limits::DOMAIN_DEATH_NOTICE, "CONFIG_DOMAIN_DEATH_NOTICE=y");
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let r = resource_of::<Port>(a, handle(sys_port_create_typed()));
    let binder = azos_caps::cap_store::table_slot(a);
    let bound = azos_ipc::port::port_cap_bound_count();
    // The end as the exit path makes it, its hook included.
    let end = |k: u32, code: i32| {
        let last = domain::depart(k);
        domain::end_member(k, last, code);
        azos_ipc::port::port_domain_gone(k, code);
        assert!(domain::leave_departed(k));
    };
    let reuse = |k: u32| {
        let next = domain::create().unwrap();
        assert_eq!(domain::index(next), domain::index(k), "the slot is reused");
        next
    };
    let bind = |dom: u32, h: u64, key: u64, window: &dyn Fn()| {
        bind_domain(a, r, dom, crate::caps::open_handle(a, h).unwrap(), key, binder, window)
    };
    let told = |key: u64, code: u64| {
        let e = port_poll_ref(r).expect("the end is told");
        assert_eq!((e.source_type, e.key, e.source_id, e.code), (PORT_EVENT_SOURCE_GONE, key, code, Status::PeerDied as u16));
        assert_eq!(port_poll_ref(r), Err(PortCapError::Empty), "once");
    };

    let d = domain::create().unwrap();
    let h = held::<DomainCap>(a, CapPerms::READ, d);
    end(d, 21);
    let next = reuse(d);
    assert_eq!(bind(d, h, 0xF1, &|| {}), 0);
    told(0xF1, 21);
    end(next, 22);
    assert_eq!(bind(d, h, 0xF2, &|| {}), errno(Status::CapStale), "its code is gone: a handle to an ended Domain");
    assert_eq!(port_poll_ref(r), Err(PortCapError::Empty));
    assert_eq!(azos_ipc::port::port_cap_bound_count(), bound, "and no binding is left waiting");

    let d = domain::create().unwrap();
    let h = held::<DomainCap>(a, CapPerms::READ, d);
    let ends_twice = || {
        end(d, 23);
        end(reuse(d), 24);
    };
    assert_eq!(bind(d, h, 0xF3, &ends_twice), 0, "the hook found the binding");
    told(0xF3, 23);
}
