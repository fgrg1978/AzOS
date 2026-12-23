// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;

/// The task that serves the port is lent the urgency of the ring's owner, never of the task that ran the pass; the owner of a fair ring lends nothing.
///
/// **Canary** `port-lend-ring-worker-canary`: the signal lends the urgency of the task that ran the pass.
#[test]
fn ring_lends_owner_not_runner() {
    use crate::port::{self, PortSourceKind, PortWaitStart};
    use crate::port_link::PortLink;
    const SERVER: u32 = 40;
    let (_g, id, phys) = setup_unpriv();
    port::__port_reset_for_tests();
    let r = io_ring_ref(id).expect("live");
    let p = port::port_create_ref(OWNER as usize).expect("port");
    let (link, _) = port::port_bind_object(p, PortSourceKind::Ring(r), 0x99, 0xB0).expect("bind");
    io_ring_set_link(r, link, PortLink::NONE).expect("link");
    for (owner_urge, lent) in [(51, vec![(SERVER, 51)]), (0, vec![])] {
        crate::lend::fake::install();
        crate::lend::fake::set_slot_urge(OWNER as usize, owner_urge);
        crate::lend::fake::publish_as(80);
        let PortWaitStart::Registered { slot, .. } = port::port_wait_begin(p, SERVER).expect("wait") else { panic!("a wait") };
        // SAFETY: `phys` is this test's live ring page, no other user (see `queue`).
        unsafe { queue(phys, sqe(OP_NOP, 0, 0, 0, 0, 0)); }
        assert_eq!(io_ring_submit(id), 1);
        assert_eq!(crate::lend::fake::held(), lent);
        assert!(port::port_wait_end(slot, SERVER, p).is_ok());
    }
    assert_eq!(port::port_destroy_ref(p), Ok(()));
}
