// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `TRUSTED_BADGE` is stamped on the compositor's `WRITE | EXEC` grant of `endpoint.input`, and on no other row.

use azos_abi::cap::{CapKind, CapPerms};
use azos_devif::input::{self, TRUSTED_BADGE};

use crate::cap_seed::seed_one_cap;
use crate::cap_seed_bridge_tests::fresh_tid;
use crate::cap_store;

fn badge_of_input_cap(tid: u32) -> u32 {
    cap_store::with_table(tid, |t| {
        t.lookup_where(crate::cap::ty::ENDPOINT, |_, _, _| true).map(|h| t.ext_of(h).map_or(0, |e| e.badge))
    })
    .flatten()
    .expect("the grant minted an endpoint capability")
}

/// `WRITE | EXEC` gets `TRUSTED_BADGE`. `WRITE` alone (TOOLBOX) and the server's `READ | WRITE` stay unbadged, as does `EXEC` on another endpoint.
/// **Canary.** Remove the `grant_badge` arm of `cap_seed.rs`: the first assertion reads badge 0. Ignore `READ`: the server's grant is badged.
#[test]
fn the_trusted_call_right_carries_the_trusted_badge_and_no_other_grant_does() {
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    let trusted = fresh_tid();
    assert!(seed_one_cap(trusted, CapKind::Endpoint, CapPerms::WRITE.union(CapPerms::EXEC), "endpoint.input").is_some());
    assert_eq!(badge_of_input_cap(trusted), TRUSTED_BADGE);

    let plain = fresh_tid();
    assert!(seed_one_cap(plain, CapKind::Endpoint, CapPerms::WRITE, "endpoint.input").is_some());
    assert_eq!(badge_of_input_cap(plain), 0, "the plain call right is unbadged");

    let server = fresh_tid();
    let serving = CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::DELEGATE);
    assert!(seed_one_cap(server, CapKind::Endpoint, serving, "endpoint.input").is_some());
    assert_eq!(badge_of_input_cap(server), 0, "the serving grant is unbadged");

    let other = fresh_tid();
    assert!(seed_one_cap(other, CapKind::Endpoint, CapPerms::WRITE.union(CapPerms::EXEC), "endpoint.demo-not-input").is_some());
    assert_eq!(badge_of_input_cap(other), 0, "EXEC on another endpoint means nothing here");

    // Not a generation: the server cannot take the badge for a warrant, or a warrant for this badge.
    assert_eq!(input::generation_of(TRUSTED_BADGE), None);
}

/// Only `COMPSRV.ELF` holds `EXEC` on `endpoint.input`, and only when `COMPOSITOR` is on.
/// **Canary.** Give `INPUT_CALL` `EXEC` in `builder.rs`: the toolbox holds the trusted badge.
#[test]
fn only_the_compositors_row_holds_the_trusted_call_right() {
    let topo = azos_topology::default_minimal();
    let mut holders = Vec::new();
    for r in topo.tasks() {
        for c in topo.caps_of(r) {
            if c.kind == CapKind::Endpoint && c.target.as_str() == input::ENDPOINT && input::grant_badge(c.perms.bits()).is_some() {
                holders.push(String::from_utf8_lossy(r.name.as_bytes()).into_owned());
            }
        }
    }
    if azos_topology::builder::COMPOSITOR_ROW {
        assert_eq!(holders, ["COMPSRV.ELF"], "one holder: the compositor");
    } else {
        assert!(holders.is_empty(), "no compositor row, no trusted surface: {holders:?}");
    }
}
