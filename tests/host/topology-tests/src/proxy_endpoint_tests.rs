// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::cap_seed::{seed_one_cap_outcome, SeedOutcome};
use crate::endpoint;
use azos_abi::cap::{CapKind, CapPerms};

/// The proxy prefix is spelled in two crates that cannot see each other.
#[test]
fn the_proxy_prefix_is_spelled_alike_on_both_sides() {
    assert_eq!(azos_topology::PROXY_PREFIX, endpoint::PROXY_NAME_PREFIX);
}

/// **An endpoint is a proxy exactly when the topology names it
/// `rpc-...`**, from the first grant on, for the server's half and the
/// callers' alike, and the slot forgets it when the endpoint is destroyed.
///
/// **Canaries.** Make `create_core` store `false`: the first assertion
/// goes red. Drop the clear in `unpublish`: the reused slot answers
/// `true` for the ordinary endpoint and the last assertion goes red.
#[test]
fn an_endpoint_is_a_proxy_when_its_name_says_so() {
    let _g = crate::harness::serial();
    endpoint::__endpoint_reset_for_tests();
    let (server, client) = (
        super::cap_seed_bridge_tests::fresh_tid(),
        super::cap_seed_bridge_tests::fresh_tid(),
    );
    for (tid, perms, name) in [
        (server, CapPerms::READ, "endpoint.rpc-decisions"),
        (server, CapPerms::READ, "endpoint.plain"),
    ] {
        assert!(matches!(seed_one_cap_outcome(tid, CapKind::Endpoint, perms, name), SeedOutcome::Minted(_)), "{name}");
    }
    let SeedOutcome::Minted(call) = seed_one_cap_outcome(client, CapKind::Endpoint, CapPerms::WRITE, "endpoint.rpc-decisions")
        else { panic!("the caller's grant") };
    let SeedOutcome::Minted(plain) = seed_one_cap_outcome(client, CapKind::Endpoint, CapPerms::WRITE, "endpoint.plain")
        else { panic!("the plain grant") };
    let d = endpoint::endpoint_resolve(client, call.to_word()).expect("resolves");
    assert!(endpoint::is_proxy(&d));
    let p = endpoint::endpoint_resolve(client, plain.to_word()).expect("resolves");
    assert!(!endpoint::is_proxy(&p));
    // Destroying the proxy clears the flag of its slot.
    endpoint::destroy_ref(d.r).expect("destroyed");
    assert!(!endpoint::is_proxy(&d), "a destroyed endpoint is no proxy");
}
