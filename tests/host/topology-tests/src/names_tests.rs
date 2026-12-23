// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use crate::cap::{targets, Cap, CapError};
use crate::cap_seed::{seed_names_import, seed_one_cap_outcome, SeedOutcome};
use crate::cap_store::{self, CapXfer};
use crate::endpoint;
use azos_abi::cap::{CapHandle, CapKind, CapPerms};

/// The name server's endpoint is spelled in two crates that cannot see
/// each other (the topology's and the seeder's): one test pins them.
#[test]
fn the_name_servers_endpoint_is_spelled_alike_on_both_sides() {
    assert_eq!(azos_topology::NAMES_ENDPOINT, crate::cap_seed::NAMES_ENDPOINT);
}

fn pool_index(name: &[u8]) -> u32 {
    (0..endpoint::MAX_ENDPOINTS as u32)
        .find(|&i| matches!(endpoint::endpoint_name_owner(i as usize), Some((n, l, _)) if &n[..l] == name))
        .expect("the endpoint exists")
}

/// **A lent endpoint is a derived, attenuated child of the server's.** The
/// reply of `Names::lookup` is a DUP transfer with explicit rights out of
/// the name server's table into the borrower's: the borrower holds the
/// call right and nothing else, can call the service, cannot pass the
/// capability on, cannot widen it, sits one link below the server's in the
/// warrant tree, and loses it when the server's is revoked.
///
/// **Canaries.** Transfer with `rights: None`: the borrower holds `WRITE |
/// DUP` and the equality and the regift assertions go red. Transfer as a
/// MOVE (`dup: false`): the server's own capability goes stale and the
/// revoke assertion at the end has nothing to revoke. Skip the revoke of
/// the server's capability: the last assertion goes red.
#[test]
fn a_lent_endpoint_is_a_child_with_the_call_right_only() {
    let _g = crate::harness::serial();
    endpoint::__endpoint_reset_for_tests();
    let (term, namesd, client, other) = (
        super::cap_seed_bridge_tests::fresh_tid(),
        super::cap_seed_bridge_tests::fresh_tid(),
        super::cap_seed_bridge_tests::fresh_tid(),
        super::cap_seed_bridge_tests::fresh_tid(),
    );
    // The rows: TERMD serves `term`; NAMESD serves `names` and holds `term`
    // with `transfer = true` (so DUP); the shell holds its badged `names`.
    assert!(matches!(seed_one_cap_outcome(term, CapKind::Endpoint, CapPerms::READ, "endpoint.term"), SeedOutcome::Minted(_)));
    assert!(matches!(seed_one_cap_outcome(namesd, CapKind::Endpoint, CapPerms::READ, "endpoint.names"), SeedOutcome::Minted(_)));
    let SeedOutcome::Minted(held) = seed_one_cap_outcome(
        namesd, CapKind::Endpoint, CapPerms::WRITE.union(CapPerms::DELEGATE), "endpoint.term",
    ) else { panic!("namesd's term grant") };
    assert!(matches!(seed_names_import(client, 7), SeedOutcome::Minted(_)));
    // The shell cannot call `term` by itself: it holds no capability on it.
    let term_idx = pool_index(b"term");
    assert!(cap_store::with_table(client, |t| t.lookup(crate::cap::ty::ENDPOINT, term_idx)).flatten().is_none());

    // The lookup reply: a DUP copy with the call right only.
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    let x = CapXfer { rights: Some(CapPerms::WRITE), ..CapXfer::new(held, true) };
    assert_eq!(cap_store::move_caps(namesd, client, &[x], true, &mut out), Ok(1));
    let lent = out[0];

    let (kind, perms, _) = cap_store::with_table(client, |t| t.peek_raw(lent)).flatten().unwrap();
    assert_eq!(kind, crate::cap::ty::ENDPOINT);
    assert_eq!(perms, CapPerms::WRITE, "the call right and nothing else");
    // It reaches the service the server holds, by capability.
    assert_eq!(endpoint::endpoint_dest_for(client, lent.to_word()), Ok(term));
    // One link below the server's in the warrant tree.
    let w = cap_store::with_table(client, |t| t.warrant_of(lent)).flatten().unwrap();
    assert_eq!(w.depth, 1);
    assert_ne!(w.parent, 0, "a derived warrant names its parent");
    // The server kept its own.
    assert!(cap_store::with_table(namesd, |t| t.peek_raw(held)).flatten().is_some());

    // Not giftable, not widenable.
    let again = CapXfer::new(lent, true);
    assert_eq!(cap_store::move_caps(client, other, &[again], true, &mut out), Err(CapError::MissingPerms));
    let widen = CapXfer { rights: Some(CapPerms::RW), ..CapXfer::new(held, true) };
    assert_eq!(cap_store::move_caps(namesd, client, &[widen], true, &mut out), Err(CapError::MissingPerms));

    // Revoking the server's capability takes the borrowed one with it.
    cap_store::revoke(namesd, Cap::<targets::Endpoint>::from_raw(held));
    assert!(endpoint::endpoint_dest_for(client, lent.to_word()).is_err(), "the child outlived its parent");
}
