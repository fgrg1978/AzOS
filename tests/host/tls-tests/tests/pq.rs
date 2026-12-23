// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The hybrid post-quantum groups are reserved, and none is offered or accepted until one is implemented.
//! **Canary `canary-pq-groups`:** the provider keeps every group of the upstream one, and the offered list is no longer X25519 alone.

use azos_tls::pq::{self, RESERVED_HYBRID_GROUPS};
use rustls::NamedGroup;

#[test]
fn reserved_ids_match_the_registry() {
    assert_eq!(u16::from(NamedGroup::X25519MLKEM768), pq::X25519_MLKEM768);
    assert_eq!(u16::from(NamedGroup::secp256r1MLKEM768), pq::SECP256R1_MLKEM768);
    assert_eq!(pq::X25519_MLKEM768, 4588);
    assert_eq!(pq::SECP256R1_MLKEM768, 4587);
    assert_eq!(pq::SECP384R1_MLKEM1024, 4589);
    assert_eq!(pq::X25519_KYBER768_DRAFT00, 25497);
    assert_eq!(pq::SECP256R1_KYBER768_DRAFT00, 25498);
    for id in RESERVED_HYBRID_GROUPS {
        assert!(pq::is_reserved_hybrid(id));
    }
    assert!(!pq::is_reserved_hybrid(u16::from(NamedGroup::X25519)));
}

#[test]
fn hybrid_group_refused_both_ways() {
    let offered = pq::group_ids(&azos_tls::provider());
    assert_eq!(offered, vec![u16::from(NamedGroup::X25519)], "X25519 alone");
    for id in RESERVED_HYBRID_GROUPS {
        assert!(!offered.contains(&id), "group {id:#06x} is reserved, not implemented");
    }
}
