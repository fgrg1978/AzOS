// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The format minors are one list: consecutive, the parser's constants are its numbers, and a file
//! of a minor below a key's is refused the key.

use azos_topology::minors::{Minor, RESERVED};
use azos_topology::parser::{CAPS_FORMAT_MINOR, LEGACY_PEER_MEASUREMENT_BELOW, REQUIRED_ROW_MINOR, SAFE_ROW_MINOR};

#[test]
fn minors_are_one_consecutive_run() {
    for (i, m) in Minor::ALL.iter().enumerate() {
        assert_eq!(m.number() as usize, i + 1, "{m:?}");
    }
    assert_eq!(Minor::LATEST.number(), CAPS_FORMAT_MINOR);
    for (k, (n, what)) in RESERVED.iter().enumerate() {
        assert_eq!(*n, CAPS_FORMAT_MINOR + 1 + k as u16, "{what}");
    }
}

#[test]
fn parser_constants_are_registry() {
    assert_eq!(SAFE_ROW_MINOR, Minor::SafeKey.number());
    assert_eq!(REQUIRED_ROW_MINOR, Minor::RequiredKey.number());
    assert_eq!(LEGACY_PEER_MEASUREMENT_BELOW, Minor::PeerMeasurement.number());
}

/// **Canary** `topo-minor-registry-canary`: `read_by` accepts every file.
#[test]
fn read_by_checks_boundary() {
    for m in Minor::ALL {
        assert!(!m.read_by(m.number() - 1), "{m:?} read by the minor below");
        assert!(m.read_by(m.number()), "{m:?}");
        assert!(m.read_by(CAPS_FORMAT_MINOR), "{m:?}");
    }
}

#[test]
fn every_minor_is_described() {
    let named: Vec<&str> = Minor::ALL.iter().map(|m| m.needs()).chain(RESERVED.iter().map(|r| r.1)).collect();
    for (i, what) in named.iter().enumerate() {
        assert!(!what.is_empty());
        assert!(!named[..i].contains(what), "{what} listed twice");
    }
}
