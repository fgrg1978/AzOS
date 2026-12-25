// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The format minors are one run, in use or reserved: consecutive, the parser's constants are its numbers, and a file
//! of a minor below a key's is refused the key.

use crate::topo_rows::{parse_with, SCHED};
use azos_topology::minors::{Minor, RESERVED};
use azos_topology::parser::{CAPS_FORMAT_MINOR, LEGACY_PEER_MEASUREMENT_BELOW, REQUIRED_ROW_MINOR, SAFE_ROW_MINOR, STORAGE_ROOT_MINOR};
use azos_topology::ParseError;

#[test]
fn minors_are_one_consecutive_run() {
    let used: Vec<u16> = Minor::ALL.iter().map(|m| m.number()).collect();
    let held: Vec<u16> = RESERVED.iter().map(|r| r.0).collect();
    assert!(used.is_sorted() && held.is_sorted(), "{used:?} {held:?}");
    let mut all = [used, held].concat();
    all.sort();
    assert_eq!(all, (1..=all.len() as u16).collect::<Vec<_>>(), "a number is repeated or skipped");
    assert_eq!(Minor::LATEST.number(), CAPS_FORMAT_MINOR);
}

#[test]
fn parser_constants_are_registry() {
    assert_eq!(SAFE_ROW_MINOR, Minor::SafeKey.number());
    assert_eq!(REQUIRED_ROW_MINOR, Minor::RequiredKey.number());
    assert_eq!(STORAGE_ROOT_MINOR, Minor::StorageSection.number());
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

/// A reserved number is a promise of another layer's keys. A file that says the newest minor and uses one is refused by
/// a reader that does not have the layer, as an unknown key or section: it is never read as something else or dropped.
/// A number that moves into `Minor` leaves the table by itself, and the layer's own tests read the key.
#[test]
fn reserved_minor_keys_refused() {
    let task = |key: &str| format!("[task.A.ELF]\ncaps = []\n{key}\n");
    let cases: [(u16, String, ParseError); 3] = [
        (7, task("image = \"/fat/A.ELF\""), ParseError::UnknownField),
        (8, task("install = \"deferred\""), ParseError::UnknownField),
        (9, "[pressure_service]\n".to_string(), ParseError::UnknownSection),
    ];
    for (n, body, want) in cases.into_iter().filter(|(n, ..)| RESERVED.iter().any(|r| r.0 == *n)) {
        for minor in [n, CAPS_FORMAT_MINOR] {
            let src: &'static str = Box::leak(format!("format = \"1.{minor}\"\n{body}").into_boxed_str());
            assert_eq!(parse_with(SCHED, src).1, Err(want), "minor {n} key in a file of minor {minor}");
        }
    }
}
