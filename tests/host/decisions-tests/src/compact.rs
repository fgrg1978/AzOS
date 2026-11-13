// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The durable receipt's compact form against the rule table: whatever a rule
//! puts in its three numbers is what the medium reads back.

use azos_decision::{ProvenanceRecord, RULES, VERDICTS};

/// A field whose name says it is wide: a time, an address, a packed pair.
fn wide(name: &str) -> bool {
    ["ns", "addr", "rip", "<<", "|", "+", "digest", "bytes"].iter().any(|k| name.contains(k))
}

/// Every [`RULES`] entry, every verdict: a record whose fields named like a
/// time, an address or a packed pair hold a value past `u32::MAX` (and the
/// rest, a full 64-bit pattern too) comes back from the compact payloads equal
/// to what was written, with the receipt id, the boot, the clock and the row,
/// each marked captured.
///
/// **Canary.** `--features compact-saturate-canary` saturates the first two
/// numbers to 32 bits and cuts the third to 40 (the layout before version 2):
/// the first rule with a wide field goes red.
#[test]
fn every_rule_survives_the_compact_round_trip() {
    let mut wide_fields = 0;
    for (i, r) in RULES.iter().enumerate() {
        for (v, _) in VERDICTS.iter().enumerate() {
            let mut n = [0u64; 3];
            for (j, f) in r.fields.iter().enumerate() {
                // The table's "a|b" names two writers of one rule: either is wide.
                if *f == "-" {
                    continue;
                }
                n[j] = if wide(f) {
                    wide_fields += 1;
                    u64::from(u32::MAX) + 1 + (i as u64) << 8 | 0xAB
                } else {
                    0xF00D_0000_0000_0000 | (i as u64) << 16 | j as u64
                };
            }
            let mut p = ProvenanceRecord::new(i as u8, v as u8, 0xA000_0000 | i as u32, n);
            p.seq = 0x7_0000_0000 + i as u64 * 16 + v as u64;
            p.set_clock(9_000_000_000 + i as u64);
            p.set_row(3 + v as u32, 0);
            p.set_boot(41);
            if i % 2 == 0 {
                p.set_image(0xFEED_0000_0000_0000 | i as u64);
            }
            let c = p.to_compact();
            let parts: Vec<&[u8]> = c.as_slice().iter().map(|b| &b[..]).collect();
            let q = ProvenanceRecord::from_compact(&parts).unwrap_or_else(|e| panic!("{}: {e:?}", r.name));
            assert_eq!(q, p, "rule {} ({}), verdict {}: the medium read back something else", i, r.name, v);
        }
    }
    assert!(wide_fields >= 20, "the table's field names no longer drive the test ({wide_fields} wide fields)");
}

/// The single record the audit named: a deadline refusal whose two times are
/// absolute nanoseconds a day into the uptime.
#[test]
fn a_deadline_refusal_keeps_its_times() {
    let day = 86_400_000_000_000u64;
    let p = ProvenanceRecord::new(azos_decision::Rule::DeadlineExpired as u8, 1, 9, [day, day + 5, 2]);
    let c = p.to_compact();
    let parts: Vec<&[u8]> = c.as_slice().iter().map(|b| &b[..]).collect();
    assert_eq!(ProvenanceRecord::from_compact(&parts).unwrap().n, [day, day + 5, 2]);
}
