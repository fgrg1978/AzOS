// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Whatever a rule puts in its three numbers, the compact form reads back.

use azos_decision::{ProvenanceRecord, RULES, VERDICTS};

/// A field whose name says it is wide: a time, an address, a packed pair.
fn wide(name: &str) -> bool {
    ["ns", "addr", "rip", "<<", "|", "+", "digest", "bytes"].iter().any(|k| name.contains(k))
}

/// **Canary.** `--features compact-saturate-canary` saturates the first two numbers to 32 bits and cuts the third to 40 (the layout before version 2).
/// The first rule with a wide field goes red.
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

/// A deadline refusal whose two times are absolute nanoseconds a day into the uptime.
#[test]
fn a_deadline_refusal_keeps_its_times() {
    let day = 86_400_000_000_000u64;
    let p = ProvenanceRecord::new(azos_decision::Rule::DeadlineExpired as u8, 1, 9, [day, day + 5, 2]);
    let c = p.to_compact();
    let parts: Vec<&[u8]> = c.as_slice().iter().map(|b| &b[..]).collect();
    assert_eq!(ProvenanceRecord::from_compact(&parts).unwrap().n, [day, day + 5, 2]);
}

#[test]
fn compact_reorders_rejects_duplicates() {
    use azos_decision::ProvError;

    let mut p = ProvenanceRecord::new(azos_decision::Rule::DeadlineExpired as u8, 1, 9, [200, 300, 2]);
    p.set_clock(400);
    let compact = p.to_compact();
    let parts = compact.as_slice();
    let ordered: [&[u8]; 4] = [&parts[3], &parts[1], &parts[0], &parts[2]];
    assert_eq!(ProvenanceRecord::from_compact(&ordered).unwrap(), p);

    let mut clock = parts[3];
    clock[8] ^= 1;
    let mut duplicated = ordered.to_vec();
    duplicated.push(&clock);
    assert!(matches!(ProvenanceRecord::from_compact(&duplicated), Err(ProvError::Mismatch)));
    duplicated[4] = &parts[0];
    assert!(matches!(ProvenanceRecord::from_compact(&duplicated), Err(ProvError::Mismatch)));
}
