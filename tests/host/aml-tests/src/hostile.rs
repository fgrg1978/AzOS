// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Firmware that lies, loops or reaches out.

use crate::asm::{device, field, join, method, named, pkg, region, seal, table};
use crate::machine::{at, loaded, run, Bench, Did};
use azos_aml::{space, Error, Id, Limits, Namespace};

/// The field ends one byte past its region. Nothing is touched.
/// Canary `aml-region-unbounded-canary`: the byte is read.
#[test]
fn region_bounds_hold() {
    let aml = join(&[
        &region(b"MEM_", space::SYSTEM_MEMORY, 0x10, 1),
        &field(b"MEM_", 0x01, &[(None, 8), (Some(b"PAST"), 8)]),
        &method(b"PUT_", 0, &[0x70, 0x01, b'P', b'A', b'S', b'T']),
    ]);
    for name in [b"PAST", b"PUT_"] {
        let mut m = Bench::new();
        assert_eq!(run(&aml, name, &[], &mut m), Err(Error::Region { space: 0 }));
        assert!(m.did.is_empty(), "{:?}", m.did);
    }
}

/// An address the machine does not grant: the error says which space, and the evaluation ends there.
#[test]
fn refused_access_ends_it() {
    let aml = join(&[
        &region(b"KERN", space::SYSTEM_MEMORY, 0x1000_0000, 8),
        &field(b"KERN", 0x03, &[(Some(b"WORD"), 32)]),
        &method(b"POKE", 0, &[0x70, 0x01, b'W', b'O', b'R', b'D', 0x5B, 0x22, 0x01]),
    ]);
    let mut m = Bench::new();
    assert_eq!(run(&aml, b"POKE", &[], &mut m), Err(Error::Region { space: 0 }));
    assert_eq!(m.did, [Did::Wrote { space: 0, at: 0x1000_0000, bytes: 4, value: 1 }]);
    assert_eq!(m.waited, 0);
}

/// While (One) { Local0 = Timer }
/// Canary `aml-no-step-budget-canary`: the machine gives up instead.
#[test]
fn endless_loop_runs_out() {
    let aml = method(b"SPIN", 0, &pkg(&[0xA2], &[0x01, 0x70, 0x5B, 0x33, 0x60]));
    assert_eq!(run(&aml, b"SPIN", &[], &mut Bench::new()), Err(Error::Steps));
}

#[test]
fn recursion_runs_out() {
    let aml = method(b"SELF", 0, b"SELF");
    assert_eq!(run(&aml, b"SELF", &[], &mut Bench::new()), Err(Error::Depth));
}

#[test]
fn memory_runs_out() {
    // While (One) { Local0 = Buffer (0x10000) {} }
    let aml = method(b"FILL", 0, &pkg(&[0xA2], &join(&[&[0x01, 0x70], &pkg(&[0x11], &[0x0C, 0, 0, 1, 0]), &[0x60]])));
    assert_eq!(run(&aml, b"FILL", &[], &mut Bench::new()), Err(Error::Memory));
    // One buffer of all there is.
    let aml = method(b"HUGE", 0, &join(&[&[0xA4], &pkg(&[0x11], &[0xFF])]));
    assert_eq!(run(&aml, b"HUGE", &[], &mut Bench::new()), Err(Error::Memory));
}

#[test]
fn sleep_runs_out() {
    let aml = method(b"DOZE", 0, &pkg(&[0xA2], &[0x01, 0x5B, 0x22, 0x0A, 10]));
    let mut m = Bench::new();
    assert_eq!(run(&aml, b"DOZE", &[], &mut m), Err(Error::Waiting));
    assert!(m.waited <= Limits::SERVICE.wait_us);
}

/// A table out of memory AML names would be code the caller never saw.
#[test]
fn tables_come_from_the_caller() {
    let aml = join(&[&region(b"MEM_", 0, 0, 64), &method(b"MORE", 0, &join(&[&[0x5B, 0x20], b"MEM_", &[0x60]]))]);
    assert_eq!(run(&aml, b"MORE", &[], &mut Bench::new()), Err(Error::Unsupported(0x5B20)));
}

#[test]
fn damaged_tables_are_refused() {
    let good = table(b"DSDT", 2, &named(b"ONE_", &[0x01]));
    assert!(loaded(&good, &mut Bench::new()).is_ok());
    let mut flipped = good.clone();
    flipped[40] ^= 1;
    assert_eq!(loaded(&flipped, &mut Bench::new()).err(), Some(Error::Truncated), "checksum");
    assert_eq!(loaded(&good[..good.len() - 1], &mut Bench::new()).err(), Some(Error::Truncated), "shorter than it says");
    let mut cut = good[..good.len() - 1].to_vec();
    seal(&mut cut);
    assert_eq!(loaded(&cut, &mut Bench::new()).err(), Some(Error::Truncated), "the last object is not whole");
}

/// Ten thousand broken copies of a table that uses most of the language: each ends, with a value or an error.
#[test]
fn any_bytes_end() {
    let good = table(b"DSDT", 2, &join(&[
        &region(b"PRT_", space::SYSTEM_IO, 0x40, 8),
        &field(b"PRT_", 0x01, &[(Some(b"LOW_"), 4), (Some(b"HIGH"), 12)]),
        &named(b"LIST", &pkg(&[0x12], &join(&[&[3], &[0x0A, 5], b"DEV_", b"\x0Dtext\0"]))),
        &named(b"BUF_", &pkg(&[0x11], &[0x0A, 8, 1, 2, 3])),
        &device(b"DEV_", &method(b"_STA", 0, &[0xA4, 0x0A, 15])),
        &method(b"WORK", 2, &join(&[
            &[0x70, 0x00, 0x60],
            &pkg(&[0xA2], &[0x95, 0x60, 0x68, 0x75, 0x60, 0x70, 0x60, 0x88, b'B', b'U', b'F', b'_', 0x01, 0x00]),
            &[0x70, 0x69], b"HIGH", &[0x73, 0x60], b"BUF_", &[0x61],
            &[0xA4, 0x83, 0x88], b"LIST", &[0x01, 0x00],
        ])),
    ]));
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let small = Limits { nodes: 256, steps: 20_000, bytes: 1 << 16, wait_us: 1000, ..Limits::SERVICE };
    for round in 0..10_000 {
        let mut t = good.clone();
        if round != 0 {
            for _ in 0..1 + next() % 4 {
                let i = 36 + next() as usize % (t.len() - 36);
                t[i] = next() as u8;
            }
            seal(&mut t);
        }
        let mut m = Bench::new();
        let mut ns = Namespace::new(small);
        let whole = ns.load(&t, &mut m).is_ok();
        let ids: Vec<Id> = ns.nodes().collect();
        for id in ids {
            let r = ns.evaluate(id, &[3, 0x5A5], &mut m);
            if round == 0 && id == at(&ns, &[b"WORK"]) {
                assert!(whole && r.is_ok(), "the whole table works: {r:?}");
            }
        }
    }
}
