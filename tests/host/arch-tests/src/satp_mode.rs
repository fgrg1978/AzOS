// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! riscv64 `satp.MODE` selection (arch/riscv/src/mmu/satp.rs): the spec's mode table, the WARL probe order, the
//! intersection over harts and the cap.

use super::mmu::satp::{deepest, note_supported, select, supported, SatpMode, CAP, LAYOUT_MAX};
use super::mmu::{vpn, vpn0, vpn1, vpn2};

#[test]
fn modes_are_the_spec_values_levels_and_widths() {
    let table = [(SatpMode::Sv39, 8, 3, 39), (SatpMode::Sv48, 9, 4, 48), (SatpMode::Sv57, 10, 5, 57)];
    for (mode, bits, levels, va) in table {
        assert_eq!(mode.bits(), bits);
        assert_eq!(mode.levels(), levels);
        assert_eq!(mode.va_bits(), va);
        assert_eq!(SatpMode::from_bits(bits), Some(mode));
    }
    for other in [0, 1, 7, 11, 15] {
        assert_eq!(SatpMode::from_bits(other), None, "mode {other} is Bare or reserved");
    }
}

/// A hart that keeps Sv48 but drops Sv57: the probe tries Sv57 first and stops at Sv48.
#[test]
fn the_probe_goes_down_from_the_cap_and_stops_at_the_first_kept_mode() {
    let mut tried = Vec::new();
    let got = deepest(SatpMode::Sv57, |m| {
        tried.push(m);
        m <= SatpMode::Sv48
    });
    assert_eq!(got, Some(SatpMode::Sv48));
    assert_eq!(tried, [SatpMode::Sv57, SatpMode::Sv48]);
}

/// The cap is the first write: a deeper mode is never written.
#[test]
fn the_cap_bounds_the_first_write() {
    let mut tried = Vec::new();
    let got = deepest(SatpMode::Sv39, |m| {
        tried.push(m);
        true
    });
    assert_eq!(got, Some(SatpMode::Sv39));
    assert_eq!(tried, [SatpMode::Sv39]);
    assert_eq!(deepest(SatpMode::Sv57, |_| false), None);
}

#[test]
fn the_kernel_runs_the_shallowest_of_harts_cap_and_layout() {
    assert_eq!(select(SatpMode::Sv57, SatpMode::Sv57, SatpMode::Sv57), SatpMode::Sv57);
    assert_eq!(select(SatpMode::Sv57, SatpMode::Sv48, SatpMode::Sv57), SatpMode::Sv48);
    assert_eq!(select(SatpMode::Sv48, SatpMode::Sv57, SatpMode::Sv57), SatpMode::Sv48);
    assert_eq!(select(SatpMode::Sv57, SatpMode::Sv57, SatpMode::Sv39), SatpMode::Sv39);
    assert_eq!(LAYOUT_MAX, SatpMode::Sv39, "the kernel half is laid out for Sv39");
    assert_eq!(select(SatpMode::Sv57, CAP, SatpMode::Sv57), CAP);
}

/// The only test that touches the joined value: one hart takes Sv57, a later one only Sv48.
#[test]
fn the_joined_mode_is_what_every_hart_takes() {
    assert_eq!(supported(), None);
    assert_eq!(note_supported(SatpMode::Sv57), SatpMode::Sv57);
    assert_eq!(note_supported(SatpMode::Sv48), SatpMode::Sv48);
    assert_eq!(note_supported(SatpMode::Sv57), SatpMode::Sv48, "a deeper hart does not raise it");
    assert_eq!(supported(), Some(SatpMode::Sv48));
}

/// One field per level, each a distinct value, so a wrong shift cannot pass by coincidence.
#[test]
fn vpn_takes_nine_bits_per_level_at_any_depth() {
    let fields = [0x1C4usize, 0x0AB, 0x123, 0x05A, 0x1E7];
    let va = fields.iter().enumerate().fold(0xDEF, |va, (l, f)| va | f << (12 + 9 * l));
    for (level, &f) in fields.iter().enumerate() {
        assert_eq!(vpn(va, level), f, "VPN[{level}]");
    }
    assert_eq!((vpn(va, 0), vpn(va, 1), vpn(va, 2)), (vpn0(va), vpn1(va), vpn2(va)));
    assert_eq!(vpn(usize::MAX, 4), 0x1FF);
}
