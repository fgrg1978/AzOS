// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where a function's interrupt messages are: the memory no driver outside the kernel may write.

use super::*;

const BDF: Bdf = Bdf::new(0, 0, 0);

/// Two memory BARs, 0 at 0x4000_0000 and 2 (64-bit) at 0x8_0000_0000, 16 KiB each, and the capabilities `caps`:
/// `(offset, id, next, vectors - 1, table word, PBA word)`.
fn probe(caps: &[(u16, u8, u8, u16, u32, u32)]) -> FunctionInfo {
    let mut bus = FakeBus::new();
    let mut f = FakeFunction::new();
    f.set_header(0x1b36, 0x0010);
    f.configure_mem_bar(0, false, false, 0x4000_0000, 0x4000);
    f.configure_mem_bar(2, true, true, 0x8_0000_0000, 0x4000);
    for &(at, id, next, n, table, pba) in caps {
        f.write_u8(at, id);
        f.write_u8(at + 1, next);
        f.write_u16(at + 2, n);
        f.write_u32(at + 4, table);
        f.write_u32(at + 8, pba);
    }
    if let Some(&(at, ..)) = caps.first() {
        f.set_cap_list(at as u8);
    }
    // The expansion ROM, enabled: it is no BAR and no window.
    f.write_u32(0x30, 0x6000_0001);
    bus.put(0, f);
    probe_function(&mut bus, BDF).expect("present")
}

fn ranges(f: &FunctionInfo) -> Vec<(u64, u64)> {
    f.message_ranges().into_iter().flatten().collect()
}

/// The table and the pending bits, each in the BAR its BIR names.
#[test]
fn messages_are_placed_by_bar() {
    let f = probe(&[(0x40, CAP_ID_MSIX, 0, 32, 0x2000 | 2, 0x1000)]);
    assert!(!f.msix_unplaced);
    assert_eq!(ranges(&f), [(0x8_0000_2000, 33 * 16), (0x4000_1000, 8)]);
}

/// Neither plain MSI nor the expansion ROM puts a message in memory, and the ROM is no window either.
#[test]
fn msi_and_rom_hold_none() {
    let f = probe(&[(0x40, CAP_ID_MSI, 0, 0, 0, 0)]);
    assert!(!f.msix_unplaced && f.msi.is_some());
    assert!(ranges(&f).is_empty());
    assert_eq!(f.memory_bars().map(|b| b.address).collect::<Vec<_>>(), [0x4000_0000, 0x8_0000_0000]);
    assert!(ranges(&probe(&[])).is_empty());
}

/// A table that cannot be placed may be anywhere: every memory BAR counts.
/// Canary: answer `false` for `msix_unplaced`: the table past the BAR reads as no table.
#[test]
fn an_unplaced_table_is_everywhere() {
    let all = [(0x4000_0000, 0x4000), (0x8_0000_0000, 0x4000)];
    let past_the_bar = probe(&[(0x40, CAP_ID_MSIX, 0, 3, 0x4000, 0)]);
    let pending_past_the_bar = probe(&[(0x40, CAP_ID_MSIX, 0, 3, 0, 0x4000)]);
    let twice = probe(&[(0x40, CAP_ID_MSIX, 0x50, 3, 0, 0x1000), (0x50, CAP_ID_MSIX, 0, 3, 2, 0x1000)]);
    let cut = probe(&[(0x40, CAP_ID_VENDOR, 0x51, 0, 0, 0)]);
    let looped = probe(&[(0x40, CAP_ID_VENDOR, 0x40, 0, 0, 0)]);
    for f in [past_the_bar, pending_past_the_bar, twice, cut, looped] {
        assert!(f.msix_unplaced);
        assert_eq!(ranges(&f), all);
    }
}
