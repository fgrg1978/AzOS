// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The machine of the `reclaim:` rows is small, and still has the RAM its kernel asks for at boot (Kconfig BOOT_MIN_RAM_MIB).

const FLOOR: &str = include_str!("../../../../crates/core/mm/Kconfig.mm");
const CELLS: [&str; 3] = [
    include_str!("../../../../config/defconfigs/generic-sbc-riscv64-dev+qemu+reclaim.config"),
    include_str!("../../../../config/defconfigs/generic-sbc-aarch64-dev+qemu+reclaim.config"),
    include_str!("../../../../config/defconfigs/generic-sbc-x86_64-dev+qemu+reclaim.config"),
];
/// An x86_64 kernel takes no RAM below 1 MiB.
const LOST_MIB: u32 = 1;

fn number(text: &str, before: &str) -> u32 {
    let rest = text.split(before).nth(1).unwrap_or_else(|| panic!("no `{before}`"));
    rest.split(|c: char| !c.is_ascii_digit()).next().and_then(|n| n.parse().ok()).expect("a number")
}

/// Mutant `reclaim-ram-at-floor`.
#[test]
fn reclaim_ram_clears_the_floor() {
    let entry = FLOOR.split("config BOOT_MIN_RAM_MIB\n").nth(1).expect("the option");
    let floor = number(entry, "    default ");
    assert!(floor > 0 && entry.contains(&format!("default {floor} if BOARD_QEMU && PRESET_GENERIC && HWCLASS_SBC")));
    for cell in CELLS {
        let ram = number(cell, "\nCONFIG_RAM_SIZE=");
        assert!(ram - LOST_MIB > floor, "{ram} MiB of RAM over a floor of {floor}");
    }
}
