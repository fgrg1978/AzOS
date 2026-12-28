// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! RAM the firmware did not name.

use azos_arch_api::MemorySource;

const BASE: usize = 0x8000_0000;

/// Mutants `ram-fallback-always-riscv64`, `ram-fallback-always-aarch64`.
// covers: CONFIG_BOOT_RAM_FALLBACK test
#[test]
fn unnamed_ram_stops_the_boot() {
    assert_eq!(MemorySource::without_firmware(false, BASE, 256), (0, 0, MemorySource::Nobody));
    let hooks = [include_str!("../../../../kernel/src/entry/riscv64/boot_hooks.rs"), include_str!("../../../../kernel/src/entry/aarch64/boot_hooks.rs")];
    assert!(hooks.iter().all(|h| h.contains("without_firmware(azos_limits::BOOT_RAM_FALLBACK, hw::RAM_BASE, azos_limits::RAM_SIZE)")));
}

#[test]
fn kconfig_ram_is_ram_size() {
    assert_eq!(MemorySource::without_firmware(true, BASE, 64), (BASE, 64 << 20, MemorySource::Kconfig));
}

#[test]
fn kconfig_ram_is_always_vetted() {
    assert!(MemorySource::Kconfig.vetted(false));
    assert!(MemorySource::Firmware.vetted(true));
    assert!(!MemorySource::Firmware.vetted(false), "FW_MEM_VET=n takes the firmware's word");
}
