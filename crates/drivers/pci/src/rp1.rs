// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! RP1 (`1de4:0001`, Raspberry Pi Ltd) behind the BCM2712 `pcie2`, bound by PCI id: Linux and the firmware describe it on different device-tree paths. BAR 1 windows `0x4000_0000` (UARTs, GPIO, Ethernet, USB) at Linux `rp1.dtsi` offsets. MSI-X through the BCM2712 MIP is not wired.

pub const PERIPHERAL_BAR: usize = 1;

/// `SYSINFO.CHIP_ID`, the first word of the peripheral window, and the value the RP1 (revision C0) reads back.
pub const SYSINFO_CHIP_ID: usize = 0x0;
pub const CHIP_ID: u32 = 0x2000_1927;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    pub name: &'static str,
    pub offset: usize,
    pub size: usize,
}

pub const BLOCKS: [Block; 6] = [
    Block { name: "uart0", offset: 0x3_0000, size: 0x100 },
    Block { name: "gpio-bank0", offset: 0xd_0000, size: 0xc000 },
    Block { name: "rio-bank0", offset: 0xe_0000, size: 0xc000 },
    Block { name: "pads-bank0", offset: 0xf_0000, size: 0xc000 },
    Block { name: "ethernet", offset: 0x10_0000, size: 0x4000 },
    Block { name: "eth-cfg", offset: 0x10_4000, size: 0x100 },
];

pub const fn block_at(bar: usize, bar_len: usize, block: &Block) -> Option<usize> {
    match block.offset.checked_add(block.size) {
        Some(end) if end <= bar_len => Some(bar + block.offset),
        _ => None,
    }
}
