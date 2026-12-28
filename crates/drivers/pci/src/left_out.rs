// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a boot that needs an IOMMU (Kconfig `DMA_MASTER_NEEDS_IOMMU`) left out for want of one, and the words for the person at the machine.

/// Base classes of the class code.
pub(crate) const CLASS_STORAGE: u32 = 0x01;
const CLASS_NETWORK: u32 = 0x02;

/// Columns and lines of the trusted screen.
const COLS: usize = 40;
const LINES: usize = 5;

/// The first line where no other notice gives one.
const HEAD: &str = "NO SYSTEM DISK IN THIS START";
const FIRMWARE: [&str; 3] = [
    "Disks are left out: the IOMMU is off.",
    "Turn on Intel VT-d or AMD IOMMU in the",
    "firmware setup (BIOS), and restart.",
];
const NO_UNIT: [&str; 3] = [
    "Disks are left out: no IOMMU is found",
    "to confine them. They need a machine, or",
    "a build of the system, that has one.",
];

const _: () = {
    let mut i = 0;
    while i < 3 {
        assert!(FIRMWARE[i].len() <= COLS && NO_UNIT[i].len() <= COLS && HEAD.len() <= COLS);
        i += 1;
    }
};

/// Functions with a driver that no driver was given, by what the person misses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LeftOut {
    pub disks: u16,
    pub networks: u16,
    pub others: u16,
}

impl LeftOut {
    pub const NONE: LeftOut = LeftOut { disks: 0, networks: 0, others: 0 };

    /// `class`: the whole class code of the function.
    pub fn note(&mut self, class: u32) {
        let n = match class >> 16 {
            CLASS_STORAGE => &mut self.disks,
            CLASS_NETWORK => &mut self.networks,
            _ => &mut self.others,
        };
        *n = n.saturating_add(1);
    }

    pub fn all(self) -> u32 {
        self.disks as u32 + self.networks as u32 + self.others as u32
    }

    /// The notice of a start whose volume may be on a disk left out. `said`: what the screen would say without this; its first
    /// and last lines stay, and the cause and the remedy between them are the IOMMU's. `firmware`: see [`advice`].
    pub fn screen(self, said: Option<[&'static str; LINES]>, firmware: bool) -> Option<[&'static str; LINES]> {
        if self.disks == 0 {
            return said;
        }
        let [head, .., last] = said.unwrap_or([HEAD, "", "", "", ""]);
        let [what, then, end] = if firmware { FIRMWARE } else { NO_UNIT };
        Some([head, what, then, end, last])
    }
}

/// What to do about it, for the console. `firmware`: this build drives the units of a PC, whose firmware hides one that is off.
pub const fn advice(firmware: bool) -> &'static str {
    if firmware {
        "Turn on the IOMMU in the firmware setup (Intel: VT-d; AMD: IOMMU or AMD-Vi) and restart. A PC whose setup has no such entry cannot confine them."
    } else {
        "This kernel finds no IOMMU that it drives on this machine."
    }
}
