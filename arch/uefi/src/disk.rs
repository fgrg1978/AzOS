// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The disk the firmware loaded the application from, by its device path.

use crate::tables::{BootServices, Handle};

/// Bytes of [`BootPath::handed`].
pub const HANDED: usize = 28;

/// Steps of a [`BootPath`] kept.
pub const PCI_STEPS: usize = 4;

/// The disk the application was loaded from, and the partition.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BootPath {
    /// GPT GUID as on the medium. Zero: the partition has none.
    pub partition: [u8; 16],
    /// Device and function of each PCI step from the root bridge to the disk's controller.
    pub pci: [[u8; 2]; PCI_STEPS],
    /// 0 when no partition is named, or when the path has none, has more, or starts at another root bridge than the first.
    pub steps: u32,
    /// The disk's port on a SATA HBA, plus one. 0: not a SATA disk, or one behind a port multiplier.
    pub sata: u32,
    /// The path leads to a disk: a partition with a GUID or without, or a medium with no table.
    pub named: bool,
    /// It goes through a USB device.
    pub usb: bool,
}

impl BootPath {
    /// What the kernel reads as `azos_arch_api::BootPartition::handed`, which has the layout.
    pub fn handed(&self) -> [u8; HANDED] {
        let mut out = [0; HANDED];
        out[..16].copy_from_slice(&self.partition);
        out[16..24].copy_from_slice(self.pci.as_flattened());
        out[24] = self.steps as u8;
        out[25] = u8::from(self.usb);
        out[26..].copy_from_slice(&(self.sata as u16).to_be_bytes());
        out
    }
}

/// Nodes of a device path looked at. A partition's path is far shorter.
const PATH_NODES: usize = 32;

/// What a device path says of the disk it leads to. `at` reads one byte of the path; `blocks`: the firmware reads that device in blocks. `None` for a
/// network boot, a RAM disk with no table (what a boot over HTTP makes) and anything else that is no disk. A path that cannot be followed to its end
/// says nothing against `blocks`.
pub fn boot_disk(blocks: bool, mut at: impl FnMut(usize) -> u8) -> Option<BootPath> {
    const END: u8 = 0x7F;
    // (type, subtype, length): UID at 8; function at 4, device at 5; signature at 24, its type at 41 (2: a GUID).
    const ACPI: (u8, u8, usize) = (2, 1, 12);
    const PCI: (u8, u8, usize) = (1, 1, 6);
    const HARD_DRIVE: (u8, u8, usize) = (4, 1, 42);
    const RAM_DISK: (u8, u8) = (4, 9);
    // MAC, IPv4, IPv6, VLAN, URI. iPXE puts a block interface on such a device too. A disk over the network ends in a node of its own.
    const NETWORK: [u8; 5] = [0x0B, 0x0C, 0x0D, 0x14, 0x18];
    // HBA port at 4, port multiplier's at 6 (0xFFFF: none).
    const SATA: (u8, u8, usize) = (3, 0x12, 10);
    // By port, by class, by WWID (UEFI 2.10, 10.3.4).
    const USB: [u8; 3] = [0x05, 0x0F, 0x10];
    let mut path = BootPath::default();
    let (mut first_root, mut ram, mut network) = (false, false, false);
    let mut steps = 0;
    let mut node = 0;
    for _ in 0..PATH_NODES {
        let (ty, sub) = (at(node), at(node + 1));
        let len = u16::from_le_bytes([at(node + 2), at(node + 3)]) as usize;
        if ty == END {
            path.named = blocks && !ram && !network;
            return path.named.then_some(path);
        }
        if len < 4 {
            break;
        }
        network = ty == 3 && NETWORK.contains(&sub);
        match (ty, sub, len) {
            ACPI => first_root = (0..4).all(|i| at(node + 8 + i) == 0),
            PCI => {
                if let Some(step) = path.pci.get_mut(steps) {
                    *step = [at(node + 5), at(node + 4)];
                }
                steps += 1;
            }
            SATA => {
                let mut word = |i| u16::from_le_bytes([at(node + i), at(node + i + 1)]);
                let (port, multiplier) = (word(4), word(6));
                path.sata = if port != 0xFFFF && multiplier == 0xFFFF { port as u32 + 1 } else { 0 };
            }
            (3, sub, _) if USB.contains(&sub) => path.usb = true,
            (ty, sub, _) if (ty, sub) == RAM_DISK => ram = true,
            HARD_DRIVE => {
                path.named = true;
                if at(node + 41) == 2 {
                    path.partition = core::array::from_fn(|i| at(node + 24 + i));
                }
                path.steps = if first_root && steps <= PCI_STEPS { steps as u32 } else { 0 };
                return Some(path);
            }
            _ => {}
        }
        node += len;
    }
    blocks.then(|| BootPath { named: true, usb: path.usb, ..BootPath::default() })
}

/// [`BootServices::boot_disk`] for a kernel that gets a device tree. The way to the controller stays only where the firmware has one PCI root bridge:
/// the tree may describe another than the first. One that does not say what it has counts.
pub fn for_tree(bs: &BootServices, image: Handle) -> Option<BootPath> {
    let mut bridges = 0;
    let one = bs.root_bridges(|_, _| {
        bridges += 1;
        Ok(())
    }).is_ok() && bridges == 1;
    bs.boot_disk(image).map(|disk| BootPath { steps: if one { disk.steps } else { 0 }, ..disk })
}
