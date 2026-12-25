// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `azos_uefi::iort`: the ids a PCI function's DMA and messages have, as the maps of its host bridge.

use crate::acpi::sdt;
use crate::arm::{devices, fields, prop, tree, virt, words, Made};
use azos_dtb::dtb_pci_host;

const BRIDGE: &[u8] = b"pci-host-ecam-generic";
const SMMU: &[u8] = b"arm,smmu-v3";

/// `(first id in, count less one, first id out, node index, single)`.
type Map = (u64, u64, u64, usize, bool);

/// A node of `len` bytes whose mappings follow it, before its place in the table is known.
struct Node(usize, Vec<(usize, usize, u64)>, Vec<Map>);

fn its_group(id: u64) -> Node {
    Node(24, vec![(16, 4, 1), (20, 4, id)], vec![])
}

fn smmu(maps: &[Map]) -> Node {
    Node(68, vec![(0, 1, 4), (16, 8, 0x905_0000), (24, 4, 1), (44, 4, 106), (48, 4, 107), (52, 4, 109), (56, 4, 108)], maps.to_vec())
}

fn complex(segment: u64, bits: u64, coherent: u64, maps: &[Map]) -> Node {
    Node(36, vec![(0, 1, 2), (3, 1, 3), (16, 4, coherent), (28, 4, segment), (32, 1, bits)], maps.to_vec())
}

fn table(nodes: &[Node]) -> Vec<u8> {
    let mut at = vec![48u64];
    for n in nodes {
        at.push(at.last().unwrap() + (n.0 + 20 * n.2.len()) as u64);
    }
    let mut body = fields(12, &[(0, 4, nodes.len() as u64), (4, 4, 48)]);
    for Node(len, set, maps) in nodes {
        let mut n = fields(*len, set);
        n[1..3].copy_from_slice(&((len + 20 * maps.len()) as u16).to_le_bytes());
        n[8..12].copy_from_slice(&(maps.len() as u32).to_le_bytes());
        n[12..16].copy_from_slice(&(*len as u32).to_le_bytes());
        body.extend(n);
        for &(input, count, output, target, single) in maps {
            let target = at.get(target).copied().unwrap_or(0xffff);
            body.extend(fields(20, &[(0, 4, input), (4, 4, count), (8, 4, output), (12, 4, target), (16, 4, single as u64)]));
        }
    }
    sdt(b"IORT", &body)
}

/// Every message straight to the one ITS, as QEMU has it with no SMMU.
pub fn plain() -> Vec<u8> {
    table(&[its_group(0), complex(0, 64, 1, &[(0, 0xffff, 0, 0, false)])])
}

fn with(nodes: &[Node]) -> Made {
    let mut v = virt();
    v[5] = table(nodes);
    tree(v)
}

fn map(t: &[u8], name: &[u8]) -> Vec<u32> {
    words(&prop(t, BRIDGE, name).unwrap_or_default())
}

#[test]
fn direct_messages_mapped() {
    let (t, gaps) = tree(virt()).unwrap();
    assert!(gaps.is_empty());
    let its = words(&prop(&t, b"arm,gic-v3-its", b"phandle").unwrap())[0];
    assert_eq!(map(&t, b"msi-map"), [0, its, 0, 0x1_0000]);
    assert_eq!(prop(&t, BRIDGE, b"iommu-map"), None);
    assert_eq!(prop(&t, BRIDGE, b"dma-coherent"), Some(vec![]));
    assert_eq!(prop(&t, BRIDGE, b"dma-ranges"), None);
}

/// Canary `iort-smmu-skipped`: an id is translated by the SMMU before it reaches the ITS.
#[test]
fn messages_cross_smmu() {
    let (t, gaps) = with(&[
        its_group(0), smmu(&[(0x100, 0xff, 0x4000, 0, false), (0, 0, 7, 0, true)]),
        complex(0, 40, 1, &[(0, 0x7f, 0x180, 1, false), (0x80, 0x7f, 0x80, 0, false)]),
    ]).unwrap();
    assert!(gaps.is_empty());
    let (its, unit) = (words(&prop(&t, b"arm,gic-v3-its", b"phandle").unwrap())[0], words(&prop(&t, SMMU, b"phandle").unwrap())[0]);
    assert_ne!(its, unit);
    assert_eq!(map(&t, b"iommu-map"), [0, unit, 0x180, 0x80]);
    assert_eq!(map(&t, b"msi-map"), [0, its, 0x4080, 0x80, 0x80, its, 0x80, 0x80]);
    assert!(devices(&t).contains(&("arm,smmu-v3".into(), 0x905_0000, 0x2_0000, None, 106, false)));
    assert_eq!(words(&prop(&t, SMMU, b"interrupts").unwrap()), [0, 74, 1, 0, 75, 1, 0, 76, 1, 0, 77, 1]);
    assert_eq!(prop(&t, SMMU, b"interrupt-names").unwrap(), b"eventq\0priq\0cmdq-sync\0gerror\0");
    // SAFETY: the tree is whole.
    assert_eq!(unsafe { dtb_pci_host(t.as_ptr()) }.unwrap().dma_mask, (1 << 40) - 1);
}

/// Canary `iort-count-trusted`: some firmware writes the count where the table wants it less one.
#[test]
fn off_by_one_ranges_trimmed() {
    let (t, _) = with(&[its_group(0), complex(0, 64, 1, &[(0, 0x100, 0, 0, false), (0x100, 0x100, 0x800, 0, false)])]).unwrap();
    let its = words(&prop(&t, b"arm,gic-v3-its", b"phandle").unwrap())[0];
    assert_eq!(map(&t, b"msi-map"), [0, its, 0, 0x100, 0x100, its, 0x800, 0x101]);
}

#[test]
fn unclear_maps_refused() {
    let all = (0, 0xffff, 0, 0, false);
    let many: Vec<Map> = (0..17).map(|i| (2 * i, 0, 0, 0, false)).collect();
    for (nodes, why) in [
        (vec![its_group(5), complex(0, 64, 1, &[all])], "ACPI IORT: an ITS the MADT does not have"),
        (vec![its_group(0), complex(0, 64, 1, &[(0, 9, 0, 0, false), (4, 9, 64, 0, false)])], "ACPI IORT: one PCI function with two ids"),
        (vec![its_group(0), complex(0, 64, 1, &[(0, 0, 0, 0, true)])], "ACPI IORT: one id for every PCI function"),
        (vec![its_group(0), complex(0, 64, 1, &[(0, 9, 0, 9, false)])], "ACPI IORT: a node or a mapping whose length is wrong"),
        (vec![its_group(0), complex(0, 64, 1, &[(1, u32::MAX as u64, 0, 0, false)])], "ACPI IORT: a node or a mapping whose length is wrong"),
        (vec![its_group(0), complex(0, 0, 1, &[all])], "ACPI IORT: a root complex that reaches no memory"),
        (vec![its_group(0), complex(0, 64, 1, &many)], "ACPI IORT: more ID mappings than the kernel holds"),
    ] {
        assert_eq!(with(&nodes).err(), Some(why));
    }
}

#[test]
fn absent_maps_named() {
    assert_eq!(with(&[its_group(0), complex(4, 64, 1, &[])]).unwrap().1, [b"pci-id-maps"], "no bridge of segment 0");
    assert_eq!(with(&[its_group(0), complex(0, 64, 0, &[(0, 0xffff, 0, 0, false)])]).unwrap().1, [b"dma-coherence"]);
    let old = Node(76, vec![(0, 1, 3)], vec![(0, 0xffff, 0, 0, false)]);
    let (t, gaps) = with(&[its_group(0), old, complex(0, 64, 1, &[(0, 0xffff, 0, 1, false)])]).unwrap();
    assert_eq!(gaps, [b"iommu-kind"]);
    assert_eq!((map(&t, b"iommu-map").len(), map(&t, b"msi-map").len()), (0, 4));
    let mut v = virt();
    v.truncate(5);
    assert_eq!(tree(v).unwrap().1, [b"pci-id-maps"]);
}
