// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a boot says of the PCI devices it left out for want of an IOMMU.

use azos_pci::left_out::{advice, LeftOut};

const NVME: u32 = 0x010802;
const AHCI: u32 = 0x010601;
const NIC: u32 = 0x020000;
const XHCI: u32 = 0x0c0330;

const STOPPED: [&str; 5] = ["STOPPED: no system volume to read", "No disk is found.", "Put the system disk back", "and restart.", "Only outputs that move things are held."];

fn left(classes: &[u32]) -> LeftOut {
    let mut l = LeftOut::NONE;
    classes.iter().for_each(|&c| l.note(c));
    l
}

/// **Mutant** `left-out-disk-uncounted`: red.
#[test]
fn left_out_functions_are_counted_by_kind() {
    let l = left(&[NVME, NIC, AHCI, XHCI]);
    assert_eq!(l, LeftOut { disks: 2, networks: 1, others: 1 });
    assert_eq!(l.all(), 4);
    assert_eq!(LeftOut::NONE.all(), 0);
    let full = LeftOut { disks: u16::MAX, networks: u16::MAX, others: u16::MAX };
    let mut more = full;
    more.note(NVME);
    assert_eq!(more, full);
}

/// The cause and the remedy are the IOMMU's; whether the machine is stopped, and what is held, stay said.
/// **Mutant** `left-out-disks-unsaid`: red.
#[test]
fn left_out_disks_are_said_on_the_screen() {
    let l = left(&[NVME]);
    for firmware in [true, false] {
        for said in [Some(STOPPED), None] {
            let lines = l.screen(said, firmware).expect("a disk was left out");
            assert!(lines.iter().all(|s| s.len() <= 40 && s.is_ascii()), "{lines:?}");
            assert!(lines[1].starts_with("Disks are left out: "), "{lines:?}");
            assert_eq!(lines[1..4].join(" ").contains("Intel VT-d or AMD IOMMU"), firmware, "{lines:?}");
            assert!(!lines.concat().contains("Put the system disk back"), "{lines:?}");
            let kept = said.map_or(("NO SYSTEM DISK IN THIS START", ""), |s| (s[0], s[4]));
            assert_eq!((lines[0], lines[4]), kept);
        }
    }
    assert!(advice(true).contains("VT-d") && advice(true).contains("AMD-Vi"));
    assert!(!advice(false).contains("firmware"));
}

/// A start that left no disk out says what it would have said.
#[test]
fn a_network_card_left_out_changes_no_notice() {
    let l = left(&[NIC, XHCI]);
    assert_eq!(l.screen(Some(STOPPED), true), Some(STOPPED));
    assert_eq!(l.screen(None, true), None);
}

/// The kernel counts at the refusal, says it on the console once the drivers had their turn, and asks for the screen's words
/// where a start has no volume. The refusal itself stays.
/// **Mutants** `left-out-console-silent`, `left-out-screen-silent`: red.
#[test]
fn left_out_reaches_the_console_and_the_screen() {
    let body = |src: &'static str, name: &str| src.split(name).nth(1).and_then(|b| b.split("\n}\n").next()).unwrap();
    let pci = include_str!("../../../../kernel/src/boot/pci.rs");
    let refusal = pci.split("if boot::unit_required_absent() {").nth(1).and_then(|b| b.split("\n            }\n").next()).unwrap();
    assert!(refusal.contains("self.left_out.note(f.class);") && refusal.ends_with("return None;"));
    let bound = pci.find("let left_out = pci_bind.left_out;").expect("what was left out is lost");
    assert!(pci.rfind("&mut pci_bind);").unwrap() < bound, "a driver binds after the count is told");
    assert!(pci[bound..].contains("    say_left_out(left_out);\n"));
    let say = body(pci, "fn say_left_out(");
    assert!(say.contains("*LEFT_OUT.lock() = left_out;") && say.contains("azos_pci::left_out::advice(FIRMWARE_HIDES_UNIT)"));
    let board = include_str!("../../../../kernel/src/boot/board.rs");
    assert!(body(board, "fn told(").contains("if matches!(why, NoVolume::NoDisk | NoVolume::Missing) {\n        return super::pci::left_out_screen(said);"));
    assert!(body(board, "pub(super) fn standing_notice(").contains("told(why, "));
    assert!(body(board, "pub(super) fn show_no_volume(").contains("told(why, Some(why.screen(true)))"));
}
