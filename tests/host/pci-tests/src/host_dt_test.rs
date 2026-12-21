// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_pci::host::dt::*;
use azos_pci::host::{plda, InboundWindow, MemSpace, OutboundWindow};
use azos_pci::HostWindow;

fn bytes(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

fn blank_out() -> OutboundWindow {
    OutboundWindow { space: MemSpace::Mem32, window: HostWindow { cpu_base: 0, bus_base: 0, size: 0 } }
}

/// JH7110 PCIe0 DT fixture: 128 MiB of 32-bit memory and 1 GiB of 64-bit prefetchable memory.
fn jh7110_ranges() -> Vec<u8> {
    bytes(&[
        0x8200_0000, 0x0, 0x3000_0000, 0x0, 0x3000_0000, 0x0, 0x0800_0000,
        0xc300_0000, 0x9, 0x0000_0000, 0x9, 0x0000_0000, 0x0, 0x4000_0000,
    ])
}

#[test]
fn the_controller_is_chosen_by_compatible() {
    assert_eq!(Controller::from_compatible("starfive,jh7110-pcie"), Some(Controller::Plda));
    assert_eq!(Controller::from_compatible("brcm,bcm2712-pcie"), Some(Controller::Brcmstb));
    assert_eq!(Controller::from_compatible("pci-host-ecam-generic"), None);
    assert_eq!(Controller::from_compatible("starfive,jh7110-pcie-phy"), None);
    assert_eq!(Controller::from_compatible(""), None);
}

#[test]
fn the_stg_block_follows_the_pci_domain() {
    assert_eq!(plda_stg_base(0), Some(plda::STG_PCIE0_BASE));
    assert_eq!(plda_stg_base(1), Some(plda::STG_PCIE1_BASE));
    assert_eq!(plda_stg_base(2), None);
}

#[test]
fn reg_is_found_by_name_whatever_the_order() {
    // The JH7110 DT lists `cfg` before `apb`. Named lookup must select the requested block.
    let reg = bytes(&[0x9, 0x4000_0000, 0x0, 0x0100_0000, 0x0, 0x2b00_0000, 0x0, 0x0010_0000]);
    let names = b"cfg\0apb\0";
    assert_eq!(reg_named(&reg, Some(names), "cfg", 2, 2), Some((0x9_4000_0000, 0x0100_0000)));
    assert_eq!(reg_named(&reg, Some(names), "apb", 2, 2), Some((0x2b00_0000, 0x0010_0000)));
    assert_eq!(reg_named(&reg, Some(names), "stg", 2, 2), None);
    assert_eq!(reg_named(&reg, Some(b"cfgx\0apb\0"), "cfg", 2, 2), None);
    assert_eq!(reg_named(&reg[..28], Some(names), "apb", 2, 2), None);
}

#[test]
fn a_node_without_reg_names_has_one_block() {
    // The BCM2712 DT supplies one unnamed register range.
    let reg = bytes(&[0x10, 0x0012_0000, 0x0, 0x9310]);
    assert_eq!(reg_named(&reg, None, "apb", 2, 2), Some((0x10_0012_0000, 0x9310)));
}

#[test]
fn the_jh7110_ranges_become_a_mem32_and_a_mem64_window() {
    let mut out = [blank_out(); 8];
    let n = parse_ranges(&jh7110_ranges(), 2, 2, &mut out).unwrap();
    assert_eq!(n, 2);
    assert_eq!(out[0].space, MemSpace::Mem32);
    assert_eq!(out[0].window, HostWindow { cpu_base: 0x3000_0000, bus_base: 0x3000_0000, size: 0x0800_0000 });
    assert_eq!(out[1].space, MemSpace::Mem64);
    assert_eq!(out[1].window, HostWindow { cpu_base: 0x9_0000_0000, bus_base: 0x9_0000_0000, size: 0x4000_0000 });
}

#[test]
fn a_translated_window_keeps_both_addresses() {
    // The Pi 5 window translates PCI address zero to CPU address 0x1f_0000_0000.
    let r = bytes(&[0x0200_0000, 0x0, 0x0, 0x1f, 0x0, 0x0, 0xffff_fffc]);
    let mut out = [blank_out(); 4];
    assert_eq!(parse_ranges(&r, 2, 2, &mut out), Ok(1));
    assert_eq!(out[0].window, HostWindow { cpu_base: 0x1f_0000_0000, bus_base: 0, size: 0xffff_fffc });
}

#[test]
fn io_and_config_entries_are_not_memory_windows() {
    let r = bytes(&[
        0x0100_0000, 0x0, 0x0, 0x0, 0x2000_0000, 0x0, 0x0001_0000, // I/O
        0x0000_0000, 0x0, 0x0, 0x0, 0x2001_0000, 0x0, 0x0001_0000, // config
        0x8200_0000, 0x0, 0x3000_0000, 0x0, 0x3000_0000, 0x0, 0x0800_0000,
    ]);
    let mut out = [blank_out(); 4];
    assert_eq!(parse_ranges(&r, 2, 2, &mut out), Ok(1));
    assert_eq!(out[0].window.cpu_base, 0x3000_0000);
}

#[test]
fn a_one_cell_parent_address_is_read() {
    // Exercise a 32-bit parent address cell after the three child cells and before the two size cells.
    let r = bytes(&[0x8200_0000, 0x0, 0x4000_0000, 0x4000_0000, 0x0, 0x1000_0000]);
    let mut out = [blank_out(); 2];
    assert_eq!(parse_ranges(&r, 1, 2, &mut out), Ok(1));
    assert_eq!(out[0].window, HostWindow { cpu_base: 0x4000_0000, bus_base: 0x4000_0000, size: 0x1000_0000 });
}

#[test]
fn malformed_ranges_are_refused_and_a_full_table_is_reported() {
    let mut out = [blank_out(); 1];
    let mut r = jh7110_ranges();
    r.truncate(r.len() - 4);
    assert_eq!(parse_ranges(&r, 2, 2, &mut out), Err(DtError::Malformed));
    assert_eq!(parse_ranges(&jh7110_ranges(), 3, 2, &mut out), Err(DtError::Malformed));
    assert_eq!(parse_ranges(&jh7110_ranges(), 2, 0, &mut out), Err(DtError::Malformed));
    assert_eq!(parse_ranges(&jh7110_ranges(), 2, 2, &mut out), Err(DtError::TooMany));
    // An absent ranges property represents no windows.
    assert_eq!(parse_ranges(&[], 2, 2, &mut out), Ok(0));
}

#[test]
fn dma_ranges_map_pci_addresses_to_cpu_memory() {
    // The Pi 5's first inbound window: PCI 0x10_0000_0000 -> CPU 0, 64 GiB;
    // and one covering the low 4 GiB.
    let r = bytes(&[
        0x4200_0000, 0x10, 0x0, 0x0, 0x0, 0x10, 0x0,
        0x0200_0000, 0x0, 0x0, 0x0, 0x0, 0x1, 0x0,
    ]);
    let mut out = [InboundWindow { bus_base: 0, cpu_base: 0, size: 0 }; 4];
    assert_eq!(parse_dma_ranges(&r, 2, 2, &mut out), Ok(2));
    assert_eq!(out[0], InboundWindow { bus_base: 0x10_0000_0000, cpu_base: 0, size: 0x10_0000_0000 });
    assert_eq!(out[1], InboundWindow { bus_base: 0, cpu_base: 0, size: 0x1_0000_0000 });
    let mut one = [InboundWindow { bus_base: 0, cpu_base: 0, size: 0 }; 1];
    assert_eq!(parse_dma_ranges(&r, 2, 2, &mut one), Err(DtError::TooMany));
}

#[test]
fn the_dma_mask_covers_the_highest_inbound_address() {
    let w = |bus_base, size| InboundWindow { bus_base, cpu_base: 0, size };
    assert_eq!(dma_mask(&[]), u64::MAX);
    assert_eq!(dma_mask(&[w(0, 1 << 32)]), 0xffff_ffff);
    // A non-power-of-two DMA window rounds up to the next address mask.
    assert_eq!(dma_mask(&[w(0, 0xffff_fffc)]), 0xffff_ffff);
    assert_eq!(dma_mask(&[w(0, 0x1_0000_0001)]), 0x1_ffff_ffff);
    // DMA mask selection uses the highest end independent of window order.
    assert_eq!(dma_mask(&[w(0x10_0000_0000, 0x10_0000_0000), w(0, 1 << 32)]), 0x1f_ffff_ffff);
}

/// On the Pi 5, the later `pcie2` node describes RP1, so try it before the potentially empty external `pcie1`.
/// Canary: using tree order can exhaust the bridge slots before RP1 is enumerated.
#[test]
fn the_bridge_that_describes_its_device_is_tried_first() {
    use azos_pci::host::dt::bring_up_order;
    let (order, k) = bring_up_order(&[false, true, false, false], 2);
    assert_eq!(&order[..k], &[1, 0]);
    let (order, k) = bring_up_order(&[false, true, false, true], 4);
    assert_eq!(&order[..k], &[1, 3, 0, 2]);
    let (order, k) = bring_up_order(&[false, false], 2);
    assert_eq!(&order[..k], &[0, 1]);
    let (_, k) = bring_up_order(&[true; 2], 9);
    assert_eq!(k, 2);
}
