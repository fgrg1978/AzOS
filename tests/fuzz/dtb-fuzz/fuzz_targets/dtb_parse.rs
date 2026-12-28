// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Check the input as supplied before walking it.
#![no_main]

use libfuzzer_sys::fuzz_target;
use azos_dtb::{
    decode_gic_spi, decode_pci_ranges, decode_reg_first, dtb_compatible_str, dtb_cpu_regs,
    dtb_irq_triggers, dtb_mem_map, dtb_parse, dtb_pci_host, dtb_pl011_irq, BootMemMap, IrqController,
};

fuzz_target!(|data: &[u8]| {
    // Slice decoders take no pointer, so any input is a valid call.
    if data.len() >= 3 {
        let (ac, sc) = (u32::from(data[0] & 7), u32::from(data[1] & 7));
        let _ = decode_reg_first(&data[2..], ac, sc);
        let _ = decode_pci_ranges(&data[2..], ac, u32::from(data[1] >> 4), sc);
        let cells = [u32::from(data[0]), u32::from(data[1]), u32::from(data[2])];
        let _ = decode_gic_spi(Some(cells));
    }
    let Ok(p) = azos_dtb::check(data) else { return };
    assert_eq!(p.blob().len(), u32::from_be_bytes(data[4..8].try_into().unwrap()) as usize);
    if let Some(info) = dtb_parse(p) {
        let _ = dtb_compatible_str(&info);
    }
    let mut regs = [0u64; 8];
    let _ = dtb_cpu_regs(p, &mut regs);
    let _ = dtb_pci_host(p);
    let _ = dtb_irq_triggers(p, IrqController::GicV3);
    let _ = dtb_irq_triggers(p, IrqController::GicV2);
    let _ = dtb_irq_triggers(p, IrqController::AplicS);
    let _ = dtb_pl011_irq(p);
    let mut map = BootMemMap::EMPTY;
    if dtb_mem_map(p, 4096, &mut map).is_ok() {
        for r in [map.ram(), map.reserved(), map.no_map()] {
            assert!(r.iter().all(|r| r.0 < r.1) && r.windows(2).all(|w| w[0].1 < w[1].0), "sorted and disjoint");
        }
        assert!(map.no_map().iter().all(|r| map.keeps(r.0, r.1)));
    }
});
