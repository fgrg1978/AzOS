// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::pmm;
use azos_arch::PAGE_SIZE;

#[allow(dead_code, reason = "only the memory-map arithmetic is exercised on the host")]
#[path = "../../../../arch/x86_64/src/firmware/bootinfo.rs"]
mod bootinfo;
#[allow(dead_code, reason = "only the memory-map conversion is exercised on the host")]
#[path = "../../../../arch/x86_64/src/firmware/limine.rs"]
mod limine;

const MIB: usize = 1 << 20;
const SIZES: [usize; 7] = [128, 512, 1024, 3072, 4096, 6144, 16384];

fn assert_pmm_span(base: usize, size: usize, ceiling: usize, expected: usize) {
    let image = (base + 2 * MIB, base + 8 * MIB);
    let vetted = pmm::vet_range(base, size, ceiling as u64, image, true, &[]).unwrap();
    assert_eq!(vetted.base, base);
    assert_eq!(vetted.size, expected);
    assert_eq!(vetted.clamped, size > expected);
    let (first, end) = pmm::frame_bounds(vetted.base, vetted.size).unwrap();
    assert_eq!(first, base / PAGE_SIZE);
    assert_eq!(end - first, expected / PAGE_SIZE);
}

fn dtb_sweep(fixture: &[u8], base: u64) {
    // Replace the memory node's two 64-bit cells in the real QEMU fixture.
    let cells = [base.to_be_bytes(), (128u64 << 20).to_be_bytes()].concat();
    let offsets: Vec<_> = fixture.windows(cells.len()).enumerate()
        .filter_map(|(i, w)| (w == cells.as_slice()).then_some(i)).collect();
    assert_eq!(offsets.len(), 1);
    let size_offset = offsets[0] + 8;
    for mib in SIZES {
        let size = mib * MIB;
        let mut fdt = fixture.to_vec();
        fdt[size_offset..size_offset + 8].copy_from_slice(&(size as u64).to_be_bytes());
        // SAFETY: the complete fixture remains readable; only its /memory size changed.
        let info = unsafe { azos_dtb::dtb_parse(fdt.as_ptr()) }.expect("valid QEMU DTB");
        assert_eq!((info.mem_base, info.mem_size), (base as usize, size));
        assert_pmm_span(info.mem_base, info.mem_size, 0, size);
        assert_pmm_span(info.mem_base, info.mem_size, 256 * MIB, size.min(256 * MIB));
    }
}

#[test]
fn ram_sweep_riscv64() {
    dtb_sweep(include_bytes!("../../dtb-tests/fixtures/qemu-riscv64-virt.dtb"), 0x8000_0000);
}

#[test]
fn ram_sweep_aarch64() {
    dtb_sweep(include_bytes!("../../dtb-tests/fixtures/qemu-aarch64-virt.dtb"), 0x4000_0000);
}

#[test]
fn ram_sweep_x86_64() {
    use bootinfo::{MemEntry, E820_RAM, E820_RESERVED};
    for mib in SIZES {
        let ram = (mib * MIB) as u64;
        let low = ram.min(3 << 30);
        let high = ram - low;
        let map = [
            MemEntry { addr: 0, size: low, kind: E820_RAM, reserved: 0 },
            MemEntry { addr: 3 << 30, size: 1 << 30, kind: E820_RESERVED, reserved: 0 },
            MemEntry { addr: 4 << 30, size: high, kind: E820_RAM, reserved: 0 },
        ];
        let expected = ram + if high != 0 { 1 << 30 } else { 0 };
        let (start, end) = bootinfo::ram_span(&map, u64::MAX).unwrap();
        assert_eq!((start, end), (0, expected));
        let mut holes = 0;
        bootinfo::for_each_hole(&map, end, |_, len| holes += len);
        assert_eq!(end - holes, ram);
        assert_pmm_span(start as usize, end as usize, 0, expected as usize);
        assert_pmm_span(start as usize, end as usize, 1024 * MIB, (expected as usize).min(1024 * MIB));

        // The UEFI/Limine handoff is converted to the same E820 representation.
        let firmware = map.map(|e| limine::MmapEntry {
            base: e.addr, length: e.size,
            kind: if e.kind == E820_RAM { limine::MEMMAP_USABLE } else { limine::MEMMAP_RESERVED },
        });
        let mut converted = [MemEntry::default(); 3];
        let (n, dropped) = limine::to_e820(&firmware, &mut converted);
        assert_eq!(dropped, 0);
        let (start, end) = bootinfo::ram_span(&converted[..n], u64::MAX).unwrap();
        assert_eq!((start, end), (0, expected));
        assert_pmm_span(start as usize, end as usize, 1024 * MIB, (expected as usize).min(1024 * MIB));
    }
}
