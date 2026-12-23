// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! FADT PM timer, DMAR and IVRS, built byte by byte with real checksums. A corrupted table is refused.

use super::acpi::{self, Dmar, Ivrs, PhysMem};
use super::encode;
use super::ir_policy::{ir_verdict, IrNote, IrVerdict};
use azos_arch_api::isa::ExtPolicy;

pub(crate) fn fix_checksum(b: &mut [u8]) {
    b[9] = 0;
    let sum = b.iter().fold(0u8, |a, &x| a.wrapping_add(x));
    b[9] = 0u8.wrapping_sub(sum);
}

/// An SDT: the 36-byte header + `body`, length and checksum filled in.
pub(crate) fn sdt(sig: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(sig);
    t.extend_from_slice(&((36 + body.len()) as u32).to_le_bytes());
    t.push(1);
    t.push(0);
    t.extend_from_slice(b"AZOSTS");
    t.extend_from_slice(b"SYNTHTBL");
    t.extend_from_slice(&1u32.to_le_bytes());
    t.extend_from_slice(b"AZOS");
    t.extend_from_slice(&1u32.to_le_bytes());
    t.extend_from_slice(body);
    fix_checksum(&mut t);
    t
}

/// A FADT of `len` bytes with the PM timer fields set. Absolute offsets from
/// the table start: PM_TMR_BLK 76, PM_TMR_LEN 91, Flags 112, X_PM_TMR_BLK 208.
fn fadt(len: usize, blk: u32, tmr_len: u8, flags: u32, x_gas: Option<(u8, u64)>) -> Vec<u8> {
    let mut t = sdt(b"FACP", &vec![0; len - 36]);
    t[76..80].copy_from_slice(&blk.to_le_bytes());
    t[91] = tmr_len;
    t[112..116].copy_from_slice(&flags.to_le_bytes());
    if let Some((space, addr)) = x_gas {
        t[208] = space;
        t[212..220].copy_from_slice(&addr.to_le_bytes());
    }
    fix_checksum(&mut t);
    t
}

#[test]
fn the_fadt_names_the_pm_timer_port_and_width() {
    // The legacy fields alone (a 116-byte, ACPI 1.0-sized table).
    let f = acpi::parse_fadt(&fadt(116, 0x608, 4, 0, None)).unwrap();
    assert_eq!((f.pm_tmr_port, f.pm_tmr_wide), (0x608, false));
    // TMR_VAL_EXT (flags bit 8) is the 32-bit counter; a neighbour bit is not.
    assert!(acpi::parse_fadt(&fadt(116, 0x608, 4, 1 << 8, None)).unwrap().pm_tmr_wide);
    assert!(!acpi::parse_fadt(&fadt(116, 0x608, 4, !(1 << 8), None)).unwrap().pm_tmr_wide);
    // A length other than 4 means no timer; so does a port past 16 bits.
    assert_eq!(acpi::parse_fadt(&fadt(116, 0x608, 0, 0, None)).unwrap().pm_tmr_port, 0);
    assert_eq!(acpi::parse_fadt(&fadt(116, 0x1_0608, 4, 0, None)).unwrap().pm_tmr_port, 0);
    assert_eq!(acpi::parse_fadt(&fadt(116, 0, 4, 0, None)).unwrap().pm_tmr_port, 0);
    // X_PM_TMR_BLK, when it is system I/O, wins over the legacy field...
    let f = acpi::parse_fadt(&fadt(276, 0x608, 4, 0, Some((1, 0x1808)))).unwrap();
    assert_eq!(f.pm_tmr_port, 0x1808);
    // ... a memory-space one means a timer this does not read, and the legacy
    // port is not trusted past it ...
    assert_eq!(acpi::parse_fadt(&fadt(276, 0x608, 4, 0, Some((0, 0xFED0_8000)))).unwrap().pm_tmr_port, 0);
    // ... a zero one falls back to the legacy field, and a short table has no GAS.
    assert_eq!(acpi::parse_fadt(&fadt(276, 0x608, 4, 0, Some((1, 0)))).unwrap().pm_tmr_port, 0x608);
    assert_eq!(acpi::parse_fadt(&fadt(116, 0x608, 4, 0, None)).unwrap().pm_tmr_port, 0x608);
    // Too short to hold the flags: not a FADT.
    assert!(acpi::parse_fadt(&sdt(b"FACP", &[0; 60])).is_none());
}

fn drhd(flags: u8, size: u8, segment: u16, base: u64) -> Vec<u8> {
    let mut e = vec![0, 0, 16, 0, flags, size];
    e.extend_from_slice(&segment.to_le_bytes());
    e.extend_from_slice(&base.to_le_bytes());
    e
}
fn rmrr(segment: u16, base: u64, limit: u64) -> Vec<u8> {
    let mut e = vec![1, 0, 24, 0, 0, 0];
    e.extend_from_slice(&segment.to_le_bytes());
    e.extend_from_slice(&base.to_le_bytes());
    e.extend_from_slice(&limit.to_le_bytes());
    e
}
fn dmar_table(width: u8, flags: u8, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![width, flags];
    b.extend_from_slice(&[0; 10]);
    for e in entries {
        b.extend_from_slice(e);
    }
    sdt(b"DMAR", &b)
}

#[test]
fn the_dmar_lists_units_and_reserved_regions() {
    let t = dmar_table(
        38,
        0b101,
        &[
            drhd(0, 0, 0, 0xFED9_0000),
            drhd(1, 1, 0, 0xFED9_1000),
            rmrr(0, 0x6F00_0000, 0x6F0F_FFFF),
            // An ATSR (type 2), which is not read.
            vec![2, 0, 8, 0, 0, 0, 0, 0],
        ],
    );
    let mut d = Dmar::EMPTY;
    acpi::parse_dmar(&t, &mut d);
    assert_eq!((d.host_addr_width, d.flags), (38, 0b101));
    assert!(d.intr_remap());
    assert_eq!(d.units().len(), 2);
    assert_eq!((d.units()[0].base, d.units()[0].size, d.units()[0].include_all), (0xFED9_0000, 4096, false));
    assert_eq!((d.units()[1].base, d.units()[1].size, d.units()[1].include_all), (0xFED9_1000, 8192, true));
    assert_eq!(d.rmrr().len(), 1);
    assert_eq!((d.rmrr()[0].base, d.rmrr()[0].len), (0x6F00_0000, 0x10_0000), "the limit is inclusive");
    assert_eq!(d.malformed + d.skipped, 0);
    d.flags = 0b110;
    assert!(!d.intr_remap(), "INTR_REMAP is bit 0, not a neighbour");
}

#[test]
fn a_bad_dmar_structure_is_counted_and_never_trusted() {
    // A DRHD cut short (length 8), an RMRR whose limit is below its base, and
    // a structure that runs past the table end.
    let mut short = drhd(0, 0, 0, 0xFED9_0000);
    short.truncate(8);
    short[2] = 8;
    let t = dmar_table(38, 0, &[short, rmrr(0, 0x2000, 0x1000)]);
    let mut d = Dmar::EMPTY;
    acpi::parse_dmar(&t, &mut d);
    assert_eq!((d.n_units, d.n_rmrr, d.malformed), (0, 0, 2));
    let mut t = dmar_table(38, 0, &[drhd(0, 0, 0, 0xFED9_0000)]);
    let n = t.len();
    t[n - 14] = 200; // the DRHD's length now exceeds the table
    fix_checksum(&mut t);
    acpi::parse_dmar(&t, &mut d);
    assert_eq!((d.n_units, d.malformed), (0, 1));
    // A table without its fixed fields.
    acpi::parse_dmar(&sdt(b"DMAR", &[0; 4]), &mut d);
    assert_eq!((d.n_units, d.malformed), (0, 1));
    // More units than the capacity: counted, not stored.
    let many: Vec<Vec<u8>> = (0..acpi::MAX_IOMMUS + 2).map(|i| drhd(0, 0, 0, 0xFED9_0000 + 0x1000 * i as u64)).collect();
    acpi::parse_dmar(&dmar_table(38, 0, &many), &mut d);
    assert_eq!((d.n_units, d.skipped), (acpi::MAX_IOMMUS, 2));
}

fn ivhd(kind: u8, device_id: u16, base: u64, segment: u16, efr: u64) -> Vec<u8> {
    let len: u16 = if kind == 0x10 { 24 } else { 40 };
    let mut e = vec![kind, 0x90];
    e.extend_from_slice(&len.to_le_bytes());
    e.extend_from_slice(&device_id.to_le_bytes());
    e.extend_from_slice(&0x40u16.to_le_bytes()); // capability offset
    e.extend_from_slice(&base.to_le_bytes());
    e.extend_from_slice(&segment.to_le_bytes());
    e.extend_from_slice(&[0; 6]);
    if kind != 0x10 {
        e.extend_from_slice(&efr.to_le_bytes());
        e.extend_from_slice(&[0; 8]);
    }
    assert_eq!(e.len(), len as usize);
    e
}
fn ivmd(kind: u8, start: u64, len: u64) -> Vec<u8> {
    let mut e = vec![kind, 0, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    e.extend_from_slice(&start.to_le_bytes());
    e.extend_from_slice(&len.to_le_bytes());
    e
}
fn ivrs_table(info: u32, blocks: &[Vec<u8>]) -> Vec<u8> {
    let mut b = info.to_le_bytes().to_vec();
    b.extend_from_slice(&[0; 8]);
    for e in blocks {
        b.extend_from_slice(e);
    }
    sdt(b"IVRS", &b)
}

#[test]
fn the_ivrs_lists_units_and_unity_regions() {
    let t = ivrs_table(
        0x0025_8001,
        &[
            ivhd(0x10, 0x0002, 0xFEB8_0000, 0, 0),
            ivhd(0x11, 0x0402, 0xFEB9_0000, 1, 0x0000_1234_5678_9ABC),
            ivmd(0x20, 0x7000_0000, 0x4000),
            ivmd(0x22, 0x7100_0000, 0x8000),
            // An unknown block type is skipped by length.
            vec![0x99, 0, 8, 0, 0, 0, 0, 0],
        ],
    );
    let mut v = Ivrs::EMPTY;
    acpi::parse_ivrs(&t, &mut v);
    assert_eq!(v.info, 0x0025_8001);
    assert_eq!(v.units().len(), 2);
    assert_eq!((v.units()[0].kind, v.units()[0].device_id, v.units()[0].base, v.units()[0].efr),
               (0x10, 2, 0xFEB8_0000, 0), "type 0x10 has no EFR image");
    assert_eq!((v.units()[1].kind, v.units()[1].segment, v.units()[1].base, v.units()[1].efr),
               (0x11, 1, 0xFEB9_0000, 0x0000_1234_5678_9ABC));
    assert_eq!(v.ivmd().len(), 2);
    assert_eq!((v.ivmd()[0].base, v.ivmd()[0].len, v.ivmd()[1].base, v.ivmd()[1].len),
               (0x7000_0000, 0x4000, 0x7100_0000, 0x8000));
    assert_eq!(v.malformed + v.skipped, 0);
    // A short IVHD (0x11 declared 24 bytes long) is malformed, not read as 0x10.
    let mut short = ivhd(0x11, 1, 0xFEB9_0000, 0, 7);
    short.truncate(24);
    short[2] = 24;
    acpi::parse_ivrs(&ivrs_table(0, &[short]), &mut v);
    assert_eq!((v.n_units, v.malformed), (0, 1));
}

/// A region whose length cannot be held, from a table that is firmware's word,
/// is refused and counted, never stored: an RMRR over the whole address space
/// (base 0, limit u64::MAX) has no u64 length, and an IVMD that runs past the
/// end of it has no end. **Canary.** Back to `limit - base + 1` and an
/// unchecked IVMD: the RMRR wraps to a zero-length region (a panic where the
/// build checks overflow) and the IVMD is stored.
#[test]
fn a_region_that_overflows_the_address_space_is_refused() {
    let mut d = Dmar::EMPTY;
    acpi::parse_dmar(&dmar_table(38, 0, &[rmrr(0, 0, u64::MAX), rmrr(0, 0x1000, 0x1FFF)]), &mut d);
    assert_eq!((d.n_rmrr, d.malformed), (1, 1), "only the sane region is kept");
    assert_eq!((d.rmrr()[0].base, d.rmrr()[0].len), (0x1000, 0x1000));
    let mut v = Ivrs::EMPTY;
    acpi::parse_ivrs(&ivrs_table(0, &[ivmd(0x20, u64::MAX - 0xFF, 0x1000), ivmd(0x22, 0x7000_0000, 0x4000)]), &mut v);
    assert_eq!((v.ivmd().len(), v.malformed), (1, 1), "only the sane region is kept");
    assert_eq!((v.ivmd()[0].base, v.ivmd()[0].len), (0x7000_0000, 0x4000));
}

/// A region that fits the address space but not its page rounding is refused
/// too: the boot code rounds each region out to pages (`pmm_floor`, the
/// reservation of boot spans, the trampoline pick) and would overflow on one
/// that ends within a page of 2^64. **Canary** `x86-region-round-canary`: only
/// `base + len` is checked, and the region is kept.
#[test]
fn a_region_the_page_rounding_overflows_is_refused() {
    let mut d = Dmar::EMPTY;
    acpi::parse_dmar(&dmar_table(38, 0, &[rmrr(0, 0, u64::MAX - 0xFFF), rmrr(0, 0x1000, 0x1FFF)]), &mut d);
    assert_eq!((d.n_rmrr, d.malformed), (1, 1), "only the sane region is kept");
    let mut v = Ivrs::EMPTY;
    acpi::parse_ivrs(&ivrs_table(0, &[ivmd(0x20, 0, u64::MAX - 0x7FF), ivmd(0x22, 0x7000_0000, 0x4000)]), &mut v);
    assert_eq!((v.ivmd().len(), v.malformed), (1, 1), "only the sane region is kept");
}

struct Mem(Vec<(u64, Vec<u8>)>);
impl PhysMem for Mem {
    fn read(&self, pa: u64, len: usize) -> Option<&[u8]> {
        self.0.iter().find_map(|(base, b)| {
            let off = pa.checked_sub(*base)? as usize;
            b.get(off..off.checked_add(len)?)
        })
    }
}

fn machine(tables: &[(u64, Vec<u8>)]) -> Mem {
    let mut xsdt_body = Vec::new();
    for (pa, _) in tables {
        xsdt_body.extend_from_slice(&pa.to_le_bytes());
    }
    let xsdt = sdt(b"XSDT", &xsdt_body);
    let mut rsdp = Vec::new();
    rsdp.extend_from_slice(b"RSD PTR ");
    rsdp.push(0);
    rsdp.extend_from_slice(b"AZOSTS");
    rsdp.push(2);
    rsdp.extend_from_slice(&0u32.to_le_bytes());
    rsdp.extend_from_slice(&36u32.to_le_bytes());
    rsdp.extend_from_slice(&0x2000u64.to_le_bytes());
    rsdp.extend_from_slice(&[0, 0, 0, 0]);
    let sum = rsdp[..20].iter().fold(0u8, |a, &x| a.wrapping_add(x));
    rsdp[8] = 0u8.wrapping_sub(sum);
    let sum = rsdp.iter().fold(0u8, |a, &x| a.wrapping_add(x));
    rsdp[32] = 0u8.wrapping_sub(sum);
    let mut m = vec![(0x1000u64, rsdp), (0x2000u64, xsdt)];
    m.extend(tables.iter().cloned());
    Mem(m)
}

#[test]
fn the_walk_reads_the_fadt_and_the_iommu_tables_and_names_the_dma_regions() {
    let m = machine(&[
        (0x3000, fadt(276, 0x608, 4, 1 << 8, None)),
        (0x4000, dmar_table(38, 1, &[drhd(1, 0, 0, 0xFED9_0000), rmrr(0, 0x6F00_0000, 0x6F00_FFFF)])),
    ]);
    let mut a = acpi::AcpiInfo::EMPTY;
    acpi::parse(&m, 0x1000, &mut a).unwrap();
    let f = a.fadt.expect("FACP");
    assert_eq!((f.pm_tmr_port, f.pm_tmr_wide), (0x608, true));
    assert_eq!(a.iommu(), Some(("Intel VT-d", 1)));
    assert!(a.ivrs.is_none());
    let mut regions = Vec::new();
    a.for_each_dma_region(|b, l| regions.push((b, l)));
    assert_eq!(regions, [(0x6F00_0000, 0x1_0000)]);
    assert!(a.tables().iter().any(|t| &t.0 == b"DMAR"), "its pages are reserved with the other tables");

    // An AMD machine: IVRS instead.
    let m = machine(&[(0x3000, ivrs_table(0, &[ivhd(0x10, 2, 0xFEB8_0000, 0, 0), ivmd(0x20, 0x7000_0000, 0x4000)]))]);
    let mut a = acpi::AcpiInfo::EMPTY;
    acpi::parse(&m, 0x1000, &mut a).unwrap();
    assert_eq!(a.iommu(), Some(("AMD-Vi", 1)));
    let mut regions = Vec::new();
    a.for_each_dma_region(|b, l| regions.push((b, l)));
    assert_eq!(regions, [(0x7000_0000, 0x4000)]);

    // A table with a bad checksum is skipped whole.
    let mut bad = dmar_table(38, 0, &[drhd(0, 0, 0, 0xFED9_0000)]);
    bad[10] ^= 0xFF;
    let m = machine(&[(0x3000, bad)]);
    let mut a = acpi::AcpiInfo::EMPTY;
    acpi::parse(&m, 0x1000, &mut a).unwrap();
    assert!(a.dmar.is_none() && a.iommu().is_none());
    assert_eq!(a.bad_tables, 1);
}

#[test]
fn remapping_offer_per_table() {
    let offer = |tables: &[(u64, Vec<u8>)]| {
        let mut a = acpi::AcpiInfo::EMPTY;
        acpi::parse(&machine(tables), 0x1000, &mut a).unwrap();
        a.intr_remap_offer()
    };
    let unit = || drhd(1, 0, 0, 0xFED9_0000);
    assert_eq!(offer(&[(0x3000, dmar_table(38, 1, &[unit()]))]), Some("DMAR"));
    assert_eq!(offer(&[(0x3000, dmar_table(38, 0b110, &[unit()]))]), None, "INTR_REMAP is bit 0");
    assert_eq!(offer(&[(0x3000, ivrs_table(0, &[ivhd(0x10, 2, 0xFEB8_0000, 0, 0)]))]), Some("IVRS"));
    assert_eq!(offer(&[(0x3000, ivrs_table(0, &[ivmd(0x20, 0x7000_0000, 0x4000)]))]), None, "an IVRS without a unit");
    assert_eq!(offer(&[]), None);
}

/// What the boot makes of a machine whose tables are `tables`: the offer and the IOMMU the table walk finds, then the verdict.
fn ir_boot(tables: &[(u64, Vec<u8>)], policy: ExtPolicy, required: bool, vtd_driver: bool) -> IrVerdict {
    let mut a = acpi::AcpiInfo::EMPTY;
    acpi::parse(&machine(tables), 0x1000, &mut a).unwrap();
    ir_verdict(a.intr_remap_offer(), a.iommu().map(|(name, _)| name), policy, required, vtd_driver)
}

#[test]
fn iommu_without_remapping_refused() {
    let dmar = [(0x3000, dmar_table(38, 0, &[drhd(1, 0, 0, 0xFED9_0000)]))];
    for vtd_driver in [false, true] {
        let v = ir_boot(&dmar, ExtPolicy::Require, false, vtd_driver);
        assert_eq!(v, IrVerdict { refuse: true, note: IrNote::NoRemapping("Intel VT-d") }, "driver {vtd_driver}");
    }
}

#[test]
fn iommu_without_remapping_probe() {
    let dmar = [(0x3000, dmar_table(38, 0, &[drhd(1, 0, 0, 0xFED9_0000)]))];
    assert_eq!(ir_boot(&dmar, ExtPolicy::Probe, false, true), IrVerdict { refuse: false, note: IrNote::NoRemapping("Intel VT-d") });
    assert_eq!(ir_boot(&dmar, ExtPolicy::Never, false, true), IrVerdict { refuse: false, note: IrNote::Silent });
}

#[test]
fn no_iommu_boots_and_notes() {
    for policy in [ExtPolicy::Require, ExtPolicy::Probe] {
        assert_eq!(ir_boot(&[], policy, false, true), IrVerdict { refuse: false, note: IrNote::NoIommu }, "{policy:?}");
    }
    assert_eq!(ir_boot(&[], ExtPolicy::Never, false, true), IrVerdict { refuse: false, note: IrNote::Silent });
    let no_unit = [(0x3000, dmar_table(38, 0, &[]))];
    assert_eq!(ir_boot(&no_unit, ExtPolicy::Require, false, true).note, IrNote::NoIommu, "a DMAR with no unit is no IOMMU");
}

#[test]
fn no_iommu_required_refuses() {
    for policy in [ExtPolicy::Require, ExtPolicy::Probe, ExtPolicy::Never] {
        assert_eq!(ir_boot(&[], policy, true, true), IrVerdict { refuse: true, note: IrNote::NoIommu }, "{policy:?}");
    }
    let dmar = [(0x3000, dmar_table(38, 0, &[drhd(1, 0, 0, 0xFED9_0000)]))];
    assert!(!ir_boot(&dmar, ExtPolicy::Probe, true, true).refuse, "an IOMMU satisfies the requirement");
}

#[test]
fn amd_vi_refused_under_require() {
    let ivrs = [(0x3000, ivrs_table(0, &[ivhd(0x10, 2, 0xFEB8_0000, 0, 0)]))];
    assert_eq!(ir_boot(&ivrs, ExtPolicy::Require, false, true), IrVerdict { refuse: true, note: IrNote::OfferNotTaken("IVRS") });
    assert_eq!(ir_boot(&ivrs, ExtPolicy::Probe, false, true), IrVerdict { refuse: false, note: IrNote::OfferNotTaken("IVRS") });
}

#[test]
fn dmar_offer_deferred() {
    let dmar = [(0x3000, dmar_table(38, 1, &[drhd(1, 0, 0, 0xFED9_0000)]))];
    assert_eq!(ir_boot(&dmar, ExtPolicy::Require, false, true), IrVerdict { refuse: false, note: IrNote::Deferred });
    assert_eq!(ir_boot(&dmar, ExtPolicy::Require, false, false), IrVerdict { refuse: true, note: IrNote::OfferNotTaken("DMAR") });
    assert_eq!(ir_boot(&dmar, ExtPolicy::Never, false, true), IrVerdict { refuse: false, note: IrNote::OfferNotTaken("DMAR") });
}

#[test]
fn the_pm_timer_counts_across_a_wrap_in_its_own_width() {
    assert_eq!(encode::PMTMR_HZ, 3_579_545);
    assert_eq!(encode::pmtmr_mask(false), 0x00FF_FFFF);
    assert_eq!(encode::pmtmr_mask(true), 0xFFFF_FFFF);
    assert_eq!(encode::pmtmr_elapsed(100, 350, false), 250);
    // 24-bit wrap: 0xFFFFF0 -> 0x10 is 0x20 ticks; the 32-bit counter has not wrapped there.
    assert_eq!(encode::pmtmr_elapsed(0x00FF_FFF0, 0x10, false), 0x20);
    assert_eq!(encode::pmtmr_elapsed(0x00FF_FFF0, 0x0100_0010, true), 0x20);
    // A 24-bit counter's upper byte is not part of the count.
    assert_eq!(encode::pmtmr_elapsed(0x0100_0000 | 5, 9, false), 4);
    // 32-bit wrap.
    assert_eq!(encode::pmtmr_elapsed(0xFFFF_FFF0, 0x10, true), 0x20);
}

#[test]
fn the_pm_timer_window_and_the_rate_it_gives() {
    assert_eq!(encode::pmtmr_ticks_for_ms(20), Some(71_590));
    assert_eq!(encode::pmtmr_ticks_for_ms(0), None);
    assert_eq!(encode::pmtmr_ticks_for_ms(1), Some(3_579));
    // Past half of the 24-bit counter's 4.69 s span a wrap could hide.
    assert!(encode::pmtmr_ticks_for_ms(2_000).is_some());
    assert_eq!(encode::pmtmr_ticks_for_ms(3_000), None);
    // A 3 GHz TSC over a 20 ms window reads 3 GHz within the tick quantum.
    let hz = encode::rate_from_window(60_000_000, 71_590, encode::PMTMR_HZ).unwrap();
    assert!((2_999_000_000..=3_001_000_000).contains(&hz), "{hz}");
    assert_eq!(encode::rate_from_window(60_000_000, 0, encode::PMTMR_HZ), None, "a counter that did not move");
}

#[test]
fn the_lapic_mode_follows_policy_cpu_ids_and_the_dmar_opt_out() {
    use encode::{apic_mode, ApicWhy::*};
    //                 never  require x2apic opt_out max_id
    assert_eq!(apic_mode(false, false, true, false, 3), (true, Preferred));
    assert_eq!(apic_mode(false, false, false, false, 3), (false, NotPresent), "the xAPIC fallback");
    assert_eq!(apic_mode(true, false, true, false, 3), (false, PolicyNever));
    assert_eq!(apic_mode(true, true, true, false, 3), (false, PolicyNever), "n wins over a stale require");
    assert_eq!(apic_mode(false, true, true, true, 3), (true, Required), "require beats the firmware's opt-out");
    assert_eq!(apic_mode(false, true, false, false, 3), (false, NotPresent), "the ISA report refuses this one");
    // The DMAR asks for xAPIC when every ID fits...
    assert_eq!(apic_mode(false, false, true, true, 254), (false, FirmwareOptOut));
    // ... but an ID of 255 or more is out of an xAPIC's reach (255 is the broadcast).
    assert_eq!(apic_mode(false, false, true, true, 255), (true, IdsNeedIt));
    assert_eq!(apic_mode(false, false, true, false, 300), (true, IdsNeedIt));
    // Without CPU support there is no choice, whatever the IDs.
    assert_eq!(apic_mode(false, false, false, true, 300), (false, NotPresent));
    for w in [Preferred, Required, IdsNeedIt, NotPresent, PolicyNever, FirmwareOptOut] {
        assert!(!w.label().is_empty());
    }
}

#[test]
fn segment_0_unit_is_the_catch_all_drhd_else_the_first_and_the_first_ivhd() {
    let unit = |entries: &[Vec<u8>]| {
        let mut d = Dmar::EMPTY;
        acpi::parse_dmar(&dmar_table(38, 0, entries), &mut d);
        d.segment0_unit()
    };
    // QEMU q35: one DRHD, INCLUDE_PCI_ALL.
    assert_eq!(unit(&[drhd(1, 0, 0, 0xFED9_0000)]), Some(0xFED9_0000));
    // A scoped unit first, the catch-all last: the catch-all wins.
    assert_eq!(unit(&[drhd(0, 0, 0, 0xFED9_0000), drhd(1, 1, 0, 0xFED9_1000)]), Some(0xFED9_1000));
    // No catch-all: the first unit of segment 0, not another segment's.
    assert_eq!(unit(&[drhd(0, 0, 1, 0xFED8_0000), drhd(0, 0, 0, 0xFED9_0000)]), Some(0xFED9_0000));
    // Nothing usable.
    assert_eq!(unit(&[drhd(1, 0, 3, 0xFED9_0000)]), None);
    assert_eq!(unit(&[drhd(1, 0, 0, 0)]), None);
    assert_eq!(unit(&[]), None);

    let mut v = Ivrs::EMPTY;
    let ivrs = |v: &mut Ivrs, blocks: &[Vec<u8>]| {
        acpi::parse_ivrs(&ivrs_table(0, blocks), v);
        v.segment0_unit()
    };
    assert_eq!(ivrs(&mut v, &[ivhd(0x11, 8, 0xFED8_0000, 0, 0)]), Some((0xFED8_0000, 8)));
    assert_eq!(ivrs(&mut v, &[ivhd(0x40, 8, 0xFED7_0000, 2, 0), ivhd(0x40, 2, 0xFED8_0000, 0, 0)]), Some((0xFED8_0000, 2)));
    assert_eq!(ivrs(&mut v, &[ivmd(0x20, 0x7000_0000, 0x4000)]), None);
    assert_eq!(ivrs(&mut v, &[]), None);
}

/// A device scope: type, enumeration id, start bus, then (device, function) hops.
fn scope(kind: u8, id: u8, bus: u8, path: &[(u8, u8)]) -> Vec<u8> {
    let mut s = vec![kind, 6 + 2 * path.len() as u8, 0, 0, id, bus];
    for &(device, function) in path {
        s.extend_from_slice(&[device, function]);
    }
    s
}

/// A DRHD on `segment` followed by `scopes`, its length covering them.
fn drhd_with(segment: u16, scopes: &[Vec<u8>]) -> Vec<u8> {
    let mut e = drhd(0, 0, segment, 0xFED9_0000);
    scopes.iter().for_each(|s| e.extend_from_slice(s));
    let n = e.len() as u16;
    e[2..4].copy_from_slice(&n.to_le_bytes());
    e
}

fn dmar_of(entries: &[Vec<u8>]) -> Dmar {
    let mut d = Dmar::EMPTY;
    acpi::parse_dmar(&dmar_table(38, 0, entries), &mut d);
    d
}

/// 00:01.0 leads to buses 1 to 3, and 01:00.0 on it to bus 2.
fn bridges(rid: u16) -> Option<(u8, u8)> {
    match rid {
        0x0008 => Some((1, 3)),
        0x0100 => Some((2, 2)),
        _ => None,
    }
}

type Split = Option<(bool, Vec<(bool, u16, u16)>)>;

fn vtd_split(d: &Dmar, base: u64) -> Split {
    let mut got = vec![];
    d.coverage(base, &bridges, &mut |own, (first, last)| got.push((own, first, last))).map(|rest| (rest, got))
}

const GRAPHICS_UNIT: u64 = 0xFED9_0000;
const REST_UNIT: u64 = 0xFED9_1000;

/// Canary `vtd-scope-owner-ignored`. A PC whose graphics have a unit of their own, and a catch-all with an IOAPIC.
#[test]
fn vtd_scopes_split_functions() {
    let mut rest = drhd(1, 0, 0, REST_UNIT);
    rest.extend(scope(3, 2, 0xF0, &[(0x1F, 0)]));
    let n = rest.len() as u8;
    rest[2] = n;
    let d = dmar_of(&[drhd_with(0, &[scope(1, 0, 0, &[(2, 0)])]), rest]);
    assert_eq!(d.segment0_unit(), Some(REST_UNIT));
    assert_eq!(vtd_split(&d, REST_UNIT), Some((true, vec![(false, 0x10, 0x10), (true, 0xF0F8, 0xF0F8)])));
    assert_eq!(vtd_split(&d, GRAPHICS_UNIT), Some((false, vec![(true, 0x10, 0x10), (false, 0xF0F8, 0xF0F8)])));
}

#[test]
fn scope_paths_follow_bridges() {
    let of = |s: Vec<u8>| vtd_split(&dmar_of(&[drhd_with(0, &[s])]), GRAPHICS_UNIT).unwrap().1;
    // A function two bridges down, and a bridge with all that is behind it.
    assert_eq!(of(scope(1, 0, 0, &[(1, 0), (0, 0), (3, 1)])), [(true, 0x0219, 0x0219)]);
    assert_eq!(of(scope(2, 0, 0, &[(1, 0)])), [(true, 0x0008, 0x0008), (true, 0x0100, 0x03FF)]);
    // An endpoint scope that names a bridge is the bridge alone.
    assert_eq!(of(scope(1, 0, 0, &[(1, 0)])), [(true, 0x0008, 0x0008)]);
    // No bridge at 00:05.0: nothing is behind it.
    assert!(of(scope(1, 0, 0, &[(5, 0), (0, 0)])).is_empty());
}

/// Canary `vtd-scope-lost`: a scope this did not keep could name any function.
#[test]
fn unread_scopes_cover_nothing() {
    let split = |d: Dmar| vtd_split(&d, GRAPHICS_UNIT);
    let one = scope(1, 0, 0, &[(2, 0)]);
    let mut cut = one.clone();
    cut[1] = 40;
    for bad in [cut, vec![1, 7, 0, 0, 0, 0, 2], scope(1, 0, 0, &[(1, 0); 5]), scope(9, 0, 0, &[(2, 0)]), scope(1, 0, 0, &[])] {
        assert_eq!(split(dmar_of(&[drhd_with(0, &[bad.clone()])])), None, "{bad:?}");
    }
    assert_eq!(split(dmar_of(&[drhd_with(0, &vec![one.clone(); acpi::MAX_SCOPES + 1])])), None);
    assert!(split(dmar_of(&[drhd_with(0, &vec![one.clone(); acpi::MAX_SCOPES])])).is_some());
    assert_eq!(split(dmar_of(&vec![drhd(0, 0, 0, GRAPHICS_UNIT); acpi::MAX_IOMMUS + 1])), None, "a unit that did not fit");
    // Another segment's table is another machine's half.
    assert_eq!(split(dmar_of(&[drhd_with(1, &[scope(9, 0, 0, &[(2, 0)])]), drhd(1, 0, 0, GRAPHICS_UNIT)])), Some((true, vec![])));
}

/// An IVHD at `base` with device entries.
fn ivhd_with(kind: u8, base: u64, entries: &[&[u8]]) -> Vec<u8> {
    let mut e = ivhd(kind, 2, base, 0, 0);
    entries.iter().for_each(|d| e.extend_from_slice(d));
    let n = e.len() as u16;
    e[2..4].copy_from_slice(&n.to_le_bytes());
    e
}

fn ivrs_split(blocks: &[Vec<u8>], base: u64) -> Split {
    let mut v = Ivrs::EMPTY;
    acpi::parse_ivrs(&ivrs_table(0, blocks), &mut v);
    let mut got = vec![];
    v.coverage(base, &mut |own, (first, last)| got.push((own, first, last))).map(|rest| (rest, got))
}

/// Canary `ivhd-alias-held`: requests under another id do not meet the function's own entry.
#[test]
fn ivhd_entries_split_functions() {
    let (one, two) = (0xFEB8_0000, 0xFEB9_0000);
    let first = ivhd_with(0x11, one, &[
        &[0, 0, 0, 0], &[2, 0x10, 0, 0], &[3, 0, 1, 0], &[4, 0xFF, 1, 0],
        // 03:00.0 to 03:01.7 speak as 02:00.0; 04:00.0 speaks for itself.
        &[0x43, 0, 3, 0, 0, 0, 2, 0], &[4, 0x0F, 3, 0], &[0x42, 0, 4, 0, 0, 0, 4, 0],
        // An IOAPIC at 00:14.0, and a namespace device with a two-byte UID.
        &[0x48, 0, 0, 0, 8, 0xA0, 0, 1], &[0xF0, 0x98, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, b'0', b'1'],
    ]);
    let second = ivhd_with(0x11, two, &[&[2, 0, 0x40, 0]]);
    // The same units in the older form, which says less and is not read twice.
    let old = ivhd_with(0x10, one, &[&[1, 0, 0, 0]]);
    let blocks = [old, first, second];
    assert_eq!(ivrs_split(&blocks, one), Some((false, vec![
        (true, 0x10, 0x10), (true, 0x100, 0x1FF), (false, 0x300, 0x30F), (true, 0x400, 0x400), (true, 0xA0, 0xA0), (true, 0x98, 0x98), (false, 0x4000, 0x4000),
    ])));
    assert_eq!(ivrs_split(&blocks, two).unwrap().1.iter().filter(|r| r.0).collect::<Vec<_>>(), [&(true, 0x4000, 0x4000)]);
    assert_eq!(ivrs_split(&[ivhd_with(0x10, one, &[&[1, 0, 0, 0]])], one), Some((false, vec![(true, 0, 0xFFFF)])));
}

#[test]
fn unread_ivhd_covers_nothing() {
    let split = |entries: &[&[u8]]| ivrs_split(&[ivhd_with(0x11, 0xFEB8_0000, entries)], 0xFEB8_0000);
    assert_eq!(split(&[]), Some((false, vec![])));
    let bad: [&[&[u8]]; 7] = [
        &[&[2, 0, 0]], &[&[3, 0, 1, 0]], &[&[4, 0, 1, 0]], &[&[3, 9, 1, 0], &[4, 0, 1, 0]], &[&[3, 0, 1, 0], &[2, 0, 1, 0]],
        &[&[0x80, 0, 0, 0]], &[&[0x05, 0, 0, 0]],
    ];
    for bad in bad {
        assert_eq!(split(bad), None, "{bad:?}");
    }
    let one: &[u8] = &[2, 0x10, 0, 0];
    assert_eq!(split(&vec![one; acpi::MAX_IVHD_RANGES + 1]), None);
}

#[test]
fn the_dmar_names_ioapic_requesters() {
    let d = dmar_of(&[drhd_with(0, &[scope(3, 8, 0, &[(0x1E, 0)]), scope(3, 9, 0x40, &[(0x03, 5)])])]);
    assert_eq!(d.ioapic_rid(8), Some(0x00F0), "device 0x1E function 0 on bus 0");
    assert_eq!(d.ioapic_rid(9), Some(0x401D), "bus << 8 | device << 3 | function");
    assert_eq!(d.ioapic_rid(7), None);
    assert_eq!((d.n_ioapics, d.ioapic_deep, d.malformed, d.skipped), (2, 0, 0, 0));
}

#[test]
fn deep_ioapic_scopes_stay_unresolved() {
    let d = dmar_of(&[drhd_with(0, &[scope(3, 8, 0, &[(0x1E, 0), (1, 0)])])]);
    assert_eq!((d.ioapic_rid(8), d.n_ioapics, d.ioapic_deep, d.malformed), (None, 0, 1, 0));
}

#[test]
fn other_scope_types_are_ignored() {
    let d = dmar_of(&[drhd_with(0, &[scope(1, 8, 0, &[(0x1E, 0)]), scope(2, 8, 0, &[(0x1E, 0)])])]);
    assert_eq!((d.ioapic_rid(8), d.n_ioapics, d.ioapic_deep, d.malformed), (None, 0, 0, 0));
}

#[test]
fn only_segment_zero_ioapics_count() {
    let d = dmar_of(&[drhd_with(1, &[scope(3, 8, 0, &[(0x1E, 0)])])]);
    assert_eq!((d.ioapic_rid(8), d.n_ioapics, d.malformed), (None, 0, 0));
}

#[test]
fn a_cut_scope_is_malformed() {
    let mut runs_past = scope(3, 9, 0, &[(0x1F, 0)]);
    runs_past[1] = 12;
    let d = dmar_of(&[drhd_with(0, &[scope(3, 8, 0, &[(0x1E, 0)]), runs_past])]);
    assert_eq!((d.ioapic_rid(8), d.ioapic_rid(9), d.malformed), (Some(0xF0), None, 1));
    let d = dmar_of(&[drhd_with(0, &[vec![3, 4, 0, 0]])]);
    assert_eq!((d.n_ioapics, d.malformed), (0, 1), "shorter than its own header");
    let d = dmar_of(&[drhd_with(0, &[scope(3, 8, 0, &[])])]);
    assert_eq!((d.n_ioapics, d.malformed), (0, 1), "no hop to a device");
}

#[test]
fn ioapic_scopes_past_capacity_skipped() {
    let many: Vec<Vec<u8>> = (0..acpi::MAX_IOAPICS + 2).map(|i| scope(3, i as u8, 0, &[(0x1E, 0)])).collect();
    let d = dmar_of(&[drhd_with(0, &many)]);
    assert_eq!((d.n_ioapics, d.skipped), (acpi::MAX_IOAPICS, 2));
}

/// The tables name every register block of the platform, and say so when one is missing. **Mutation.** Drop a kind, or ignore a
/// full table.
#[test]
fn platform_blocks_are_listed() {
    use acpi::CoreBlock::{Interrupts, Iommu, PciConfig, Timer};
    let list = |a: &acpi::AcpiInfo| {
        let mut seen = Vec::new();
        let whole = a.for_each_core_block(|what, base, len| seen.push((what, base, len)));
        (whole, seen)
    };
    let mut a = Box::new(acpi::AcpiInfo::EMPTY);
    assert_eq!(list(&a), (true, vec![(Interrupts, 0xfee0_0000, 0x10_0000)]), "the local APIC is there without a table");
    let mut m = acpi::Madt::EMPTY;
    m.lapic_addr = 0xfec8_0000;
    (m.ioapics[0].addr, m.n_ioapics) = (0xfec0_0000, 1);
    a.madt = Some(m);
    let mut d = acpi::Dmar::EMPTY;
    for (i, base) in [0xfed9_0000, 0xfed9_1000].into_iter().enumerate() {
        d.units[i] = acpi::Drhd { segment: 0, base, size: 0x1000, include_all: i == 1 };
    }
    d.n_units = 2;
    a.dmar = Some(d);
    a.hpet = Some(acpi::Hpet { addr: 0xfed0_0000, number: 0, min_tick: 0 });
    a.mcfg[0] = acpi::McfgEntry { base: 0xb000_0000, segment: 0, bus_start: 0, bus_end: 15 };
    a.n_mcfg = 1;
    let all = vec![
        (Interrupts, 0xfec8_0000, 0x10_0000), (Interrupts, 0xfec0_0000, 0x1000), (Iommu, 0xfed9_0000, 0x1000),
        (Iommu, 0xfed9_1000, 0x1000), (Timer, 0xfed0_0000, 0x1000), (PciConfig, 0xb000_0000, 0x100_0000),
    ];
    assert_eq!(list(&a), (true, all));
    a.dmar.as_mut().unwrap().n_units = acpi::MAX_IOMMUS;
    assert!(!list(&a).0, "a table with no room left may have dropped a unit");
    a.dmar = None;
    a.bad_tables = 1;
    assert!(!list(&a).0, "a table that did not read");
}

fn mem_affinity(domain: u32, base: u64, len: u64, flags: u32) -> Vec<u8> {
    let mut e = vec![0u8; 40];
    e[0] = 1;
    e[1] = 40;
    e[2..6].copy_from_slice(&domain.to_le_bytes());
    e[8..16].copy_from_slice(&base.to_le_bytes());
    e[16..24].copy_from_slice(&len.to_le_bytes());
    e[28..32].copy_from_slice(&flags.to_le_bytes());
    e
}

fn cpu_affinity(apic_id: u8, domain: u32) -> Vec<u8> {
    let mut e = vec![0u8; 16];
    e[1] = 16;
    e[2] = domain as u8;
    e[3] = apic_id;
    e[4..8].copy_from_slice(&1u32.to_le_bytes());
    e[9..12].copy_from_slice(&(domain >> 8).to_le_bytes()[..3]);
    e
}

fn x2apic_affinity(apic_id: u32, domain: u32, flags: u32) -> Vec<u8> {
    let mut e = vec![0u8; 24];
    e[0] = 2;
    e[1] = 24;
    e[4..8].copy_from_slice(&domain.to_le_bytes());
    e[8..12].copy_from_slice(&apic_id.to_le_bytes());
    e[12..16].copy_from_slice(&flags.to_le_bytes());
    e
}

fn srat_table(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut body = vec![0u8; 12];
    entries.iter().for_each(|e| body.extend_from_slice(e));
    sdt(b"SRAT", &body)
}

fn slit_table(n: u64, dist: &[u8]) -> Vec<u8> {
    let mut body = n.to_le_bytes().to_vec();
    body.extend_from_slice(dist);
    sdt(b"SLIT", &body)
}

const GIB: u64 = 1 << 30;

#[test]
fn srat_names_memory_domains() {
    let t = srat_table(&[
        cpu_affinity(0, 0),
        mem_affinity(0, 0, 2 * GIB, 1),
        mem_affinity(1, 4 * GIB, 2 * GIB, 1),
        mem_affinity(2, 8 * GIB, GIB, 0),
        mem_affinity(1, 6 * GIB, GIB, 3),
        mem_affinity(3, 9 * GIB, 0, 1),
    ]);
    let mut s = acpi::Srat::EMPTY;
    assert!(acpi::parse_srat(&t, &mut s));
    let want = |domain, base, len| acpi::MemAffinity { base, len, domain };
    assert_eq!(s.memory(), [want(0, 0, 2 * GIB), want(1, 4 * GIB, 2 * GIB), want(1, 6 * GIB, GIB)], "disabled and empty ranges are not kept");
}

#[test]
fn srat_past_end_is_refused() {
    let mut body = vec![0u8; 12];
    body.extend_from_slice(&mem_affinity(0, 0, GIB, 1));
    body.extend_from_slice(&mem_affinity(1, GIB, GIB, 1)[..20]);
    let mut s = acpi::Srat::EMPTY;
    assert!(!acpi::parse_srat(&sdt(b"SRAT", &body), &mut s));
    assert!(s.memory().is_empty(), "a table not read whole names no range");
}

#[test]
fn srat_short_entries_refused() {
    let mut s = acpi::Srat::EMPTY;
    let mut zero = mem_affinity(0, 0, GIB, 1);
    zero.extend_from_slice(&[7, 0, 0, 0]);
    assert!(!acpi::parse_srat(&srat_table(&[zero]), &mut s), "a structure of length 0 would never end");
    let mut small = mem_affinity(0, 0, GIB, 1);
    small[1] = 24;
    assert!(!acpi::parse_srat(&srat_table(&[small]), &mut s), "a memory structure under 40 bytes");
    assert!(!acpi::parse_srat(&sdt(b"SRAT", &[0; 8]), &mut s), "no room for the reserved words");
    assert!(!acpi::parse_srat(&srat_table(&[cpu_affinity(0, 0)]), &mut s), "no memory range at all");
}

#[test]
fn slit_reads_the_matrix() {
    let mut s = acpi::Slit::EMPTY;
    assert!(acpi::parse_slit(&slit_table(3, &[10, 20, 30, 20, 10, 15, 30, 15, 10]), &mut s));
    assert_eq!((s.n, s.localities), (3, 3));
    assert_eq!((s.distance(0, 2), s.distance(2, 1), s.distance(1, 1)), (Some(30), Some(15), Some(10)));
    assert_eq!(s.distance(3, 0), None);
}

#[test]
fn slit_short_matrix_refused() {
    let mut s = acpi::Slit::EMPTY;
    assert!(!acpi::parse_slit(&slit_table(4, &[10; 9]), &mut s));
    assert_eq!(s.n, 0);
    assert!(!acpi::parse_slit(&slit_table(u64::MAX, &[10; 9]), &mut s), "a count whose square overflows");
    assert!(!acpi::parse_slit(&slit_table(0, &[]), &mut s), "no localities");
}

#[test]
fn walk_keeps_numa_tables() {
    let srat = srat_table(&[mem_affinity(0, 0, GIB, 1), mem_affinity(1, GIB, GIB, 1)]);
    let slit = slit_table(2, &[10, 21, 21, 10]);
    let mut a = acpi::AcpiInfo::EMPTY;
    acpi::parse(&machine(&[(0x3000, srat), (0x4000, slit.clone())]), 0x1000, &mut a).unwrap();
    assert_eq!(a.srat.expect("SRAT").memory().len(), 2);
    assert_eq!(a.slit.expect("SLIT").distance(0, 1), Some(21));

    let mut bad = srat_table(&[mem_affinity(0, 0, GIB, 1)]);
    bad[36 + 12 + 1] = 200;
    fix_checksum(&mut bad);
    let mut a = acpi::AcpiInfo::EMPTY;
    acpi::parse(&machine(&[(0x3000, bad), (0x4000, slit)]), 0x1000, &mut a).unwrap();
    assert!(a.srat.is_none(), "a table not read whole is dropped");
    assert!(a.slit.is_some() && a.bad_tables == 1);
}

#[test]
fn srat_places_cpus() {
    let mut off = cpu_affinity(6, 1);
    off[4] = 0;
    let t = srat_table(&[
        cpu_affinity(0, 0),
        cpu_affinity(2, 0),
        cpu_affinity(4, 0x0102),
        off,
        x2apic_affinity(0x100, 1, 1),
        x2apic_affinity(0x180, 7, 1),
        x2apic_affinity(0x1c0, 3, 0),
        mem_affinity(0, 0, GIB, 1),
    ]);
    let mut s = acpi::Srat::EMPTY;
    assert!(acpi::parse_srat(&t, &mut s));
    let got = |id| s.domain_of_cpu(id);
    assert_eq!([got(0), got(2), got(4)], [Some(0), Some(0), Some(0x0102)], "the high domain bytes of a LAPIC entry are read");
    assert_eq!([got(0x100), got(0x180)], [Some(1), Some(7)], "x2APIC ids stay sparse and 32 bits wide");
    assert_eq!([got(6), got(0x1c0), got(1)], [None, None, None], "a disabled entry or an unlisted id has no domain");
    assert_eq!(s.cpus().len(), 5);
}

#[test]
fn srat_short_cpu_entries_refused() {
    let mut s = acpi::Srat::EMPTY;
    let mut small = cpu_affinity(0, 0);
    small[1] = 8;
    assert!(!acpi::parse_srat(&srat_table(&[small, mem_affinity(0, 0, GIB, 1)]), &mut s), "a LAPIC structure under 16 bytes");
    let mut x2 = x2apic_affinity(1, 0, 1);
    x2[1] = 16;
    assert!(!acpi::parse_srat(&srat_table(&[x2, mem_affinity(0, 0, GIB, 1)]), &mut s), "an x2APIC structure under 24 bytes");
    assert!(s.cpus().is_empty(), "a table not read whole places no CPU");
}
