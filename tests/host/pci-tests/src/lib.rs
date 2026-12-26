// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The fake models BAR sizing and hostile capability lists to catch decode and traversal bugs.

#![cfg(test)]

mod virtio_pci_test;
mod msix_program_test;
mod msi_program_test;
mod tree_test;
mod aer_test;
mod firmware_errors_test;
mod bridge_test;
mod window_test;
mod soc_host;
mod host_dt_test;
mod rp1_test;
mod master_test;
mod view_test;
mod groups_test;
mod messages_test;
mod left_out_test;

use azos_pci::*;

/// A 4 KiB config space with hardware-like BAR writes.
struct FakeFunction {
    dwords: [u32; 1024],
    /// Fixed BAR type bits survive an all-1s write.
    bar_fixed_bits: [u32; 6],
    /// Size in bytes for an all-1s probe; 0 means unimplemented.
    bar_size: [u64; 6],
    /// An I/O BAR that decodes 16 address bits: its upper half reads 0.
    io16: [bool; 6],
    /// Count all-ones BAR probes made with decode enabled.
    /// Each can expose a live window at the top of the address space.
    sized_while_decoding: u32,
}

impl FakeFunction {
    fn new() -> Self {
        FakeFunction {
            dwords: [0; 1024], bar_fixed_bits: [0; 6], bar_size: [0; 6], io16: [false; 6],
            sized_while_decoding: 0,
        }
    }

    fn command(&self) -> u16 {
        self.dwords[1] as u16
    }

    fn configure_io_bar(&mut self, index: usize, address: u32, size: u64, io16: bool) {
        self.bar_fixed_bits[index] = 0x1;
        self.bar_size[index] = size;
        self.io16[index] = io16;
        self.write_u32(OFF_BAR0 + index as u16 * 4, (address & !0x3) | 0x1);
    }

    fn set_header(&mut self, vendor: u16, device: u16) {
        self.dwords[0] = (device as u32) << 16 | vendor as u32;
    }

    fn set_cap_list(&mut self, first_cap: u8) {
        // Status.CAP_LIST (bit 4 of the high 16 bits of dword at 0x04).
        self.dwords[1] |= (STATUS_CAP_LIST as u32) << 16;
        // Capability Pointer lives at 0x34 -> dword index 13, low byte.
        self.dwords[13] = (self.dwords[13] & !0xff) | first_cap as u32;
    }

    fn write_u8(&mut self, offset: u16, val: u8) {
        let idx = (offset / 4) as usize;
        let shift = (offset % 4) * 8;
        self.dwords[idx] = (self.dwords[idx] & !(0xffu32 << shift)) | ((val as u32) << shift);
    }

    fn write_u16(&mut self, offset: u16, val: u16) {
        self.write_u8(offset, (val & 0xff) as u8);
        self.write_u8(offset + 1, (val >> 8) as u8);
    }

    fn write_u32(&mut self, offset: u16, val: u32) {
        let idx = (offset / 4) as usize;
        self.dwords[idx] = val;
    }

    fn configure_mem_bar(&mut self, index: usize, is64: bool, prefetchable: bool, address: u64, size: u64) {
        let mut fixed = if is64 { 0x4 } else { 0x0 };
        if prefetchable {
            fixed |= 0x8;
        }
        self.bar_fixed_bits[index] = fixed;
        self.bar_size[index] = size;

        let off = OFF_BAR0 + (index as u16) * 4;
        self.write_u32(off, ((address as u32) & !0xf) | fixed);
        if is64 {
            self.write_u32(off + 4, (address >> 32) as u32);
        }
    }
}

/// One function per device slot 0..32 on bus 0.
struct FakeBus {
    funcs: [Option<FakeFunction>; 32],
}

impl FakeBus {
    fn new() -> Self {
        FakeBus { funcs: core::array::from_fn(|_| None) }
    }

    fn put(&mut self, device: u8, f: FakeFunction) {
        self.funcs[device as usize] = Some(f);
    }
}

impl ConfigSpace for FakeBus {
    fn read32(&self, bdf: Bdf, offset: u16) -> u32 {
        match &self.funcs[bdf.device as usize] {
            Some(f) => {
                let idx = (offset / 4) as usize;
                let raw = f.dwords[idx];
                // BAR readback preserves fixed type bits. An all-ones write leaves the probe mask for the next read.
                raw
            }
            None => 0xffff_ffff, // absent device: everything reads all-ones
        }
    }

    fn write32(&mut self, bdf: Bdf, offset: u16, val: u32) {
        let Some(f) = &mut self.funcs[bdf.device as usize] else { return };

        // Status bits are RW1C, so a Command write must not clear unrelated errors.
        if offset == OFF_COMMAND {
            let idx = (offset / 4) as usize;
            let cur_status = f.dwords[idx] & 0xffff_0000;
            let write_status = val & 0xffff_0000;
            // PCI Status occupies the high halfword. A 1 clears its bit and a 0 preserves it.
            let remaining_status = cur_status & !write_status;
            f.dwords[idx] = remaining_status | (val & 0xffff);
            return;
        }

        // BAR probes return a size mask while preserving fixed type bits.
        if (OFF_BAR0..OFF_BAR0 + 24).contains(&offset) && offset % 4 == 0 {
            let index = ((offset - OFF_BAR0) / 4) as usize;

            let io = f.bar_fixed_bits[index.min(5)] & 1 != 0;
            if val == 0xffff_ffff {
                if f.command() & (CMD_IO_SPACE | CMD_MEM_SPACE) != 0 {
                    f.sized_while_decoding += 1;
                }
                let size = f.bar_size[index.min(5)];
                if size == 0 {
                    f.dwords[(offset / 4) as usize] = f.bar_fixed_bits[index.min(5)];
                } else {
                    let mut mask32 = if size > 0xffff_ffff { 0u32 } else { (!(size - 1)) as u32 };
                    if io {
                        mask32 &= !0x3;
                    }
                    if f.io16[index.min(5)] {
                        mask32 &= 0xffff;
                    }
                    f.dwords[(offset / 4) as usize] = mask32 | f.bar_fixed_bits[index.min(5)];
                }
                return;
            }
            let low = if io { 0x3 } else { 0xf };
            f.dwords[(offset / 4) as usize] = (val & !low) | f.bar_fixed_bits[index.min(5)];
            return;
        }

        f.dwords[(offset / 4) as usize] = val;
    }
}


#[test]
fn ecam_offset_matches_spec_layout() {
    let bdf = Bdf::new(1, 2, 3);
    // bus<<20 | dev<<15 | func<<12
    let expect = (1usize << 20) | (2usize << 15) | (3usize << 12);
    assert_eq!(ecam_function_offset(bdf), expect);
    assert_eq!(ecam_address(0x3000_0000, bdf, 0x10), 0x3000_0000 + expect + 0x10);
}

#[test]
fn bdf_masks_out_of_range_device_and_function() {
    let bdf = Bdf::new(0, 0xff, 0xff);
    assert_eq!(bdf.device, 0x1f);
    assert_eq!(bdf.function, 0x07);
}

#[test]
fn requester_id_is_bus_device_function_packed() {
    // 00:03.0 is 0x18 (the QEMU `virt` NIC), 01:1f.7 is 0x01ff.
    assert_eq!(Bdf::new(0, 3, 0).requester_id(), 0x18);
    assert_eq!(Bdf::new(1, 0x1f, 7).requester_id(), 0x01ff);
    assert_eq!(Bdf::new(0xff, 0, 1).requester_id(), 0xff01);
}


#[test]
fn absent_function_reads_all_ones_vendor() {
    let bus = FakeBus::new();
    assert!(!function_exists(&bus, Bdf::new(0, 0, 0)));
}

/// An undecoded ECAM window can read as zero (for example, a wrong QEMU ECAM base).
/// Vendor ID zero must enumerate as absent.
#[test]
fn zero_vendor_is_absent_and_a_zeroed_bus_is_empty() {
    let mut bus = FakeBus::new();
    for d in 0..32 {
        bus.put(d, FakeFunction::new());
    }
    assert!(!function_exists(&bus, Bdf::new(0, 5, 0)));
    let Found { n, .. } = enumerate_tree::<FakeBus, 32>(&mut bus, &mut |_| false);
    assert_eq!(n, 0);
}

#[test]
fn present_function_is_detected() {
    let mut bus = FakeBus::new();
    let mut f = FakeFunction::new();
    f.set_header(0x1af4, 0x1041);
    bus.put(0, f);
    assert!(function_exists(&bus, Bdf::new(0, 0, 0)));
}

// BAR sizing — this is the canary: RED before the fix, GREEN after.

/// The probe must read the hardware size mask and restore the original address.
#[test]
fn mem32_bar_size_and_address_roundtrip() {
    let mut bus = FakeBus::new();
    let mut f = FakeFunction::new();
    f.set_header(0x1af4, 0x1041);
    f.configure_mem_bar(0, false, false, 0x4000_0000, 0x1000);
    bus.put(0, f);

    let (bars, n) = decode_bars(&mut bus, Bdf::new(0, 0, 0));
    assert_eq!(n, 1);
    let bar = bars[0].unwrap();
    assert_eq!(bar.kind, BarKind::Mem32);
    assert_eq!(bar.address, 0x4000_0000);
    assert_eq!(bar.size, 0x1000);

    // A second decode must see the original address after the probe.
    let (bars2, _) = decode_bars(&mut bus, Bdf::new(0, 0, 0));
    assert_eq!(bars2[0].unwrap().address, 0x4000_0000);
}

#[test]
fn mem64_bar_consumes_two_slots_and_reports_one_bar() {
    let mut bus = FakeBus::new();
    let mut f = FakeFunction::new();
    f.set_header(0x1af4, 0x1042);
    // The walker must skip the high half of a 64-bit BAR.
    f.configure_mem_bar(0, true, false, 0x1_0000_1000, 0x4000);
    f.configure_mem_bar(2, false, false, 0x5000_0000, 0x2000);
    bus.put(0, f);

    let (bars, n) = decode_bars(&mut bus, Bdf::new(0, 0, 0));
    assert_eq!(n, 2, "64-bit BAR pair must yield exactly one Bar, plus the real bar2");
    let b0 = bars[0].unwrap();
    assert_eq!(b0.index, 0);
    assert_eq!(b0.kind, BarKind::Mem64);
    assert_eq!(b0.address, 0x1_0000_1000);
    assert_eq!(b0.size, 0x4000);

    let b1 = bars[1].unwrap();
    assert_eq!(b1.index, 2, "must resume numbering at slot 2, not slot 1");
    assert_eq!(b1.kind, BarKind::Mem32);
    assert_eq!(b1.address, 0x5000_0000);
    assert_eq!(b1.size, 0x2000);
}

#[test]
fn unimplemented_bar_slots_are_skipped_entirely() {
    let mut bus = FakeBus::new();
    let mut f = FakeFunction::new();
    f.set_header(0x1af4, 0x1041);
    // Unimplemented BARs must be omitted so the gate's report contains only real windows.
    f.configure_mem_bar(0, false, false, 0x4000_0000, 0x1000);
    bus.put(0, f);

    let (bars, n) = decode_bars(&mut bus, Bdf::new(0, 0, 0));
    assert_eq!(n, 1, "unimplemented BAR slots must not produce entries");
    assert_eq!(bars[0].unwrap().size, 0x1000);
}

/// Clear both decode bits while probing and restore them afterward. Host bridges must keep decoding the hierarchy.
/// Canary: omitting the Command clear permits endpoint decode during all-ones writes.
#[test]
fn bars_are_sized_with_decode_off_and_decode_comes_back() {
    let mut bus = FakeBus::new();
    let mut f = FakeFunction::new();
    f.set_header(0x8086, 0x10d3);
    f.configure_mem_bar(0, false, false, 0xfebc_0000, 0x2_0000);
    f.configure_io_bar(2, 0xc000, 0x20, false);
    // Memory + I/O decode + bus master on, a Status error bit pending.
    f.dwords[1] = 1 << 29 | (CMD_MEM_SPACE | CMD_IO_SPACE | CMD_BUS_MASTER) as u32;
    bus.put(0, f);
    let bdf = Bdf::new(0, 0, 0);
    let (bars, n) = decode_bars(&mut bus, bdf);
    assert_eq!(n, 2);
    assert_eq!((bars[0].unwrap().size, bars[1].unwrap().size), (0x2_0000, 0x20));
    let f = bus.funcs[0].as_ref().unwrap();
    assert_eq!(f.sized_while_decoding, 0, "an all-1s BAR was live");
    assert_eq!(f.command(), CMD_MEM_SPACE | CMD_IO_SPACE | CMD_BUS_MASTER, "decode back as found");
    assert_ne!(f.dwords[1] & (1 << 29), 0, "a Status error bit survives (RW1C written 0)");

    // Host bridge Command bits can gate the hierarchy’s memory decode, including ECAM.
    let mut bus = FakeBus::new();
    let mut f = FakeFunction::new();
    f.set_header(0x8086, 0x29c0);
    f.dwords[2] = 0x0600_0000;
    f.configure_mem_bar(0, false, false, 0xfed1_0000, 0x4000);
    f.dwords[1] = CMD_MEM_SPACE as u32;
    bus.put(0, f);
    decode_bars(&mut bus, bdf);
    let f = bus.funcs[0].as_ref().unwrap();
    assert_eq!(f.command(), CMD_MEM_SPACE);
    assert_ne!(f.sized_while_decoding, 0, "the host bridge is sized with its decode on, as Linux does");

    // A function with decode off stays off.
    let mut bus = FakeBus::new();
    let mut f = FakeFunction::new();
    f.set_header(0x8086, 0x10d3);
    f.configure_mem_bar(0, false, false, 0, 0x1000);
    bus.put(0, f);
    decode_bars(&mut bus, bdf);
    assert_eq!(bus.funcs[0].as_ref().unwrap().command(), 0);
}

/// A 16-bit I/O BAR’s upper half reads as zero; its size is the lowest decoded bit.
/// **Canary:** size as `!masked + 1`: 0xffff_0020.
#[test]
fn a_sixteen_bit_io_bar_sizes_by_its_lowest_bit() {
    let mut bus = FakeBus::new();
    let mut f = FakeFunction::new();
    f.set_header(0x8086, 0x2922);
    f.configure_io_bar(4, 0xd000, 0x20, true);
    bus.put(0, f);
    let (bars, n) = decode_bars(&mut bus, Bdf::new(0, 0, 0));
    assert_eq!(n, 1);
    let b = bars[0].unwrap();
    assert_eq!((b.kind, b.address, b.size), (BarKind::Io, 0xd000, 0x20));
}


#[test]
fn capability_walk_finds_msi_and_msix() {
    let mut bus = FakeBus::new();
    let mut f = FakeFunction::new();
    f.set_header(0x1af4, 0x1041);

    f.write_u8(0x40, CAP_ID_MSI);
    f.write_u8(0x41, 0x50);
    f.write_u16(0x42, (1 << 7) | (1 << 8) | (2 << 1));

    f.write_u8(0x50, CAP_ID_MSIX);
    f.write_u8(0x51, 0x00);
    f.write_u16(0x52, 3);
    f.write_u32(0x54, 0x1000 | 0);
    f.write_u32(0x58, 0x2000 | 0);

    f.set_cap_list(0x40);
    bus.put(0, f);

    let bdf = Bdf::new(0, 0, 0);
    let caps = walk_capabilities(&bus, bdf);
    assert_eq!(caps.len(), 2);

    let msi_cap = caps.find(CAP_ID_MSI).expect("MSI cap must be found");
    let msi = parse_msi(&bus, bdf, msi_cap);
    assert!(msi.addr64_capable);
    assert!(msi.per_vector_masking);
    assert_eq!(msi.max_vectors, 4);

    let msix_cap = caps.find(CAP_ID_MSIX).expect("MSI-X cap must be found");
    let msix = parse_msix(&bus, bdf, msix_cap);
    assert_eq!(msix.table_size, 4);
    assert_eq!(msix.table_bar, 0);
    assert_eq!(msix.table_offset, 0x1000);
    assert_eq!(msix.pba_offset, 0x2000);
}

#[test]
fn capability_walk_terminates_on_a_self_pointing_loop() {
    let mut bus = FakeBus::new();
    let mut f = FakeFunction::new();
    f.set_header(0x1af4, 0x1041);

    // A self-referential capability must not make the walk spin forever.
    f.write_u8(0x40, CAP_ID_VENDOR);
    f.write_u8(0x41, 0x40);
    f.set_cap_list(0x40);
    bus.put(0, f);

    let bdf = Bdf::new(0, 0, 0);
    let caps = walk_capabilities(&bus, bdf);
    // The fixed-size list bounds this walk even when every hop finds a capability.
    assert!(caps.len() <= MAX_CAPS_PER_FUNCTION);
}

#[test]
fn capability_walk_rejects_unaligned_next_pointer() {
    let mut bus = FakeBus::new();
    let mut f = FakeFunction::new();
    f.set_header(0x1af4, 0x1041);

    f.write_u8(0x40, CAP_ID_VENDOR);
    f.write_u8(0x41, 0x41); // unaligned (not a multiple of 4) -> must stop
    f.set_cap_list(0x40);
    bus.put(0, f);

    let caps = walk_capabilities(&bus, Bdf::new(0, 0, 0));
    assert_eq!(caps.len(), 1, "the unaligned next pointer must not be followed");
}

// The stage-1 gate matches this one-line-per-function format.

#[test]
fn enumerate_and_format_one_line_per_function() {
    let mut bus = FakeBus::new();

    let mut f0 = FakeFunction::new();
    f0.set_header(0x1af4, 0x1041); // virtio-net
    f0.configure_mem_bar(0, true, false, 0x4000_0000, 0x4000);
    f0.write_u8(0x40, CAP_ID_MSIX);
    f0.write_u8(0x41, 0);
    f0.write_u16(0x42, 3);
    f0.write_u32(0x44, 0x0);
    f0.write_u32(0x48, 0x0);
    f0.set_cap_list(0x40);
    bus.put(0, f0);

    let Found { funcs, n, .. } = enumerate_tree::<FakeBus, 8>(&mut bus, &mut |_| false);
    assert_eq!(n, 1);

    let mut line = String::new();
    format_function_line(&funcs[0].unwrap(), &mut line).unwrap();
    assert!(line.starts_with("pci 00:00.0 1af4:1041"), "got: {line}");
    assert!(line.contains("bar0=mem64:0x40000000+0x4000"), "got: {line}");
    assert!(line.contains("msix=y"), "got: {line}");
    assert!(line.contains("msi=n"), "got: {line}");
}

/// An AHCI function as QEMU's ich9: BAR 4 is I/O, BAR 5 the registers, and nothing below them.
#[test]
fn bar_is_found_by_number() {
    let mut bus = FakeBus::new();
    let mut f = FakeFunction::new();
    f.set_header(0x8086, 0x2922);
    f.configure_io_bar(4, 0xc040, 0x20, false);
    f.configure_mem_bar(5, false, false, 0xfebf_1000, 0x1000);
    bus.put(3, f);
    let info = probe_function(&mut bus, Bdf::new(0, 3, 0)).unwrap();
    assert_eq!(info.bar_count, 2);
    assert_eq!(info.bar(5).map(|b| (b.index, b.kind, b.size)), Some((5, BarKind::Mem32, 0x1000)));
    assert_eq!((info.bar_len(4), info.bar_len(5)), (0x20, 0x1000));
    // The first two entries of the packed table are not BARs 0 and 1.
    assert!(info.bar(0).is_none() && info.bar(1).is_none());
    assert_eq!(info.bar_len(0), 0);
}
