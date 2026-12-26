// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The firmware's ACPI tables and memory map, and the device tree made of them, which the kernel's parser must read.
//!
//! Input: a byte `n`, `n` memory descriptors of 48 bytes, then physical memory from [`RAM`], the RSDP first and the
//! root table at 64. Each input runs as it is, and again with those two checksums and those of the tables they lead to
//! made good, or no random input would get past them.
#![no_main]

use azos_fdt_write::Fdt;
use azos_uefi::acpi::{parse_mcfg, table, McfgEntry, PhysMem, Root};
use azos_uefi::describe::{chosen, root, Banks, Gaps, Machine};
use azos_uefi::disk::BootPath;
use azos_uefi::pci::{Bridge, MAX_BRIDGES};
use azos_uefi::screen::GopInfo;
use azos_uefi::{arm, fdt, map, riscv};
use libfuzzer_sys::fuzz_target;

const RAM: u64 = 0x1000;
const ROOT: usize = 64;
const STRIDE: usize = 48;

struct Mem<'a>(&'a [u8]);

impl PhysMem for Mem<'_> {
    fn read(&self, pa: u64, len: usize) -> Option<&[u8]> {
        let off = usize::try_from(pa.checked_sub(RAM)?).ok()?;
        self.0.get(off..off.checked_add(len)?)
    }
}

fn seal(b: &mut [u8], at: usize) {
    b[at] = 0;
    b[at] = 0u8.wrapping_sub(b.iter().fold(0, |a: u8, &x| a.wrapping_add(x)));
}

/// A tree made of these tables is one the kernel reads to its end, with no device over RAM.
fn translate(m: &[u8], ram: &[u8]) {
    let mem = Mem(ram);
    let Ok(root) = Root::find(&mem, RAM, |_| ()) else { return };
    let mut bridges = [Bridge::default(); MAX_BRIDGES];
    let mut n = 0;
    for b in root.pointers().filter_map(|pa| Bridge::read(&mem, pa, 0).ok()).take(MAX_BRIDGES) {
        bridges[n] = b;
        n += 1;
    }
    let machine = Machine { mem: &mem, rsdp: RAM, map: m, stride: STRIDE, bridges: &bridges[..n] };
    let mut out = vec![0u8; 1 << 16];
    if let Ok((len, _)) = arm::tree(&machine, &mut out) {
        read_back(m, &out[..len]);
    }
    if let Ok((len, _)) = riscv::tree(&machine, &mut out) {
        read_back(m, &out[..len]);
    }
}

fn read_back(m: &[u8], tree: &[u8]) {
    hand_over(tree);
    let banks = Banks::read(m, STRIDE).expect("the tree has them");
    // SAFETY: `tree` is whole.
    unsafe {
        azos_dtb::dtb_parse(tree.as_ptr()).expect("a tree");
        azos_dtb::dtb_devices(tree.as_ptr(), &mut |d| {
            let ram = d.compatible.is_empty() || banks.get().iter().any(|&(lo, hi)| lo < d.base + d.size && d.base < hi);
            assert!(!ram, "a device over RAM");
        })
        .expect("well formed");
    }
}

/// A tree the application takes and adds to is still one the kernel reads, wherever the bytes came from.
fn hand_over(tree: &[u8]) {
    let mut out = vec![0u8; tree.len() + fdt::HANDOFF_ROOM];
    let screen = GopInfo { base: 1 << 32, width: 8, height: 8, pitch: 32, red_shift: 16, red_size: 8, green_shift: 8, green_size: 8, blue_shift: 0, blue_size: 8 };
    let disk = BootPath { partition: [3; 16], named: true, ..BootPath::default() };
    let Some(n) = fdt::with_handoff(tree, &[7; 32], Some(&disk), true, Some(&screen), &mut out) else { return };
    fdt::fill_seeds(&mut out[..n], &[9; 40]).expect("the tree just written");
    // SAFETY: `out` holds the whole tree.
    let chosen = |name: &[u8]| unsafe { azos_dtb::dtb_root_child_prop(out.as_ptr(), b"chosen", name) };
    assert_eq!(chosen(b"azos,image-sha256"), Some(&[7u8; 32][..]));
    assert_eq!(chosen(b"azos,boot-disk"), Some(&disk.handed()[..]));
}

fn walk(ram: &[u8]) {
    let mem = Mem(ram);
    let Ok(root) = Root::find(&mem, RAM, |_| ()) else { return };
    for t in root.pointers().filter_map(|pa| table(&mem, pa)) {
        assert!(t.len() >= 36);
        let mut ecam = [McfgEntry::default(); 4];
        let n = parse_mcfg(t, &mut ecam);
        assert!(ecam[..n].iter().all(|e| e.base != 0 && e.size() != 0));
    }
}

fn describe_map(m: &[u8]) {
    let mut out = [0u8; 8192];
    let mut f = Fdt::new(&mut out);
    root(&mut f, &[b"fuzz"]);
    let Ok(banks) = Banks::read(m, STRIDE) else { return };
    banks.nodes(&mut f);
    chosen(&mut f, RAM, None, &Gaps::default());
    let n = f.finish().expect("32 banks fit");
    let mut kept = [(0, 0); 48];
    let Ok(k) = map::kept_ranges(m, STRIDE, &mut kept) else { return };
    let mut handed = vec![0; n + fdt::room(k)];
    let len = fdt::with_reservations(&out[..n], &kept[..k], &mut handed).expect("a tree of ours");
    let mut ram = azos_dtb::BootMemMap::EMPTY;
    // SAFETY: `handed` holds the whole tree.
    unsafe { azos_dtb::dtb_mem_map(handed[..len].as_ptr(), 4096, &mut ram) }.expect("the kernel reads it");
    assert!(!ram.ram().is_empty());
}

fuzz_target!(|data: &[u8]| {
    let Some((&n, rest)) = data.split_first() else { return };
    let (m, ram) = rest.split_at((n as usize * STRIDE).min(rest.len()) / STRIDE * STRIDE);
    describe_map(m);
    let mut one = [0u8; STRIDE];
    one[0] = 7;
    one[8..16].copy_from_slice(&(1u64 << 30).to_le_bytes());
    one[24..32].copy_from_slice(&(1u64 << 18).to_le_bytes());
    let m = if Banks::read(m, STRIDE).is_ok() { m } else { &one[..] };
    walk(ram);
    translate(m, ram);
    hand_over(data);
    if ram.len() < ROOT + 36 {
        return;
    }
    let mut good = ram.to_vec();
    good[..8].copy_from_slice(b"RSD PTR ");
    good[15] = 2;
    good[20..24].copy_from_slice(&36u32.to_le_bytes());
    good[24..32].copy_from_slice(&(RAM + ROOT as u64).to_le_bytes());
    seal(&mut good[..20], 8);
    seal(&mut good[..36], 32);
    for i in 0..(good.len() - ROOT - 36) / 8 {
        let at = ROOT + 36 + 8 * i;
        let pa = u64::from_le_bytes(good[at..at + 8].try_into().unwrap());
        let Some(at) = pa.checked_sub(RAM).map(|o| o as usize).filter(|&o| o < good.len() - 10) else { break };
        let len = u32::from_le_bytes(good[at + 4..at + 8].try_into().unwrap()) as usize;
        if let Some(t) = at.checked_add(len).filter(|_| len >= 36).and_then(|end| good.get_mut(at..end)) {
            seal(t, 9);
        }
    }
    let len = good.len() - ROOT;
    good[ROOT..ROOT + 4].copy_from_slice(b"XSDT");
    good[ROOT + 4..ROOT + 8].copy_from_slice(&(len as u32).to_le_bytes());
    seal(&mut good[ROOT..], 9);
    walk(&good);
    translate(m, &good);
});
