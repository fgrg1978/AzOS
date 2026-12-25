// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One RAM span from the E820 map, the holes inside that span, `virtio_mmio.device=` on the command line, and the AP trampoline page.


#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct HvmStartInfo {
    pub magic: u32,
    pub version: u32,
    pub flags: u32,
    pub nr_modules: u32,
    pub modlist_paddr: u64,
    pub cmdline_paddr: u64,
    pub rsdp_paddr: u64,
    pub memmap_paddr: u64,
    pub memmap_entries: u32,
    pub reserved: u32,
}


#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemEntry {
    pub addr: u64,
    pub size: u64,
    pub kind: u32,
    pub reserved: u32,
}


#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModEntry {
    pub paddr: u64,
    pub size: u64,
    pub cmdline_paddr: u64,
    pub reserved: u64,
}

/// Only the microcode image needs a slot.
pub const MAX_MODULES: usize = 4;

pub const PVH_MAGIC: u32 = 0x336e_c578;
/// No Xen start-info flag uses this bit. Set on a PC. Clear on a microvm.
pub const START_INFO_LIMINE: u32 = 1 << 31;
pub const START_INFO_EFI: u32 = 1 << 30;
pub const E820_RAM: u32 = 1;
pub const E820_RESERVED: u32 = 2;
pub const E820_ACPI: u32 = 3;
pub const E820_NVS: u32 = 4;
pub const E820_UNUSABLE: u32 = 5;


pub const MAX_MEM_ENTRIES: usize = 64;

/// From 0 to the top of the highest RAM entry under `limit`, page-aligned. `None` when the map has no RAM.
pub fn ram_span(map: &[MemEntry], limit: u64) -> Option<(u64, u64)> {
    let end = map.iter()
        .filter(|e| e.kind == E820_RAM && e.size != 0)
        .map(|e| e.addr.saturating_add(e.size).min(limit))
        .filter(|&end| end > 0)
        .max()?;
    Some((0, end & !0xFFF))
}

/// Every reserved entry that is no memory ([`for_each_memory`]): registers the firmware says are at a fixed place.
pub fn for_each_fixed(map: &[MemEntry], mut f: impl FnMut(u64, u64)) {
    for e in map.iter().filter(|e| e.kind == E820_RESERVED && e.size != 0) {
        let mut memory = false;
        for_each_memory(map, |base, _| memory |= base == e.addr);
        if !memory {
            f(e.addr, e.size);
        }
    }
}

/// Every entry that is memory, whoever owns it: RAM, the ACPI tables, bad RAM, and what the firmware took out of RAM (SMRAM, a
/// graphics carve-out), which is reserved and touches one of those. Any other reserved entry is a fixed device's registers.
pub fn for_each_memory(map: &[MemEntry], mut f: impl FnMut(u64, u64)) {
    let end = |e: &MemEntry| e.addr.saturating_add(e.size);
    let is_memory = |e: &MemEntry| e.size != 0 && matches!(e.kind, E820_RAM | E820_ACPI | E820_NVS | E820_UNUSABLE);
    let carved = |r: &MemEntry| {
        r.size != 0 && map.iter().any(|e| is_memory(e) && e.addr <= end(r) && r.addr <= end(e))
    };
    for e in map.iter().filter(|e| is_memory(e) || carved(e)) {
        f(e.addr, e.size);
    }
}

/// Page-aligned gaps, in address order. Overlaps and an unsorted map are fine.
pub fn for_each_hole(map: &[MemEntry], end: u64, mut f: impl FnMut(u64, u64)) {
    // A partial page of RAM cannot be used. The map is tiny and unsorted, so insertion sort is enough.
    let mut ram = [(0u64, 0u64); MAX_MEM_ENTRIES];
    let mut n = 0;
    for e in map.iter().filter(|e| e.kind == E820_RAM) {
        let s = (e.addr + 0xFFF) & !0xFFF;
        let t = e.addr.saturating_add(e.size) & !0xFFF;
        if t <= s || n == MAX_MEM_ENTRIES {
            continue;
        }
        let mut i = n;
        while i > 0 && ram[i - 1].0 > s {
            ram[i] = ram[i - 1];
            i -= 1;
        }
        ram[i] = (s, t);
        n += 1;
    }
    let mut cursor = 0u64;
    for &(s, t) in &ram[..n] {
        if s >= end {
            break;
        }
        if s > cursor {
            f(cursor, s - cursor);
        }
        cursor = cursor.max(t);
    }
    if cursor < end {
        f(cursor, end - cursor);
    }
}

/// Holes with the `keep` ranges removed. A hole split by `keep` comes out as two.
pub fn for_each_hole_except(map: &[MemEntry], end: u64, keep: &[(u64, u64)], mut f: impl FnMut(u64, u64)) {
    for_each_hole(map, end, |s, l| cut(s, s + l, keep, &mut f));
}

/// The first overlap splits the hole. Earlier `keep` ranges miss both pieces.
fn cut(s: u64, e: u64, keep: &[(u64, u64)], f: &mut impl FnMut(u64, u64)) {
    let hit = keep.iter().position(|&(ks, kl)| kl != 0 && ks < e && s < ks.saturating_add(kl));
    let Some(i) = hit else {
        if s < e {
            f(s, e - s);
        }
        return;
    };
    let (ks, ke) = (keep[i].0, keep[i].0.saturating_add(keep[i].1));
    if s < ks {
        cut(s, ks, &keep[i + 1..], f);
    }
    if ke < e {
        cut(ke, e, &keep[i + 1..], f);
    }
}

/// Whole pages the map calls ACPI NVS, less any page a RAM entry or a `keep` range touches: what AML of the firmware's may write.
pub fn for_each_nvs(map: &[MemEntry], keep: &[(u64, u64)], mut f: impl FnMut(u64, u64)) {
    for e in map.iter().filter(|e| e.kind == E820_NVS) {
        let (Some(start), Some(end)) = (e.addr.checked_add(0xFFF), e.addr.checked_add(e.size)) else { continue };
        clear_of_ram(map, start & !0xFFF, end & !0xFFF, &mut |s, l| cut_pages(s, s + l, keep, &mut f));
    }
}

fn clear_of_ram(map: &[MemEntry], s: u64, e: u64, f: &mut impl FnMut(u64, u64)) {
    if s >= e {
        return;
    }
    let mut ram = map.iter().filter(|r| r.kind == E820_RAM && r.size != 0).map(|r| pages(r.addr, r.size));
    let Some((rs, re)) = ram.find(|&(rs, re)| rs < e && s < re) else { return f(s, e - s) };
    clear_of_ram(map, s, rs, f);
    clear_of_ram(map, re, e, f);
}

fn cut_pages(s: u64, e: u64, keep: &[(u64, u64)], f: &mut impl FnMut(u64, u64)) {
    if s >= e {
        return;
    }
    let mut kept = keep.iter().filter(|k| k.1 != 0).map(|&(base, size)| pages(base, size));
    let Some((ks, ke)) = kept.find(|&(ks, ke)| ks < e && s < ke) else { return f(s, e - s) };
    cut_pages(s, ks, keep, f);
    cut_pages(ke, e, keep, f);
}

/// The pages `base..base + size` touches, `(start, end)`.
fn pages(base: u64, size: u64) -> (u64, u64) {
    (base & !0xFFF, base.saturating_add(size).checked_add(0xFFF).map_or(!0xFFF, |e| e & !0xFFF))
}

pub fn is_ram(map: &[MemEntry], pa: u64, len: u64) -> bool {
    map.iter().any(|e| e.kind == E820_RAM && e.addr <= pa && pa.saturating_add(len) <= e.addr.saturating_add(e.size))
}

/// Any byte of `[pa, pa + len)` is RAM the kernel uses.
pub fn touches_ram(map: &[MemEntry], pa: u64, len: u64) -> bool {
    map.iter().any(|e| e.kind == E820_RAM && e.addr < pa.saturating_add(len) && pa < e.addr.saturating_add(e.size))
}

/// A 4 KiB RAM page under 1 MiB and above the IVT/BDA. A non-zero `want` is used only when it passes the same checks.
pub fn pick_trampoline(map: &[MemEntry], avoid: &[(u64, u64)], want: u64) -> Option<u64> {
    let ok = |pa: u64| {
        pa & 0xFFF == 0
            && pa >= 0x1000
            && pa + 0x1000 <= 0x10_0000
            && is_ram(map, pa, 0x1000)
            && !avoid.iter().any(|&(s, l)| l != 0 && s < pa + 0x1000 && pa < s.saturating_add(l))
    };
    if want != 0 {
        return if ok(want) { Some(want) } else { None };
    }
    let mut pa = 0x9_F000u64;
    while pa >= 0x1000 {
        if ok(pa) {
            return Some(pa);
        }
        pa -= 0x1000;
    }
    None
}

/// Lowest address that fits. The PMM reserves every byte below the end of its descriptors.
pub fn pick_pmm_floor(map: &[MemEntry], avoid: &[(u64, u64)], bytes: u64, min: u64) -> Option<u64> {
    let up = |a: u64| (a.saturating_add(0xFFF)) & !0xFFF;
    let fits = |a: u64| {
        a >= min
            && is_ram(map, a, bytes)
            && !avoid.iter().any(|&(s, l)| l != 0 && s < a.saturating_add(bytes) && a < s.saturating_add(l))
    };
    let starts = map.iter().filter(|e| e.kind == E820_RAM).map(|e| up(e.addr));
    let ends = avoid.iter().map(|&(s, l)| up(s.saturating_add(l)));
    core::iter::once(up(min)).chain(starts).chain(ends).filter(|&a| fits(a)).min()
}

/// `virtio_mmio.device=<size>@<base>:<irq>[:<id>]`. QEMU's microvm appends these when it boots with ACPI off.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioMmio {
    pub base: u64,
    pub size: u64,
    pub gsi: u32,
}


fn parse_num(s: &[u8]) -> Option<u64> {
    let (digits, radix) = match s {
        [b'0', b'x' | b'X', rest @ ..] => (rest, 16),
        _ => (s, 10),
    };
    if digits.is_empty() {
        return None;
    }
    let mut v: u64 = 0;
    for &c in digits {
        let d = (c as char).to_digit(radix)? as u64;
        v = v.checked_mul(radix as u64)?.checked_add(d)?;
    }
    Some(v)
}

/// Optional K/M/G suffix, same rule as Linux `memparse`.
fn parse_size(s: &[u8]) -> Option<u64> {
    let (num, shift) = match s.last()? {
        b'k' | b'K' => (&s[..s.len() - 1], 10),
        b'm' | b'M' => (&s[..s.len() - 1], 20),
        b'g' | b'G' => (&s[..s.len() - 1], 30),
        _ => (s, 0),
    };
    parse_num(num)?.checked_mul(1u64 << shift)
}


pub fn parse_virtio_mmio_value(v: &[u8]) -> Option<VirtioMmio> {
    let at = v.iter().position(|&c| c == b'@')?;
    let size = parse_size(&v[..at])?;
    let rest = &v[at + 1..];
    let colon = rest.iter().position(|&c| c == b':')?;
    let base = parse_num(&rest[..colon])?;
    let irq_part = &rest[colon + 1..];
    let irq_end = irq_part.iter().position(|&c| c == b':').unwrap_or(irq_part.len());
    let gsi = parse_num(&irq_part[..irq_end])?;
    if size == 0 || base == 0 || gsi > u32::MAX as u64 {
        return None;
    }
    Some(VirtioMmio { base, size, gsi: gsi as u32 })
}

/// `(stored, malformed)`. Entries that do not fit in `out` are dropped. A NUL ends the line.
pub fn parse_virtio_mmio(cmdline: &[u8], out: &mut [VirtioMmio]) -> (usize, usize) {
    const KEY: &[u8] = b"virtio_mmio.device=";
    let end = cmdline.iter().position(|&c| c == 0).unwrap_or(cmdline.len());
    let (mut n, mut bad) = (0, 0);
    for tok in cmdline[..end].split(|&c| c == b' ' || c == b'\t' || c == b'\n') {
        if let Some(v) = tok.strip_prefix(KEY) {
            match parse_virtio_mmio_value(v) {
                Some(d) if n < out.len() => {
                    out[n] = d;
                    n += 1;
                }
                Some(_) => {}
                None => bad += 1,
            }
        }
    }
    (n, bad)
}

/// `(first GSI, transports)` for QEMU's microvm. A second IOAPIC (GSI base 24) has 24 lines. ACPI with one IOAPIC uses GSIs 16..23. No ACPI uses GSIs 5..12.
pub const fn microvm_virtio_layout(acpi: bool, second_ioapic: bool) -> (u32, usize) {
    if second_ioapic {
        (24, 24)
    } else if acpi {
        (16, 8)
    } else {
        (5, 8)
    }
}
