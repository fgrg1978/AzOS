// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `az_bind <isa> <object> <name> <window base> <window size> <page>`: the
//! binding record of a module object (`azos_azmod::binding`), in hex on
//! stdout, for `tools/build/az_module.py` to put in front of the object
//! before it signs. Each slot is placed and relocated by the same code a host
//! loads with (`azos_azmod::bind_slot`), so the digests are the ones the
//! kernel compares at DOMAIN_MODULE_MAP_X. A module that allows the kernel
//! must have the same text in every slot (the kernel loads it elsewhere).

use azos_azmod::binding::{Binding, Slot, SLOTS};
use azos_lx_loader::Isa;

fn num(s: &str) -> u64 {
    let t = s.trim_start_matches("0x");
    u64::from_str_radix(t, if t.len() < s.len() { 16 } else { 10 }).unwrap_or_else(|_| die(&format!("not a number: {s}")))
}

fn die(why: &str) -> ! {
    eprintln!("az_bind: {why}");
    std::process::exit(2)
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() != 6 {
        die("usage: az_bind <riscv64|aarch64|x86_64> <object> <name> <window base> <window size> <page>");
    }
    let isa = match a[0].as_str() {
        "riscv64" => Isa::Riscv64,
        "aarch64" => Isa::Aarch64,
        "x86_64" => Isa::X86_64,
        other => die(&format!("unknown ISA {other}")),
    };
    let obj = std::fs::read(&a[1]).unwrap_or_else(|e| die(&format!("{}: {e}", a[1])));
    let window = (num(&a[3]), num(&a[4]), num(&a[5]));
    let mut slots = [Slot::EMPTY; SLOTS];
    for (i, s) in slots.iter_mut().enumerate() {
        let (mut text, mut data) = (vec![0u8; window.1 as usize / SLOTS], vec![0u8; window.1 as usize / SLOTS]);
        *s = azos_azmod::bind_slot(&obj, isa, window, i, &mut text, &mut data).unwrap_or_else(|e| die(&format!("slot {i}: {e:?}")));
    }
    // A module the kernel may load runs where its slots' text is the same:
    // relocated anywhere else, as far from its data, it must still match.
    let kernel = azos_azmod::admit(&obj, isa, azos_drvkit::az::place::KERNEL, u32::MAX).is_ok();
    if kernel && slots.iter().any(|s| s.digest != slots[0].digest) {
        die("the text differs between slots: not relative to itself and its data, so ring 0 would refuse it");
    }
    let page = u32::try_from(window.2).unwrap_or_else(|_| die("page size"));
    let b = Binding::new(a[2].as_bytes(), page, slots).unwrap_or_else(|| die("module name"));
    println!("{}", b.encode().iter().map(|x| format!("{x:02x}")).collect::<String>());
}
