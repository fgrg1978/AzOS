// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `postreloc <riscv64|aarch64|x86_64> <server.elf> <HOST_ABI> NAME=module.ko ...`
//!
//! Prints one line per module with text: `NAME text-address text-bytes sha256`,
//! the digest of its text after relocation and rewrite at the address the
//! server places it (`tools/build/module_hashes.py` writes them into the
//! kernel's `MODULE_POSTRELOC` table). The modules are given in the order the
//! server loads them. The window is Kconfig `LX_MODULE_WINDOW_*`.

// The kernel's own digest function and the planner; the tests of the library
// use the rest of what these files hold.
#[allow(dead_code)]
#[path = "../../../../../crates/core/syscall/src/module_postreloc.rs"]
mod module_postreloc;
#[allow(dead_code)]
#[path = "../postreloc.rs"]
mod postreloc;

use azos_lx_loader::Isa;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 4 {
        eprintln!("usage: postreloc <riscv64|aarch64|x86_64> <server.elf> <HOST_ABI> NAME=module.ko ...");
        std::process::exit(2);
    }
    let fail = |e: String| -> ! {
        eprintln!("postreloc: {e}");
        std::process::exit(1)
    };
    let isa = match args[0].as_str() {
        "riscv64" => Isa::Riscv64,
        "aarch64" => Isa::Aarch64,
        "x86_64" => Isa::X86_64,
        other => fail(format!("{other}: no module table for this ISA")),
    };
    let rd = |p: &str| std::fs::read(p).unwrap_or_else(|e| fail(format!("{p}: {e}")));
    let server = postreloc::elf_symbols(&rd(&args[1])).unwrap_or_else(|e| fail(format!("{}: {e}", args[1])));
    let abi: Vec<String> = String::from_utf8_lossy(&rd(&args[2]))
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect();
    let mods: Vec<(String, Vec<u8>)> = args[3..]
        .iter()
        .map(|a| {
            let (n, p) = a.split_once('=').unwrap_or_else(|| fail(format!("expected NAME=path, got {a}")));
            (n.to_string(), rd(p))
        })
        .collect();
    let built = postreloc::build(
        isa,
        azos_limits::LX_MODULE_WINDOW_BASE as u64,
        azos_limits::LX_MODULE_WINDOW_SIZE as u64,
        &mods,
        &server,
        &abi,
    )
    .unwrap_or_else(|e| fail(e));
    for b in built.iter().filter(|b| b.text_len != 0) {
        let hex: String = b.digest().iter().map(|x| format!("{x:02x}")).collect();
        println!("{} {} {} {hex}", b.name, b.text_base, b.text_len);
    }
}
