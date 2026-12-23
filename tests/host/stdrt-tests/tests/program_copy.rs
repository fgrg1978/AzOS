// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A `std` program holds the runtime crates twice, and its own copy calls through its own vDSO base. The base is one per copy, so the test that moves it has a process of its own.

use azos_abi::ushell::{layout_startup, STARTUP_BLOCK_SIZE};
use azos_abi::vdso::{syscall_entry, user_base, VDSO_CODE_OFFSET, VDSO_SYSCALL_STRIDE, VDSO_USER_BASE};
use azos_rt_core as _;

extern "Rust" {
    fn azos_program_adopt_vdso(startup: usize);
}

/// The symbol `std`'s entry calls moves the calls of the program's copy. Mutant `program-copy-keeps-fixed-vdso`.
#[test]
fn program_copy_takes_the_base() {
    const MOVED: usize = 0x1100_0000;
    let mut block = [0u8; STARTUP_BLOCK_SIZE];
    layout_startup(&mut block, 0x1000, b"", 0, b"", 0, &[], MOVED as u64, 32).expect("a block with no tail");
    assert_eq!(user_base(), VDSO_USER_BASE);
    // SAFETY: the block is alive and readable for the whole call.
    unsafe { azos_program_adopt_vdso(block.as_ptr() as usize) };
    assert_eq!(user_base(), MOVED);
    assert_eq!(syscall_entry(1), MOVED + VDSO_CODE_OFFSET + VDSO_SYSCALL_STRIDE);
}

/// The copy inside `std` calls that symbol, and `std`'s entry runs it before anything else. Mutant `std-entry-forgets-program`.
#[test]
fn std_entry_reaches_the_program() {
    let body = |src: &'static str, f: &str| {
        let from = src.split_once(f).expect("the function").1;
        from.split_once("\n}\n").expect("its end").0
    };
    let adopt = body(include_str!("../../../../crates/core/rt-core/src/startup.rs"), "pub unsafe fn adopt_vdso(");
    let (_, in_std) = adopt.split_once("#[cfg(feature = \"rustc-dep-of-std\")]").expect("the part of std's copy");
    assert!(in_std.contains("crate::program::azos_program_adopt_vdso(a1);"));
    let start = body(include_str!("../../../../crates/core/stdrt/src/start.rs"), "extern \"C\" fn azos_start(");
    let at = |call: &str| start.find(call).unwrap_or_else(|| panic!("no {call}"));
    assert!(at("startup::adopt_vdso(a1)") < at("startup::init(a1"));
    assert!(at("startup::init(a1") < at("main(0"));
}
