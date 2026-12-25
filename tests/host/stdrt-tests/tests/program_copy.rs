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

#[test]
fn startup_symbols_are_shared() {
    for (src, symbol, shared) in [
        (include_str!("../../../../crates/core/rt-core/src/startup.rs"), "azos_startup_state_1", "SHARED_STATE"),
        (include_str!("../../../../crates/core/libsys/src/pipe.rs"), "azos_pipe_table_1", "SHARED_TABLE"),
    ] {
        assert!(src.contains("#[cfg_attr(feature = \"rustc-dep-of-std\", linkage = \"weak\")]"));
        assert!(src.contains(&format!("#[export_name = \"{symbol}\"]")));
        assert!(src.contains(&format!("#[link_name = \"{symbol}\"]")));
        assert!(src.contains(&format!("{shared}.")) || src.contains(&format!("&{shared}")));
    }
    for src in [
        include_str!("../../../../crates/core/libsys/src/roles.rs"),
        include_str!("../../../../crates/core/stdrt/src/console.rs"),
    ] {
        assert!(src.contains("azos_rt_core::startup::file_cursor("));
    }
}

#[path = "../../../../userspace/lib/random-hook/src/lib.rs"]
mod hook;

#[test]
fn foreign_buffer_is_initialized() {
    let mut out = [0xffu8; 8];
    // SAFETY: out holds eight writable bytes.
    unsafe { hook::fill_buffer(out.as_mut_ptr(), out.len(), |buf| {
        assert_eq!(buf, &[0; 8]);
        buf.fill(0x5a);
    }) };
    assert_eq!(out, [0x5a; 8]);
    // SAFETY: zero bytes are writable, including at a null pointer.
    unsafe { hook::fill_buffer(core::ptr::null_mut(), 0, |_| panic!("empty")) };
}

#[test]
fn daemons_forbid_unsafe() {
    for src in [
        include_str!("../../../../userspace/services/rpcquic/src/main.rs"),
        include_str!("../../../../userspace/services/sshd/src/main.rs"),
        include_str!("../../../../userspace/services/termd/src/main.rs"),
        include_str!("../../../../userspace/services/companion_client/src/main.rs"),
    ] {
        assert!(src.contains("#![forbid(unsafe_code)]"));
    }
}

#[test]
fn shared_random_hook_is_linked() {
    for src in [
        include_str!("../../../../userspace/services/rpcquic/src/main.rs"),
        include_str!("../../../../userspace/services/sshd/src/main.rs"),
        include_str!("../../../../userspace/services/pkgd/src/main.rs"),
        include_str!("../../../../userspace/lib/tls-probe/src/main.rs"),
    ] {
        assert!(src.contains("extern crate azos_random_hook as _;"));
        assert!(!src.contains("register_custom_getrandom!"));
        assert!(!src.contains("__getrandom_v03_custom"));
    }
}
