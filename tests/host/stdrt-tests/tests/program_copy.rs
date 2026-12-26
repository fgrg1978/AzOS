// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A `std` program holds the runtime crates twice: what the two copies share, and what a program must link.

#[test]
fn startup_symbols_are_shared() {
    for (src, symbol, shared) in [
        (include_str!("../../../../crates/core/rt-core/src/startup.rs"), "azos_startup_state_1", "SHARED_STATE"),
        (include_str!("../../../../crates/core/libsys/src/pipe.rs"), "azos_pipe_table_2", "SHARED_TABLE"),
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
