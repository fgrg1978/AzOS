// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The Linux driver server keeps its loaded modules in its data, not on its
//! stack: an `Option<LxModule>` is about 2 KiB, so a list of them as a local
//! overflowed the server's default stack the moment it loaded past the test
//! module, and the manager restarted it until it gave up.

const LXSRV: &str = include_str!("../../../../userspace/services/lxsrv/src/main.rs");

/// The lines of `src` that make an array of loaded modules a local.
fn local_module_arrays(src: &str) -> Vec<&str> {
    src.lines().map(str::trim).filter(|l| l.starts_with("let") && l.contains("[Option<LxModule>;")).collect()
}

/// **The server's loaded modules are not a local.** Canary
/// `lxsrv-stack-mods-canary`: the server's source gains the old local, and
/// the check must find it.
#[test]
fn the_servers_loaded_modules_are_not_a_stack_local() {
    let old = "    let mut mods: [Option<LxModule>; MAX_LIST] = core::array::from_fn(|_| None);\n";
    let src = if cfg!(feature = "lxsrv-stack-mods-canary") { format!("{LXSRV}{old}") } else { LXSRV.to_string() };
    assert_eq!(local_module_arrays(&src), Vec::<&str>::new(), "lxsrv keeps loaded modules on its stack");
    assert!(src.contains("static MODS: sys::Lock<[Option<LxModule>; MAX_LIST]>"), "lxsrv no longer keeps its loaded modules in a static");
    assert_eq!(local_module_arrays(old), [old.trim()], "the check misses the shape it guards against");
}
