// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which modules an admitted device justifies (Kconfig
//! `LX_MODULE_MAP_PER_ID`): the pure half of `DOMAIN_MODULE_VERIFY`'s second
//! rule, beside the digest (`module_tokens.rs`) and the placement
//! (`module_postreloc.rs`).
//!
//! The build writes `MODULE_MAP` (`tools/build/module_hashes.py`): per module
//! its class and its dependencies, dependencies first. The bus knows the leaves
//! an admitted device of a class matched (`Bus::linux_modules_wanted`). A
//! class server may make executable a leaf of its class that a device wants,
//! and the modules those leaves depend on, directly or not; nothing else.
//!
//! No lock and no kernel call, so `tests/host/syscall-tests` pulls this file in
//! with `#[path]`.

/// `(8.3 name, class ("-": no device names the module), dependencies)`.
pub type Row = (&'static str, &'static str, &'static [&'static str]);

/// The class of a module no device names (a base or a library).
pub const SHARED: &str = "-";

/// Rows of `MODULE_MAP` the closure can hold; a longer map justifies nothing
/// (the build refuses one: `tools/build/lx_module_map.py`).
pub const MAX_MODULES: usize = 64;

fn index(map: &[Row], name: &str) -> Option<usize> {
    map.iter().position(|r| r.0 == name)
}

/// The modules `leaves` need, as flags over `map`: each leaf the map lists
/// under `class`, then everything those depend on until nothing is added.
/// `None` for a map longer than [`MAX_MODULES`].
fn closure(map: &[Row], class: &str, leaves: &[&str]) -> Option<[bool; MAX_MODULES]> {
    if map.len() > MAX_MODULES {
        return None;
    }
    let mut need = [false; MAX_MODULES];
    for leaf in leaves {
        if let Some(i) = index(map, leaf).filter(|&i| map[i].1 == class) {
            need[i] = true;
        }
    }
    loop {
        let mut grew = false;
        for i in 0..map.len() {
            if !need[i] {
                continue;
            }
            for dep in map[i].2 {
                if let Some(d) = index(map, dep).filter(|&d| !need[d]) {
                    need[d] = true;
                    grew = true;
                }
            }
        }
        if !grew {
            return Some(need);
        }
    }
}

/// May the server of `class`, whose admitted devices want `leaves`, make
/// `name` executable: it is one of those leaves or something one of them
/// needs.
// The canary feature is the host suite's (`tests/host/syscall-tests`) and the
// kernel's gate canary; no crate that ships declares it.
#[allow(unexpected_cfgs)]
pub fn justified(map: &[Row], class: &str, leaves: &[&str], name: &str) -> bool {
    // Host and gate canary, never in a real build: a module the map lists is
    // admitted whatever the devices say.
    if cfg!(feature = "module-unjustified-canary") {
        return index(map, name).is_some();
    }
    match (closure(map, class, leaves), index(map, name)) {
        (Some(need), Some(i)) => need[i],
        _ => false,
    }
}
