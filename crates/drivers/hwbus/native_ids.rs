// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The native id lines an image keeps (`<driver> <selector> [boot]
//! [if=A|B]` in each hwbus.ids; a line whose symbols are all off is left out)
//! and a selector's Rust literal, for this crate's build script and a foreign
//! environment's, which refuses an id the native table holds.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::pattern::{Pattern, ANY};

pub struct Native {
    pub pattern: String,
    pub driver: String,
    pub boot: bool,
    pub origin: String,
}

pub fn lit(p: &Pattern<'_>) -> String {
    let f = |v: u32| if v == ANY { "crate::pattern::ANY".to_string() } else { format!("{v:#x}") };
    match p {
        Pattern::Pci { vendor, device, class, class_mask } => format!(
            "Pattern::Pci {{ vendor: {}, device: {}, class: {:#x}, class_mask: {:#x} }}",
            f(*vendor), f(*device), class, class_mask
        ),
        Pattern::Dt(s) => format!("Pattern::Dt({s:?})"),
        Pattern::Virtio(id) => format!("Pattern::Virtio({id})"),
    }
}

/// Only the `if=` symbols, so a change to any other option leaves the tables fresh.
fn config(root: &Path, files: &[PathBuf]) -> Option<BTreeMap<String, String>> {
    let mut names: Vec<String> = Vec::new();
    for f in files {
        for line in fs::read_to_string(f).unwrap().lines() {
            for tok in line.split('#').next().unwrap().split_whitespace() {
                if let Some(syms) = tok.strip_prefix("if=") {
                    names.extend(syms.split('|').map(str::to_string));
                }
            }
        }
    }
    names.sort();
    names.dedup();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    azos_config::limits::lookup(root, &names).map(|m| m.into_iter().collect())
}

pub fn read(root: &Path) -> Vec<Native> {
    let files = crate::id_files::id_files(root).unwrap_or_else(|e| panic!("azos_hwbus: {e}"));
    let cfg = config(root, &files);
    let mut native: Vec<Native> = Vec::new();
    for f in &files {
        let text = fs::read_to_string(f).unwrap();
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap().trim();
            if line.is_empty() {
                continue;
            }
            let origin = format!("{}:{}", f.strip_prefix(root).unwrap().display(), n + 1);
            let mut it = line.split_whitespace();
            let (driver, selector) = match (it.next(), it.next()) {
                (Some(d), Some(s)) => (d, s),
                _ => panic!("azos_hwbus: {origin}: want `<driver> <selector> [if=SYMBOL]`"),
            };
            let mut keep = true;
            let mut boot = false;
            for opt in it {
                if opt == "boot" {
                    boot = true;
                    continue;
                }
                let Some(sym) = opt.strip_prefix("if=") else {
                    panic!("azos_hwbus: {origin}: unknown option {opt:?} (boot, if=SYMBOL)");
                };
                if let Some(cfg) = &cfg {
                    keep &= sym.split('|').any(|s| cfg.get(s).is_some_and(|v| v == "y"));
                }
            }
            if Pattern::parse(selector).is_none() {
                panic!("azos_hwbus: {origin}: {selector:?} is not a selector (pci:V:D, pciclass:C:M, dt:S, virtio:N)");
            }
            if keep {
                native.push(Native { pattern: selector.to_string(), driver: driver.to_string(), boot, origin });
            }
        }
    }
    native
}
