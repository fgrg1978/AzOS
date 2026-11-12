// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The text of each module as the server leaves it just before
//! `DOMAIN_MODULE_MAP_X`: the same planner, loader and resolution order as
//! `userspace/services/lxsrv`, run on the host. `tools/build/module_hashes.py`
//! hashes the result into the kernel's `MODULE_POSTRELOC` table (Kconfig
//! `LX_MODULE_POSTRELOC_DIGEST`); the tests below the same crate tamper with it.
//!
//! The resolution is the server's: LXTEST.KO resolves only the server's two
//! test exports, any other module the `__ksymtab` of the modules its
//! `depends=` names and then the host ABI.

use azos_lx_loader::{Isa, Loaded, Module, Placement, Window};
use std::collections::BTreeMap;

/// The page the kernel flips and the server maps by: Kconfig `PAGE_SHIFT`.
pub const PAGE: u64 = 1 << azos_limits::PAGE_SHIFT;
const TEST_EXPORTS: [&str; 2] = ["lx_test_log", "lx_test_mix"];
const TEST_MODULE: &str = "LXTEST.KO";

/// One module as it stands before MAP_X.
pub struct Built {
    pub name: String,
    pub text_base: u64,
    /// Page-rounded, as the server passes it to MAP_X.
    pub text_len: u64,
    pub data_base: u64,
    pub data_len: u64,
    pub text: Vec<u8>,
}

impl Built {
    pub fn digest(&self) -> [u8; 32] {
        crate::module_postreloc::digest(self.text.chunks(PAGE as usize))
    }
}

/// The function and object symbols of an ELF64 little-endian executable's
/// `.symtab`: name -> value. Mapping and section symbols are not what a module
/// imports. A global or weak definition wins over locals (LTO makes a
/// library's `memcpy` local), and a name defined at two addresses with
/// nothing global to decide is refused rather than guessed.
pub fn elf_symbols(b: &[u8]) -> Result<BTreeMap<Vec<u8>, u64>, String> {
    let rd = |o: usize, n: usize| -> Result<u64, String> {
        let s = b.get(o..o + n).ok_or("truncated ELF")?;
        Ok(s.iter().rev().fold(0u64, |a, &x| (a << 8) | x as u64))
    };
    if b.get(..4) != Some(b"\x7fELF") || b.get(4) != Some(&2) || b.get(5) != Some(&1) {
        return Err("not an ELF64 little-endian file".into());
    }
    let (shoff, shentsize, shnum) = (rd(0x28, 8)? as usize, rd(0x3a, 2)? as usize, rd(0x3c, 2)? as usize);
    let sh = |i: usize, off: usize, n: usize| rd(shoff + i * shentsize + off, n);
    let mut found: BTreeMap<Vec<u8>, (u64, bool, bool)> = BTreeMap::new(); // value, global, ambiguous
    for i in 0..shnum {
        if sh(i, 4, 4)? != 2 {
            continue;
        }
        let (off, size, link) = (sh(i, 0x18, 8)? as usize, sh(i, 0x20, 8)? as usize, sh(i, 0x28, 4)? as usize);
        let stroff = sh(link, 0x18, 8)? as usize;
        for k in 0..size / 24 {
            let e = off + k * 24;
            let name_at = stroff + rd(e, 4)? as usize;
            let tail = b.get(name_at..).ok_or("bad symbol name")?;
            let len = tail.iter().position(|&c| c == 0).ok_or("unterminated symbol name")?;
            let (kind, bind) = (b[e + 4] & 0xf, b[e + 4] >> 4);
            if len == 0 || rd(e + 6, 2)? == 0 || !(kind == 1 || kind == 2) {
                continue;
            }
            let (value, global) = (rd(e + 8, 8)?, bind == 1 || bind == 2);
            let slot = found.entry(tail[..len].to_vec()).or_insert((value, global, false));
            if *slot == (value, global, false) {
                continue;
            }
            match (global, slot.1) {
                (true, false) => *slot = (value, true, false),
                (false, true) => {}
                _ if slot.0 == value => {}
                _ => slot.2 = true,
            }
        }
    }
    let mut out = BTreeMap::new();
    for (name, (value, _, ambiguous)) in found {
        if ambiguous {
            return Err(format!("symbol {} is defined at two addresses", String::from_utf8_lossy(&name)));
        }
        out.insert(name, value);
    }
    Ok(out)
}

/// The volume name of the module a `depends=` entry names: `xz_dec` is
/// `XZ_DEC.KO` (`tools/build/lx_module_map.py` reads them the same way).
pub fn dependency_name(dep: &str) -> String {
    format!("{}.KO", dep.to_ascii_uppercase().replace('-', "_"))
}

/// The modules a module's `depends=` names, as volume names.
pub fn dependencies(m: &Module) -> Vec<String> {
    let all = m.modinfo(b"depends").map(|d| String::from_utf8_lossy(d).into_owned()).unwrap_or_default();
    all.split(',').filter(|d| !d.is_empty()).map(dependency_name).collect()
}

/// One slot per module of `mods`, in order, by the planner's rule: where a
/// module goes whatever subset of the set a server loads
/// ([`azos_lx_loader::Window::place_in`]).
pub fn plan_slots(isa: Isa, win_base: u64, win_size: u64, mods: &[(String, Vec<u8>)]) -> Result<Vec<(String, Placement)>, String> {
    let mut window = Window::new(win_base, win_size, PAGE).map_err(|e| format!("window: {e:?}"))?;
    let mut out = Vec::new();
    for (name, obj) in mods {
        let m = Module::parse(obj, Some(isa)).map_err(|e| format!("{name}: {e:?}"))?;
        let at = window.place(&m.layout().map_err(|e| format!("{name}: {e:?}"))?).map_err(|e| format!("{name}: {e:?}"))?;
        out.push((name.clone(), at));
    }
    Ok(out)
}

/// Load `mods` (name, object) in the server's order into the module window
/// `[win_base, win_base + win_size)`, resolving against `server` (the
/// server image's symbols) and `host_abi` (the names HOST_ABI lists). Each
/// module takes its slot from `slots` when given, else the next free place.
/// An import resolves against the exports of the modules the module's
/// `depends=` names (which must be loaded before it), then the host ABI.
pub fn build(
    isa: Isa,
    win_base: u64,
    win_size: u64,
    mods: &[(String, Vec<u8>)],
    server: &BTreeMap<Vec<u8>, u64>,
    host_abi: &[String],
    slots: Option<&[(String, Placement)]>,
) -> Result<Vec<Built>, String> {
    let sym = |n: &[u8]| server.get(n).copied();
    let abi = |n: &[u8]| host_abi.iter().any(|h| h.as_bytes() == n).then(|| sym(n)).flatten();
    let mut window = Window::new(win_base, win_size, PAGE).map_err(|e| format!("window: {e:?}"))?;
    let mut out = Vec::new();
    let mut loaded: BTreeMap<String, (Loaded, Vec<u8>)> = BTreeMap::new();
    for (name, obj) in mods {
        let m = Module::parse(obj, Some(isa)).map_err(|e| format!("{name}: {e:?}"))?;
        let layout = m.layout().map_err(|e| format!("{name}: {e:?}"))?;
        let p = match slots {
            Some(s) => {
                let slot = s.iter().find(|(n, _)| n == name).ok_or(format!("{name}: no slot"))?;
                window.place_in(&slot.1, &layout)
            }
            None => window.place(&layout),
        }
        .map_err(|e| format!("{name}: {e:?}"))?;
        let deps = dependencies(&m);
        if let Some(d) = deps.iter().find(|d| !loaded.contains_key(*d)) {
            return Err(format!("{name} depends on {d}, which is not loaded before it"));
        }
        let (mut text, mut data) = (vec![0u8; p.text_len as usize], vec![0u8; p.data_len as usize]);
        let resolve = &mut |n: &[u8]| -> Option<u64> {
            if name == TEST_MODULE {
                return TEST_EXPORTS.iter().any(|t| t.as_bytes() == n).then(|| sym(n)).flatten();
            }
            deps.iter().find_map(|d| loaded.get(d).and_then(|(l, bytes)| l.export(bytes, n))).or_else(|| abi(n))
        };
        let ld = m.load(&mut text, p.text_base, &mut data, p.data_base, resolve).map_err(|e| format!("{name}: {e:?}"))?;
        loaded.insert(name.clone(), (ld, data));
        out.push(Built { name: name.clone(), text_base: p.text_base, text_len: p.text_len, data_base: p.data_base, data_len: p.data_len, text });
    }
    Ok(out)
}
