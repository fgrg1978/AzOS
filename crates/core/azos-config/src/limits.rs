// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The build scripts of `azos_limits` and its group crates: the configuration
//! resolved by `tools/build/limits_split.py`. A group crate watches only
//! `<config>.limits/<group>.config` when the build wrote it; without it core holds everything.

use crate::{emit_consts, parse_config, parse_config_text, ConfigMap};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// `KCONFIG_CONFIG`, else `<root>/.config`, read at run time: cargo reuses a
/// build-script binary another checkout compiled into a shared target dir.
pub fn config_path(root: &Path) -> PathBuf {
    println!("cargo:rerun-if-env-changed=KCONFIG_CONFIG");
    env::var_os("KCONFIG_CONFIG").map(PathBuf::from).unwrap_or_else(|| root.join(".config"))
}

/// The directory of per-group files beside `config`.
pub fn split_dir(config: &Path) -> PathBuf {
    let mut s = config.as_os_str().to_owned();
    s.push(".limits");
    PathBuf::from(s)
}

fn splitter(root: &Path, args: &[&OsStr]) -> std::process::Output {
    let script = root.join("tools/build/limits_split.py");
    Command::new("python3")
        .arg(&script)
        .args(args)
        .env("AZOS_LIMITS_ROOT", root)
        .output()
        .unwrap_or_else(|e| panic!("azos_limits: cannot run python3 {}: {e}", script.display()))
}

/// limits_split.py's resolved lines; its `# rerun-if-changed:` lines become cargo's.
fn resolved(root: &Path, args: &[&OsStr]) -> ConfigMap {
    let out = splitter(root, args);
    if !out.status.success() {
        panic!("azos_limits: limits_split.py failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut body = String::new();
    for line in text.lines() {
        match line.strip_prefix("# rerun-if-changed: ") {
            Some(p) => println!("cargo:rerun-if-changed={p}"),
            None => {
                body.push_str(line);
                body.push('\n');
            }
        }
    }
    parse_config_text(&body).unwrap_or_else(|e| panic!("azos_limits: limits_split.py output: {e}"))
}

/// The whole configuration with the symbols it leaves out filled in.
pub fn resolve(root: &Path, config: &Path) -> ConfigMap {
    println!("cargo:rerun-if-changed={}", config.display());
    resolved(root, &[OsStr::new("resolve"), config.as_os_str()])
}

/// One group of the configuration, filled in as [`resolve`] does (without a split: all of it in core).
pub fn group(root: &Path, config: &Path, name: &str) -> ConfigMap {
    let dir = split_dir(config);
    if dir.is_dir() {
        let p = dir.join(format!("{name}.config"));
        println!("cargo:rerun-if-changed={}", p.display());
        let text = fs::read_to_string(&p).unwrap_or_else(|e| {
            panic!("azos_limits: {}: {e}; rewrite it with `python3 tools/build/limits_split.py write {}`",
                   p.display(), config.display())
        });
        return parse_config_text(&text).unwrap_or_else(|e| panic!("azos_limits: {}: {e}", p.display()));
    }
    println!("cargo:rerun-if-changed={}", config.display());
    resolved(root, &[OsStr::new("resolve"), config.as_os_str(), OsStr::new(name)])
}

/// Fails the build when the per-group files do not match `config`, after
/// rewriting them: the group crates of this build read the old ones.
pub fn check_split(root: &Path, config: &Path) {
    if !split_dir(config).is_dir() {
        return;
    }
    let out = splitter(root, &[OsStr::new("check"), config.as_os_str()]);
    if !out.status.success() {
        panic!("azos_limits: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
}

/// `names` for another build script: from (and watching) the group files
/// that hold them, else the configuration as written; `None` without one.
pub fn lookup(root: &Path, names: &[&str]) -> Option<ConfigMap> {
    let config = config_path(root);
    let dir = split_dir(&config);
    if !dir.is_dir() {
        println!("cargo:rerun-if-changed={}", config.display());
        if !config.exists() {
            return None;
        }
        let all = parse_config(config.to_str()?)
            .unwrap_or_else(|e| panic!("azos_limits: cannot read {}: {e}", config.display()));
        return Some(all.into_iter().filter(|(k, _)| names.contains(&k.as_str())).collect());
    }
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("azos_limits: {}: {e}", dir.display()))
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension() == Some(OsStr::new("config")))
        .collect();
    files.sort();
    let mut out = ConfigMap::new();
    let mut read = Vec::new();
    for f in &files {
        let text = fs::read_to_string(f).unwrap_or_else(|e| panic!("azos_limits: {}: {e}", f.display()));
        let m = parse_config_text(&text).unwrap_or_else(|e| panic!("azos_limits: {}: {e}", f.display()));
        let before = out.len();
        out.extend(m.into_iter().filter(|(k, _)| names.contains(&k.as_str())));
        if out.len() > before {
            read.push(f);
        }
    }
    // A name no group holds may appear in any of them later.
    let watch = if names.iter().all(|n| out.contains_key(*n)) { read } else { files.iter().collect() };
    for f in watch {
        println!("cargo:rerun-if-changed={}", f.display());
    }
    Some(out)
}

/// The build script of the group crate `name`, whose manifest directory is
/// `root_rel` below the workspace root: `generated.rs` in OUT_DIR.
pub fn build_group(name: &str, root_rel: &str) {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"));
    let root = manifest.join(root_rel);
    let config = config_path(&root);
    let dest = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR")).join("generated.rs");
    if !config.exists() {
        println!("cargo:rerun-if-changed={}", config.display());
        println!("cargo:warning=azos_limits_{name}: no configuration at {}: emitting no constants", config.display());
        fs::write(&dest, "// GENERATED: the configuration was absent at build time.\n")
            .unwrap_or_else(|e| panic!("could not write {}: {e}", dest.display()));
        return;
    }
    let cfg = group(&root, &config, name);
    let mut out = format!("// GENERATED by crates/core/azos-config: the `{name}` group of the configuration. DO NOT EDIT.\n\n");
    emit_consts(&cfg, &mut out);
    emit_kheap_slab_classes(&cfg, &mut out);
    if cfg.keys().any(|k| k.starts_with("PRESET_")) {
        emit_preset_prompt(&cfg, &mut out);
    }
    fs::write(&dest, &out).unwrap_or_else(|e| panic!("could not write {}: {e}", dest.display()));
}

fn get_u64(cfg: &ConfigMap, key: &str) -> Option<u64> {
    let val = cfg.get(key)?;
    match val.strip_prefix("0x").or_else(|| val.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => val.parse().ok(),
    }
}

/// `KHEAP_SLAB_CLASS_LIST`: KHEAP_SLAB_CLASSES trimmed to KHEAP_SLAB_MAX_CLASS,
/// checked here as a Kconfig `string` has no range.
pub fn emit_kheap_slab_classes(cfg: &ConfigMap, out: &mut String) {
    let Some(raw) = cfg.get("KHEAP_SLAB_CLASSES") else { return };
    let raw = raw.trim_matches('"');
    let max = get_u64(cfg, "KHEAP_SLAB_MAX_CLASS").unwrap_or(4096);
    let mut list: Vec<u64> = Vec::new();
    for tok in raw.split(|c: char| c == ' ' || c == ',').filter(|t| !t.is_empty()) {
        let v: u64 = tok.parse().unwrap_or_else(|_| {
            panic!("validation FAIL: KHEAP_SLAB_CLASSES: '{tok}' is not a number (\"{raw}\").")
        });
        if !(8..=4096).contains(&v) || v % 8 != 0 {
            panic!("validation FAIL: KHEAP_SLAB_CLASSES: {v} is not a multiple of 8 in 8..=4096.");
        }
        if list.last().is_some_and(|&p| v <= p) {
            panic!("validation FAIL: KHEAP_SLAB_CLASSES must ascend strictly (\"{raw}\").");
        }
        list.push(v);
    }
    list.retain(|&v| v <= max);
    if list.is_empty() || list.len() > 16 {
        panic!("validation FAIL: KHEAP_SLAB_CLASSES (\"{raw}\") leaves {} classes at or under \
                KHEAP_SLAB_MAX_CLASS ({max}); 1 to 16 are allowed.", list.len());
    }
    if let Some(sb) = get_u64(cfg, "KHEAP_SLAB_BYTES") {
        if !sb.is_power_of_two() {
            panic!("validation FAIL: KHEAP_SLAB_BYTES ({sb}) is not a power of two.");
        }
    }
    let items: Vec<String> = list.iter().map(|v| v.to_string()).collect();
    out.push_str(&format!(
        "/// KHEAP_SLAB_CLASSES at or under KHEAP_SLAB_MAX_CLASS (limits build.rs).\n\
         pub const KHEAP_SLAB_CLASS_LIST: &[usize] = &[{}];\n",
        items.join(", ")
    ));
}

/// `PRESET_PROMPT`: the PRESET choice (config/axes/Kconfig.preset) as the name
/// its fragment has (config/fragments/presets/<name>.frag), then `> `: the
/// recovery console's prompt.
pub fn emit_preset_prompt(cfg: &ConfigMap, out: &mut String) {
    let on: Vec<String> = cfg
        .iter()
        .filter(|(k, v)| k.starts_with("PRESET_") && v.as_str() == "y")
        .map(|(k, _)| k["PRESET_".len()..].to_lowercase())
        .collect();
    let [name] = on.as_slice() else {
        panic!("validation FAIL: exactly one PRESET_* must be y, found {on:?}. \
                Fix: `python3 -m olddefconfig`.");
    };
    out.push_str(&format!(
        "/// The recovery console's prompt: the PRESET choice in lower case, then `> ` (limits build.rs).\n\
         pub const PRESET_PROMPT: &str = \"{name}> \";\n"
    ));
}
