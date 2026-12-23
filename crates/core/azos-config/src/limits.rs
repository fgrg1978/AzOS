// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Build-script helpers for `azos_limits` and the group crates.
//! `tools/build/limits_split.py` resolves the configuration. A group crate
//! watches `<config>.limits/<group>.config` only when the build wrote that
//! file. With no split, core holds every constant.

use crate::{emit_consts, parse_config, parse_config_text, ConfigMap};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// `KCONFIG_CONFIG` if it is set, otherwise `<root>/.config`.
/// Read at run time. Cargo reuses a build-script binary that another checkout
/// compiled into a shared target dir.
pub fn config_path(root: &Path) -> PathBuf {
    println!("cargo:rerun-if-env-changed=KCONFIG_CONFIG");
    env::var_os("KCONFIG_CONFIG").map(PathBuf::from).unwrap_or_else(|| root.join(".config"))
}

/// Per-group files live in `<config>.limits`.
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

/// Text from limits_split.py. `# rerun-if-changed:` lines become cargo directives.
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

/// Whole configuration. Symbols the file left out are filled in.
pub fn resolve(root: &Path, config: &Path) -> ConfigMap {
    println!("cargo:rerun-if-changed={}", config.display());
    resolved(root, &[OsStr::new("resolve"), config.as_os_str()])
}

/// One group, filled in the same way as [`resolve`].
/// With no split, core holds every constant.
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

/// `cfg(limits_split)` for a crate that re-exports two group crates.
/// Without the per-group files, each one only has core's constants, so the
/// second re-export adds nothing.
pub fn emit_split_cfg(root_rel: &str) {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"));
    let config = config_path(&manifest.join(root_rel));
    println!("cargo:rerun-if-changed={}", config.display());
    println!("cargo:rustc-check-cfg=cfg(limits_split)");
    if split_dir(&config).is_dir() {
        println!("cargo:rustc-cfg=limits_split");
    }
}

/// Fail the build when the per-group files disagree with `config`.
/// The checker rewrites them, but this build's group crates already read the old copies.
pub fn check_split(root: &Path, config: &Path) {
    if !split_dir(config).is_dir() {
        return;
    }
    let out = splitter(root, &[OsStr::new("check"), config.as_os_str()]);
    if !out.status.success() {
        panic!("azos_limits: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
}

/// `names` for another build script.
/// Read them from the group files that hold them, and watch those files.
/// With no split, use the configuration as written. `None` when that file is missing.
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
    // A name no group holds yet may land in any of those files later.
    let watch = if names.iter().all(|n| out.contains_key(*n)) { read } else { files.iter().collect() };
    for f in watch {
        println!("cargo:rerun-if-changed={}", f.display());
    }
    Some(out)
}

/// Build script for group crate `name`. The manifest is `root_rel` below the
/// workspace root. Writes `generated.rs` into OUT_DIR.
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

/// `KHEAP_SLAB_CLASS_LIST`: `KHEAP_SLAB_CLASSES` cut at `KHEAP_SLAB_MAX_CLASS`.
/// A Kconfig `string` has no range, so the check lives here.
pub fn emit_kheap_slab_classes(cfg: &ConfigMap, out: &mut String) {
    let Some(raw) = cfg.get("KHEAP_SLAB_CLASSES") else { return };
    let raw = raw.trim_matches('"');
    let max = get_u64(cfg, "KHEAP_SLAB_MAX_CLASS")
        .unwrap_or_else(|| panic!("validation FAIL: KHEAP_SLAB_CLASSES is set but KHEAP_SLAB_MAX_CLASS is not."));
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

/// Recovery-console prompt. The PRESET choice (`config/axes/Kconfig.preset`)
/// is lowercased to its fragment name (`config/fragments/presets/<name>.frag`),
/// then `> ` is appended.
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

/// Why a drone build for a real board is refused, `None` when it is not: its landing holds a fixed throttle and reads no altitude, so the builder says so with `FLIGHT_CONTROL_UNPROVEN`.
pub fn drone_board_refusal(cfg: &ConfigMap) -> Option<&'static str> {
    let on = |key: &str| cfg.get(key).is_some_and(|v| v == "y");
    (on("ROBOT_DRONE") && !on("BOARD_QEMU") && !on("FLIGHT_CONTROL_UNPROVEN")).then_some(
        "a drone for a real board needs FLIGHT_CONTROL_UNPROVEN=y: its landing holds a fixed throttle and reads \
         no altitude, and a lost link has no return flight. Fix: build for QEMU, or read the option's help and set it.",
    )
}

/// Why a drone build is refused for the stops it carries, `None` when it is not.
/// A program and a fault only land a drone, and nothing reads the ground: after a landing the motors turn until a person stops them.
pub fn drone_stop_refusal(cfg: &ConfigMap) -> Option<&'static str> {
    let on = |key: &str| cfg.get(key).is_some_and(|v| v == "y");
    if !on("ROBOT_DRONE") {
        return None;
    }
    if on("GEOFENCE_BREACH_LATCH") {
        return Some(
            "GEOFENCE_BREACH_LATCH=y cuts the motors at the fence, and a drone lands there. Fix: remove it; \
             GEOFENCE_BREACH_LAND is the drone's.",
        );
    }
    (!on("KILL_SWITCH")).then_some(
        "a drone needs the stop pin, a button on the machine: only a person ends a landing, and a radio stop (the \
         receiver's kill switch, the signed stop) is gone with its link. Fix: set KILL_SWITCH=y; it needs BOARD_IO=y.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(pairs: &[(&str, &str)]) -> ConfigMap {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    /// A drone for a real board stops the build until its builder says the flight control is not proven; QEMU and every other robot build freely.
    #[test]
    fn board_drone_needs_its_option() {
        let drone = ("ROBOT_DRONE", "y");
        for board in ["BOARD_VF2", "BOARD_K1", "BOARD_RPI5", "BOARD_GENERIC"] {
            assert!(drone_board_refusal(&cfg(&[drone, (board, "y")])).is_some(), "{board} built a drone unasked");
            assert!(drone_board_refusal(&cfg(&[drone, (board, "y"), ("FLIGHT_CONTROL_UNPROVEN", "n")])).is_some());
            assert_eq!(drone_board_refusal(&cfg(&[drone, (board, "y"), ("FLIGHT_CONTROL_UNPROVEN", "y")])), None);
            assert_eq!(drone_board_refusal(&cfg(&[("ROBOT_WHEELED", "y"), (board, "y")])), None, "{board}");
        }
        assert_eq!(drone_board_refusal(&cfg(&[drone, ("BOARD_QEMU", "y")])), None, "QEMU stays free");
    }

    /// The radio stops do not stand in for the button: they go with the link.
    ///
    /// Mutants `drone-builds-without-pin`, `drone-build-unasked`.
    #[test]
    fn drone_needs_the_stop_pin() {
        let radio = [("RC_INPUT", "y"), ("RC_KILL_CHANNEL", "6"), ("ESTOP_INGRESS", "y"), ("ESTOP_INGRESS_ETH", "y"),
                     ("ESTOP_INGRESS_UDP", "y"), ("ESTOP_INGRESS_UART", "y")];
        for more in [&radio[..0], &radio[..2], &radio[2..], &radio[..]] {
            let mut image = vec![("ROBOT_DRONE", "y")];
            image.extend_from_slice(more);
            let why = drone_stop_refusal(&cfg(&image)).expect("a drone builds with nothing but radio stops");
            assert!(why.contains("KILL_SWITCH=y"), "the message does not say what to set: {why}");
            image.push(("KILL_SWITCH", "y"));
            assert_eq!(drone_stop_refusal(&cfg(&image)), None);
        }
        assert_eq!(drone_stop_refusal(&cfg(&[("ROBOT_WHEELED", "y")])), None, "a ground robot stops itself");
        let build = include_str!("../../limits/build.rs");
        assert!(build.contains("azos_config::limits::drone_stop_refusal(cfg)"), "the build does not ask");
    }

    /// A `.config` edited by hand passes no Kconfig dependency.
    ///
    /// Mutant `drone-builds-with-fence-latch`.
    #[test]
    fn drone_fence_does_not_latch() {
        let latch = ("GEOFENCE_BREACH_LATCH", "y");
        let why = drone_stop_refusal(&cfg(&[("ROBOT_DRONE", "y"), ("KILL_SWITCH", "y"), latch])).expect("a drone falls at its fence");
        assert!(why.contains("GEOFENCE_BREACH_LATCH"), "{why}");
        assert_eq!(drone_stop_refusal(&cfg(&[("ROBOT_WHEELED", "y"), latch])), None);
    }

    #[test]
    fn classes_are_cut_at_maximum() {
        let mut out = String::new();
        let c = cfg(&[("KHEAP_SLAB_CLASSES", "\"16 32 64 128\""), ("KHEAP_SLAB_MAX_CLASS", "64")]);
        emit_kheap_slab_classes(&c, &mut out);
        assert!(out.contains("&[16, 32, 64]"), "{out}");
    }

    #[test]
    #[should_panic(expected = "KHEAP_SLAB_MAX_CLASS is not")]
    fn missing_maximum_is_refused() {
        emit_kheap_slab_classes(&cfg(&[("KHEAP_SLAB_CLASSES", "\"16 32\"")]), &mut String::new());
    }
}
