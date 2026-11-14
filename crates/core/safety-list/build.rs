// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Generates the safety-read list from the tagged lines of
//! `config/subsys/Kconfig.drivers` and the hardware-bus id files.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    emit_safety_read(&out_dir);
}

/// `OUT_DIR/safety_read.rs`: the `DRV_<NAME>` names of the `# safety-read:`
/// lines of `config/subsys/Kconfig.drivers`, the closed list of drivers a
/// safety decision reads (`tools/build/kconfig_to_cargo.py` reads the same
/// lines), and the ids their hardware-bus drivers answer to: every line of
/// every `crates/drivers/*/hwbus.ids` whose driver a tag names with
/// `hwbus=<driver>,...`, whatever its `if=` says, so the list is the same in
/// every configuration. No file, no line, or a `hwbus=` name no id file
/// knows fails the build.
fn emit_safety_read(out_dir: &std::path::Path) {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"));
    let root = manifest.join("../../..");
    let path = root.join("config/subsys/Kconfig.drivers");
    println!("cargo:rerun-if-changed={}", path.display());
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|e| fail(&format!("{} cannot be read ({e}): it holds the safety-read list", path.display())));
    let mut names: Vec<&str> = Vec::new();
    let mut bus: Vec<(&str, &str)> = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.trim_start().strip_prefix('#').map(str::trim_start) else { continue };
        let Some(rest) = rest.strip_prefix("safety-read:") else { continue };
        let mut words = rest.split_whitespace().peekable();
        let name = words.next().unwrap_or("");
        let shaped = name.starts_with(|c: char| c.is_ascii_uppercase())
            && name.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
        if let Some(list) = words.peek().and_then(|w| w.strip_prefix("hwbus=")) {
            bus.extend(list.split(',').map(|d| (d, name)));
            words.next();
        }
        if !shaped || words.next().is_none() {
            fail(&format!(
                "{}: `{}` is not `# safety-read: <NAME> [hwbus=<driver>,...] <what reads it>`",
                path.display(),
                line.trim()
            ));
        }
        if names.contains(&name) {
            fail(&format!("{}: {name} is listed twice as safety-read", path.display()));
        }
        names.push(name);
    }
    if names.is_empty() {
        fail(&format!("{} lists no safety-read driver", path.display()));
    }
    let drivers_dir = root.join("crates/drivers");
    println!("cargo:rerun-if-changed={}", drivers_dir.display());
    let mut files: Vec<PathBuf> = fs::read_dir(&drivers_dir)
        .unwrap_or_else(|e| fail(&format!("{} cannot be read ({e})", drivers_dir.display())))
        .filter_map(|e| e.ok().map(|e| e.path().join("hwbus.ids")))
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    let mut ids: Vec<(String, &str)> = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for f in &files {
        println!("cargo:rerun-if-changed={}", f.display());
        let text = fs::read_to_string(f).unwrap_or_else(|e| fail(&format!("{} cannot be read ({e})", f.display())));
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let mut w = line.split_whitespace();
            let (Some(driver), Some(selector)) = (w.next(), w.next()) else { continue };
            if let Some(&(d, name)) = bus.iter().find(|(d, _)| *d == driver) {
                ids.push((selector.to_string(), name));
                if !seen.contains(&d) {
                    seen.push(d);
                }
            }
        }
    }
    if let Some((d, name)) = bus.iter().find(|(d, _)| !seen.contains(d)) {
        fail(&format!("{}: {name} names hwbus={d}, which no crates/drivers/*/hwbus.ids line binds", path.display()));
    }
    let list: Vec<String> = names.iter().map(|n| format!("{n:?}")).collect();
    let id_list: Vec<String> = ids.iter().map(|(s, n)| format!("({s:?}, {n:?})")).collect();
    fs::write(
        out_dir.join("safety_read.rs"),
        format!(
            "/// The drivers a safety decision reads (`# safety-read:` in config/subsys/Kconfig.drivers).\n\
             pub const SAFETY_READ: [&str; {}] = [{}];\n\
             /// The hardware-bus ids those drivers answer to (selector, `DRV_<NAME>`).\n\
             pub const SAFETY_READ_IDS: [(&str, &str); {}] = [{}];\n",
            names.len(),
            list.join(", "),
            ids.len(),
            id_list.join(", ")
        ),
    )
    .expect("write safety_read.rs");
}

/// Stop the build with one line on stderr (cargo prints it under the failing
/// build script), not a panic backtrace: the gate greps this line.
fn fail(why: &str) -> ! {
    eprintln!("error: azos_safety_list: {}", why);
    std::process::exit(1);
}
