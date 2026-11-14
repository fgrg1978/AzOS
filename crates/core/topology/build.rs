// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Embeds the public key used to verify signed AZOS files —
//! `CAPS.TOML` + `SCHED.TOML` and, as of W2-B5,
//! `CONFIG.INI` — one key, one `.SIG`-sidecar mechanism, shared by every
//! file this project asks the operator to sign.
//!
//! Mirrors `crates/core/ota/build.rs`'s embedding pattern exactly (same
//! rationale: a build script instead of a feature flag, so nobody has to
//! remember to pass one, and the produced binary is reproducible from the
//! same key file). Deliberately a SEPARATE key from OTA's
//! `tools/keys/prod_pub.bin`: firmware-image trust and
//! configuration/capability trust are different authorities, and the secure-boot
//! design anchors each in its own OTP/eFuse slot on real hardware.
//!
//! **No default key in a production build**.
//! This used to fall back to `tools/keys/test_pub.bin` whenever
//! `TOPOLOGY_PUBKEY_PATH` was unset, while OTA's build script falls back to
//! `prod_pub.bin`: a board build that forgot the variable verified CONFIG.SIG,
//! and the ring-3 inference service its POLICY.SIG and model bundles, against a TEST key whose
//! private half sits next to it. Now the key comes from exactly one of:
//!
//! * `TOPOLOGY_PUBKEY_PATH` (non-empty): that file, which must exist and be
//!   a key of the configured algorithm (its length
//!   is checked where the key is embedded, `azos_crypto::sig::key_array`) — an
//!   explicitly named key that cannot be read fails the build, it is never
//!   replaced by an all-zero key;
//! * the `dev-key` feature (the kernel's `qemu` feature enables it, and so do
//!   the host test crates): `tools/keys/test_pub.bin`, the key
//!   `tools/sign/gen_test_key.py` generates on demand, or an all-zero key if it has
//!   not been generated (every signature check then fails closed);
//! * neither: the build FAILS, with one line saying which two to choose from.
//!
//! **No TEST key in a release image** (Kconfig `BUILD_TYPE_RELEASE`):
//! a bare-metal build whose `KCONFIG_CONFIG` selects it
//! fails when the key it would embed is the TEST key, through the `dev-key`
//! fallback and also when `TOPOLOGY_PUBKEY_PATH` names it (compared by bytes
//! against `tools/keys/test_pub.bin`, so a copy under another name is refused
//! too). The `make` board targets refuse the same key earlier, with
//! `tools/sign/check_board_keys.py`.
//!
//! An empty `TOPOLOGY_PUBKEY_PATH` counts as unset (a Makefile `export` of an
//! unset variable passes an empty one).

use std::env;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

include!("../ota/release_key.rs");

fn main() {
    emit_target_cfgs();
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    emit_safety_read(&out_dir);
    let dest = out_dir.join("topology_pubkey.rs");

    // crates/core/topology/ -> up three levels = repo root.
    let manifest_dir =
        env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set");
    let default_path = PathBuf::from(&manifest_dir)
        .join("..")
        .join("..")
        .join("..")
        .join("tools")
        .join("keys")
        .join("test_pub.bin");
    println!("cargo:rerun-if-env-changed=TOPOLOGY_PUBKEY_PATH");
    let explicit = env::var("TOPOLOGY_PUBKEY_PATH").ok().filter(|p| !p.is_empty());
    let dev_key = env::var_os("CARGO_FEATURE_DEV_KEY").is_some();
    // Kconfig BUILD_TYPE_RELEASE and BUILD_TYPE_CERTIFIABLE: a bare-metal image built from a release
    // .config never embeds the TEST key through the `dev-key` fallback
    // (the `make` board targets refuse an explicit TEST key path with
    // tools/sign/check_board_keys.py). Host builds (the test crates) are not
    // images and keep the fallback.
    let bare = env::var("CARGO_CFG_TARGET_OS").map(|o| o == "none" || o == "azos").unwrap_or(false);
    let release = bare && release_config();
    let explicit_given = explicit.is_some();
    if dev_key && explicit.is_none() && release {
        fail("Kconfig BUILD_TYPE_RELEASE (as BUILD_TYPE_CERTIFIABLE) refuses the TEST key: the `dev-key` feature \
              (the kernel's `qemu` feature) would embed tools/keys/test_pub.bin; set \
              TOPOLOGY_PUBKEY_PATH to the fleet's public key (`make vf2`/`k1`/`rpi5`/\
              `build-fleet`), or select BUILD_TYPE_DEV");
    }
    // The same refusal by CONTENT for a key named explicitly: a release image
    // never embeds the TEST or the development key whatever path (or copy)
    // TOPOLOGY_PUBKEY_PATH names (`release_key_refusal`, the policy of azos_ota's
    // build script too). Those keys are generated per clone, so there is no
    // constant to compare against; absent, there is none to confuse it with.
    let keys_dir = default_path.parent().map(PathBuf::from).unwrap_or_default();
    let refuse_test_key = |bytes: &[u8]| {
        println!("cargo:rerun-if-changed={}", keys_dir.display());
        if explicit_given && release {
            if let Some(why) = release_key_refusal(bytes, &keys_dir, false) {
                fail(&format!(
                    "BUILD_TYPE_RELEASE (Kconfig BUILD_TYPE, as BUILD_TYPE_CERTIFIABLE) refuses the TEST signing key: \
                     TOPOLOGY_PUBKEY_PATH names a key that is not the fleet's: {why}; \
                     set TOPOLOGY_PUBKEY_PATH to the fleet's own public key, or select BUILD_TYPE_DEV"));
            }
        }
    };

    let bytes: Vec<u8> = match (explicit, dev_key) {
        (Some(p), _) => {
            let key_path = PathBuf::from(p);
            println!("cargo:rerun-if-changed={}", key_path.display());
            match fs::read(&key_path) {
                Ok(data) if !data.is_empty() => {
                    refuse_test_key(&data);
                    data
                }
                Ok(_) => fail(&format!("TOPOLOGY_PUBKEY_PATH={} is empty", key_path.display())),
                Err(e) => fail(&format!(
                    "TOPOLOGY_PUBKEY_PATH={} cannot be read: {}", key_path.display(), e)),
            }
        }
        (None, true) => {
            println!("cargo:rerun-if-changed={}", default_path.display());
            // Quiet fallback when the file is absent — a fresh clone before
            // `tools/sign/gen_test_key.py` has run. No key is an empty slice, which
            // `key_array` turns into an all-zero key: every signature check
            // fails closed, an unprovisioned dev build trusts nothing.
            fs::read(&default_path).unwrap_or_default()
        }
        (None, false) => fail(
            "no signing key for a production build: set TOPOLOGY_PUBKEY_PATH to the \
             fleet's public key, or build with the `dev-key` feature \
             (the kernel's `qemu` feature enables it) to embed tools/keys/test_pub.bin",
        ),
    };

    let mut out = fs::File::create(&dest).expect("write topology_pubkey.rs");
    writeln!(out, "// Auto-generated by build.rs — do not edit.").unwrap();
    write!(out, "pub const TRUSTED_PUBKEY_BYTES: &[u8] = &[").unwrap();
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            write!(out, ", ").unwrap();
        }
        write!(out, "0x{:02x}", b).unwrap();
    }
    writeln!(out, "];").unwrap();
}

/// The shape of the built-in topology that depends on the machine, as cfgs.
///
/// A few rows of `builder.rs` name a resource of one QEMU `virt` machine
/// (`mmio.dt:...`, `irq.11`/`irq.34`, `irq.100`/`irq.1000`): they exist only in a
/// kernel (`target_os = "none"`) and differ by ISA. The host emitter
/// (`tests/host/topology-tests/src/bin/topo_emit.rs`) writes the CAPS.TOM a
/// kernel of one ISA would build, so it must compile those rows for a target
/// it is not running on. `emit-target-riscv64` / `emit-target-aarch64` /
/// `emit-target-x86_64` ask for that shape; without one, the cfgs follow the
/// real target, so a kernel and the host suites build exactly what they built
/// before.
///
/// * `topo_bare`: the rows a kernel has and a host build does not;
/// * `topo_arch_riscv64` / `topo_arch_aarch64`: the ISA's row variants
///   (each implies `topo_bare`). x86_64 has no variant cfg: its kernel is
///   `topo_bare` with neither, and so is its emitter.
fn emit_target_cfgs() {
    println!("cargo:rustc-check-cfg=cfg(topo_bare)");
    println!("cargo:rustc-check-cfg=cfg(topo_arch_riscv64)");
    println!("cargo:rustc-check-cfg=cfg(topo_arch_aarch64)");
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let want_rv = env::var_os("CARGO_FEATURE_EMIT_TARGET_RISCV64").is_some();
    let want_arm = env::var_os("CARGO_FEATURE_EMIT_TARGET_AARCH64").is_some();
    let want_x86 = env::var_os("CARGO_FEATURE_EMIT_TARGET_X86_64").is_some();
    if [want_rv, want_arm, want_x86].iter().filter(|&&w| w).count() > 1 {
        fail("emit-target-riscv64, emit-target-aarch64 and emit-target-x86_64 are exclusive: one ISA's topology at a time");
    }
    let bare = os == "none" || os == "azos" || want_x86;
    let (rv, arm) = if want_rv || want_arm || want_x86 {
        (want_rv, want_arm)
    } else {
        (bare && arch == "riscv64", bare && arch == "aarch64")
    };
    if bare || rv || arm {
        println!("cargo:rustc-cfg=topo_bare");
    }
    if rv {
        println!("cargo:rustc-cfg=topo_arch_riscv64");
    }
    if arm {
        println!("cargo:rustc-cfg=topo_arch_aarch64");
    }
}

/// Does the build name a release or certifiable configuration (KCONFIG_CONFIG
/// with Kconfig BUILD_TYPE_RELEASE or BUILD_TYPE_CERTIFIABLE)? Only an explicit KCONFIG_CONFIG counts: every kernel
/// build the Makefile and the gate run sets it, while the QEMU disks' ring-3
/// services (`--features dev-key`, no KCONFIG_CONFIG) are QEMU-only images
/// and must keep building after `make defconfig-<board>` leaves a release
/// workspace `.config`.
fn release_config() -> bool {
    println!("cargo:rerun-if-env-changed=KCONFIG_CONFIG");
    let Ok(path) = env::var("KCONFIG_CONFIG").map(PathBuf::from) else {
        return false;
    };
    println!("cargo:rerun-if-changed={}", path.display());
    fs::read_to_string(&path)
        .map(|c| {
            c.lines().any(|l| {
                let l = l.trim();
                l == "CONFIG_BUILD_TYPE_RELEASE=y" || l == "CONFIG_BUILD_TYPE_CERTIFIABLE=y"
            })
        })
        .unwrap_or(false)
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
    eprintln!("error: azos_topology: {}", why);
    std::process::exit(1);
}
