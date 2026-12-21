// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-0 modules in the Kconfig: a posture that defends against third-party code does not offer them. The resolved configuration, not the Kconfig text, is read.
//! **Canary** `kconfig-posture-ignored-canary`: resolves against a copy of the Kconfig tree whose `AZ_MODULES_KERNEL` has no posture terms in its `depends`; the Hardened and Separation tests go red.

use std::path::{Path, PathBuf};
use std::process::Command;

const POSTURE_TERMS: &str = " && !SECURITY_HARDENED && !SECURITY_SEPARATION_STATIC && !SECURITY_CONFIDENTIAL";

fn kconfig_tree(repo: &Path, posture: &str) -> PathBuf {
    if !cfg!(feature = "kconfig-posture-ignored-canary") {
        return repo.to_path_buf();
    }
    let dir = std::env::temp_dir().join(format!("azos-azmod-kconfig-tree-{}-{posture}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(repo.join("Kconfig"), dir.join("Kconfig")).unwrap();
    let copied = Command::new("cp").arg("-R").arg(repo.join("config")).arg(&dir).status().expect("cp");
    assert!(copied.success());
    let drivers = dir.join("config/subsys/Kconfig.drivers");
    let text = std::fs::read_to_string(&drivers).unwrap();
    assert!(text.contains(POSTURE_TERMS), "the canary found no posture terms to remove");
    std::fs::write(&drivers, text.replace(POSTURE_TERMS, "")).unwrap();
    dir
}

fn resolve(posture: &str) -> Vec<String> {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let tree = kconfig_tree(&repo, posture);
    let cfg = std::env::temp_dir().join(format!("azos-azmod-kconfig-{}-{posture}.config", std::process::id()));
    let lines = format!("CONFIG_ARCH_RISCV64=y\nCONFIG_AZ_MODULES=y\nCONFIG_AZ_MODULES_KERNEL=y\nCONFIG_SECURITY_{posture}=y\n");
    std::fs::write(&cfg, lines).unwrap();
    let out = Command::new("python3")
        .args(["-m", "olddefconfig"])
        .current_dir(&tree)
        .env("KCONFIG_CONFIG", &cfg)
        .output()
        .expect("python3");
    assert!(out.status.success(), "olddefconfig {posture}: {}", String::from_utf8_lossy(&out.stderr));
    let text = std::fs::read_to_string(&cfg).unwrap();
    std::fs::remove_file(&cfg).unwrap();
    if tree != repo {
        std::fs::remove_dir_all(&tree).unwrap();
    }
    text.lines().map(str::to_string).collect()
}

fn has(cfg: &[String], line: &str) -> bool {
    cfg.iter().any(|l| l == line)
}

#[test]
fn general_offers_ring0_modules() {
    let cfg = resolve("GENERAL");
    assert!(has(&cfg, "CONFIG_SECURITY_GENERAL=y") && has(&cfg, "CONFIG_AZ_MODULES=y"));
    assert!(has(&cfg, "CONFIG_AZ_MODULES_KERNEL=y"));
    assert!(has(&cfg, "CONFIG_RV_ZICFILP_PROBE=y"), "riscv64 modules (no landing pads) are refused until Zicfilp is n");
}

#[test]
fn hardened_refuses_ring0_modules() {
    let cfg = resolve("HARDENED");
    assert!(has(&cfg, "CONFIG_SECURITY_HARDENED=y") && has(&cfg, "CONFIG_AZ_MODULES=y"));
    assert!(!has(&cfg, "CONFIG_AZ_MODULES_KERNEL=y"));
}

#[test]
fn separation_refuses_ring0_modules() {
    let cfg = resolve("SEPARATION_STATIC");
    assert!(has(&cfg, "CONFIG_SECURITY_SEPARATION_STATIC=y") && has(&cfg, "CONFIG_AZ_MODULES=y"));
    assert!(!has(&cfg, "CONFIG_AZ_MODULES_KERNEL=y"));
}
