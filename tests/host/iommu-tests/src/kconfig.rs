// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What each security posture lets a build choose for the IOMMU, read from the resolved configuration.

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Confidential needs ARCH_HAS_HYP_MONITOR, which no ISA sets: it cannot be chosen.
const POSTURES: [&str; 3] = ["GENERAL", "HARDENED", "SEPARATION_STATIC"];

/// `asked` on a riscv64 build with the RISC-V IOMMU, under `posture`, as olddefconfig resolves it.
fn resolve(posture: &str, asked: &[&str]) -> Vec<String> {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    static RUN: AtomicUsize = AtomicUsize::new(0);
    let run = RUN.fetch_add(1, Ordering::Relaxed);
    let cfg = std::env::temp_dir().join(format!("azos-iommu-kconfig-{}-{run}.config", std::process::id()));
    let mut lines = format!("CONFIG_ARCH_RISCV64=y\nCONFIG_DRV_PCI=y\nCONFIG_IOMMU_RISCV=y\nCONFIG_SECURITY_{posture}=y\n");
    for a in asked {
        lines += &format!("CONFIG_{a}\n");
    }
    std::fs::write(&cfg, lines).unwrap();
    let out = Command::new("python3")
        .args(["-m", "olddefconfig"])
        .current_dir(&repo)
        .env("KCONFIG_CONFIG", &cfg)
        .output()
        .expect("python3");
    assert!(out.status.success(), "olddefconfig {posture}: {}", String::from_utf8_lossy(&out.stderr));
    let text = std::fs::read_to_string(&cfg).unwrap();
    std::fs::remove_file(&cfg).unwrap();
    assert!(text.lines().any(|l| l == format!("CONFIG_SECURITY_{posture}=y")), "{posture} not chosen");
    text.lines().map(str::to_string).collect()
}

fn has(cfg: &[String], line: &str) -> bool {
    cfg.iter().any(|l| l == line)
}

/// **Mutation.** Dropping `if SECURITY_GENERAL` from the IOMMU_LAZY_INVALIDATION prompt keeps lazy under Hardened.
#[test]
fn only_general_builds_lazy() {
    let asked = ["IOMMU_LAZY_INVALIDATION=y", "IOMMU_LAZY_BATCH=8", "IOMMU_LAZY_FLUSH_MS=5"];
    for p in POSTURES {
        let cfg = resolve(p, &asked);
        let lazy = has(&cfg, "CONFIG_IOMMU_LAZY_INVALIDATION=y");
        assert_eq!(lazy, p == "GENERAL", "{p}: lazy invalidation");
        assert_eq!(has(&cfg, "CONFIG_IOMMU_LAZY_BATCH=8") && has(&cfg, "CONFIG_IOMMU_LAZY_FLUSH_MS=5"), lazy, "{p}");
    }
}

/// The batch and the period stay inside their ranges: an unbounded period would be no bound on the window.
#[test]
fn lazy_limits_are_bounded() {
    let cfg = resolve("GENERAL", &["IOMMU_LAZY_INVALIDATION=y", "IOMMU_LAZY_BATCH=200", "IOMMU_LAZY_FLUSH_MS=1000"]);
    assert!(has(&cfg, "CONFIG_IOMMU_LAZY_BATCH=16") && has(&cfg, "CONFIG_IOMMU_LAZY_FLUSH_MS=10"));
}

/// **Mutation.** Dropping the General-only condition of IOMMU_BYPASS, DMA_RING3_WITHOUT_IOMMU or PCI_ACS_OVERRIDE keeps it
/// under Hardened.
#[test]
fn opt_outs_general_only() {
    for p in POSTURES {
        let cfg = resolve(p, &["IOMMU_BYPASS=y", "DMA_RING3_WITHOUT_IOMMU=y", "PCI_ACS_OVERRIDE=y"]);
        for opt in ["IOMMU_BYPASS", "DMA_RING3_WITHOUT_IOMMU", "PCI_ACS_OVERRIDE"] {
            assert_eq!(has(&cfg, &format!("CONFIG_{opt}=y")), p == "GENERAL", "{p}: {opt}");
        }
    }
}

/// The security level sets where it starts, and a value set by hand wins.
///
/// **Mutation.** `iova-alloc-level`: the default ignores the level.
#[test]
fn own_addresses_follow_level() {
    let on = "CONFIG_IOMMU_IOVA_ALLOC=y";
    for p in POSTURES {
        assert_eq!(has(&resolve(p, &[]), on), p != "GENERAL", "{p}");
        assert_eq!((has(&resolve(p, &["IOMMU_IOVA_ALLOC=y"]), on), has(&resolve(p, &["IOMMU_IOVA_ALLOC=n"]), on)), (true, false), "{p}");
    }
}

/// From Separation on a device whose interrupts the unit cannot hold is polled; a value set by hand wins.
///
/// **Mutation.** `msi-held-level`: the default ignores the level.
#[test]
fn unheld_messages_follow_level() {
    let on = "CONFIG_IOMMU_MSI_HELD_ONLY=y";
    for p in POSTURES {
        assert_eq!(has(&resolve(p, &[]), on), p == "SEPARATION_STATIC", "{p}");
        assert_eq!((has(&resolve(p, &["IOMMU_MSI_HELD_ONLY=y"]), on), has(&resolve(p, &["IOMMU_MSI_HELD_ONLY=n"]), on)), (true, false), "{p}");
    }
}

/// With a unit that blocks, a storage controller handed physical addresses is a disk missing at boot: the option cannot go off
/// but under IOMMU_BYPASS, and a configuration that asks is refused by name, not mended in silence.
///
/// **Mutation.** Dropping `if IOMMU_BYPASS` from the prompt, or `forced` from kconfig_dropped.py.
#[test]
fn untranslated_storage_needs_bypass() {
    let on = "CONFIG_IOMMU_STORAGE_TRANSLATE=y";
    assert!(has(&resolve("GENERAL", &["IOMMU_STORAGE_TRANSLATE=n"]), on));
    assert!(!has(&resolve("GENERAL", &["IOMMU_STORAGE_TRANSLATE=n", "IOMMU_BYPASS=y"]), on));

    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let base = "CONFIG_ARCH_RISCV64=y\nCONFIG_DRV_PCI=y\nCONFIG_IOMMU_RISCV=y\n# CONFIG_IOMMU_STORAGE_TRANSLATE is not set\n";
    for (name, extra, refused) in [("n", "", true), ("bypass", "CONFIG_IOMMU_BYPASS=y\n", false)] {
        let cfg = std::env::temp_dir().join(format!("azos-iommu-dropped-{}-{name}.config", std::process::id()));
        std::fs::write(&cfg, format!("{base}{extra}")).unwrap();
        let out = Command::new("python3").arg("tools/build/kconfig_dropped.py").arg(&cfg).current_dir(&repo).output().expect("python3");
        std::fs::remove_file(&cfg).unwrap();
        let said = String::from_utf8_lossy(&out.stderr).contains("CONFIG_IOMMU_STORAGE_TRANSLATE=n is refused");
        assert_eq!((out.status.success(), said), (!refused, refused), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    }
}
