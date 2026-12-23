// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The x86_64 `cpu`, `trap` and `ext` trees are pulled in here without `firmware`, `mmu`, `fp`, `timer` or `irq`. On an x86_64 host
//! `cfg(target_arch)` alone is true, so an item that names one of them compiles only where `target_os = "none"` is part of its cfg.

use std::fs;
use std::path::{Path, PathBuf};

const KERNEL_ONLY: [&str; 5] = ["crate::firmware", "crate::mmu", "crate::fp", "crate::timer", "crate::irq"];
const TREES: [&str; 3] = ["cpu", "trap", "ext"];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            if p.file_name().unwrap() != "hv" {
                rust_files(&p, out);
            }
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn item_start(lines: &[&str], at: usize) -> usize {
    (0..=at).rev().find(|&i| matches!(lines[i].chars().next(), Some(c) if c.is_ascii_alphabetic())).unwrap_or(0)
}

fn kernel_only_cfg(lines: &[&str], start: usize) -> bool {
    lines[..start]
        .iter()
        .rev()
        .take_while(|l| l.starts_with("#[") || l.starts_with("//"))
        .any(|l| l.starts_with("#[cfg") && l.contains("target_os = \"none\""))
}

#[test]
fn host_build_names_no_firmware() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../arch/x86_64/src");
    let mut files = Vec::new();
    for t in TREES {
        rust_files(&root.join(t), &mut files);
    }
    assert!(files.len() >= 10, "the scan found {} files", files.len());
    let mut bare = Vec::new();
    let mut seen = 0;
    for f in &files {
        let text = fs::read_to_string(f).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            if l.trim_start().starts_with("//") || !KERNEL_ONLY.iter().any(|k| l.contains(k)) {
                continue;
            }
            seen += 1;
            let start = item_start(&lines, i);
            if !kernel_only_cfg(&lines, start) {
                bare.push(format!("{}:{}", f.strip_prefix(&root).unwrap().display(), i + 1));
            }
        }
    }
    assert!(seen >= 4, "the scan met {seen} kernel-only references");
    assert!(bare.is_empty(), "kernel-only paths outside a `target_os = \"none\"` item: {bare:?}");
}

/// `x86_64_simd_free_check` allows `cpuid` only in kernel and arch symbols. The topology reader takes the accessor as a closure, so an
/// inlined accessor puts the instruction into `kernel_main`.
#[test]
fn cpuid_accessor_stays_out_of_line() {
    let src = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../arch/x86_64/src/firmware/platform.rs")).unwrap();
    let lines: Vec<&str> = src.lines().collect();
    let at = lines.iter().position(|l| l.starts_with("pub fn cpuid(")).expect("the cpuid accessor moved");
    assert!(lines[at - 1] == "#[inline(never)]", "the cpuid accessor is `{}`", lines[at - 1]);
}
