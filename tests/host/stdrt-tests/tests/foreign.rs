// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The foreign-ABI calls are `azos_lx_sys`'s: libsys, stdrt and the runtime core carry none, so a native image cannot link a fork.
//! `tools/lint/native_lx_free_lint.py` holds the other half: which images may name that crate.

use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// A line that issues or defines a foreign-ABI call: the number, a `foreign_` function, the foreign PI words, the child-domain handle, or the re-exported family.
fn names_foreign_call(line: &str) -> bool {
    let code = line.split("//").next().unwrap_or("");
    code.contains("SYS_FOREIGN_") || code.contains("fn foreign_entry") || code.contains("fn foreign_fork")
        || code.contains("fn foreign_resume") || code.contains("as foreign_abi") || code.contains("FUTEX_PI_FOREIGN")
        || code.contains("fn futex_pi_name") || code.contains("fn futex_lock_pi_foreign") || code.contains("fn futex_unlock_pi_foreign")
        || code.contains("fn domain_child_cap") || code.contains("DOMAIN_CHILD_CAP")
}

fn offenders(crate_dir: &str) -> Vec<String> {
    let mut files = Vec::new();
    sources(&root().join(crate_dir).join("src"), &mut files);
    assert!(!files.is_empty(), "{crate_dir} has no sources");
    files
        .iter()
        .flat_map(|f| {
            let text = fs::read_to_string(f).unwrap();
            text.lines().enumerate().filter(|(_, l)| names_foreign_call(l)).map(|(i, _)| format!("{}:{}", f.display(), i + 1)).collect::<Vec<_>>()
        })
        .collect()
}

#[test]
fn libsys_has_no_foreign_calls() {
    assert_eq!(offenders("crates/core/libsys"), Vec::<String>::new());
}

#[test]
fn stdrt_has_no_foreign_calls() {
    assert_eq!(offenders("crates/core/stdrt"), Vec::<String>::new());
}

#[test]
fn core_has_no_foreign() {
    assert_eq!(offenders("crates/core/rt-core"), Vec::<String>::new());
}

#[test]
fn lx_sys_has_them() {
    let src = fs::read_to_string(root().join("userspace/lib/lx-sys/src/lib.rs")).unwrap();
    for f in [
        "pub unsafe fn foreign_entry(", "pub fn foreign_fork(", "pub unsafe fn foreign_resume(", "pub fn futex_pi_name(",
        "pub fn futex_lock_pi_foreign_addr(word: ForeignWord,", "pub fn futex_unlock_pi_foreign_addr(word: ForeignWord)",
        "pub fn foreign_set_clear_tid(word: ForeignWord)", "pub struct ForeignWord(u64);", "pub unsafe fn new(addr: u64) -> Self {",
        "pub fn domain_child_cap(",
    ] {
        assert!(src.contains(f), "lx-sys lacks `{f}`");
    }
}

/// **Canary.** The scan discriminates: each spelling of a foreign call is noticed.
#[test]
fn a_foreign_call_is_noticed() {
    assert!(names_foreign_call("    unsafe { syscall0(SYS_FOREIGN_FORK) }"));
    assert!(names_foreign_call("pub fn foreign_fork() -> isize {"));
    assert!(names_foreign_call("pub use azos_abi::foreign as foreign_abi;"));
    assert!(names_foreign_call("pub fn futex_lock_pi_foreign_addr(a: usize) {"));
    assert!(names_foreign_call("pub fn domain_child_cap(tid: u32) -> isize {"));
    assert!(!names_foreign_call("pub fn futex_lock_pi(a: &AtomicU32) {"));
    assert!(!names_foreign_call("// SYS_FOREIGN_FORK in a comment"));
}
