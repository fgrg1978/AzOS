// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The only native open is `fs::open_at(dir, name, flags)` on a `Cap<Dir>`, with no open by path. `lib.rs` is `ecall`, so these tests read the source that ships.

use super::libsys::{below_root, name_beneath};

const LIB: &str = include_str!("../../../../crates/core/libsys/src/lib.rs");
const FS: &str = include_str!("../../../../crates/core/libsys/src/fs.rs");
const ABI: &str = include_str!("../../../../crates/core/abi/src/invoke.rs");
const SECCOMP: &str = include_str!("../../../../crates/core/caps/src/seccomp.rs");

/// Code lines only. A mention in a comment or doc is not a hit.
fn code(src: &str) -> Vec<&str> {
    src.lines().filter(|l| !l.trim_start().starts_with("//")).collect()
}

/// Only the leading slashes go. `..`, an empty name and a trailing NUL stay for the kernel to refuse.
/// **Canary.** Make `below_root` strip one slash only: `//x` keeps a slash and the kernel then refuses it as absolute.
#[test]
fn below_root_takes_off_the_leading_slashes_only() {
    assert_eq!(below_root(b"/fat/CONFIG.INI\0"), b"fat/CONFIG.INI\0");
    assert_eq!(below_root(b"//fat//x"), b"fat//x");
    assert_eq!(below_root(b"fat/x"), b"fat/x", "a relative name is already one");
    assert_eq!(below_root(b"/"), b"");
    assert_eq!(below_root(b""), b"");
    assert_eq!(below_root(b"/../etc"), b"../etc", "the kernel refuses the climb, not this");
}

#[test]
fn name_beneath_strips_the_directory() {
    assert_eq!(name_beneath(b"/fat/VM", b"/fat/VM/DISK.IMG\0"), Some(&b"DISK.IMG\0"[..]));
    assert_eq!(name_beneath(b"/fat/", b"/fat//x\0"), Some(&b"x\0"[..]));
    assert_eq!(name_beneath(b"/fat", b"/fat\0"), Some(&b".\0"[..]), "the directory itself");
    assert_eq!(name_beneath(b"/fat", b"/fatter/x\0"), None, "a sibling with the same prefix");
    assert_eq!(name_beneath(b"/fat", b"/tmp/x\0"), None);
    assert_eq!(name_beneath(b"/fat", b"/fat/../tmp\0"), Some(&b"../tmp\0"[..]), "the kernel refuses the climb");
}

/// The open that remains is `NODE_OPENAT` on a directory handle (`fs::open_at`).
/// **Canary.** Re-add `pub fn open_root(path: &[u8], flags: OpenFlags) -> isize` to lib.rs: the first assert finds it.
#[test]
fn the_native_api_has_no_open_by_path() {
    let lib = code(LIB);
    for banned in ["pub fn open(", "pub fn file_open_typed(", "DOMAIN_OPEN", "pub fn open_root(", "pub fn root_dir(", "pub fn open_at("] {
        assert!(!lib.iter().any(|l| l.contains(banned)), "libsys still has `{banned}`");
    }
    assert!(!code(ABI).iter().any(|l| l.contains("DOMAIN_OPEN")), "the op list still has DOMAIN_OPEN");
    assert!(!code(SECCOMP).iter().any(|l| l.contains("DOMAIN_OPEN")), "a profile still lists DOMAIN_OPEN");
    let fs = code(FS);
    assert!(fs.iter().any(|l| l.contains("pub fn open_at(dir: CapRef<'_, Dir>, name: &[u8], flags: OpenFlags) -> Result<Cap<File>, FsError>")));
    let at = FS.find("pub fn open_at(").expect("fs::open_at");
    let body = &FS[at..at + FS[at..].find("\n}\n").unwrap()];
    assert!(body.contains("invoke_name::<NODE_OPENAT>(dir.raw(), name"), "{body}");
    assert!(!body.contains("DOMAIN_SELF"), "open_at invokes the domain, not a directory");
}

/// `fs::root` looks up the `Dir` (`FILE` wire type) whose resource is `ROOT_DIR_RESOURCE`, the tree on `/` the kernel interns first.
#[test]
fn the_root_directory_is_looked_up_by_the_constant_resource() {
    let at = FS.find("pub fn root()").expect("fs::root");
    let body = &FS[at..at + FS[at..].find("\n}\n").unwrap()];
    assert!(body.contains("let found: Result<Cap<Dir>, TableError> = caps::lookup(ROOT_DIR_RESOURCE);"), "{body}");
    assert!(ABI.contains("pub const ROOT_DIR_RESOURCE: u32 = 0x4000_0000;"));
}
