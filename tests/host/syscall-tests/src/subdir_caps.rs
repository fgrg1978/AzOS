// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `NODE_SUBDIR` and `Role::Dir` (Kconfig FS_SUBDIR_CAPS): a task mints a
// `Cap<Dir>` for a strict subdirectory of a directory it holds, with rights
// that are a subset of the parent's, and lends it to a child at spawn.
// Driven from ring 3 against a recording `FileOps` that answers `stat` for the
// names the scene says are directories, over the real capability tables and
// the real spawn plan (`crates/core/syscall/src/spawn_handoff.rs`).
//
// The rows run with the option on and with it off (the gate's
// `CONFIG_FS_SUBDIR_CAPS` rows); a test that needs it on says so and, off,
// asserts the refusal instead.

use super::harness::{serial, table_handle, UserHandle};
use crate::spawn_handoff::plan;
use azos_abi::cap::{ty, CapPerms};
use azos_abi::error::Status;
use azos_abi::fs::OpenFlags;
use azos_abi::ushell::{Move, Role, RoleEntry};
use azos_arch_api::PagePerms;
use azos_caps::cap_store::{self, CapXfer};
use std::sync::Mutex;

const SLOT_PARENT: usize = 56;
const SLOT_CHILD: usize = 57;
const PARENT: u32 = 0x7A00_0301;
const CHILD: u32 = 0x7A00_0302;
const SCRATCH: usize = 0x0068_0000;
const SHARE: usize = azos_caps::file_cap::MINT_SHARE as usize;
/// The Domains that fill the table of minted trees a share each, after PARENT; the last one asks for one more.
const SLOT_FILL: usize = 6;
const FILL: u32 = 0x7A00_0310;
const FILLERS: usize = azos_caps::file_cap::MINT_SLOTS.div_ceil(if SHARE == 0 { 1 } else { SHARE });
const _: () = assert!(FILLERS < 24, "raise the share: the host tests have 24 spare task slots");
const ASKER: u32 = FILL + FILLERS as u32;
/// What the recording filesystem answers an open with.
const FS_ANSWER: i64 = -77;
const ON: bool = azos_limits::FS_SUBDIR_CAPS;

static CALLS: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn calls() -> Vec<String> {
    std::mem::take(&mut *CALLS.lock().unwrap_or_else(|e| e.into_inner()))
}
fn note(s: String) {
    CALLS.lock().unwrap_or_else(|e| e.into_inner()).push(s);
}
fn s(p: &[u8]) -> String {
    String::from_utf8_lossy(p).into_owned()
}

/// The recording filesystem: a name with `MISSING` in it is not there, one
/// ending in `.TXT` is a file, everything else a directory.
struct Tree;

impl crate::file_ops::FileOps for Tree {
    fn open_at(&self, r: &[u8], p: &[u8], f: azos_abi::fs::OpenFlags) -> i64 {
        note(format!("open {} {} {:#x}", s(r), s(p), f.bits()));
        FS_ANSWER
    }
    fn close(&self, _: i32) -> i64 { unreachable!() }
    fn read(&self, _: i32, _: azos_abi::fs::Place, _: &mut [u8]) -> i64 { unreachable!() }
    fn write(&self, _: i32, _: azos_abi::fs::Place, _: &[u8]) -> i64 { unreachable!() }
    fn dup(&self, _: i32) -> i64 { unreachable!() }
    fn mkdir(&self, r: &[u8], p: &[u8]) -> i64 { note(format!("mkdir {} {}", s(r), s(p))); FS_ANSWER }
    fn unlink(&self, r: &[u8], p: &[u8]) -> i64 { note(format!("unlink {} {}", s(r), s(p))); FS_ANSWER }
    fn rmdir(&self, r: &[u8], p: &[u8]) -> i64 { note(format!("rmdir {} {}", s(r), s(p))); FS_ANSWER }
    fn rename(&self, r: &[u8], a: &[u8], b: &[u8]) -> i64 { note(format!("rename {} {} {}", s(r), s(a), s(b))); FS_ANSWER }
    fn truncate(&self, r: &[u8], p: &[u8], _: u64) -> i64 { note(format!("truncate {} {}", s(r), s(p))); FS_ANSWER }
    fn set_times(&self, r: &[u8], p: &[u8], _: Option<u64>, _: Option<u64>) -> i64 { note(format!("times {} {}", s(r), s(p))); FS_ANSWER }
    fn release_all(&self, _: u32) -> usize { unreachable!() }
    fn read_whole(&self, _: &[u8], _: &mut [u8]) -> usize { unreachable!() }
    fn stat_beneath(&self, r: &[u8], p: &[u8]) -> Result<azos_abi::fs::Stat, i64> {
        note(format!("stat {} {}", s(r), s(p)));
        let name = s(p);
        if name.contains("MISSING") {
            return Err(Status::NotFound.to_syscall_ret());
        }
        let kind = if name.ends_with(".TXT") { azos_abi::fs::NodeKind::File } else { azos_abi::fs::NodeKind::Dir };
        Ok(azos_abi::fs::Stat { size: 0, kind, rights: CapPerms::READ, atime: 0, mtime: 0, ctime: 0 })
    }
}

static TREE: Tree = Tree;

struct Uninstall;
impl Drop for Uninstall {
    fn drop(&mut self) {
        crate::file_ops::__file_ops_clear_for_tests();
        azos_caps::cap::degraded_set(false);
        azos_sched::set_current_user_pt(0);
    }
}

/// Ring 3, the parent bound to an empty table, the child to another, the
/// recording filesystem installed, the tree table empty. Returns the page the
/// names are written to (user VA `SCRATCH`).
fn scene() -> *mut u8 {
    super::subtree_policy::topology();
    ipc_task_pool::shim_bind(CHILD, SLOT_CHILD);
    cap_store::reset(CHILD);
    ipc_task_pool::shim_bind(PARENT, SLOT_PARENT);
    cap_store::reset(PARENT);
    for i in 0..=FILLERS {
        ipc_task_pool::shim_bind(FILL + i as u32, SLOT_FILL + i);
        cap_store::reset(FILL + i as u32);
    }
    azos_caps::file_cap::reset_for_tests();
    let _ = calls();
    crate::file_ops::set_file_ops(&TREE);
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(PARENT);
    let phys = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_mm::vmm::map(pt, SCRATCH, phys, PagePerms::USER_RW).expect("map");
    phys as *mut u8
}

fn name(page: *mut u8, n: &[u8]) -> u64 {
    unsafe {
        core::ptr::write_bytes(page, 0, 4096);
        core::ptr::copy_nonoverlapping(n.as_ptr(), page, n.len());
    }
    SCRATCH as u64
}

fn grant(tid: u32, root: &str, perms: CapPerms) -> u64 {
    azos_caps::file_cap::file_tree_grant_cap(tid, root, perms).expect("tree grant").raw().user_word(tid)
}

fn perms_of(tid: u32, h: u64) -> Option<CapPerms> {
    cap_store::read_table(tid, |t| t.peek_raw(table_handle(tid, h as u64)).map(|(_, p, _)| p)).flatten()
}

fn resource_of(tid: u32, h: u64) -> Option<u32> {
    cap_store::read_table(tid, |t| t.peek_raw(table_handle(tid, h as u64)).map(|(_, _, r)| r)).flatten()
}

/// The directory trees `tid` holds.
fn trees(tid: u32) -> usize {
    cap_store::with_table(tid, |t| {
        t.handles_where(ty::FILE, |r, _, _| azos_caps::file_cap::is_tree_resource(r)).count()
    })
    .unwrap_or(0)
}

fn path_of(tid: u32, h: u64) -> String {
    let mut out = [0u8; azos_caps::file_cap::TREE_PATH_MAX];
    let r = resource_of(tid, h).expect("held");
    let n = azos_caps::file_cap::tree_path(r, &mut out).expect("a tree");
    s(&out[..n])
}

fn sub(page: *mut u8, d: u64, n: &[u8], rights: CapPerms) -> i64 {
    let p = name(page, n);
    sys_subdir_typed(d, p, u64::from(rights.bits()))
}

/// `sub` as task `tid`, through a `/fat` of its own.
fn sub_as(tid: u32, page: *mut u8, n: &str) -> i64 {
    azos_sched::set_current_task_tid(tid);
    let r = sub(page, grant(tid, "/fat", CapPerms::RW), format!("{n}\0").as_bytes(), CapPerms::READ);
    azos_sched::set_current_task_tid(PARENT);
    r
}

/// Fill the table of minted trees: PARENT mints `{tag}0..` up to its share, the fillers the rest.
fn fill(page: *mut u8, tag: &str) -> Vec<u64> {
    let by = |i: usize| if i < SHARE { PARENT } else { FILL + (i / SHARE) as u32 };
    let held: Vec<i64> = (0..azos_caps::file_cap::MINT_SLOTS).map(|i| sub_as(by(i), page, &format!("{tag}{i}"))).collect();
    assert!(held.iter().all(|&h| h > 0), "{held:?}");
    held.into_iter().map(|h| h as u64).collect()
}

fn open(page: *mut u8, d: u64, n: &[u8]) -> i64 {
    let p = name(page, n);
    sys_file_openat_typed(d, p, 0x1)
}

fn invalid() -> i64 { Status::Invalid.to_syscall_ret() }
fn ecapperms() -> i64 { Status::CapPerms.to_syscall_ret() }
fn unsupported() -> i64 { Status::Unsupported.to_syscall_ret() }

/// **Without `FS_SUBDIR_CAPS` the call is `Unsupported`, and nothing is minted
/// or asked of the filesystem.** With it, the same request is a handle.
///
/// **Canary.** `subdir-option-ignored-canary`: the call runs without the option
/// (the off cell's request is no longer `Unsupported`).
#[test]
fn subdir_needs_the_option() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    let root = grant(PARENT, "/", CapPerms::READ);
    let r = sub(page, root, b"fat\0", CapPerms::READ);
    if ON {
        assert!(r > 0, "minted: {r}");
    } else {
        assert_eq!(r, unsupported());
        assert_eq!(calls(), Vec::<String>::new(), "the filesystem was asked");
        assert_eq!(trees(PARENT), 1, "a tree was minted");
        assert_eq!(azos_caps::file_cap::MINT_SLOTS, 0, "the table is built without the option");
    }
}

/// **A strict subdirectory of the directory held is minted, named by its joined
/// path, and the filesystem is asked beneath the PARENT's root.** The new
/// handle opens beneath itself: the recorded root of an open through it is the
/// subdirectory.
#[test]
fn subdir_mints_and_opens_beneath() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    if !ON {
        return;
    }
    let fat = grant(PARENT, "/fat", CapPerms::RW);
    let d = sub(page, fat, b"LOGS//./A\0", CapPerms::RW);
    assert!(d > 0, "{d}");
    assert_eq!(path_of(PARENT, d as u64), "/fat/LOGS/A");
    assert_eq!(calls(), vec!["stat /fat /fat/LOGS/A".to_string()], "asked beneath the parent's root");
    assert_eq!(open(page, d as u64, b"X.TXT\0"), FS_ANSWER);
    assert_eq!(calls(), vec!["open /fat/LOGS/A /fat/LOGS/A/X.TXT 0x1".to_string()]);
    assert_eq!(trees(PARENT), 2);
}

/// **No name escapes or names the directory itself.** `..`, a name that climbs
/// out, an absolute name, `.`, `a/..` and the empty name are `Invalid`; nothing
/// is minted and the filesystem is never asked. A name with no directory is
/// `NotFound`, a file `NotDir`.
///
/// **Canary.** `subdir-self-canary` (`.` and `a/..` mint the directory itself);
/// `subdir-naive-join-canary` (the name is appended as written, so `..` and an
/// absolute name are not refused as escapes).
#[test]
fn names_stay_strictly_beneath() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    if !ON {
        return;
    }
    let fat = grant(PARENT, "/fat", CapPerms::RW);
    for n in [&b"..\0"[..], b"../X\0", b"A/../..\0", b"A/../../fat\0", b"/fat/X\0", b"/\0", b".\0", b"A/..\0", b"\0", b"A/B/../..\0"] {
        assert_eq!(sub(page, fat, n, CapPerms::READ), invalid(), "{}", s(n));
    }
    assert_eq!(calls(), Vec::<String>::new(), "a refused name reached the filesystem");
    assert_eq!(trees(PARENT), 1, "something was minted");
    assert_eq!(sub(page, fat, b"MISSING\0", CapPerms::READ), Status::NotFound.to_syscall_ret());
    assert_eq!(sub(page, fat, b"F.TXT\0", CapPerms::READ), Status::NotDir.to_syscall_ret());
    assert_eq!(trees(PARENT), 1);
    // `a/../b` stays beneath the directory and is `/fat/b`.
    let b = sub(page, fat, b"A/../B\0", CapPerms::READ);
    assert!(b > 0);
    assert_eq!(path_of(PARENT, b as u64), "/fat/B");
    // A name too long for a tree's path is `NameTooLong`, not cut.
    let long = [b"D".repeat(30), b"/".to_vec(), b"E".repeat(30), vec![0]].concat();
    assert_eq!(sub(page, fat, &long, CapPerms::READ), Status::NameTooLong.to_syscall_ret());
    // The handle it minted cannot be climbed out of either, by a mint or an open.
    assert_eq!(sub(page, b as u64, b"..\0", CapPerms::READ), invalid());
    assert_eq!(sub(page, b as u64, b"../A\0", CapPerms::READ), invalid());
    let _ = calls();
    for n in [&b"../X\0"[..], b"/fat/X\0", b"A/../../X\0"] {
        assert_eq!(open(page, b as u64, n), invalid(), "{}", s(n));
    }
    assert_eq!(calls(), Vec::<String>::new(), "an escape reached the filesystem");
}

/// **Rights never widen.** The minted rights are exactly the ones asked, and
/// asking for a bit the parent lacks is `CapPerms` (not masked); `READ | WRITE`
/// of a read-only parent, `WRITE` of it, and a grandchild wider than its parent
/// are refused. No right beyond `READ | WRITE` can be asked (`Invalid`, with
/// `DUP`, `TRANSFER` and an unknown bit among them), and none is `Invalid`. The
/// minted handle carries neither `DUP` nor `TRANSFER`.
///
/// **Canary.** `subdir-rights-kept-canary`: the handle gets the parent's
/// rights whatever was asked.
#[test]
fn rights_never_widen() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    if !ON {
        return;
    }
    let ro = grant(PARENT, "/fat", CapPerms::READ);
    assert_eq!(sub(page, ro, b"A\0", CapPerms::WRITE), ecapperms());
    assert_eq!(sub(page, ro, b"A\0", CapPerms::RW), ecapperms());
    assert_eq!(trees(PARENT), 1, "a refusal minted");
    let r = sub(page, ro, b"A\0", CapPerms::READ);
    assert!(r > 0);
    assert_eq!(perms_of(PARENT, r as u64), Some(CapPerms::READ));

    let rw = grant(PARENT, "/tmp", CapPerms::RW);
    let w = sub(page, rw, b"A\0", CapPerms::WRITE);
    assert!(w > 0);
    assert_eq!(perms_of(PARENT, w as u64), Some(CapPerms::WRITE), "narrowed, never kept whole");
    let both = sub(page, rw, b"B\0", CapPerms::RW);
    assert_eq!(perms_of(PARENT, both as u64), Some(CapPerms::RW));
    assert_eq!(sub(page, w as u64, b"X\0", CapPerms::RW), ecapperms(), "a grandchild wider than its parent");
    assert_eq!(sub(page, r as u64, b"X\0", CapPerms::WRITE), ecapperms());

    for bits in [0u64, CapPerms::DUP.bits() as u64, CapPerms::TRANSFER.bits() as u64, CapPerms::ALL.bits() as u64, 0x80, 0x1_0000_0001] {
        let p = name(page, b"Z\0");
        assert_eq!(sys_subdir_typed(rw, p, bits), invalid(), "{bits:#x}");
    }
    for h in [r, w, both] {
        let p = perms_of(PARENT, h as u64).unwrap();
        assert!(!p.contains(CapPerms::DUP) && !p.contains(CapPerms::TRANSFER), "{p:?}");
    }
}

/// **The handle is a child of the directory's in the warrant tree.** Revoking
/// what was derived from the directory takes the subdirectories with it: an open
/// through one is `CapStale`.
///
/// **Canary.** `subtree-root-warrant-canary`: the minted handle is a root of
/// its own, and survives.
#[test]
fn minted_follows_parent_revocation() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    if !ON {
        return;
    }
    let fat = grant(PARENT, "/fat", CapPerms::RW);
    let d = sub(page, fat, b"A\0", CapPerms::RW);
    let g = sub(page, d as u64, b"B\0", CapPerms::READ);
    assert_eq!(open(page, d as u64, b"X.TXT\0"), FS_ANSWER);
    assert_eq!(open(page, g as u64, b"X.TXT\0"), FS_ANSWER);
    let kept = cap_store::revoke_derived(PARENT, table_handle(PARENT, fat as u64)).expect("revoke");
    let stale = Status::CapStale.to_syscall_ret();
    assert_eq!(open(page, d as u64, b"X.TXT\0"), stale);
    assert_eq!(open(page, g as u64, b"X.TXT\0"), stale, "and its own children");
    assert_eq!(open(page, kept.user_word(PARENT), b"X.TXT\0"), FS_ANSWER, "the directory itself is kept");
}

/// **No tree minted at or beneath `/fat/PKG` is writable, under any spelling,
/// and a minted tree never covers a change there.** With
/// `FS_PKG_DIR_RESERVED`: `WRITE` of `PKG`, `pkg`, `PKG.` and `PKG/SUB` is
/// `CapPerms`, `READ` is allowed, `PKGX` is not under it; and a read-write
/// root's minted `/fat` tree writes everywhere on the volume but there. Off,
/// the installer's subtree is an ordinary one.
///
/// **Canary.** `minted-pkg-write-canary`: the `WRITE` mint is allowed and the
/// minted tree covers the installer's subtree.
#[test]
fn minted_never_writes_installer() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    if !ON {
        return;
    }
    let reserved = azos_limits::FS_PKG_DIR_RESERVED;
    let fat = grant(PARENT, "/fat", CapPerms::RW);
    for n in [&b"PKG\0"[..], b"pkg\0", b"PKG.\0", b"Pkg/SUB\0", b"PKG/A/B\0"] {
        let w = sub(page, fat, n, CapPerms::WRITE);
        assert_eq!(w == ecapperms(), reserved, "{} -> {w}", s(n));
        assert!(sub(page, fat, n, CapPerms::READ) > 0, "reading is not restricted: {}", s(n));
    }
    assert!(sub(page, fat, b"PKGX\0", CapPerms::WRITE) > 0, "/fat/PKGX is not under /fat/PKG");

    // A read-write root's minted tree on the whole volume.
    ipc_task_pool::shim_bind(PARENT, SLOT_PARENT);
    cap_store::reset(PARENT);
    azos_caps::file_cap::reset_for_tests();
    let root = grant(PARENT, "/", CapPerms::RW);
    let vol = sub(page, root, b"fat\0", CapPerms::RW);
    assert!(vol > 0);
    // Only the minted tree is a candidate: the root's own tree is refused there
    // by the same rule, so a holder of `/` writes nothing under /fat/PKG either.
    let held = cap_store::with_table(PARENT, |t| t.handles_where(ty::FILE, |_, _, _| true).count()).unwrap();
    assert_eq!(held, 2);
    let p = name(page, b"fat/PKG/JOURNAL.BIN\0");
    let r = sys_file_openat_typed(root, p, 0x2 | 0x4);
    let p2 = name(page, b"fat/A.TXT\0");
    let ok = sys_file_openat_typed(root, p2, 0x2 | 0x4);
    assert_eq!(ok, FS_ANSWER, "everything else of the volume is covered");
    assert_eq!(r == ecapperms(), reserved, "the installer's subtree: {r}");
}

/// **A minted handle closes, a granted one does not; one path is one tree.**
/// Closing a minted handle frees its slot and answers 0 (no descriptor is
/// closed); a tree the row granted still answers `CapKind`. The same directory
/// minted twice is the same tree.
#[test]
fn one_path_is_one_tree() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    if !ON {
        return;
    }
    let fat = grant(PARENT, "/fat", CapPerms::RW);
    let a = sub(page, fat, b"A\0", CapPerms::RW);
    let b = sub(page, fat, b"A\0", CapPerms::READ);
    assert_eq!(resource_of(PARENT, a as u64), resource_of(PARENT, b as u64), "one path, one tree");
    assert_ne!(a, b, "two handles");
    assert!(azos_caps::file_cap::is_minted_resource(resource_of(PARENT, a as u64).unwrap()));
    assert!(!azos_caps::file_cap::is_minted_resource(resource_of(PARENT, fat).unwrap()));
    assert_eq!(sys_close_typed(a as u64), 0);
    assert_eq!(perms_of(PARENT, a as u64), None, "the slot is free");
    assert_eq!(sys_close_typed(fat), Status::CapKind.to_syscall_ret(), "a granted tree stays");
    assert!(perms_of(PARENT, fat).is_some());
}

/// **The table of minted trees is bounded, apart from the topology's, and a
/// slot is free once no handle names it.** `FS_SUBDIR_CAP_SLOTS` distinct
/// directories held fill it: the next is `TableFull`, an interned one still
/// mints (a second reference), and the topology can still intern its trees.
/// Closing one of two handles keeps the slot; closing the last frees it for
/// a new path. A handle lent to a child still counts, and frees its slot
/// when the child closes it.
///
/// **Canary.** `minted-tree-never-freed-canary`: a count that reaches zero
/// frees nothing, so the new path is `TableFull`.
#[test]
fn last_close_frees_the_slot() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    if !ON {
        return;
    }
    let held = fill(page, "D");
    let ask = |n: &str| sub_as(ASKER, page, n);
    let full = Status::TableFull.to_syscall_ret();
    assert_eq!(ask("NEW"), full, "every slot is live");
    assert!(sub_as(PARENT, page, "D0") > 0, "a directory already held still mints");
    assert!(azos_caps::file_cap::file_tree_grant_cap(PARENT, "/dev", CapPerms::READ).is_some(), "the topology's table is its own");
    // Closing one of two handles keeps the entry; closing the last frees it.
    assert_eq!(sys_close_typed(held[0]), 0);
    assert_eq!(ask("NEW"), full, "a handle still names D0");
    let dup = cap_store::read_table(PARENT, |t| {
        t.handles_where(ty::FILE, |r, _, _| azos_caps::file_cap::is_minted_resource(r)).collect::<Vec<_>>()
    })
    .unwrap();
    for h in dup {
        let w = h.user_word(PARENT);
        if path_of(PARENT, w) == "/fat/D0" {
            assert_eq!(sys_close_typed(w), 0);
        }
    }
    let new = ask("NEW");
    assert!(new > 0, "a closed mint frees its slot: {new}");
    assert_eq!(ask("NEW2"), full, "and the table is full again");
    // A lent one lives until the child lets go.
    let e = spawn_with(&[lend(held[1], Role::Dir, CapPerms::READ.bits() as u32)], dir_row()).expect("lent");
    let lent = azos_abi::ushell::role_entry(&e, Role::Dir).unwrap().handle as u64;
    assert_eq!(ask("NEW2"), full, "the child's handle names it");
    azos_sched::set_current_task_tid(CHILD);
    assert_eq!(sys_close_typed(lent), 0);
    azos_sched::set_current_task_tid(PARENT);
    assert!(ask("NEW2") > 0, "the child closed it");
}

/// One Domain stops at its share while the table has room, and gets a slot back by closing one.
///
/// **Canary.** `mint-share-ignored-canary`: a Domain takes every slot.
#[test]
fn one_domain_stops_at_share() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    if !ON || SHARE >= azos_caps::file_cap::MINT_SLOTS {
        return;
    }
    let held: Vec<i64> = (0..SHARE).map(|i| sub_as(PARENT, page, &format!("D{i}"))).collect();
    assert!(held.iter().all(|&h| h > 0), "{held:?}");
    let full = Status::TableFull.to_syscall_ret();
    assert_eq!(sub_as(PARENT, page, "NEW"), full, "past the share");
    assert!(sub_as(ASKER, page, "NEW") > 0, "another Domain has its own");
    assert!(sub_as(PARENT, page, "D0") > 0, "a directory already held takes no more of the share");
    assert_eq!(sys_close_typed(held[1] as u64), 0);
    assert!(sub_as(PARENT, page, "NEW") > 0, "a closed handle gives its part back");
}

/// **A task's exit gives back the minted trees its table held.** With the
/// table full, a directory lent to the child keeps its slot in use until the
/// child exits: the wipe of its table counts the handle out and the slot is
/// free. The parent's exit does the same for every slot it held: after it,
/// `FS_SUBDIR_CAP_SLOTS` new directories mint again.
///
/// **Canary.** `minted-exit-kept-canary`: the wipe does not count the
/// handles out, so the new path is `TableFull`.
#[test]
fn exit_frees_minted_trees() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    if !ON {
        return;
    }
    let held = fill(page, "D");
    let full = Status::TableFull.to_syscall_ret();
    spawn_with(&[lend(held[0], Role::Dir, CapPerms::READ.bits() as u32)], dir_row()).expect("lent");
    assert_eq!(sub_as(ASKER, page, "NEW"), full, "the child's handle names D0");
    cap_store::reset(CHILD);
    assert!(sub_as(ASKER, page, "NEW") > 0, "the child's exit freed D0");

    for tid in [PARENT].into_iter().chain(FILL..=ASKER) {
        cap_store::reset(tid);
    }
    ipc_task_pool::shim_bind(PARENT, SLOT_PARENT);
    fill(page, "E");
}

/// **A covering mask's bit for a minted tree is checked again.** The mask
/// names trees by entry index; a minted entry freed after it was taken and
/// minted again for another path keeps the index, so the stale bit names the
/// new tree. `still_covers` asks the entry itself: the new tree does not cover
/// the old path, for a read or a change, and a topology tree's bit stands.
///
/// **Canary.** `stale-mask-canary`: the bit stands for a minted tree too.
#[test]
fn stale_mask_is_rechecked() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    if !ON {
        return;
    }
    use azos_caps::file_cap::{still_covers, tree_in, trees_covering};
    let fat = grant(PARENT, "/fat", CapPerms::RW);
    let a = sub(page, fat, b"A\0", CapPerms::READ) as u64;
    let ra = resource_of(PARENT, a).expect("minted");
    let mask = trees_covering(b"/fat/A/x", true);
    assert!(tree_in(ra, mask) && still_covers(ra, b"/fat/A/x", true, false));
    assert_eq!(sys_close_typed(a), 0);
    let c = sub(page, fat, b"C\0", CapPerms::RW) as u64;
    let rc = resource_of(PARENT, c).expect("minted");
    assert_eq!(rc, ra, "the freed entry is the next one minted");
    assert!(tree_in(rc, mask), "the stale bit names the new tree");
    assert!(!still_covers(rc, b"/fat/A/x", true, false), "a read");
    assert!(!still_covers(rc, b"/fat/A/x", true, true), "a change");
    assert!(still_covers(rc, b"/fat/C/x", true, true), "its own path");
    let rfat = resource_of(PARENT, fat).expect("granted");
    assert!(still_covers(rfat, b"/fat/A/x", true, false), "a topology tree's bit stands");
}

/// The index of the row `name` in the installed topology.
fn row(name: &[u8]) -> Option<usize> {
    azos_topology::get()?.tasks().iter().position(|r| r.name.as_bytes() == name)
}

/// The row that declares it receives a directory.
fn dir_row() -> Option<usize> {
    row(b"HODIR.ELF")
}

fn lend(h: u64, role: Role, perms: u32) -> Move {
    Move::handle(role, h).with_perms(CapPerms::from_bits_truncate(perms as u8))
}

/// Plan `moves` of the parent's, move what the plan moves to the child as
/// `ushell.rs` does for a directory, and return the child's roles.
fn spawn_with(moves: &[Move], to: Option<usize>) -> Result<[RoleEntry; azos_limits::SPAWN_MOVES_MAX], Status> {
    let mut p = plan(PARENT, moves)?;
    p.decide_rows(to)?;
    let (order, n) = p.order();
    for &i in &order[..n] {
        let mv = p.moving[i];
        assert!(mv.tree, "only directories are lent here");
        p.moving[i].moved = mv.transfer(PARENT, CHILD).expect("move");
    }
    let mut roles = [RoleEntry::default(); azos_limits::SPAWN_MOVES_MAX];
    p.startup_roles(&mut roles);
    for role in &mut roles {
        role.handle = crate::caps::seal_role_word(CHILD, role.handle).expect("a startup role");
    }
    Ok(roles)
}

/// **A child sees exactly the directory passed.** The parent mints `/fat/JOB`
/// and lends it as `Role::Dir`; the child holds that one directory and nothing
/// else (the parent's root and `/fat` stay the parent's), reads it from its
/// startup roles, and opens beneath it: the recorded root is `/fat/JOB`, and a
/// `..` or an absolute name is refused. The parent's handle is gone.
///
/// **Canary.** `lend-seeded-dir-canary` is another row; here the canary is
/// `subtree-root-warrant-canary`'s: the lend keeps the warrant place, so the
/// parent's revocation reaches the child's directory.
#[test]
fn child_sees_only_lent_dir() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    if !ON {
        return;
    }
    let root = grant(PARENT, "/", CapPerms::RW);
    let fat = grant(PARENT, "/fat", CapPerms::RW);
    let job = sub(page, fat, b"JOB\0", CapPerms::RW);
    assert!(job > 0);
    let roles = spawn_with(&[lend(job as u64, Role::Dir, CapPerms::RW.bits() as u32)], dir_row()).expect("lent");

    let e = azos_abi::ushell::role_entry(&roles, Role::Dir).expect("the role");
    assert_eq!(roles.iter().filter(|r| r.role != 0).count(), 1, "only that role");
    assert_eq!(trees(CHILD), 1, "the child holds one directory and nothing else");
    assert_eq!(path_of(CHILD, e.handle as u64), "/fat/JOB");
    assert_eq!(perms_of(CHILD, e.handle as u64), Some(CapPerms::RW));
    assert_eq!(perms_of(PARENT, job as u64), None, "moved, not copied");
    assert!(perms_of(PARENT, root).is_some() && perms_of(PARENT, fat).is_some());

    azos_sched::set_current_task_tid(CHILD);
    let d = e.handle as u64;
    assert_eq!(open(page, d, b"X.TXT\0"), FS_ANSWER);
    assert_eq!(calls().last().map(String::as_str), Some("open /fat/JOB /fat/JOB/X.TXT 0x1"), "the filesystem is rooted at the directory passed");
    for n in [&b"../X\0"[..], b"/fat/X\0", b"A/../../X\0"] {
        assert_eq!(open(page, d, n), invalid(), "{}", s(n));
    }
    assert_eq!(sub(page, d, b"..\0", CapPerms::READ), invalid());
    // The parent's handles name nothing in the child's table.
    for h in [fat, job as u64] {
        assert_ne!(open(page, h, b"X.TXT\0"), FS_ANSWER, "{h:#x}");
    }
    // The warrant place travelled: the parent's revoke reaches the child's.
    azos_sched::set_current_task_tid(PARENT);
    let _ = cap_store::revoke_derived(PARENT, table_handle(PARENT, fat as u64)).expect("revoke");
    azos_sched::set_current_task_tid(CHILD);
    assert_eq!(open(page, d, b"X.TXT\0"), Status::CapStale.to_syscall_ret());
}

/// **A child lent no directory gets nothing.** An empty lend list leaves the
/// child no role and no directory, and the parent's handle opens nothing in its
/// table.
///
/// **Canary.** `lend-seeded-dir-canary` is not this; the canary of this row is
/// the plan layer's: a plan that lends the parent's directories whatever the
/// list says would leave the child holding them (see
/// `granted_dir_is_not_lent`).
#[test]
fn child_without_role_gets_nothing() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    if !ON {
        return;
    }
    let fat = grant(PARENT, "/fat", CapPerms::RW);
    let job = sub(page, fat, b"JOB\0", CapPerms::RW);
    let p = plan(PARENT, &[]).expect("empty");
    assert_eq!(p.n, 0);
    let mut roles = [RoleEntry::default(); azos_limits::SPAWN_MOVES_MAX];
    p.startup_roles(&mut roles);
    assert!(roles.iter().all(|r| r.role == 0));
    assert!(azos_abi::ushell::role_entry(&roles, Role::Dir).is_none());
    assert_eq!(trees(CHILD), 0);
    azos_sched::set_current_task_tid(CHILD);
    assert_ne!(open(page, job as u64, b"X.TXT\0"), FS_ANSWER);
    assert!(sub(page, job as u64, b"A\0", CapPerms::READ) < 0, "and mints nothing");
}

/// **Rights at the lend are kept or lowered, never raised, and a directory
/// goes only as `Role::Dir`.** A read-write directory lent with `READ` gives
/// the child `READ`; lent with `WRITE` it gives `WRITE`; a read-only one lent
/// with `WRITE` is `CapPerms`; a lent directory carries no `DUP` or `TRANSFER`
/// (asking for them is `Invalid` before any lookup, the plan never sees them);
/// a minted directory as any other role, and a descriptor as `Role::Dir`, are
/// `CapKind`.
///
/// **Canary.** `subdir-rights-kept-canary` again, at mint; at the lend the
/// plan's `held.contains(want)` is the check, and the canary of the role rows
/// is `lend-seeded-dir-canary`.
mod a_dir_move_cannot_exceed_the_spawners_rights {
    use super::*;

    #[test]
    fn dir_move_rights() {
        let _g = serial();
        let _u = Uninstall;
        let page = scene();
        if !ON {
            return;
        }
        let fat = grant(PARENT, "/fat", CapPerms::RW);
        let rw = sub(page, fat, b"RW\0", CapPerms::RW) as u64;
        let ro = sub(page, fat, b"RO\0", CapPerms::READ) as u64;
        let read = CapPerms::READ.bits() as u32;
        let write = CapPerms::WRITE.bits() as u32;
        assert!(matches!(plan(PARENT, &[lend(ro, Role::Dir, write)]), Err(Status::CapPerms)));
        assert!(matches!(plan(PARENT, &[lend(rw, Role::Grant(0), read)]), Err(Status::CapKind)));
        assert!(matches!(plan(PARENT, &[lend(rw, Role::In, read)]), Err(Status::CapKind)));
        let fd = azos_caps::cap_store::grant::<azos_abi::cap::targets::File>(PARENT, CapPerms::RW_DELEGATE, 3)
            .expect("a descriptor")
            .raw()
            .user_word(PARENT);
        assert!(matches!(plan(PARENT, &[lend(fd, Role::Dir, CapPerms::RW.bits() as u32)]), Err(Status::CapKind)), "a descriptor is no directory");
        let mut req = azos_abi::ushell::SpawnReq { version: azos_abi::ushell::SPAWN_REQ_VERSION, nmoves: 1, ..Default::default() };
        req.version.size += core::mem::size_of::<Move>() as u32;
        assert!(req.check_shape(&[lend(rw, Role::Dir, CapPerms::TRANSFER.bits() as u32)], &[], &[], 1, 0).is_err());

        let roles = spawn_with(&[lend(rw, Role::Dir, read)], dir_row()).expect("lent");
        let e = azos_abi::ushell::role_entry(&roles, Role::Dir).unwrap();
        assert_eq!(perms_of(CHILD, e.handle as u64), Some(CapPerms::READ), "lowered at the lend");
        let p = plan(PARENT, &[lend(ro, Role::Dir, read)]).expect("kept");
        assert_eq!(p.moving[0].rights, CapPerms::READ);
    }
}

/// **A directory a row granted is not lent; a spawner narrows it first.** The
/// root tree and `/fat` as `Role::Dir` are `CapPerms`, the minted
/// subdirectory of the same is lent. A lent directory cannot be sent in a
/// message (`MissingPerms`: no `TRANSFER`), so the lend at spawn is the one way
/// it leaves its minter.
///
/// **Canary.** `lend-seeded-dir-canary`: the root tree goes to the child.
#[test]
fn granted_dir_is_not_lent() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    if !ON {
        return;
    }
    let root = grant(PARENT, "/", CapPerms::RW);
    let fat = grant(PARENT, "/fat", CapPerms::RW);
    assert!(matches!(plan(PARENT, &[lend(root, Role::Dir, CapPerms::RW.bits() as u32)]), Err(Status::CapPerms)));
    assert!(matches!(plan(PARENT, &[lend(fat, Role::Dir, CapPerms::RW.bits() as u32)]), Err(Status::CapPerms)));
    let job = sub(page, fat, b"JOB\0", CapPerms::RW) as u64;
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    let sent = cap_store::move_caps(PARENT, CHILD, &[CapXfer::new(table_handle(PARENT, job as u64), false)], true, &mut out);
    assert!(sent.is_err(), "a minted directory is not sendable");
    assert_eq!(trees(CHILD), 0);
    assert!(plan(PARENT, &[lend(job, Role::Dir, CapPerms::RW.bits() as u32)]).is_ok());
}

/// **A spawn that does not go ahead gives the directory back.** `undo` puts the
/// moved handle back in the spawner's table.
#[test]
fn undone_spawn_returns_the_dir() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    if !ON {
        return;
    }
    let fat = grant(PARENT, "/fat", CapPerms::RW);
    let job = sub(page, fat, b"JOB\0", CapPerms::RW) as u64;
    let mut p = plan(PARENT, &[lend(job, Role::Dir, CapPerms::RW.bits() as u32)]).unwrap();
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    let x = CapXfer::new(table_handle(PARENT, job as u64), false);
    p.moving[0].moved = cap_store::move_kernel(PARENT, CHILD, &[x], &mut out).map(|_| out[0]).unwrap();
    assert_eq!((trees(PARENT), trees(CHILD)), (1, 1));
    p.undo(PARENT, CHILD);
    assert_eq!((trees(PARENT), trees(CHILD)), (2, 0), "back with the spawner");
}

/// **A directory is lent only to a row that declares it receives one.** The row
/// of `HODIR.ELF` (`receives_dir = true`) is lent it; `PLAIN.ELF`, which does
/// not, a row that is not there and a build with no topology refuse the spawn
/// (`Denied`) with the directory still the spawner's. Fail closed.
///
/// **Canary.** `lend-without-row-optin-canary`: any row is lent one.
#[test]
fn lent_only_to_declaring_row() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    if !ON {
        return;
    }
    let fat = grant(PARENT, "/fat", CapPerms::RW);
    let job = sub(page, fat, b"JOB\0", CapPerms::RW) as u64;
    for to in [row(b"PLAIN.ELF"), row(b"HOJOB.ELF"), None, Some(usize::MAX)] {
        assert!(matches!(spawn_with(&[lend(job, Role::Dir, CapPerms::RW.bits() as u32)], to), Err(Status::Denied)), "{to:?}");
    }
    assert_eq!((trees(PARENT), trees(CHILD)), (2, 0), "nothing moved");
    assert!(spawn_with(&[lend(job, Role::Dir, CapPerms::RW.bits() as u32)], dir_row()).is_ok());
    assert_eq!(trees(CHILD), 1);
}

/// Every call that changes the tree, through the directory `d`, on `a.TXT` and (a rename's second name) `b.TXT` beneath `at`,
/// each with its answer.
fn changes(page: *mut u8, d: u64, at: &str) -> Vec<(&'static str, i64)> {
    use azos_abi::invoke::UNLINK_DIR;
    let a = name(page, format!("{at}a.TXT\0").as_bytes());
    let to = format!("{at}b.TXT\0");
    unsafe { core::ptr::copy_nonoverlapping(to.as_ptr(), page.add(0x400), to.len()) };
    let b = a + 0x400;
    let mut out = vec![
        ("mkdir", sys_mkdirat(d, a)),
        ("unlink", sys_unlinkat(d, a, 0)),
        ("rmdir", sys_unlinkat(d, a, UNLINK_DIR)),
        ("rename", sys_renameat(d, a, b)),
        ("truncate", sys_truncateat(d, a, 0)),
        ("times", sys_settimesat(d, a, 1, 1)),
    ];
    for flags in [OpenFlags::WRITE, OpenFlags::READ | OpenFlags::CREATE, OpenFlags::READ | OpenFlags::TRUNCATE, OpenFlags::WRITE | OpenFlags::APPEND] {
        out.push(("open", sys_file_openat_typed(d, a, flags.bits())));
    }
    out
}

/// The rights a stat of `n` through `d` reports.
fn stat_rights(page: *mut u8, d: u64, n: &[u8]) -> CapPerms {
    use azos_abi::syscall_nr::STAT_BYTES;
    let at = name(page, n);
    assert_eq!(sys_statat(d, at, at + 0x800), 0, "{}", s(n));
    let mut b = [0u8; STAT_BYTES];
    unsafe { core::ptr::copy_nonoverlapping(page.add(0x800), b.as_mut_ptr(), STAT_BYTES) };
    azos_abi::fs::Stat::from_bytes(&b).rights
}

/// **A directory lent read-only stays read-only, whatever else the child holds.** The child's own row grants `/` read-only and
/// `/fat` read-write, as the tool rows do, and it is lent `/fat/JOB` with `READ`. Through that handle no call that changes the
/// tree reaches the filesystem, a stat reports `READ`, and no wider handle is minted beneath it. The child's own root, on the
/// same file, still writes where its row says. A directory lent with `WRITE` writes.
#[test]
fn lent_dir_judges_alone() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    if !ON {
        return;
    }
    let fat = grant(PARENT, "/fat", CapPerms::RW);
    let job = sub(page, fat, b"JOB\0", CapPerms::READ) as u64;
    let roles = spawn_with(&[lend(job, Role::Dir, CapPerms::READ.bits() as u32)], dir_row()).expect("lent");
    let lent = azos_abi::ushell::role_entry(&roles, Role::Dir).expect("the role").handle as u64;
    azos_sched::set_current_task_tid(CHILD);
    let root = grant(CHILD, "/", CapPerms::READ);
    let own = grant(CHILD, "/fat", CapPerms::RW);
    let _ = calls();

    for (op, r) in changes(page, lent, "") {
        let want = if op == "open" { ecapperms() } else { Status::Denied.to_syscall_ret() };
        assert_eq!(r, want, "{op} through a directory lent read-only");
    }
    assert_eq!(calls(), Vec::<String>::new(), "a refused change reached the filesystem");
    assert_eq!(open(page, lent, b"a.TXT\0"), FS_ANSWER, "it reads");
    assert_eq!(stat_rights(page, lent, b"a.TXT\0"), CapPerms::READ);
    assert_eq!(stat_rights(page, lent, b".\0"), CapPerms::READ);
    for want in [CapPerms::WRITE, CapPerms::RW] {
        assert_eq!(sub(page, lent, b"D\0", want), ecapperms(), "no wider handle comes out of it");
    }
    let inner = sub(page, lent, b"D\0", CapPerms::READ) as u64;
    assert!(changes(page, inner, "").iter().all(|&(_, r)| r < 0 && r != FS_ANSWER), "nor out of one minted from it");

    for (d, at) in [(root, "fat/JOB/"), (own, "JOB/")] {
        for (op, r) in changes(page, d, at) {
            assert_eq!(r, FS_ANSWER, "{op} through the row's own directory");
        }
    }
    assert_eq!(stat_rights(page, root, b"fat/JOB/a.TXT\0"), CapPerms::RW);

    azos_sched::set_current_task_tid(PARENT);
    let rw = sub(page, fat, b"JOB\0", CapPerms::RW) as u64;
    for (op, r) in changes(page, rw, "") {
        assert_eq!(r, FS_ANSWER, "{op} through a directory minted with WRITE");
    }
}

/// **The directories of one row complete each other at the mint.** The row grants `/` read-only and `/fat` read-write, as the
/// shell's: a read-write handle on `/fat/JOB` or on `/fat` asked through the root is minted, and it is `/fat`'s child, so a revoke of
/// `/fat` ends it and one of the root does not. Where no write tree covers the name, and in the installer's subtree, it is refused.
#[test]
fn row_trees_complete_the_mint() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    if !ON {
        return;
    }
    let root = grant(PARENT, "/", CapPerms::READ);
    let fat = grant(PARENT, "/fat", CapPerms::RW);
    let _ = grant(PARENT, "/mnt", CapPerms::READ);
    let job = sub(page, root, b"fat/JOB\0", CapPerms::RW);
    let vol = sub(page, root, b"fat\0", CapPerms::RW);
    assert!(job > 0 && vol > 0, "{job} {vol}");
    assert_eq!(perms_of(PARENT, job as u64), Some(CapPerms::RW));
    assert!(changes(page, job as u64, "").iter().all(|&(_, r)| r == FS_ANSWER));
    for n in [&b"mnt/D\0"[..], b"D\0"] {
        assert_eq!(sub(page, root, n, CapPerms::RW), ecapperms(), "{}", s(n));
    }
    assert_eq!(sub(page, root, b"fat/PKG\0", CapPerms::RW) == ecapperms(), azos_limits::FS_PKG_DIR_RESERVED);

    let _ = cap_store::revoke_derived(PARENT, table_handle(PARENT, root)).expect("revoke");
    assert_eq!(open(page, job as u64, b"X.TXT\0"), FS_ANSWER, "not the root's child");
    let _ = cap_store::revoke_derived(PARENT, table_handle(PARENT, fat)).expect("revoke");
    assert_eq!(open(page, job as u64, b"X.TXT\0"), Status::CapStale.to_syscall_ret(), "the write tree's child");
}

/// **The read-only root does not reach another row's scratch.** With each
/// row's scratch private (Kconfig `SHARED_TMP` off), a path beneath
/// `/tmp/<IMAGE>` is opened or named through the root directory only for a
/// task that holds a tree covering it there: the shell reaches `/tmp/SH`,
/// never `/tmp/KIBI`; the volume and `/tmp` itself stay reachable.
///
/// **Canary.** `scratch-reach-canary`: the root reaches every scratch.
#[test]
fn root_misses_other_scratch() {
    let _g = serial();
    let _u = Uninstall;
    let page = scene();
    let root = grant(PARENT, "/", CapPerms::READ);
    let _ = grant(PARENT, "/tmp/SH", CapPerms::RW);
    let _ = calls();
    let private = !azos_limits::SHARED_TMP;
    assert_eq!(open(page, root, b"tmp/KIBI/X.TXT\0"), if private { ecapperms() } else { FS_ANSWER });
    assert_eq!(sub(page, root, b"tmp/KIBI/D\0", CapPerms::READ) < 0, true, "no handle beneath it either");
    assert_eq!(open(page, root, b"tmp/SH/X.TXT\0"), FS_ANSWER, "its own scratch");
    assert_eq!(open(page, root, b"fat/X.TXT\0"), FS_ANSWER, "the volume");
    if private {
        assert!(!calls().iter().any(|c| c.contains("KIBI")), "the filesystem never saw the other scratch");
    }
}
