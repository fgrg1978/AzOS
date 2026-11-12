// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `statat` reads its name like `openat` does, so its argument handling is
// pinned from ring 3 below, where a wild pointer is a refused copy, not a
// fault. Every name is beneath a directory handle on `/` ([`root`]).

use super::harness::serial;
use std::sync::atomic::{AtomicU32, Ordering};

/// Task `tid` current, bound to a fresh capability table that holds a tree on
/// `/` with `WRITE`: the directory handle every name below is beneath.
fn root(tid: u32) -> u64 {
    ipc_task_pool::shim_bind(tid, 58);
    azos_ipc::cap_store::reset(tid);
    azos_sched::set_current_task_tid(tid);
    azos_ipc::file_cap::file_tree_grant_cap(tid, "/", azos_abi::cap::CapPerms::RW)
        .expect("tree grant")
        .raw()
        .as_raw() as u64
}

const WILD: [u64; 3] = [1, 0xDEAD_0000_0000, u64::MAX];

/// **stat from ring 3 copies its path and its result through the checked
/// copies**: an unmapped path or buffer is `Fault`, never a dereference.
#[test]
fn stat_from_ring_three_refuses_unmapped_pointers() {
    use azos_abi::error::Status;
    let _g = serial();
    // A real (empty) page table: the checked copy walks it and finds nothing
    // mapped. The `0xBAD0_0000` sentinel other tests use is never walked.
    let d = root(0x7700_0002);
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::set_current_user_pt(pt);
    for p in WILD {
        assert_eq!(super::sys_statat(d, p, p), Status::Fault.to_syscall_ret(), "statat {p:#x}");
    }
    assert_eq!(super::sys_statat(d, 0, 0x1000), Status::Fault.to_syscall_ret());
    assert_eq!(super::sys_statat(d, 0x1000, 0), Status::Fault.to_syscall_ret());
    azos_sched::set_current_user_pt(0);
}

/// Uninstalls on the way out, panic or not: `file_ops_seam.rs` asserts the
/// uninstalled seam and must not inherit this one.
struct Uninstall;

impl Drop for Uninstall {
    fn drop(&mut self) {
        crate::file_ops::__file_ops_clear_for_tests();
    }
}

struct Statter;

impl crate::file_ops::FileOps for Statter {
    fn open_at(&self, _: &[u8], _: &[u8], _: azos_abi::fs::OpenFlags) -> i64 { unreachable!() }
    fn close(&self, _: i32) -> i64 { unreachable!() }
    fn read(&self, _: i32, _: &mut [u8]) -> i64 { unreachable!() }
    fn write(&self, _: i32, _: &[u8]) -> i64 { unreachable!() }
    fn lseek(&self, _: i32, _: i64, _: i32) -> i64 { unreachable!() }
    fn dup(&self, _: i32) -> i64 { unreachable!() }
    fn mkdir(&self, _: &[u8], _: &[u8]) -> i64 { unreachable!() }
    fn unlink(&self, _: &[u8], _: &[u8]) -> i64 { unreachable!() }
    fn readdir(&self, _: &[u8], _: u32) -> Option<([u8; azos_abi::syscall_nr::READDIR_NAME_BYTES], u32, bool)> { unreachable!() }
    fn release_all(&self, _: u32) -> usize { unreachable!() }
    fn read_whole(&self, _: &[u8], _: &mut [u8]) -> usize { unreachable!() }
    fn stat(&self, path: &[u8]) -> Result<azos_abi::fs::Stat, i64> {
        let kind = match path {
            b"/x/y" => azos_abi::fs::NodeKind::File,
            b"/x" => azos_abi::fs::NodeKind::Dir,
            _ => return Err(-(azos_abi::error::Status::NotFound as i64)),
        };
        Ok(azos_abi::fs::Stat {
            size: 0x1_2345_6789, kind,
            // What a filesystem says of the rights is not what the caller gets.
            rights: azos_abi::cap::CapPerms::ALL,
            atime: 0xA1, mtime: 0xB2, ctime: 0xC3,
        })
    }
}

static STATTER: Statter = Statter;

/// **`NODE_STATAT` writes the documented layout** (`STAT_BYTES`'s table) for
/// the path the name joins to, and passes the filesystem's errno on.
///
/// **Canary.** Swap `STAT_OFF_KIND` and `STAT_OFF_RIGHTS` in `azos_abi`: the
/// kind/rights assertions fail.
#[test]
fn stat_writes_the_documented_layout() {
    use azos_abi::syscall_nr::*;
    let _g = serial();
    let _u = Uninstall;
    azos_sched::set_current_user_pt(0);
    let d = root(0x7700_0003);
    crate::file_ops::set_file_ops(&STATTER);
    let name = b"x/y\0";
    let mut out = [0xEEu8; STAT_BYTES];
    assert_eq!(super::sys_statat(d, name.as_ptr() as u64, out.as_mut_ptr() as u64), 0);
    let u64_at = |o: usize| u64::from_le_bytes(out[o..o + 8].try_into().unwrap());
    let u32_at = |o: usize| u32::from_le_bytes(out[o..o + 4].try_into().unwrap());
    assert_eq!(u64_at(0), 0x1_2345_6789, "size is the full 64 bits at offset 0");
    assert_eq!(u32_at(8), azos_abi::fs::NodeKind::File as u32, "kind");
    assert_eq!(u32_at(12), u32::from(azos_abi::cap::CapPerms::RW.bits()), "rights: the tree on / is RW");
    assert_eq!((u64_at(16), u64_at(24), u64_at(32)), (0xA1, 0xB2, 0xC3));
    assert_eq!((u64_at(40), u64_at(48), u64_at(56)), (0, 0, 0), "reserved words are zero");
    let other = b"nope\0";
    assert_eq!(super::sys_statat(d, other.as_ptr() as u64, out.as_mut_ptr() as u64), -(azos_abi::error::Status::NotFound as i64));
}

/// **A stat reports what the caller's trees allow on the name, not what the
/// filesystem says.** Beneath a root held `READ` a name is `READ`; once a
/// tree held with `WRITE` covers it, `READ | WRITE`. A write tree on a file
/// itself (not above it) does not count, as no open of the file through it
/// could write; one on a directory itself does, as its names can be made
/// and removed through it.
///
/// **Canary** `rights-always-rw-canary`: every name reports `READ | WRITE`,
/// so the first assertion fails.
#[test]
fn a_stat_reports_what_the_trees_allow() {
    use azos_abi::cap::CapPerms;
    let _g = serial();
    let _u = Uninstall;
    azos_sched::set_current_user_pt(0);
    let tid = 0x7700_0004;
    ipc_task_pool::shim_bind(tid, 58);
    azos_ipc::cap_store::reset(tid);
    azos_sched::set_current_task_tid(tid);
    let grant = |root: &str, p: CapPerms| azos_ipc::file_cap::file_tree_grant_cap(tid, root, p).expect("tree grant").raw().as_raw() as u64;
    let d = grant("/", CapPerms::READ);
    crate::file_ops::set_file_ops(&STATTER);
    let name = b"x/y\0";
    let mut out = [0u8; azos_abi::syscall_nr::STAT_BYTES];
    let rights = |out: &[u8; azos_abi::syscall_nr::STAT_BYTES]| azos_abi::fs::Stat::from_bytes(out).expect("a native record").rights;
    let dir = b"x\0";
    let mut stat = |n: &[u8]| {
        assert_eq!(super::sys_statat(d, n.as_ptr() as u64, out.as_mut_ptr() as u64), 0);
        rights(&out)
    };
    assert_eq!(stat(name), CapPerms::READ, "a read-only root");
    assert_eq!(stat(dir), CapPerms::READ, "a read-only root");
    grant("/x/y", CapPerms::RW);
    assert_eq!(stat(name), CapPerms::READ, "a tree on the file itself writes nothing of it");
    grant("/x", CapPerms::RW);
    assert_eq!(stat(name), CapPerms::RW, "a write tree above the file");
    assert_eq!(stat(dir), CapPerms::RW, "a write tree on the directory itself");
}

// ── Owner round 23: rmdir, rename, truncate, fsync, statfs ───────────────────

static CALLS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn calls() -> Vec<String> {
    std::mem::take(&mut *CALLS.lock().unwrap_or_else(|e| e.into_inner()))
}

fn note(s: String) {
    CALLS.lock().unwrap_or_else(|e| e.into_inner()).push(s);
}

/// Records what each new entry point was handed and answers a value no
/// default produces, so a handler that returned its own constant is caught.
struct Round23;

impl crate::file_ops::FileOps for Round23 {
    fn open_at(&self, _: &[u8], _: &[u8], _: azos_abi::fs::OpenFlags) -> i64 { unreachable!() }
    fn close(&self, _: i32) -> i64 { unreachable!() }
    fn read(&self, _: i32, _: &mut [u8]) -> i64 { unreachable!() }
    fn write(&self, _: i32, _: &[u8]) -> i64 { unreachable!() }
    fn lseek(&self, _: i32, _: i64, _: i32) -> i64 { unreachable!() }
    fn dup(&self, _: i32) -> i64 { unreachable!() }
    fn mkdir(&self, _: &[u8], _: &[u8]) -> i64 { unreachable!() }
    fn unlink(&self, _: &[u8], _: &[u8]) -> i64 { unreachable!() }
    fn readdir(&self, _: &[u8], _: u32) -> Option<([u8; azos_abi::syscall_nr::READDIR_NAME_BYTES], u32, bool)> { unreachable!() }
    fn release_all(&self, _: u32) -> usize { unreachable!() }
    fn read_whole(&self, _: &[u8], _: &mut [u8]) -> usize { unreachable!() }
    fn rmdir(&self, _: &[u8], path: &[u8]) -> i64 {
        note(format!("rmdir {}", String::from_utf8_lossy(path)));
        -(azos_abi::error::Status::NotEmpty as i64)
    }
    fn rename(&self, _: &[u8], from: &[u8], to: &[u8]) -> i64 {
        note(format!("rename {} -> {}", String::from_utf8_lossy(from), String::from_utf8_lossy(to)));
        -(azos_abi::error::Status::Invalid as i64)
    }
    fn truncate(&self, _: &[u8], path: &[u8], len: u64) -> i64 {
        note(format!("truncate {} {:#x}", String::from_utf8_lossy(path), len));
        -(azos_abi::error::Status::Unsupported as i64)
    }
    fn fsync(&self, fd: i32) -> i64 {
        note(format!("fsync {fd}"));
        -(azos_abi::error::Status::Io as i64)
    }
    fn statfs(&self, path: &[u8]) -> Result<crate::file_ops::StatFsOut, i64> {
        note(format!("statfs {}", String::from_utf8_lossy(path)));
        if path != b"/fat" { return Err(-(azos_abi::error::Status::NotFound as i64)); }
        Ok(crate::file_ops::StatFsOut {
            fs_type: 1, block_size: 4096, blocks: 0x1_0000_0001, blocks_free: 0x2_0000_0002,
            files: 7, files_free: 6, name_max: 12,
        })
    }
}

static ROUND23: Round23 = Round23;

/// **Nothing installed: each answers `Unsupported`**, and a null name is
/// `Fault` before the seam is consulted.
#[test]
fn the_round_23_calls_answer_enosys_uninstalled_and_efault_for_null() {
    use azos_abi::error::Status;
    use azos_abi::invoke::UNLINK_DIR;
    let _g = serial();
    let _u = Uninstall;
    azos_sched::set_current_user_pt(0);
    let d = root(0x7700_0004);
    crate::file_ops::__file_ops_clear_for_tests();
    let p = b"fat/X\0".as_ptr() as u64;
    let mut out = [0u8; azos_abi::syscall_nr::STATFS_BYTES];
    let enosys = Status::Unsupported.to_syscall_ret();
    assert_eq!(super::sys_unlinkat(d, p, UNLINK_DIR), enosys);
    assert_eq!(super::sys_renameat(d, p, p), enosys);
    assert_eq!(super::sys_truncateat(d, p, 0), enosys);
    assert_eq!(super::sys_statfsat(d, p, out.as_mut_ptr() as u64, out.len() as u64), enosys);
    assert_eq!(super::sys_statat(d, p, out.as_mut_ptr() as u64), enosys);
    let efault = Status::Fault.to_syscall_ret();
    assert_eq!(super::sys_unlinkat(d, 0, UNLINK_DIR), efault);
    assert_eq!(super::sys_renameat(d, 0, p), efault);
    assert_eq!(super::sys_renameat(d, p, 0), efault);
    assert_eq!(super::sys_truncateat(d, 0, 1), efault);
    assert_eq!(super::sys_statfsat(d, 0, out.as_mut_ptr() as u64, 48), efault);
    assert_eq!(super::sys_statfsat(d, p, 0, 48), efault);
    assert_eq!(super::sys_unlinkat(d, p, 2), Status::Invalid.to_syscall_ret(), "an unknown unlink flag");
}

/// **The paths and the length reach the filesystem as the caller wrote
/// them**, in order and in full, and its errno comes back unchanged.
///
/// **Canary.** Pass `(to, from)` to `o.rename` in `sys_renameat`: the rename
/// line reads `/b -> /a`. **Canary.** Truncate `len` to `u32` in
/// `sys_truncateat`: the length reads `0x1`.
#[test]
fn the_round_23_calls_pass_their_arguments_and_the_errno_through() {
    let _g = serial();
    let _u = Uninstall;
    azos_sched::set_current_user_pt(0);
    let d = root(0x7700_0005);
    crate::file_ops::set_file_ops(&ROUND23);
    calls();
    assert_eq!(super::sys_unlinkat(d, b"fat/D\0".as_ptr() as u64, azos_abi::invoke::UNLINK_DIR), -(azos_abi::error::Status::NotEmpty as i64));
    assert_eq!(super::sys_renameat(d, b"a\0".as_ptr() as u64, b"b\0".as_ptr() as u64), -(azos_abi::error::Status::Invalid as i64));
    assert_eq!(super::sys_truncateat(d, b"fat/F\0".as_ptr() as u64, 0x1_0000_0001), -(azos_abi::error::Status::Unsupported as i64));
    assert_eq!(calls(), vec![
        "rmdir /fat/D".to_string(),
        "rename /a -> /b".to_string(),
        "truncate /fat/F 0x100000001".to_string(),
    ]);
}

/// **`NODE_STATFS` writes the documented layout**, refuses a buffer shorter
/// than `STATFS_BYTES` without writing a byte (and without asking the
/// filesystem), and passes the filesystem's errno on.
///
/// **Canary.** Swap `STATFS_OFF_BLOCKS` and `STATFS_OFF_BFREE` in
/// `azos_abi`: the block assertions fail. **Canary.** Delete the length
/// check in `sys_statfsat`: the short buffer answers `0`.
#[test]
fn statfs_writes_the_documented_layout_and_refuses_a_short_buffer() {
    use azos_abi::error::Status;
    use azos_abi::syscall_nr::STATFS_BYTES;
    let _g = serial();
    let _u = Uninstall;
    azos_sched::set_current_user_pt(0);
    let d = root(0x7700_0006);
    crate::file_ops::set_file_ops(&ROUND23);
    calls();
    let path = b"fat\0".as_ptr() as u64;
    let mut out = [0xEEu8; STATFS_BYTES + 8];
    assert_eq!(super::sys_statfsat(d, path, out.as_mut_ptr() as u64, (STATFS_BYTES - 1) as u64),
               Status::Invalid.to_syscall_ret(), "a short buffer was accepted");
    assert!(out.iter().all(|&b| b == 0xEE), "a refused call wrote to the buffer");
    assert!(calls().is_empty(), "a refused call asked the filesystem");

    assert_eq!(super::sys_statfsat(d, path, out.as_mut_ptr() as u64, out.len() as u64), 0);
    let u64_at = |o: usize| u64::from_le_bytes(out[o..o + 8].try_into().unwrap());
    let u32_at = |o: usize| u32::from_le_bytes(out[o..o + 4].try_into().unwrap());
    assert_eq!((u32_at(0), u32_at(4)), (1, 4096), "type and block size");
    assert_eq!(u64_at(8), 0x1_0000_0001, "blocks, all 64 bits");
    assert_eq!(u64_at(16), 0x2_0000_0002, "free blocks, all 64 bits");
    assert_eq!((u64_at(24), u64_at(32)), (7, 6), "files and free files");
    assert_eq!((u32_at(40), u32_at(44)), (12, 0), "name_max and the reserved word");
    assert!(out[STATFS_BYTES..].iter().all(|&b| b == 0xEE), "wrote past STATFS_BYTES");

    let other = b"nope\0".as_ptr() as u64;
    assert_eq!(super::sys_statfsat(d, other, out.as_mut_ptr() as u64, out.len() as u64), -(azos_abi::error::Status::NotFound as i64));
}

/// **`NODE_FSYNC` syncs the descriptor its `Cap<File>` names**, with
/// any permission (a READ-only handle included), and refuses a forged or a
/// wrong-kind handle as every typed file call does — without reaching the
/// filesystem.
///
/// **Canary.** Resolve with `CapPerms::WRITE` in `sys_fsync_typed`: the
/// READ-only handle is refused with `CapPerms` instead of syncing fd 5.
#[test]
fn fsync_typed_syncs_the_descriptor_its_capability_names() {
    use azos_abi::cap::CapPerms;
    use azos_abi::error::Status;
    use azos_ipc::cap::targets::File;
    let _g = serial();
    let _u = Uninstall;
    let tid = 0x7700_0023;
    ipc_task_pool::shim_bind(tid, 57);
    azos_ipc::cap_store::reset(tid);
    azos_sched::set_current_user_pt(0xBAD0_0000);
    azos_sched::set_current_task_tid(tid);
    crate::file_ops::set_file_ops(&ROUND23);
    calls();
    let rd = azos_ipc::cap_store::grant::<File>(tid, CapPerms::READ, 5)
        .expect("grant").raw().as_raw() as u64;
    assert_eq!(super::sys_fsync_typed(rd), -(azos_abi::error::Status::Io as i64), "the filesystem's answer was not returned");
    assert_eq!(calls(), vec!["fsync 5".to_string()]);
    assert_eq!(super::sys_fsync_typed(0), Status::CapStale.to_syscall_ret(), "the null handle");
    assert!(calls().is_empty(), "a refused handle reached the filesystem");
    azos_sched::set_current_user_pt(0);
}
