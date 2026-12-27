// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Open permissions follow the access mode. A refused grant closes the descriptor it opened. Close revokes before release, so a reused number stays stale.

use super::harness::{serial, table_handle, UserHandle};
use azos_abi::cap::{ty, CapType};
use azos_abi::error::Status;
use azos_arch_api::PagePerms;
use azos_caps::cap::targets::{File, Port};
use azos_abi::cap::DirRights;
use azos_caps::cap::{Cap, CapError, CapPerms};
use std::sync::Mutex;

/// Descriptors currently open.
static OPEN: Mutex<Vec<i32>> = Mutex::new(Vec::new());
/// Every close the filesystem was asked for, refused or not.
static CLOSES: Mutex<Vec<i32>> = Mutex::new(Vec::new());
/// Every write the filesystem took: the descriptor and the bytes.
static WRITTEN: Mutex<Vec<(i32, Vec<u8>)>> = Mutex::new(Vec::new());

fn open_fds() -> Vec<i32> {
    OPEN.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn closes() -> Vec<i32> {
    CLOSES.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

struct Disk;

impl crate::file_ops::FileOps for Disk {
    fn open_at(&self, _root: &[u8], _path: &[u8], _flags: azos_abi::fs::OpenFlags) -> i64 {
        let mut open = OPEN.lock().unwrap_or_else(|e| e.into_inner());
        let fd = (0..).find(|fd| !open.contains(fd)).unwrap();
        open.push(fd);
        fd as i64
    }
    fn close(&self, fd: i32) -> i64 {
        CLOSES.lock().unwrap_or_else(|e| e.into_inner()).push(fd);
        let mut open = OPEN.lock().unwrap_or_else(|e| e.into_inner());
        match open.iter().position(|&f| f == fd) {
            Some(i) => { open.remove(i); 0 }
            None => -1,
        }
    }
    fn read(&self, fd: i32, _: azos_abi::fs::Place, dst: &mut [u8]) -> i64 {
        if !open_fds().contains(&fd) { return -1; }
        for b in dst.iter_mut() { *b = b'R'; }
        dst.len() as i64
    }
    fn write(&self, fd: i32, _: azos_abi::fs::Place, src: &[u8]) -> i64 {
        if !open_fds().contains(&fd) { return -1; }
        WRITTEN.lock().unwrap_or_else(|e| e.into_inner()).push((fd, src.to_vec()));
        src.len() as i64
    }
    fn dup(&self, _fd: i32) -> i64 { -1 }
    fn open_mode(&self, fd: i32) -> Option<(u64, bool)> { Some((1 << 16 | fd as u64, false)) }
    fn mkdir(&self, _: &[u8], _path: &[u8]) -> i64 { -1 }
    fn unlink(&self, _: &[u8], _path: &[u8]) -> i64 { -1 }
    fn release_all(&self, _tid: u32) -> usize { 0 }
    fn read_whole(&self, _path: &[u8], _dst: &mut [u8]) -> usize { 0 }
}

static DISK: Disk = Disk;


static SEEN: Mutex<Vec<(u8, u32)>> = Mutex::new(Vec::new());

fn recorder(kind_code: u8, reason_code: u32) {
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((kind_code, reason_code));
}

fn seen() -> Vec<(u8, u32)> {
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn denial(e: CapError) -> (u8, u32) {
    (ty::FILE.denial_code(), e.code())
}


/// A user VA clear of the one `file_ops_seam.rs` maps.
const SCRATCH: usize = 0x0070_0000;
/// Where a read lands and a write is taken from, inside the scratch page.
const BUF: u64 = (SCRATCH + 64) as u64;
/// The cap-store pool slot the caller is bound to.
const SLOT: usize = 51;

/// A ring-3 caller with one mapped scratch page holding a path. Dropping it
/// uninstalls the stand-in filesystem, panic or not: `file_ops_seam.rs`
/// asserts the uninstalled half, and the installed `FileOps` is a static.
struct Scene {
    mem: *mut u8,
}

impl Drop for Scene {
    fn drop(&mut self) {
        crate::file_ops::__file_ops_clear_for_tests();
    }
}

fn ring3_caller(tid: u32) -> Scene {
    // Two task tables: `cap_store` resolves TIDs through `ipc_task_pool`, the
    // handlers ask this crate's `shims/sched`. See `gpio_typed_lock.rs`.
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    let phys = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_mm::vmm::map(pt, SCRATCH, phys, PagePerms::USER_RW).expect("map");
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(tid);

    OPEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    CLOSES.lock().unwrap_or_else(|e| e.into_inner()).clear();
    WRITTEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    set_cap_deny_typed_recorder(recorder);
    crate::file_ops::set_file_ops(&DISK);

    // An open is made beneath a directory capability (Storage L12); the
    // topology mints it, so the scene does.
    azos_caps::file_cap::reset_for_tests();
    let dir = azos_caps::file_cap::file_tree_grant_cap(tid, "/fat", DirRights::WORK).expect("tree grant");
    DIR.store(dir.raw().user_word(tid), std::sync::atomic::Ordering::Relaxed);

    let path = b"F.TXT\0";
    unsafe { core::ptr::copy_nonoverlapping(path.as_ptr(), phys as *mut u8, path.len()); }
    Scene { mem: phys as *mut u8 }
}

/// The scene's directory capability (`/fat`, read-write).
static DIR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn open(flags: u64) -> i64 {
    super::sys_file_openat_typed(DIR.load(std::sync::atomic::Ordering::Relaxed), SCRATCH as u64, flags)
}

fn err(e: Status) -> i64 {
    e.to_syscall_ret()
}

fn file_cap(tid: u32, raw: i64) -> Cap<File> {
    Cap::from_raw(table_handle(tid, raw as u64))
}

fn fd_of(tid: u32, raw: i64) -> i32 {
    azos_caps::cap_store::with_table(tid, |t| t.get(file_cap(tid, raw), CapPerms::NONE))
        .expect("tid does not resolve")
        .expect("not a live Cap<File>") as i32
}


/// Each access mode mints exactly its own permission, and the capability names
/// the descriptor the filesystem actually opened.
#[test]
fn the_capability_an_open_mints_follows_the_access_mode() {
    const TID: u32 = 6401;
    let _g = serial();
    let _s = ring3_caller(TID);

    use azos_abi::fs::OpenFlags as F;
    for (flags, read, write) in [(F::READ, true, false), (F::WRITE, false, true), (F::READ_WRITE, true, true)] {
        let flags = flags.bits();
        let raw = open(flags);
        assert!(raw >= 0, "open with access mode {flags} returned {raw}");
        let cap = file_cap(TID, raw);
        let (r, w) = azos_caps::cap_store::with_table(TID, |t| {
            (t.get(cap, CapPerms::READ).is_ok(), t.get(cap, CapPerms::WRITE).is_ok())
        })
        .unwrap();
        assert_eq!((r, w), (read, write), "access mode {flags} minted read={r} write={w}");
        let fd = fd_of(TID, raw);
        assert!(open_fds().contains(&fd), "the cap names fd {fd}, which the filesystem never opened");
    }

    // An open with neither READ nor WRITE, or with a bit `OpenFlags` does not
    // name, means nothing, and is refused before the filesystem is asked.
    let before = open_fds().len();
    for bad in [0, F::CREATE.bits(), F::ALL.bits() + 1, F::READ.bits() | 1 << 40] {
        assert_eq!(open(bad), err(Status::Invalid), "open flags {bad:#x}");
    }
    assert_eq!(open_fds().len(), before, "a refused open opened a descriptor");
}

/// Reads and writes reach the named descriptor only with their permission, and
/// a refusal is recorded as a File denial.
#[test]
fn reads_and_writes_need_their_permission_and_a_refusal_is_recorded() {
    const TID: u32 = 6402;
    let _g = serial();
    let s = ring3_caller(TID);

    let ro = open(azos_abi::fs::OpenFlags::READ.bits());
    assert!(ro >= 0);
    assert_eq!(super::sys_file_read_at(ro as u64, BUF, 8, 0), 8);
    let landed = unsafe { core::slice::from_raw_parts(s.mem.add(64), 8) };
    assert_eq!(landed, b"RRRRRRRR", "the read did not reach the filesystem, or did not land in the caller's buffer");
    assert_eq!(super::sys_file_write_at(ro as u64, BUF, 8, 0), err(Status::CapPerms));
    assert_eq!(seen(), vec![denial(CapError::MissingPerms)]);

    let wo = open(azos_abi::fs::OpenFlags::WRITE.bits());
    assert!(wo >= 0);
    assert_eq!(super::sys_file_write_at(wo as u64, BUF, 4, 0), 4);
    assert_eq!(super::sys_file_read_at(wo as u64, BUF, 4, 0), err(Status::CapPerms));
    assert_eq!(seen(), vec![denial(CapError::MissingPerms); 2]);
}

/// **Three files on descriptors 0, 1 and 2, and each typed write lands in its
/// own file.** Every descriptor is a file: none is taken for a console, so the
/// first three a fresh table hands out carry writes like any other, through
/// the `Cap<File>` that names them (resource 0 included).
///
/// **Canary.** `fd-skip-removed-canary` keeps 1 and 2 for the console in
/// `sys_write`: those writes go to the console (the UART stand-in panics) and
/// never reach their files.
#[test]
fn typed_write_lands_in_the_file_its_handle_names() {
    const TID: u32 = 6411;
    let _g = serial();
    let s = ring3_caller(TID);

    let caps: Vec<i64> = (0..3).map(|_| open(azos_abi::fs::OpenFlags::WRITE.bits())).collect();
    let fds: Vec<i32> = caps.iter().map(|&c| { assert!(c >= 0, "open returned {c}"); fd_of(TID, c) }).collect();
    assert_eq!(fds, [0, 1, 2], "a fresh table hands out 0, 1 and 2 first");
    for (i, &c) in caps.iter().enumerate() {
        let body = [b'a' + i as u8; 3];
        unsafe { core::ptr::copy_nonoverlapping(body.as_ptr(), s.mem.add(64), body.len()); }
        assert_eq!(super::sys_file_write_at(c as u64, BUF, 3, 0), 3, "the write through handle {i}");
    }
    let written = WRITTEN.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert_eq!(written, vec![(0, b"aaa".to_vec()), (1, b"bbb".to_vec()), (2, b"ccc".to_vec())]);
    assert_eq!(seen(), vec![], "a write was refused");
}

/// A close revokes, releases, and cannot be repeated against the file that
/// takes the freed number next.
#[test]
fn close_typed_revokes_then_releases_and_a_second_close_is_stale() {
    const TID: u32 = 6403;
    let _g = serial();
    let _s = ring3_caller(TID);

    let raw = open(azos_abi::fs::OpenFlags::READ.bits());
    let fd = fd_of(TID, raw);
    assert_eq!(super::sys_close_typed(raw as u64), 0);
    assert!(!open_fds().contains(&fd), "close_typed returned 0 and fd {fd} is still open");

    // The number is free, so the next open takes it. The old handle must not
    // reach the file that now owns it.
    let again = open(azos_abi::fs::OpenFlags::READ.bits());
    assert_eq!(fd_of(TID, again), fd, "the stand-in did not reuse the number; the test proves nothing");
    assert_eq!(super::sys_file_read_at(raw as u64, BUF, 4, 0), err(Status::CapStale));
    assert_eq!(super::sys_close_typed(raw as u64), err(Status::CapStale));
    assert!(open_fds().contains(&fd), "a second close of a revoked handle closed the file now using its number");
    assert_eq!(seen(), vec![denial(CapError::Stale); 2]);
}

/// A full capability table refuses the grant, and the descriptor opened for it
/// does not stay behind holding one of the task's slots.
#[test]
fn a_refused_grant_closes_the_descriptor_it_just_opened() {
    const TID: u32 = 6405;
    let _g = serial();
    let _s = ring3_caller(TID);

    let mut n = 0u32;
    while azos_caps::cap_store::grant::<Port>(TID, CapPerms::RW, 9000 + n).is_some() {
        n += 1;
        assert!(n as usize <= azos_caps::cap::MAX_CAPS_PER_TASK, "the cap table never filled");
    }
    assert_eq!(open(azos_abi::fs::OpenFlags::READ.bits()), err(Status::TableFull));
    assert!(open_fds().is_empty(), "the descriptor opened for an ungranted capability was left open: {:?}", open_fds());
    assert_eq!(closes().len(), 1);
}

/// An object made and given no capability says why: the caller's own share or window, a right it lacks or may not use now, a
/// table with no room, each its own word. Only `NoSpace` is a full table.
///
/// Mutant: `not_made` folds every refusal but `Stale` and `TooDeep` into `TableFull`. Canary `not-made-folds-canary`.
#[test]
fn a_refused_grant_names_whose_limit() {
    use crate::ending::not_made;
    let word = |s: Status| s.to_syscall_ret();
    assert_eq!(not_made(CapError::OverQuota), word(Status::Quota), "the receiver's share read as a full table");
    assert_eq!(not_made(CapError::Spent), word(Status::Quota), "a spent window read as a full table");
    assert_eq!(not_made(CapError::MissingPerms), word(Status::CapPerms));
    assert_eq!(not_made(CapError::Contained), word(Status::Contained));
    assert_eq!(not_made(CapError::WrongKind), word(Status::CapKind));
    assert_eq!(not_made(CapError::Revoked), word(Status::CapStale));
    assert_eq!(not_made(CapError::Stale), word(Status::CapStale));
    assert_eq!(not_made(CapError::TooDeep), word(Status::TooDeep));
    assert_eq!(not_made(CapError::NoSpace), word(Status::TableFull));
}

/// A kind with no close here is refused and left valid. The caller holds it;
/// that is not a capability denial, so nothing is recorded.
#[test]
fn close_typed_refuses_a_kind_it_has_no_close_for_and_leaves_it_valid() {
    const TID: u32 = 6406;
    let _g = serial();
    let _s = ring3_caller(TID);

    let port = azos_caps::cap_store::grant::<Port>(TID, CapPerms::RW, 77).unwrap();
    assert_eq!(super::sys_close_typed(port.raw().user_word(TID)), err(Status::CapKind));
    assert!(
        azos_caps::cap_store::with_table(TID, |t| t.get(port, CapPerms::READ).is_ok()).unwrap(),
        "a refused close revoked the port capability",
    );
    assert!(seen().is_empty(), "recorded {:?}", seen());
}

/// Handle 0, the forgery an uninitialised variable sends, is stale on every
/// call of the family, recorded each time, and closes nothing.
#[test]
fn a_forged_handle_is_stale_on_every_call_and_recorded() {
    const TID: u32 = 6407;
    let _g = serial();
    let _s = ring3_caller(TID);

    assert_eq!(super::sys_file_read_at(0, BUF, 4, 0), err(Status::CapStale));
    assert_eq!(super::sys_file_write_at(0, BUF, 4, 0), err(Status::CapStale));
    assert_eq!(super::sys_close_typed(0), err(Status::CapStale));
    assert_eq!(seen(), vec![denial(CapError::Stale); 3]);
    assert!(closes().is_empty());
}


/// **A file capability answers each of its ops through a mask that lists the
/// op's class and refuses the others with `CapPerms`: `NODE_READ` is
/// `READ`, `NODE_WRITE` and `NODE_FSYNC` are `WRITE`, `SYS_CAP_CLOSE` is
/// `CTL` (it ends the object), and `NODE_OPENAT` through a directory is
/// `FS_OPEN`.** A refused close leaves the file open; the one that is allowed
/// closes it.
///
/// **Canary.** Resolve `file_fd_for` with `get` (no op): every "allowed" line
/// below reads `CapPerms`. Name the read's class for the fsync: the fsync
/// through the `READ` copy is admitted, or the one through the `WRITE` copy
/// is refused.
#[test]
fn an_op_mask_gates_each_file_op_by_its_class() {
    use azos_abi::invoke::{CLASS_CTL, CLASS_FS_OPEN, CLASS_READ, CLASS_WRITE};
    use super::harness::{classes, op_masked};
    const TID: u32 = 6410;
    let _g = serial();
    let _s = ring3_caller(TID);
    let denied = err(Status::CapPerms);

    let rw = open(azos_abi::fs::OpenFlags::READ_WRITE.bits());
    assert!(rw >= 0);
    let fd = fd_of(TID, rw);
    let (rd, wr, ctl) = (
        op_masked(TID, rw as u64, classes(&[CLASS_READ])),
        op_masked(TID, rw as u64, classes(&[CLASS_WRITE])),
        op_masked(TID, rw as u64, classes(&[CLASS_CTL])),
    );
    assert_eq!(super::sys_file_read_at(rd, BUF, 8, 0), 8);
    assert_eq!(super::sys_file_read_at(wr, BUF, 8, 0), denied);
    assert_eq!(super::sys_file_read_at(ctl, BUF, 8, 0), denied);
    assert_eq!(super::sys_file_write_at(wr, BUF, 4, 0), 4);
    assert_eq!(super::sys_file_write_at(rd, BUF, 4, 0), denied);
    assert_ne!(super::sys_fsync_typed(wr), denied, "the fsync is a WRITE op");
    assert_eq!(super::sys_fsync_typed(rd), denied);
    // A close asks no class.
    assert!(open_fds().contains(&fd));
    assert_eq!(super::sys_close_typed(rd), 0);
    assert!(!open_fds().contains(&fd), "the close left the file open");
    assert_eq!(super::sys_close_typed(rd), err(Status::CapStale), "and the handle that made it");

    // NODE_OPENAT through a directory handle: FS_OPEN.
    let dir = DIR.load(std::sync::atomic::Ordering::Relaxed);
    let (open_dir, read_dir) = (
        op_masked(TID, dir, classes(&[CLASS_FS_OPEN])),
        op_masked(TID, dir, classes(&[CLASS_READ])),
    );
    let read = azos_abi::fs::OpenFlags::READ.bits();
    assert_eq!(super::sys_file_openat_typed(read_dir, SCRATCH as u64, read), denied);
    let opened = super::sys_file_openat_typed(open_dir, SCRATCH as u64, read);
    assert!(opened >= 0, "openat through the FS_OPEN copy returned {opened}");
}
