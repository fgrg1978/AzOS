// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A file opened through a directory falls with it: the open, the revoke and the read are the calls themselves. `subdir_caps.rs`
// includes this file.

/// Opens give numbers one after another, and reads answer what is asked. A file taken back is noted.
struct Shelf;

static OPENS: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(1);
static CLOSED: Mutex<Vec<i32>> = Mutex::new(Vec::new());

impl crate::file_ops::FileOps for Shelf {
    fn open_at(&self, _: &[u8], _: &[u8], f: OpenFlags) -> i64 {
        assert!(!f.contains(OpenFlags::DETACHED), "the file system is not asked who takes the file back");
        i64::from(OPENS.fetch_add(1, std::sync::atomic::Ordering::SeqCst))
    }
    fn close(&self, fd: i32) -> i64 {
        CLOSED.lock().unwrap_or_else(|e| e.into_inner()).push(fd);
        0
    }
    fn read(&self, _: i32, _: azos_abi::fs::Place, dst: &mut [u8]) -> i64 { dst.len() as i64 }
    fn write(&self, _: i32, _: azos_abi::fs::Place, _: &[u8]) -> i64 { unreachable!() }
    fn dup(&self, _: i32) -> i64 { i64::from(OPENS.fetch_add(1, std::sync::atomic::Ordering::SeqCst)) }
    fn mkdir(&self, _: &[u8], _: &[u8]) -> i64 { unreachable!() }
    fn unlink(&self, _: &[u8], _: &[u8]) -> i64 { unreachable!() }
    fn rmdir(&self, _: &[u8], _: &[u8]) -> i64 { unreachable!() }
    fn release_all(&self, _: u32) -> usize { unreachable!() }
    fn read_whole(&self, _: &[u8], _: &mut [u8]) -> usize { unreachable!() }
    fn stat_beneath(&self, _: &[u8], _: &[u8]) -> Result<azos_abi::fs::Stat, i64> {
        Ok(azos_abi::fs::Stat { size: 0, kind: azos_abi::fs::NodeKind::Dir, rights: CapPerms::READ, atime: 0, mtime: 0, ctime: 0 })
    }
}

static SHELF: Shelf = Shelf;

struct Ending;

impl Drop for Ending {
    fn drop(&mut self) {
        cap_store::__clear_end_hook_for_tests();
        CLOSED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

fn shelf() -> (*mut u8, Ending) {
    let page = scene();
    crate::file_ops::set_file_ops(&SHELF);
    cap_store::set_end_hook(&crate::ending::END);
    (page, Ending)
}

fn open_as(page: *mut u8, d: u64, flags: OpenFlags) -> i64 {
    let p = name(page, b"X.TXT\0");
    sys_file_openat_typed(d, p, flags.bits())
}

fn reads(f: i64) -> i64 {
    crate::handlers::sys_file_read_at(f as u64, SCRATCH as u64, 4, 0)
}

fn fd_of(f: i64) -> i32 {
    resource_of(PARENT, f as u64).expect("open") as i32
}

/// What `SYS_CAP_REVOKE` answers, and what it says is still to end.
fn revoke(h: u64) -> (i64, u64) {
    let mut out = crate::dispatch::SyscallOut::new();
    (crate::caps::sys_cap_revoke(h, &mut out), out.regs[0])
}

/// **An opened file falls with the folder it was opened through**: from the revoke on it reads nothing, its descriptor is closed, and
/// the revoke says that all ended. Files opened through another handle stay.
///
/// **Canary (mutants `opened-file-is-a-root`, `revoked-folder-ends`).** The program goes on reading what was taken back; the owner's
/// new handle names a folder that is no more.
#[test]
fn file_falls_with_its_folder() {
    let _g = serial();
    let _u = Uninstall;
    let (page, _e) = shelf();
    host_needs!(ON, "CONFIG_FS_SUBDIR_CAPS=y");
    let fat = grant(PARENT, "/fat", DirRights::ALL);
    let lent = sub(page, fat, b"A\0", DirRights::VIEW) as u64;
    let deeper = sub(page, lent, b"B\0", DirRights::VIEW) as u64;
    let (own, through, below) = (open(page, fat, b"X.TXT\0"), open(page, lent, b"X.TXT\0"), open(page, deeper, b"X.TXT\0"));
    assert!([own, through, below].iter().all(|&f| f > 0 && reads(f) == 4));
    let fds = [fd_of(through), fd_of(below)];
    let (again, left) = revoke(lent);
    assert!(again > 0);
    assert_eq!(left, 0, "all ended");
    assert_eq!((reads(own), reads(through), reads(below)), (4, stale(), stale()));
    let mut closed = CLOSED.lock().unwrap().clone();
    closed.sort();
    assert_eq!(closed, fds);
    assert_eq!(reads(open(page, again as u64, b"X.TXT\0")), 4, "the folder's new handle");
}

/// A copy of a file has fewer rights and a descriptor of its own: it outlives its source's close and goes with its source's revoke.
/// A file whose folder lends nothing has no copy, and no descriptor is spent on it.
#[test]
fn file_copy_has_its_descriptor() {
    let _g = serial();
    let _u = Uninstall;
    let (page, _e) = shelf();
    host_needs!(ON, "CONFIG_FS_SUBDIR_CAPS=y");
    let read = u64::from(CapPerms::READ.bits());
    let copy = |h: i64, rights| crate::caps::sys_cap_derive(h as u64, rights, 0, 0, 0);
    let fat = grant(PARENT, "/fat", DirRights::ALL);
    let f = open_as(page, fat, OpenFlags::READ_WRITE);
    let (a, b) = (copy(f, read), copy(f, read | u64::from(CapPerms::DUP.bits())));
    assert!(a > 0 && b > 0 && fd_of(a) != fd_of(f) && fd_of(b) != fd_of(a));
    assert_eq!((reads(a), copy(a, read)), (4, ecapperms()), "no DUP");
    let (last, wide) = (OPENS.load(std::sync::atomic::Ordering::SeqCst), u64::from(CapPerms::EXEC.bits()));
    assert_eq!(copy(b, wide), ecapperms());
    assert!(CLOSED.lock().unwrap().contains(&last), "the descriptor of a refused copy is closed");
    let below = copy(b, read);
    let gone = fd_of(below);
    let (again, left) = revoke(b as u64);
    assert_eq!((left, reads(below), reads(again), reads(f)), (0, stale(), 4, 4));
    assert!(CLOSED.lock().unwrap().contains(&gone));
    assert_eq!(crate::handlers::sys_close_typed(f as u64), 0);
    assert_eq!((reads(f), reads(a), reads(again)), (stale(), 4, 4), "closed on its own");
    assert_eq!(crate::handlers::sys_file_write_at(a as u64, SCRATCH as u64, 4, 0), ecapperms());
    let lent = sub(page, fat, b"A\0", DirRights::VIEW) as u64;
    let kept = open(page, lent, b"X.TXT\0");
    let before = OPENS.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(copy(kept, read), ecapperms());
    assert_eq!(copy(fat as i64, read), Status::CapKind.to_syscall_ret(), "a folder is narrowed by a folder");
    assert_eq!(OPENS.load(std::sync::atomic::Ordering::SeqCst), before);
}

/// A copy of a file closes past its deadline, and its descriptor with it.
///
/// **Canary (mutant `lapsed-handle-keeps-the-socket`).** The descriptor stays until the program ends.
#[test]
fn lapsed_file_copy_closes() {
    let _g = serial();
    let _u = Uninstall;
    let (page, _e) = shelf();
    host_needs!(ON, "CONFIG_FS_SUBDIR_CAPS=y");
    azos_caps::cap::set_clock(|| 1);
    let f = open(page, grant(PARENT, "/fat", DirRights::ALL), b"X.TXT\0");
    let copy = crate::caps::sys_cap_derive(f as u64, u64::from(CapPerms::READ.bits()), 0, 1 << 62, 0);
    assert!(copy > 0, "{copy}");
    let fd = fd_of(copy);
    azos_caps::cap::set_clock(|| 1 << 63);
    assert_eq!((reads(copy), reads(f)), (stale(), 4));
    assert_eq!(crate::handlers::sys_close_typed(copy as u64), 0);
    assert!(CLOSED.lock().unwrap().contains(&fd));
    azos_caps::cap::set_clock(|| 1);
}

/// A folder lent on as often as a chain may be opens nothing more, and says why: closing a handle would not help.
///
/// **Canary (mutant `too-deep-says-full`).** The answer is that the table is full.
#[test]
fn too_deep_is_not_full() {
    let _g = serial();
    let _u = Uninstall;
    let (page, _e) = shelf();
    host_needs!(ON, "CONFIG_FS_SUBDIR_CAPS=y");
    let mut d = grant(PARENT, "/fat", DirRights::ALL);
    for _ in 0..azos_caps::cap::WARRANT_DEPTH_MAX {
        let next = sub(page, d, b"A\0", DirRights::VIEW);
        assert!(next > 0, "{next}");
        d = next as u64;
    }
    assert_eq!(open(page, d, b"X.TXT\0"), Status::TooDeep.to_syscall_ret());
    assert_eq!(sub(page, d, b"A\0", DirRights::VIEW), Status::TooDeep.to_syscall_ret());
}

/// Closing the folder's handle takes nothing back.
#[test]
fn closed_folder_leaves_its_files() {
    let _g = serial();
    let _u = Uninstall;
    let (page, _e) = shelf();
    host_needs!(ON, "CONFIG_FS_SUBDIR_CAPS=y");
    let fat = grant(PARENT, "/fat", DirRights::ALL);
    let d = sub(page, fat, b"A\0", DirRights::VIEW) as u64;
    let f = open(page, d, b"X.TXT\0");
    assert_eq!(crate::handlers::sys_close_typed(d), 0);
    assert_eq!(reads(f), 4);
    let _ = revoke(fat);
    assert_eq!(reads(f), stale(), "it hangs where the folder did");
}

/// **Only who may lend a folder may keep a file from falling with it.** Then it stays when that handle goes, and falls with the one
/// the handle was made from.
///
/// **Canary (mutant `detach-asks-nothing`).** Who was lent a folder without the right to lend gets out of its revocation.
#[test]
fn detaching_asks_to_lend() {
    let _g = serial();
    let _u = Uninstall;
    let (page, _e) = shelf();
    host_needs!(ON && azos_caps::cap::SLOT_EXT, "CONFIG_FS_SUBDIR_CAPS=y+CONFIG_CAP_SLOT_EXT=y");
    let fat = grant(PARENT, "/fat", DirRights::ALL);
    let detached = OpenFlags::READ | OpenFlags::DETACHED;
    let kept = sub(page, fat, b"A\0", DirRights::VIEW) as u64;
    assert_eq!(open_as(page, kept, detached), ecapperms());
    let lends = sub(page, fat, b"A\0", DirRights::VIEW | DirRights::LEND) as u64;
    let (tied, free) = (open_as(page, lends, OpenFlags::READ), open_as(page, lends, detached));
    let _ = revoke(lends);
    assert_eq!((reads(tied), reads(free)), (stale(), 4));
    let _ = revoke(fat);
    assert_eq!(reads(free), stale());
}
