// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A call that passed its check acts after the folder was taken back: the file system here runs the owner's revoke in the middle of the
// call, which is where a thread that lost the CPU would be. `subdir_caps.rs` includes this file.

/// The owner's folder, taken back by the next thing the file system is asked, and what each revoke then said is still to end.
static TAKE: Mutex<Option<u64>> = Mutex::new(None);
static SAID: Mutex<Vec<u64>> = Mutex::new(Vec::new());
/// The program closes this handle first, in another of its threads.
static SHUT: Mutex<Option<u64>> = Mutex::new(None);

/// What another thread does while the call is under way.
fn meanwhile() -> i64 {
    let me = azos_sched::current_task_tid();
    if let Some(f) = SHUT.lock().unwrap_or_else(|e| e.into_inner()).take() {
        assert_eq!(crate::handlers::sys_close_typed(f), 0);
    }
    let mut take = TAKE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(d) = *take {
        azos_sched::set_current_task_tid(PARENT);
        let (new, left) = revoke(d);
        azos_sched::set_current_task_tid(me);
        *take = Some(new as u64);
        SAID.lock().unwrap_or_else(|e| e.into_inner()).push(left);
    }
    0
}

/// Every op that acts by a name or on an open file.
struct Late;

impl crate::file_ops::FileOps for Late {
    fn open_at(&self, _: &[u8], _: &[u8], _: OpenFlags) -> i64 {
        meanwhile();
        i64::from(OPENS.fetch_add(1, std::sync::atomic::Ordering::SeqCst))
    }
    fn close(&self, _: i32) -> i64 { 0 }
    fn read(&self, _: i32, _: azos_abi::fs::Place, dst: &mut [u8]) -> i64 { meanwhile(); dst.len() as i64 }
    fn write(&self, _: i32, _: azos_abi::fs::Place, src: &[u8]) -> i64 { meanwhile(); src.len() as i64 }
    fn truncate_file(&self, _: i32, _: u64) -> i64 { meanwhile() }
    fn dup(&self, _: i32) -> i64 { unreachable!() }
    fn mkdir(&self, _: &[u8], _: &[u8]) -> i64 { meanwhile() }
    fn unlink(&self, _: &[u8], _: &[u8]) -> i64 { meanwhile() }
    fn rmdir(&self, _: &[u8], _: &[u8]) -> i64 { meanwhile() }
    fn rename(&self, _: &[u8], _: &[u8], _: &[u8]) -> i64 { meanwhile() }
    fn truncate(&self, _: &[u8], _: &[u8], _: u64) -> i64 { meanwhile() }
    fn set_times(&self, _: &[u8], _: &[u8], _: Option<u64>, _: Option<u64>) -> i64 { meanwhile() }
    fn release_all(&self, _: u32) -> usize { unreachable!() }
    fn read_whole(&self, _: &[u8], _: &mut [u8]) -> usize { unreachable!() }
    fn stat_beneath(&self, _: &[u8], _: &[u8]) -> Result<azos_abi::fs::Stat, i64> {
        Ok(azos_abi::fs::Stat { size: 0, kind: azos_abi::fs::NodeKind::Dir, rights: CapPerms::READ, atime: 0, mtime: 0, ctime: 0 })
    }
}

static LATE: Late = Late;

/// A clock that moves by itself, so a wait for something that does not come ends.
struct Ticks;

impl Ticks {
    fn start() -> Self {
        static T: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        azos_caps::cap::set_clock(|| T.fetch_add(1_000_000, std::sync::atomic::Ordering::SeqCst));
        Ticks
    }
}

impl Drop for Ticks {
    fn drop(&mut self) {
        azos_caps::cap::set_clock(|| u64::MAX);
    }
}

type Op = fn(*mut u8, u64, u64) -> i64;

/// Each op through the folder `d`, or on the file `f` opened through it.
const LATE_OPS: [(&str, Op); 11] = [
    ("open that empties", |p, d, _| sys_file_openat_typed(d, name(p, b"X\0"), (OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE).bits())),
    ("mkdir", |p, d, _| crate::handlers::sys_mkdirat(d, name(p, b"X\0"))),
    ("unlink", |p, d, _| crate::handlers::sys_unlinkat(d, name(p, b"X\0"), 0)),
    ("rmdir", |p, d, _| crate::handlers::sys_unlinkat(d, name(p, b"X\0"), azos_abi::invoke::UNLINK_DIR)),
    ("rename", |p, d, _| {
        let from = name(p, b"X\0");
        // SAFETY: the page has room past the first name.
        unsafe { p.add(64).copy_from_nonoverlapping(b"Y\0".as_ptr(), 2) };
        crate::folder_ops::sys_renameat(d, from, SCRATCH as u64 + 64)
    }),
    ("truncate by name", |p, d, _| crate::handlers::sys_truncateat(d, name(p, b"X\0"), 0)),
    ("times", |p, d, _| crate::handlers::sys_settimesat(d, name(p, b"X\0"), 1, 1)),
    ("read", |_, _, f| crate::handlers::sys_file_read_at(f, SCRATCH as u64, 4, 0)),
    ("write", |_, _, f| crate::handlers::sys_file_write_at(f, SCRATCH as u64, 4, 0)),
    ("truncate", |_, _, f| crate::handlers::sys_file_truncate(f, 0)),
    ("write, closed meanwhile", |_, _, f| {
        *SHUT.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
        crate::handlers::sys_file_write_at(f, SCRATCH as u64, 4, 0)
    }),
];

/// **The owner does not hear that all ended while a call through the lent folder still acts**, and hears it as soon as the call is over.
///
/// **Canary (mutants `late-call-by-name-unseen`, `file-step-is-no-call`, `closed-file-step-unseen`).** It answers 0, the owner writes the name
/// again, and the late call removes or empties the new file.
#[test]
fn late_call_holds_the_zero() {
    let _g = serial();
    let _u = Uninstall;
    let (page, _e) = shelf();
    host_needs!(ON, "CONFIG_FS_SUBDIR_CAPS=y");
    crate::file_ops::set_file_ops(&LATE);
    let _t = Ticks::start();
    for (what, op) in LATE_OPS {
        azos_sched::set_current_task_tid(PARENT);
        let fat = grant(PARENT, "/fat", DirRights::ALL);
        let job = sub(page, fat, b"JOB\0", DirRights::ALL) as u64;
        let roles = spawn_with(&[lend(job, Role::Dir, DirRights::WORK)], dir_row()).expect("lent");
        let lent = azos_abi::ushell::role_entry(&roles, Role::Dir).expect("the role").handle as u64;
        azos_sched::set_current_task_tid(CHILD);
        let f = sys_file_openat_typed(lent, name(page, b"F\0"), (OpenFlags::READ | OpenFlags::WRITE).bits());
        assert!(f > 0, "{what}: {f}");
        *TAKE.lock().unwrap() = Some(job);
        let _ = op(page, lent, f as u64);
        let new = TAKE.lock().unwrap().take().expect("the owner's new handle");
        let said = std::mem::take(&mut *SAID.lock().unwrap());
        assert!(!said.is_empty() && said.iter().all(|&left| left != 0), "{what}: {said:?}");
        azos_sched::set_current_task_tid(PARENT);
        assert_eq!(revoke(new).1, 0, "{what}: over");
        cap_store::reset(CHILD);
        cap_store::reset(PARENT);
    }
}
