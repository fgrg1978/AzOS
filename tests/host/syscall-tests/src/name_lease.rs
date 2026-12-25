// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A path name is copied once: 256 bytes on the stack, a leased 4 KiB unit of the Domain's reserve beyond, one for each buffer of the call. The reserve is the real
// `azos_mm::path_reserve`; the stop hook is a flag, so a wait that should not happen answers `Interrupted` instead of hanging.

use super::harness::{serial, UserHandle};
use crate::name_lease::{NameAndPath, Paths, NAME_SMALL};
use azos_abi::cap::DirRights;
use azos_abi::error::Status;
use azos_abi::syscall_nr::PATH_MAX_BYTES;
use azos_arch_api::PagePerms;
use azos_mm::path_reserve::{lease, set_hooks, LeaseError, SpillLease, RESERVE_UNITS, SPILL_BYTES};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Mutex, Once};

const SLOT: usize = 58;
const SCRATCH: usize = 0x0068_0000;
const PAGE: usize = 4096;
const FS_ANSWER: i64 = -77;

static STOP: AtomicBool = AtomicBool::new(false);
static CALLS: Mutex<Vec<String>> = Mutex::new(Vec::new());
static USER_PAGE: AtomicUsize = AtomicUsize::new(0);
static CSTR_COPIES: AtomicUsize = AtomicUsize::new(0);
static KEY: AtomicU32 = AtomicU32::new(0);

/// The ledger refuses every charge.
static REFUSE: AtomicBool = AtomicBool::new(false);
static CHARGED: AtomicI64 = AtomicI64::new(0);
/// Each file system call that ran, and whether every unit of the reserve was free meanwhile.
static AT_WORK: Mutex<Vec<(&str, bool)>> = Mutex::new(Vec::new());

fn stop() -> bool {
    STOP.load(Ordering::SeqCst)
}

fn charge(_: u32, _: azos_mm::budget::KmemClass, bytes: u64) -> bool {
    let ok = !REFUSE.load(Ordering::SeqCst);
    if ok {
        CHARGED.fetch_add(bytes as i64, Ordering::SeqCst);
    }
    ok
}

fn discharge(_: u32, _: azos_mm::budget::KmemClass, bytes: u64) {
    CHARGED.fetch_sub(bytes as i64, Ordering::SeqCst);
}

fn works(op: &'static str) -> i64 {
    let free = all_units_free();
    AT_WORK.lock().unwrap_or_else(|e| e.into_inner()).push((op, free));
    FS_ANSWER
}

fn at_work() -> Vec<(&'static str, bool)> {
    core::mem::take(&mut *AT_WORK.lock().unwrap_or_else(|e| e.into_inner()))
}

struct Fs;

impl crate::file_ops::FileOps for Fs {
    fn open_at(&self, _: &[u8], path: &[u8], _: azos_abi::fs::OpenFlags) -> i64 {
        CALLS.lock().unwrap_or_else(|e| e.into_inner()).push(format!("open {}", path.len()));
        works("open")
    }
    fn close(&self, _: i32) -> i64 { unreachable!() }
    fn read(&self, _: i32, _: azos_abi::fs::Place, _: &mut [u8]) -> i64 { unreachable!() }
    fn write(&self, _: i32, _: azos_abi::fs::Place, _: &[u8]) -> i64 { unreachable!() }
    fn dup(&self, _: i32) -> i64 { unreachable!() }
    fn mkdir(&self, _: &[u8], _: &[u8]) -> i64 { works("mkdir") }
    fn unlink(&self, _: &[u8], _: &[u8]) -> i64 { works("unlink") }
    fn release_all(&self, _: u32) -> usize { unreachable!() }
    fn read_whole(&self, _: &[u8], _: &mut [u8]) -> usize { unreachable!() }
    fn rmdir(&self, _: &[u8], _: &[u8]) -> i64 { works("rmdir") }
    fn rename(&self, _: &[u8], a: &[u8], b: &[u8]) -> i64 {
        CALLS.lock().unwrap_or_else(|e| e.into_inner()).push(format!("{}>{}", a.len(), b.len()));
        works("rename")
    }
    fn truncate(&self, _: &[u8], _: &[u8], _: u64) -> i64 { works("truncate") }
    fn stat_beneath(&self, _: &[u8], _: &[u8]) -> Result<azos_abi::fs::Stat, i64> { Err(works("stat")) }
    fn list(&self, _: &[u8], _: &[u8], _: u64, _: &mut dyn FnMut(&azos_abi::fs::DirItem<'_>) -> bool) -> Result<bool, i64> { Err(works("readdir")) }
    fn statfs_beneath(&self, _: &[u8], _: &[u8]) -> Result<crate::file_ops::StatFsOut, i64> { Err(works("statfs")) }
}

static FS: Fs = Fs;

struct Undo;
impl Drop for Undo {
    fn drop(&mut self) {
        STOP.store(false, Ordering::SeqCst);
        REFUSE.store(false, Ordering::SeqCst);
        azos_mm::uaccess::shim_set_hook(None);
        crate::file_ops::__file_ops_clear_for_tests();
        azos_sched::set_current_user_pt(0);
    }
}

fn hooks() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| set_hooks(charge, charge, discharge, stop));
}

/// `azos_mm`'s stop hook is this flag, for every test of the suite.
pub(super) fn stopping(on: bool) {
    hooks();
    STOP.store(on, Ordering::SeqCst);
}

/// Ring 3, task `tid` with an empty capability table, one user page at `SCRATCH` and nothing mapped after it. Returns the page.
fn ring3(tid: u32) -> *mut u8 {
    hooks();
    let _ = at_work();
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    azos_caps::file_cap::reset_for_tests();
    CALLS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    crate::file_ops::set_file_ops(&FS);
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(tid);
    let phys = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_mm::vmm::map(pt, SCRATCH, phys, PagePerms::USER_RW).expect("map");
    USER_PAGE.store(phys, Ordering::SeqCst);
    KEY.store(azos_caps::cap_store::domain_key_of(tid), Ordering::SeqCst);
    phys as *mut u8
}

/// `n` non-NUL bytes then a NUL, at `off` in the page; the pattern is told apart byte by byte.
fn put(page: *mut u8, off: usize, n: usize) -> Vec<u8> {
    let name: Vec<u8> = (0..n).map(|i| b'a' + (i % 26) as u8).collect();
    unsafe {
        core::ptr::write_bytes(page, 0, PAGE);
        core::ptr::copy_nonoverlapping(name.as_ptr(), page.add(off), n);
    }
    name
}

fn at(off: usize) -> u64 {
    (SCRATCH + off) as u64
}

fn copy_ptr(ptr: u64) -> Result<Paths<1>, i64> {
    let mut paths = Paths::empty();
    paths.copy(ptr)?;
    Ok(paths)
}

fn copy(off: usize) -> Result<Paths<1>, i64> {
    copy_ptr(at(off))
}

fn take(units: usize) -> Result<SpillLease, LeaseError> {
    lease(KEY.load(Ordering::SeqCst), units)
}

/// Whether every unit of the Domain's reserve is free: asking for all of them waits behind any unit still out, and the stop flag
/// turns that wait into a refusal.
fn all_units_free() -> bool {
    let stopping = STOP.swap(true, Ordering::SeqCst);
    let free = take(RESERVE_UNITS).is_ok();
    STOP.store(stopping, Ordering::SeqCst);
    free
}

fn too_long() -> i64 {
    Status::NameTooLong.to_syscall_ret()
}

/// **A name of 255 bytes (and its NUL) fits the stack buffer: no unit is taken.**
///
/// **Canary** `name-small-limit-canary`: the stack buffer is a byte short, the name takes a unit.
#[test]
fn no_lease_for_255() {
    let _g = serial();
    let _u = Undo;
    let page = ring3(0x7B00_0001);
    let name = put(page, 0, 255);
    let buf = copy(0).expect("copy");
    assert_eq!(buf.name(), &name[..]);
    assert!(!buf.is_leased(), "a 255-byte name took a unit");
    assert!(all_units_free(), "a unit is held by a name on the stack");
}

/// A 256-byte name is the first to need a unit: one, with the same bytes ring 3 wrote.
#[test]
fn one_lease_for_256() {
    let _g = serial();
    let _u = Undo;
    let page = ring3(0x7B00_0002);
    let name = put(page, 0, NAME_SMALL);
    let buf = copy(0).expect("copy");
    assert!(buf.is_leased());
    assert_eq!(buf.name(), &name[..]);
    STOP.store(true, Ordering::SeqCst);
    assert!(take(RESERVE_UNITS).is_err(), "no unit is held for a 256-byte name");
    assert!(take(RESERVE_UNITS - 1).is_ok(), "more than one unit is held for a 256-byte name");
}

/// The longest name the copy takes is `PATH_MAX_BYTES - 1`; the next byte makes it too long and nothing is kept.
#[test]
fn spills_whole_at_4095() {
    let _g = serial();
    let _u = Undo;
    let page = ring3(0x7B00_0003);
    let name = put(page, 0, PATH_MAX_BYTES - 1);
    let buf = copy(0).expect("copy");
    assert_eq!(buf.name(), &name[..]);
    drop(buf);
    put(page, 0, PATH_MAX_BYTES);
    unsafe { core::ptr::write_bytes(page.add(PATH_MAX_BYTES), b'z', PAGE - PATH_MAX_BYTES) };
    assert_eq!(copy(0).err(), Some(too_long()));
    assert!(all_units_free(), "a refused name kept its unit");
}

/// A name that crosses into an unmapped page after the stack buffer faults, and the unit it took goes back.
#[test]
fn fault_returns_the_unit() {
    let _g = serial();
    let _u = Undo;
    let page = ring3(0x7B00_0004);
    unsafe { core::ptr::write_bytes(page, b'a', PAGE) };
    assert_eq!(copy(PAGE - 300).err(), Some(Status::Fault.to_syscall_ret()));
    assert!(all_units_free(), "a faulted copy kept its unit");
}

/// A pointer nobody can read faults before the reserve is asked: with every unit out and the wait refused, it still answers `Fault`,
/// while a name that does need a unit answers `Interrupted`.
#[test]
fn bad_pointer_asks_nothing() {
    let _g = serial();
    let _u = Undo;
    let page = ring3(0x7B00_0005);
    put(page, 0, 300);
    let out = take(RESERVE_UNITS).expect("all units");
    STOP.store(true, Ordering::SeqCst);
    assert_eq!(copy_ptr(0x10).err(), Some(Status::Fault.to_syscall_ret()));
    assert_eq!(copy(0).err(), Some(Status::Interrupted.to_syscall_ret()), "a name that needs a unit must ask for one");
    drop(out);
}

/// What a long name left in its unit is zero once the name is dropped.
#[test]
fn dropped_name_zeroes_unit() {
    let _g = serial();
    let _u = Undo;
    let page = ring3(0x7B00_0006);
    put(page, 0, 400);
    drop(copy(0).expect("copy"));
    let all = take(RESERVE_UNITS).expect("all units");
    for i in 0..all.units() {
        assert!(all.unit(i)[..PATH_MAX_BYTES].iter().all(|&b| b == 0), "unit {i} kept a name");
    }
    assert!(all.unit(0).len() == SPILL_BYTES);
}

/// The stack copy is wiped when the buffer goes.
#[test]
fn stack_copy_wiped_on_drop() {
    let _g = serial();
    let _u = Undo;
    let page = ring3(0x7B00_0007);
    unsafe {
        core::ptr::write_bytes(page, 0xEE, 100);
        *page.add(100) = 0;
    }
    let mut buf = core::mem::ManuallyDrop::new(copy(0).expect("copy"));
    assert_eq!(buf.name().len(), 100);
    unsafe { core::mem::ManuallyDrop::drop(&mut buf) };
    assert!(buf.stack_bytes(0).iter().all(|&b| b == 0), "the stack copy survived the buffer");
}

/// `dir` + `/` + a fill, `n` bytes in all, at `off` in the page.
fn put_long(page: *mut u8, off: usize, dir: &[u8], fill: u8, n: usize) {
    let name = [dir, &b"/"[..], vec![fill; n - dir.len() - 1].as_slice()].concat();
    unsafe {
        core::ptr::copy_nonoverlapping(name.as_ptr(), page.add(off), n);
        *page.add(off + n) = 0;
    }
}

/// The page after the first one of the caller.
fn second_page() -> *mut u8 {
    let phys = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_mm::vmm::map(azos_sched::current_user_pt(), SCRATCH + PAGE, phys, PagePerms::USER_RW).expect("map");
    phys as *mut u8
}

fn seen() -> Vec<String> {
    core::mem::take(&mut *CALLS.lock().unwrap_or_else(|e| e.into_inner()))
}

/// Ring 3 with a read-only root directory and a write tree on `/tmp`: its page and the root handle.
fn with_tmp(tid: u32) -> (*mut u8, u64) {
    let page = ring3(tid);
    azos_caps::file_cap::file_tree_grant_cap(tid, "/tmp", DirRights::WORK).expect("tree grant");
    let root = azos_caps::file_cap::file_tree_grant_cap(tid, "/", DirRights::VIEW).expect("root").raw().user_word(tid);
    unsafe { core::ptr::write_bytes(page, 0, PAGE) };
    (page, root)
}

/// **A rename of two long names takes its three units in one step.** With three free it goes through; with two it is refused where it
/// would wait, before the filesystem is asked, and holds nothing: two such renames cannot each keep a part of the reserve.
///
/// **Canary** `path-lease-one-canary`: the lease is a unit short, the second joined path has none.
#[test]
fn renames_never_deadlock() {
    let _g = serial();
    let _u = Undo;
    let (page, root) = with_tmp(0x7B00_0008);
    put_long(page, 0, b"tmp", b'a', 304);
    put_long(page, 0x800, b"tmp", b'b', 304);
    let held = take(RESERVE_UNITS - 3).expect("all but three");
    STOP.store(true, Ordering::SeqCst);
    assert_eq!(sys_renameat(root, at(0), at(0x800)), FS_ANSWER);
    assert_eq!(seen(), ["305>305"]);
    let one_more = take(1).expect("the rename gave its units back");
    assert_eq!(sys_renameat(root, at(0), at(0x800)), Status::Interrupted.to_syscall_ret());
    assert_eq!(seen(), Vec::<String>::new());
    assert!(take(2).is_ok(), "the refused rename kept a unit");
    drop((held, one_more));
}

/// **Every length up to the ceiling reaches the filesystem whole, and the next one is refused**, for an open and for each end of a
/// rename: 255 and 256 bytes (the stack and the first unit), 4095 (the longest name with its NUL) and 4096.
///
/// **Canary** `path-lease-one-canary`: a 256-byte open has no unit for its joined path.
#[test]
fn names_whole_to_the_ceiling() {
    let _g = serial();
    let _u = Undo;
    let (page, root) = with_tmp(0x7B00_000B);
    let next = second_page();
    let read = azos_abi::fs::OpenFlags::READ.bits();
    for n in [255, 256, PATH_MAX_BYTES - 1] {
        put_long(page, 0, b"tmp", b'a', n);
        assert_eq!(super::sys_file_openat_typed(root, at(0), read), FS_ANSWER);
        assert_eq!(seen(), [format!("open {}", n + 1)], "{n}");
        assert!(all_units_free(), "{n}: the open kept a unit");
        put_long(next, 0, b"tmp", b'b', n);
        assert_eq!(sys_renameat(root, at(0), at(PAGE)), FS_ANSWER);
        assert_eq!(seen(), [format!("{}>{}", n + 1, n + 1)], "{n}");
        assert!(all_units_free(), "{n}: the rename kept a unit");
    }
    unsafe {
        core::ptr::write_bytes(page, b'z', PAGE);
        *next = 0;
    }
    assert_eq!(super::sys_file_openat_typed(root, at(0), read), too_long());
    put_long(next, 0, b"tmp", b'b', 255);
    assert_eq!(sys_renameat(root, at(0), at(PAGE)), too_long(), "the source");
    assert_eq!(sys_renameat(root, at(PAGE), at(0)), too_long(), "the target");
    assert_eq!(seen(), Vec::<String>::new(), "a name past the ceiling reached the filesystem");
    assert!(all_units_free());
}

/// **While the file system works on a path, no unit is out:** a volume that does not answer holds up no other long path of the
/// Domain. Every call that names a path is held to it, with the longest name there is, and the memory it moved to goes back.
///
/// **Canary** `openat-keeps-unit-canary`: the units stay with the call.
#[test]
fn open_holds_no_unit() {
    let _g = serial();
    let _u = Undo;
    let (page, root) = with_tmp(0x7B00_000F);
    let next = second_page();
    assert!(all_units_free(), "every unit is made");
    let charged = CHARGED.load(Ordering::SeqCst);
    let read = azos_abi::fs::OpenFlags::READ.bits();
    let dir = azos_abi::invoke::UNLINK_DIR;
    for n in [40, 300, PATH_MAX_BYTES - 1] {
        put_long(page, 0, b"tmp", b'a', n);
        put_long(next, 0, b"tmp", b'b', n);
        let out = at(0);
        for (op, call) in [
            ("open", &(|| super::sys_file_openat_typed(root, at(0), read)) as &dyn Fn() -> i64),
            ("stat", &|| sys_statat(root, at(0), out)),
            ("statfs", &|| sys_statfsat(root, at(0), out, PAGE as u64)),
            ("readdir", &|| sys_readdirat(root, at(0), 0, out, PAGE as u64).map_or_else(|e| e, |_| 0)),
            ("mkdir", &|| sys_mkdirat(root, at(0))),
            ("unlink", &|| sys_unlinkat(root, at(0), 0)),
            ("rmdir", &|| sys_unlinkat(root, at(0), dir)),
            ("truncate", &|| sys_truncateat(root, at(0), 0)),
            ("rename", &|| sys_renameat(root, at(0), at(PAGE))),
        ] {
            assert_eq!(call(), FS_ANSWER, "{op} {n}");
            assert_eq!(at_work(), [(op, true)], "{n}");
        }
        assert_eq!(CHARGED.load(Ordering::SeqCst), charged, "{n}: a path's memory was kept");
    }
}

/// A Domain whose ledger refuses the copy keeps its units for the call instead: the long path is served, whole.
#[test]
fn refused_copy_keeps_units() {
    let _g = serial();
    let _u = Undo;
    let (page, root) = with_tmp(0x7B00_0010);
    let next = second_page();
    assert!(all_units_free(), "every unit is made");
    REFUSE.store(true, Ordering::SeqCst);
    put_long(page, 0, b"tmp", b'a', 300);
    put_long(next, 0, b"tmp", b'b', 310);
    assert_eq!(sys_renameat(root, at(0), at(PAGE)), FS_ANSWER);
    assert_eq!((seen(), at_work()), (vec!["301>311".to_string()], vec![("rename", false)]));
    assert!(all_units_free());
}

/// The paths read the same from the call's own memory, and the name an op no longer needs is gone.
#[test]
fn paths_survive_giving_back() {
    let _g = serial();
    let _u = Undo;
    let page = ring3(0x7B00_0011);
    let name = put(page, 0, 300);
    for from in [0, 1] {
        let mut paths = NameAndPath::empty();
        paths.copy(at(0)).and_then(|()| paths.join(1, b"/a")).expect("join");
        paths.give_back(from);
        assert!(!paths.is_leased());
        assert_eq!(paths.get(1), [&b"/a/"[..], &name[..]].concat());
        assert_eq!(paths.name(), if from == 0 { &name[..] } else { &[] });
        paths.copy(at(0)).expect("a lease of its own again");
        assert_eq!(paths.name(), &name[..]);
    }
    assert!(all_units_free());
}

/// Two names copied before either is joined are each joined whole, long and short.
///
/// **Canary (mutant `second-name-recalled-short`).** The second loses its last byte.
#[test]
fn two_names_join_whole() {
    let _g = serial();
    let _u = Undo;
    let page = ring3(0x7B00_0015);
    for (m, n) in [(5, 6), (300, 5), (5, 300), (300, 310)] {
        let second = put(page, 2048, n);
        let first = vec![b'z'; m];
        unsafe { core::ptr::copy_nonoverlapping(first.as_ptr(), page, m) };
        let mut paths = crate::name_lease::NameAndTwoPaths::empty();
        paths.copy(at(2048)).and_then(|()| paths.put_by(2)).expect("the second name");
        paths.copy(at(0)).and_then(|()| paths.join(1, b"/a")).expect("the first");
        paths.recall(2);
        assert_eq!(paths.name(), second);
        paths.join(2, b"/a").expect("the second");
        assert_eq!((paths.get(1), paths.get(2)), (&[b"/a/", &first[..]].concat()[..], &[b"/a/", &second[..]].concat()[..]), "{m} and {n}");
    }
    assert!(all_units_free());
}

/// A join longer than the ceiling is refused though the name alone fits, and never cut.
#[test]
fn join_past_ceiling_is_refused() {
    let _g = serial();
    let _u = Undo;
    let tid = 0x7B00_000C;
    let page = ring3(tid);
    let dir = azos_caps::file_cap::file_tree_grant_cap(tid, "/tmp", DirRights::WORK).expect("tree").raw().user_word(tid);
    let read = azos_abi::fs::OpenFlags::READ.bits();
    put(page, 0, PATH_MAX_BYTES - 5);
    assert_eq!(super::sys_file_openat_typed(dir, at(0), read), FS_ANSWER);
    assert_eq!(seen(), [format!("open {PATH_MAX_BYTES}")]);
    put(page, 0, PATH_MAX_BYTES - 4);
    assert_eq!(super::sys_file_openat_typed(dir, at(0), read), too_long());
    assert_eq!(seen(), Vec::<String>::new());
    assert!(all_units_free());
}

/// A short name whose join passes the stack buffer spills its join alone, and the bytes are the join's.
#[test]
fn a_join_spills_by_itself() {
    let _g = serial();
    let _u = Undo;
    let page = ring3(0x7B00_000D);
    let name = put(page, 0, 250);
    let mut paths = NameAndPath::empty();
    paths.copy(at(0)).expect("copy");
    assert!(!paths.is_leased());
    paths.join(1, b"/a/directory").expect("join");
    assert!(paths.is_leased(), "a 263-byte join fits no stack buffer");
    assert_eq!(paths.get(1), [&b"/a/directory/"[..], &name[..]].concat());
    assert_eq!(paths.name(), &name[..]);
    drop(paths);
    assert!(all_units_free());
}

/// The image path of a spawn: absolute from `/` whatever its slashes, never above it.
#[test]
fn image_paths_start_at_root() {
    let _g = serial();
    let _u = Undo;
    let page = ring3(0x7B00_000E);
    let abs = |name: &[u8]| {
        unsafe {
            core::ptr::write_bytes(page, 0, PAGE);
            core::ptr::copy_nonoverlapping(name.as_ptr(), page, name.len());
        }
        let mut paths = NameAndPath::empty();
        paths.copy(at(0)).and_then(|()| paths.join_absolute(1)).map(|()| paths.get(1).to_vec())
    };
    for name in [&b"/fat/X.ELF"[..], b"fat/X.ELF", b"//fat/./X.ELF"] {
        assert_eq!(abs(name).as_deref(), Ok(&b"/fat/X.ELF"[..]));
    }
    for name in [&b""[..], b"/", b"/../fat/X.ELF"] {
        assert_eq!(abs(name), Err(Status::Invalid.to_syscall_ret()), "{name:?}");
    }
    for n in [255, 256, PATH_MAX_BYTES - 1] {
        let long = [&b"/"[..], vec![b'e'; n - 1].as_slice()].concat();
        assert_eq!(abs(&long).as_deref(), Ok(&long[..]), "{n}");
    }
    assert_eq!(abs(&[b'e'; PATH_MAX_BYTES]), Err(too_long()));
    assert!(all_units_free());
}

fn rewrite_first_byte(_pa: usize) {
    if CSTR_COPIES.fetch_add(1, Ordering::SeqCst) == 1 {
        unsafe { *(USER_PAGE.load(Ordering::SeqCst) as *mut u8) = b'!' };
    }
}

/// Ring 3 changes the name between the two looks (after the stack copy, before the copy into the unit): what is used is the second copy, whole, never the first stack bytes with a tail.
#[test]
fn second_pass_is_the_truth() {
    let _g = serial();
    let _u = Undo;
    let page = ring3(0x7B00_0009);
    let name = put(page, 0, 400);
    CSTR_COPIES.store(0, Ordering::SeqCst);
    azos_mm::uaccess::shim_set_hook(Some(rewrite_first_byte));
    let buf = copy(0).expect("copy");
    assert!(buf.is_leased());
    assert_eq!(buf.name()[0], b'!', "the first copy was used");
    assert_eq!(&buf.name()[1..], &name[1..]);
}

/// A kernel task passes a kernel pointer; its long names take a unit too, and one past the copy is refused rather than cut.
#[test]
fn kernel_task_spills_too() {
    let _g = serial();
    let _u = Undo;
    let _ = ring3(0x7B00_000A);
    azos_sched::set_current_user_pt(0);
    let name: Vec<u8> = (0..PATH_MAX_BYTES + 90).map(|i| b'a' + (i % 26) as u8).collect();
    for (n, spilled) in [(10, false), (NAME_SMALL, true), (PATH_MAX_BYTES - 1, true)] {
        let mut c = name[..n].to_vec();
        c.push(0);
        let buf = copy_ptr(c.as_ptr() as u64).expect("copy");
        assert_eq!((buf.is_leased(), buf.name()), (spilled, &name[..n]));
    }
    for n in [PATH_MAX_BYTES, PATH_MAX_BYTES + 90] {
        let mut c = name[..n].to_vec();
        c.push(0);
        assert_eq!(copy_ptr(c.as_ptr() as u64).err(), Some(too_long()), "{n}");
    }
    assert!(all_units_free());
}
