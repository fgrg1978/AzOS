// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A ring-3 file read or write moves up to `IO_CALL_MAX` bytes in 4 KiB steps of one `transfer_run`, asking again between steps.

use super::harness::{serial, table_handle, UserHandle};
use crate::file_ops::{FileOps, IO_BOUNCE, IO_CALL_MAX};
use azos_abi::fs::Place;
use azos_arch_api::PagePerms;
use azos_caps::cap::targets::File;
use azos_caps::cap::{Cap, CapPerms};
use std::sync::Mutex;

const FD: i32 = 3;
const SLOT: usize = 51;
const BASE: usize = 0x0800_0000;
const PAGE: usize = 4096;

struct St {
    data: Vec<u8>,
    /// Opens so far: each scene's file is another one.
    opens: u64,
    /// Every step that moved bytes: whether it wrote, and how many.
    steps: Vec<(bool, usize)>,
    /// Called with the index of each step after it completed.
    after_step: Option<fn(usize)>,
}

static ST: Mutex<St> = Mutex::new(St { data: Vec::new(), opens: 0, steps: Vec::new(), after_step: None });

fn st() -> std::sync::MutexGuard<'static, St> {
    ST.lock().unwrap_or_else(|e| e.into_inner())
}

/// The file the contract of `FileOps::transfer_run` describes, step by step: the offset ends at its start plus the bytes taken.
struct Disk;

impl FileOps for Disk {
    fn open_at(&self, _: &[u8], _: &[u8], _: azos_abi::fs::OpenFlags) -> i64 { -1 }
    fn close(&self, _fd: i32) -> i64 { 0 }
    fn read(&self, _fd: i32, _: Place, _dst: &mut [u8]) -> i64 { 0 }
    fn write(&self, _fd: i32, _: Place, _src: &[u8]) -> i64 { 0 }
    fn open_mode(&self, _fd: i32) -> Option<(u64, bool)> { Some((st().opens << 16 | FD as u64, false)) }
    fn transfer_run(
        &self, _fd: i32, place: Place, write: bool, total: usize,
        _direct: Option<&mut dyn azos_common::caller_mem::CallerMem>, bounce: &mut [u8],
        proceed: &mut dyn FnMut() -> bool, step: &mut dyn FnMut(&mut [u8]) -> usize,
    ) -> i64 {
        let start = match place {
            Place::At(o) => o as usize,
            Place::End => st().data.len(),
            Place::Cursor => panic!("the file is asked at an offset"),
        };
        let (mut done, mut index) = (0usize, 0usize);
        while done < total {
            if index > 0 && !proceed() { break; }
            let want = (total - done).min(bounce.len());
            let moved = if write {
                let held = step(&mut bounce[..want]);
                if held == 0 {
                    if index == 0 { return -1; }
                    break;
                }
                let mut s = st();
                if s.data.len() < start + done + held { s.data.resize(start + done + held, 0); }
                s.data[start + done..start + done + held].copy_from_slice(&bounce[..held]);
                held
            } else {
                let n = {
                    let s = st();
                    let n = want.min(s.data.len().saturating_sub(start + done));
                    bounce[..n].copy_from_slice(&s.data[start + done..start + done + n]);
                    n
                };
                if n == 0 {
                    if index == 0 { return 0; }
                    break;
                }
                let taken = step(&mut bounce[..n]);
                if taken == 0 && index == 0 { return -1; }
                taken
            };
            done += moved;
            let hook = {
                let mut s = st();
                if moved > 0 { s.steps.push((write, moved)); }
                s.after_step
            };
            if let Some(h) = hook { h(index); }
            if moved < want { break; }
            index += 1;
        }
        done as i64
    }
    fn dup(&self, _: i32) -> i64 { -1 }
    fn mkdir(&self, _: &[u8], _: &[u8]) -> i64 { -1 }
    fn unlink(&self, _: &[u8], _: &[u8]) -> i64 { -1 }
    fn release_all(&self, _tid: u32) -> usize { 0 }
    fn read_whole(&self, _: &[u8], _: &mut [u8]) -> usize { 0 }
}

static DISK: Disk = Disk;

/// Where the next transfer at the shared place begins.
fn stood() -> usize {
    crate::linux_place::seek(FD as u32, 0, 1) as usize
}

/// A ring-3 caller with `pages` mapped from `BASE` and a read-write `Cap<File>` for descriptor `FD`.
struct Scene {
    tid: u32,
    pt: usize,
    cap: u64,
}

impl Drop for Scene {
    fn drop(&mut self) {
        crate::file_ops::__file_ops_clear_for_tests();
        azos_caps::cap::degraded_set(false);
        azos_sched::shim_set_task_killed(false);
        azos_sched::foreign::shim_set_entry(0);
        st().after_step = None;
    }
}

fn scene(tid: u32, pages: usize, data: Vec<u8>) -> Scene {
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    for i in 0..pages {
        let p = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
        azos_mm::vmm::map(pt, BASE + i * PAGE, p, PagePerms::USER_RW).expect("map");
    }
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(tid);
    crate::file_ops::set_file_ops(&DISK);
    // The caller hosts a foreign program, so the shared place is served.
    azos_sched::foreign::shim_set_entry(0x40_0000);
    let opens = st().opens + 1;
    *st() = St { data, opens, steps: Vec::new(), after_step: None };
    let cap: Cap<File> = azos_caps::cap_store::grant(tid, CapPerms::RW, FD as u32).expect("a slot");
    Scene { tid, pt, cap: cap.raw().user_word(tid) }
}

impl Scene {
    fn user(&self, off: usize, len: usize) -> Vec<u8> {
        let mut bytes = vec![0; len];
        azos_sched::UserSlice::new((BASE + off) as u64, len).read_into(&mut bytes).unwrap();
        bytes
    }
    fn put(&self, off: usize, bytes: &[u8]) {
        azos_sched::UserSlice::new((BASE + off) as u64, bytes.len()).write_from(bytes).unwrap();
    }
    fn read(&self, count: usize) -> i64 {
        super::sys_file_read_at(self.cap, BASE as u64, count as u64, azos_abi::fs::FILE_CURSOR)
    }
    fn write(&self, count: usize) -> i64 {
        super::sys_file_write_at(self.cap, BASE as u64, count as u64, azos_abi::fs::FILE_CURSOR)
    }
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + 3) as u8).collect()
}

fn sizes(write: bool) -> Vec<usize> {
    st().steps.iter().filter(|s| s.0 == write).map(|s| s.1).collect()
}

const THREE: usize = 3 * IO_BOUNCE + 17;

/// A read of more than one step lands every byte in order, one step per 4 KiB.
#[test]
fn long_read_lands_in_order() {
    let _g = serial();
    let s = scene(6450, 4, pattern(THREE));
    assert_eq!(s.read(THREE), THREE as i64);
    assert_eq!(s.user(0, THREE), pattern(THREE), "a step landed at the wrong place");
    assert_eq!(sizes(false), vec![IO_BOUNCE, IO_BOUNCE, IO_BOUNCE, 17]);
    assert_eq!(stood(), THREE);
    assert_eq!(s.read(100), 0, "the end of the file is 0");
}

/// `w2` is where the bytes come from and go to. A word that names no place, and a read at the end, reach no file.
/// **Canary.** Pass `Place::Cursor` to `read_run` from `sys_file_read_at`: the bytes are the file's first ones.
#[test]
fn place_word_names_the_offset() {
    use azos_abi::fs::{FILE_CURSOR, FILE_END, OFFSET_MAX};
    let _g = serial();
    let s = scene(6490, 1, pattern(300));
    let invalid = azos_abi::error::Status::Invalid.to_syscall_ret();
    assert_eq!(super::sys_file_read_at(s.cap, BASE as u64, 50, 200), 50);
    assert_eq!(s.user(0, 50), pattern(300)[200..250]);
    assert_eq!(super::sys_file_write_at(s.cap, BASE as u64, 50, 0), 50);
    assert_eq!(super::sys_file_write_at(s.cap, BASE as u64, 50, FILE_END), 50);
    assert_eq!(stood(), 0, "a placed transfer moved the cursor");
    for bad in [OFFSET_MAX + 1, FILE_END - 1] {
        assert_eq!(super::sys_file_read_at(s.cap, BASE as u64, 50, bad), invalid, "{bad:#x}");
        assert_eq!(super::sys_file_write_at(s.cap, BASE as u64, 50, bad), invalid, "{bad:#x}");
    }
    assert_eq!(super::sys_file_read_at(s.cap, BASE as u64, 50, FILE_END), invalid);
    assert_eq!(super::sys_file_read_at(s.cap, BASE as u64, 50, FILE_CURSOR), 50);
    assert_eq!(stood(), 50);
    let st = st();
    assert_eq!(st.data.len(), 350);
    assert_eq!(st.data[..50], pattern(300)[200..250]);
    assert_eq!(st.data[300..], pattern(300)[200..250]);
}

/// A native program has no shared place: it names its offsets.
/// Canary `shared-place-native-canary`: it is given one.
#[test]
fn native_has_no_shared_place() {
    use azos_abi::fs::FILE_CURSOR;
    let _g = serial();
    let s = scene(6452, 4, pattern(300));
    assert_eq!(super::sys_file_seek_typed(s.cap, 10, 0), 10, "a foreign runtime is served");
    azos_sched::foreign::shim_set_entry(0);
    let refused = azos_abi::error::Status::Unsupported.to_syscall_ret();
    assert_eq!(super::sys_file_seek_typed(s.cap, 0, 1), refused);
    assert_eq!(super::sys_file_read_at(s.cap, BASE as u64, 8, FILE_CURSOR), refused);
    assert_eq!(super::sys_file_write_at(s.cap, BASE as u64, 8, FILE_CURSOR), refused);
    assert_eq!(super::sys_file_read_at(s.cap, BASE as u64, 8, 0), 8, "an offset is served to anyone");
    assert_eq!((stood(), sizes(true).len()), (10, 0));
}

/// The untyped read takes the same steps as the typed one.
#[test]
fn the_untyped_read_steps_too() {
    let _g = serial();
    let s = scene(6451, 4, pattern(THREE));
    assert_eq!(super::sys_read(FD as u64, BASE as u64, THREE as u64), THREE as i64);
    assert_eq!(s.user(0, THREE), pattern(THREE));
    assert_eq!(sizes(false).len(), 4);
}

/// A destination that is not all mapped is refused before any step consumes the file.
/// Canary `io-run-first-step-canary`: only the first step is checked, so two steps are consumed first.
#[test]
fn bad_destination_leaves_offset() {
    let _g = serial();
    let s = scene(6452, 2, pattern(THREE));
    assert_eq!(s.read(3 * IO_BOUNCE), azos_abi::error::Status::Fault.to_syscall_ret());
    assert_eq!(stood(), 0, "the file was consumed");
    assert!(st().steps.is_empty(), "a step ran");
}

/// A copy that fails after some steps answers what was delivered, and the offset is just past it.
#[test]
fn copy_fault_rewinds_offset() {
    let _g = serial();
    let s = scene(6453, 4, pattern(THREE));
    static PT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    PT.store(s.pt, std::sync::atomic::Ordering::SeqCst);
    st().after_step = Some(|i| if i == 1 { azos_mm::vmm::unmap(PT.load(std::sync::atomic::Ordering::SeqCst), BASE + 2 * PAGE); });
    assert_eq!(s.read(THREE), 2 * IO_BOUNCE as i64);
    assert_eq!(stood(), 2 * IO_BOUNCE, "the offset is past bytes nobody got");
    assert_eq!(s.user(0, 2 * IO_BOUNCE), pattern(THREE)[..2 * IO_BOUNCE]);
}

/// A count past the cap moves the cap and no more.
/// Canary `io-run-uncapped-canary`: the whole count is asked for.
#[test]
fn count_is_capped() {
    let _g = serial();
    let pages = IO_CALL_MAX / PAGE + 1;
    let s = scene(6454, pages, pattern(IO_CALL_MAX + PAGE));
    assert_eq!(s.read(IO_CALL_MAX + PAGE), IO_CALL_MAX as i64);
    assert_eq!(stood(), IO_CALL_MAX);
}

/// A count of 0 moves nothing and runs no step.
#[test]
fn zero_count_moves_nothing() {
    let _g = serial();
    let s = scene(6455, 1, pattern(10));
    assert_eq!(s.read(0), 0);
    assert_eq!(s.write(0), 0);
    assert!(st().steps.is_empty());
}

/// A capability revoked after the first step ends the read there.
/// Canary `io-run-no-recheck-canary`: the call is not asked again.
#[test]
fn revoked_cap_ends_read() {
    let _g = serial();
    let s = scene(6456, 4, pattern(THREE));
    static WORD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    WORD.store(s.cap, std::sync::atomic::Ordering::SeqCst);
    st().after_step = Some(|i| {
        if i == 0 {
            let tid = azos_sched::current_task_tid();
            let handle = table_handle(tid, WORD.load(std::sync::atomic::Ordering::SeqCst));
            azos_caps::cap_store::revoke(tid, Cap::<File>::from_raw(handle));
        }
    });
    assert_eq!(s.read(THREE), IO_BOUNCE as i64);
    assert_eq!(stood(), IO_BOUNCE);
}

/// A task that is being stopped ends the call after the step in hand.
#[test]
fn stopped_task_ends_call() {
    let _g = serial();
    let s = scene(6457, 4, pattern(THREE));
    st().after_step = Some(|i| if i == 0 { azos_sched::shim_set_task_killed(true); });
    assert_eq!(s.read(THREE), IO_BOUNCE as i64);
}

/// A long write is the user's bytes in order, one step per 4 KiB.
#[test]
fn long_write_lands_in_order() {
    let _g = serial();
    let s = scene(6458, 4, Vec::new());
    s.put(0, &pattern(THREE));
    assert_eq!(s.write(THREE), THREE as i64);
    assert_eq!(st().data, pattern(THREE));
    assert_eq!(sizes(true), vec![IO_BOUNCE, IO_BOUNCE, IO_BOUNCE, 17]);
    assert_eq!(stood(), THREE);
}

/// A source that cannot be read in the first step writes nothing.
#[test]
fn an_unreadable_source_writes_nothing() {
    let _g = serial();
    let s = scene(6459, 4, Vec::new());
    assert_eq!(super::sys_file_write_at(s.cap, (BASE + 64 * PAGE) as u64, 100, azos_abi::fs::FILE_CURSOR), azos_abi::error::Status::Fault.to_syscall_ret());
    assert!(st().data.is_empty());
    assert_eq!(stood(), 0);
}

/// A source that vanishes after some steps answers what was written.
#[test]
fn a_vanished_source_is_partial() {
    let _g = serial();
    let s = scene(6460, 4, Vec::new());
    s.put(0, &pattern(THREE));
    static PT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    PT.store(s.pt, std::sync::atomic::Ordering::SeqCst);
    st().after_step = Some(|i| if i == 1 { azos_mm::vmm::unmap(PT.load(std::sync::atomic::Ordering::SeqCst), BASE + 2 * PAGE); });
    assert_eq!(s.write(THREE), 2 * IO_BOUNCE as i64);
    assert_eq!(st().data, pattern(THREE)[..2 * IO_BOUNCE]);
}

/// Containment that arms in the middle of a long write stops it at the next step.
/// Canary `io-run-no-recheck-canary`.
#[test]
fn containment_stops_a_write() {
    let _g = serial();
    let s = scene(6461, 4, Vec::new());
    s.put(0, &pattern(THREE));
    st().after_step = Some(|i| if i == 0 { azos_caps::cap::degraded_set(true); });
    assert_eq!(s.write(THREE), IO_BOUNCE as i64);
    assert_eq!(st().data.len(), IO_BOUNCE);
}

/// A write while contained is refused before any step.
#[test]
fn contained_write_runs_no_step() {
    let _g = serial();
    let _scene = scene(6462, 1, Vec::new());
    azos_caps::cap::degraded_set(true);
    assert_eq!(super::sys_write(FD as u64, BASE as u64, 4), super::E_CONTAINED);
    assert!(st().steps.is_empty());
}

#[cfg(feature = "personality-linux")]
#[test]
fn signal_ends_a_long_write() {
    use azos_sched::scheduler::signal::DELIVERABLE;
    let _g = serial();
    let s = scene(6463, 4, Vec::new());
    s.put(0, &pattern(THREE));
    st().after_step = Some(|_| DELIVERABLE.set(true));
    let count = s.write(THREE);
    assert!(DELIVERABLE.replace(false), "the syscall must leave delivery to the return path");
    assert_eq!(count, IO_BOUNCE as i64);
    assert_eq!(st().data, pattern(IO_BOUNCE));
}

#[test]
fn reschedule_between_steps() {
    let _g = serial();
    let s = scene(6464, 2, pattern(2 * IO_BOUNCE));
    azos_sched::shim_arm_yield();
    st().after_step = Some(|i| azos_sync::preempt::RESCHED.set(i == 0));
    assert_eq!(s.read(2 * IO_BOUNCE), 2 * IO_BOUNCE as i64);
    assert_eq!(azos_sched::shim_yields(), Some(1));
}

#[test]
fn one_charge_until_return() {
    use azos_sched::domain::{self, KmemClass};
    let _g = serial();
    let s = scene(6465, 4, pattern(THREE));
    let owner = domain::create().unwrap();
    azos_sched::shim_bind_domain(s.tid, owner);
    let used = || domain::kmem_used_limit(owner, KmemClass::Bounce).2;
    domain::set_kmem_limit_kib(owner, 3);
    for ret in [s.read(THREE), s.write(THREE)] {
        assert_eq!(ret, azos_abi::error::Status::NoMemory.to_syscall_ret());
    }
    assert!(st().steps.is_empty());
    assert_eq!(s.write(0), 0);
    assert_eq!(used(), 0);
    domain::set_kmem_limit_kib(owner, 4);
    st().after_step = Some(|i| {
        let key = azos_sched::scheduler::current_domain().unwrap();
        assert_eq!(domain::kmem_used_limit(key, KmemClass::Bounce).2, IO_BOUNCE as u64);
        if i == 1 { azos_sched::shim_set_task_killed(true); }
    });
    assert_eq!(s.write(THREE), 2 * IO_BOUNCE as i64);
    assert_eq!(used(), 0);
    azos_sched::shim_set_task_killed(false);
    assert_eq!(s.read(THREE), (THREE - 2 * IO_BOUNCE) as i64);
    assert_eq!(used(), 0);
    assert!(domain::leave(owner));
}

/// A copy that fails is answered as the caller of the transfer says: with its reason, or with the one answer a
/// personality has. A bounce buffer the Domain's limit refuses is no copy: `NoMemory` for both.
///
/// Mutants: `file-read-says-why`, `file-write-says-why`.
#[test]
fn copy_answer_is_the_callers() {
    use super::uaccess_errors::{done, reserve, space};
    use azos_abi::error::Status;
    use azos_sched::{domain, UserError};
    const OWN: i64 = -99;
    let _g = serial();
    let s = scene(6467, 0, pattern(8));
    let (pt, at) = (space(), reserve(1) as u64);
    azos_sched::set_current_task_tid(s.tid);
    let both = |user: fn(UserError) -> i64| {
        [super::sys_file_read_as(s.cap, at, 8, 0, user), super::sys_file_write_as(s.cap, at, 8, 0, user)]
    };
    // One frame is left for the call's own page, and none for the caller's: the copy is what fails.
    let one_frame = |call: &dyn Fn() -> i64| {
        let mut held = Vec::new();
        while let Ok(p) = azos_mm::pmm::alloc_page() {
            held.push(p);
        }
        azos_mm::pmm::free_page(held.pop().expect("a frame to leave"));
        let answer = call();
        for p in held {
            azos_mm::pmm::free_page(p);
        }
        answer
    };
    let native = [
        one_frame(&|| super::sys_file_read_at(s.cap, at, 8, 0)),
        one_frame(&|| super::sys_file_write_at(s.cap, at, 8, 0)),
    ];
    let own = [
        one_frame(&|| super::sys_file_read_as(s.cap, at, 8, 0, |_| OWN)),
        one_frame(&|| super::sys_file_write_as(s.cap, at, 8, 0, |_| OWN)),
    ];
    let owner = domain::create().unwrap();
    azos_sched::shim_bind_domain(s.tid, owner);
    domain::set_kmem_limit_kib(owner, 3);
    let no_bounce = both(|_| OWN);
    assert!(domain::leave(owner));
    azos_sched::shim_unbind_domain(s.tid);
    let served = both(|_| OWN);
    done(pt);
    assert_eq!(native, [Status::NoMemory.to_syscall_ret(); 2]);
    assert_eq!(own, [OWN; 2], "the reason reached a caller that has one answer");
    assert_eq!(no_bounce, [Status::NoMemory.to_syscall_ret(); 2], "a refused buffer was called a bad address");
    assert_eq!(served, [8; 2]);
}

#[test]
fn unaligned_fault_counts_prefix() {
    let _g = serial();
    let s = scene(6466, 3, pattern(THREE));
    st().after_step = Some(|i| if i == 0 {
        azos_mm::vmm::unmap(azos_sched::current_user_pt(), BASE + 2 * PAGE);
    });
    let count = 2 * IO_BOUNCE;
    let address = (BASE + 17) as u64;
    let accepted = count - 17;
    assert_eq!(super::sys_file_read_at(s.cap, address, count as u64, azos_abi::fs::FILE_CURSOR), accepted as i64);
    assert_eq!(stood(), accepted);
    assert_eq!(s.user(17, accepted), pattern(accepted));
    assert_eq!(crate::linux_place::seek(FD as u32, 0, 0), 0);
    assert_eq!(super::sys_file_write_at(s.cap, address, count as u64, azos_abi::fs::FILE_CURSOR), accepted as i64);
    assert_eq!(stood(), accepted);
}

/// The caller's end of a direct copy: it stops at a page that is not there, `resolve` says whether that page can be, and the copy
/// through the kernel's buffer goes on where the direct one ended.
#[test]
fn user_span_stops_and_resolves() {
    use azos_common::caller_mem::CallerMem;
    use std::cell::Cell;
    let _g = serial();
    let s = scene(6460, 2, Vec::new());
    s.put(0, &pattern(2 * PAGE));
    let base = BASE as u64 + 100;
    let (at, refused) = (Cell::new(base), Cell::new(None));
    for write in [true, false] {
        let mut span = super::UserSpan { base, write, at: &at, refused: &refused };
        let mut part = vec![0x5A; 2 * PAGE];
        let there = 2 * PAGE - 100;
        assert_eq!(span.copy(0, &mut part), there, "the third page is not mapped");
        if write { assert_eq!(part[..there], pattern(2 * PAGE)[100..]); }
        assert!(!span.resolve(there));
        assert_eq!(refused.take(), Some(azos_sched::UserError::Fault), "write {write}: a fault to answer with");
        assert!(span.resolve(there - 1));
        assert_eq!(refused.get(), None);
        span.settle(300);
        assert_eq!(at.get(), base + 300);
    }
    assert_eq!(s.user(100, 2 * PAGE - 100), vec![0x5A; 2 * PAGE - 100], "the read delivered its bytes");
}

/// A kernel task reads and writes files with its own memory, and an address below the floor is refused before the file is asked.
///
/// Mutants: `kernel-file-raw` (the write), `kernel-read-unasked` (the read).
#[test]
fn kernel_file_copy_asks_floor() {
    let _g = serial();
    let _s = scene(6498, 0, pattern(8));
    azos_sched::set_current_user_pt(0);
    let read = |to: &mut [u8; 8]| super::sys_read(FD as u64, to.as_mut_ptr() as u64, 8);
    let write = |from: &[u8; 8]| super::sys_write(FD as u64, from.as_ptr() as u64, 8);
    let mut own = [0u8; 8];
    assert_eq!((read(&mut own), &own[..]), (8, &pattern(8)[..]));
    assert_eq!(write(&[0xC3; 8]), 8);
    assert_eq!(st().data, [0xC3; 8]);
    azos_sched::shim_set_kernel_floor(usize::MAX);
    st().steps.clear();
    let fault = azos_abi::error::Status::Fault.to_syscall_ret();
    let mut kept = [0x11; 8];
    assert_eq!(read(&mut kept), fault, "a read to a refused address");
    assert_eq!(kept, [0x11; 8]);
    assert_eq!(write(&[0x22; 8]), fault, "a write from a refused address");
    assert_eq!(st().data, [0xC3; 8]);
    assert!(st().steps.is_empty(), "the file moved bytes of a refused address");
}
