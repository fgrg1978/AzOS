// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The per-thread vDSO page as shipped (`crates/core/libsys/src/task_page.rs`), over a page of this process.

use super::task_page::TaskPage;
use azos_abi::vdso::*;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

#[repr(C, align(4096))]
struct Page([AtomicU64; 512]);

impl Page {
    fn new(tid: u32) -> Box<Page> {
        let p = Box::new(Page([const { AtomicU64::new(0) }; 512]));
        p.put(VTP_MAGIC, VDSO_TASK_MAGIC);
        p.put(VTP_VERSION, VDSO_TASK_VERSION);
        p.put(VTP_OWNER_TID, tid);
        p
    }

    fn put(&self, off: usize, v: u32) {
        // SAFETY: inside the page, 4-byte aligned, and every access to it is atomic or volatile.
        unsafe { (*self.0.as_ptr().cast::<AtomicU32>().add(off / 4)).store(v, Ordering::SeqCst) }
    }

    fn put64(&self, off: usize, v: u64) {
        self.0[off / 8].store(v, Ordering::SeqCst);
    }

    fn open(&self) -> Option<TaskPage> {
        // SAFETY: the page outlives every `TaskPage` of these tests.
        unsafe { TaskPage::at(self.0.as_ptr().cast()) }
    }
}

struct Probe<T>(PhantomData<T>);

impl<T: Send> Probe<T> {
    fn leaves_its_thread(&self) -> bool {
        true
    }
}

trait Stays {
    fn leaves_its_thread(&self) -> bool {
        false
    }
}

impl<T> Stays for Probe<T> {}

/// The kernel unmaps the page when its thread ends, so neither the page nor a reference to it goes to another thread.
#[test]
fn page_stays_in_its_thread() {
    assert!(Probe::<u32>(PhantomData).leaves_its_thread());
    assert!(!Probe::<TaskPage>(PhantomData).leaves_its_thread());
    assert!(!Probe::<&TaskPage>(PhantomData).leaves_its_thread());
}

/// Two threads' pages in one process: each value reads its own, whichever was mapped last.
#[test]
fn each_thread_reads_its_own() {
    let (a, b) = (Page::new(7), Page::new(8));
    a.put64(VTP_LAST_DECISION, 70);
    b.put64(VTP_LAST_DECISION, 80);
    a.put64(VTP_CPU_TIME, 700);
    a.put64(azos_abi::vdso::VTP_USER_VA_TOP, 1 << 47);
    let (pa, pb) = (a.open().unwrap(), b.open().unwrap());
    assert_eq!((pa.last_decision(), pb.last_decision()), ((7, 70), (8, 80)));
    assert_eq!((pa.counters().owner_tid, pa.counters().cpu_time), (7, 700));
    assert_eq!((pa.user_va_top(), pb.user_va_top()), (Some(1 << 47), None));
}

/// The call count is read from its own word, beside the other counters.
#[test]
fn counters_carry_the_call_count() {
    let p = Page::new(7);
    p.put64(VTP_CPU_TIME, 700);
    p.put64(VTP_SYSCALLS, 1234);
    let c = p.open().unwrap().counters();
    assert_eq!((c.cpu_time, c.syscalls), (700, 1234));
}

/// A page that is not one, or of another major, is refused when it is mapped, so no read checks again.
#[test]
fn unknown_page_is_refused() {
    let p = Page::new(7);
    p.put(VTP_VERSION, VDSO_TASK_VERSION + 1);
    assert!(p.open().is_none(), "another major");
    p.put(VTP_VERSION, VDSO_TASK_VERSION + (9 << 16));
    assert!(p.open().is_some(), "a later minor");
    p.put(VTP_MAGIC, 0);
    assert!(p.open().is_none());
}

/// A read that a publication overlapped runs again.
#[test]
fn overlapped_read_runs_again() {
    let p = Page::new(7);
    let page = p.open().unwrap();
    let mut runs = 0;
    let seen = page.read(|| {
        runs += 1;
        if runs == 1 {
            p.put(VTP_SEQ, 2);
        }
        runs
    });
    assert_eq!((seen, runs), (2, 2));
}

/// A sensor answers once it is published, cut to the caller's buffer; one past the slots never does.
#[test]
fn sensor_answers_when_published() {
    let p = Page::new(7);
    let page = p.open().unwrap();
    let slot = VTP_SENSORS + 3 * VTP_SENSOR_STRIDE;
    let mut out = [0u8; 11];
    p.put(slot + 4, 16);
    assert!(page.sensor(3, &mut out).is_none(), "never published");
    p.put(slot, 5);
    p.put64(slot + 8, 40);
    p.put64(slot + VTP_SENSOR_ACQ_NS, 41);
    p.put64(slot + VTP_SENSOR_DATA, u64::from_le_bytes(*b"abcdefgh"));
    p.put64(slot + VTP_SENSOR_DATA + 8, u64::from_le_bytes(*b"ijklmnop"));
    assert!(page.sensor(3, &mut out).is_none(), "the slot says it holds instance 0");
    p.put(slot + VTP_SENSOR_INSTANCE, 3);
    p.put(slot + VTP_SENSOR_FLAGS, 1);
    let v = page.sensor(3, &mut out).unwrap();
    assert_eq!((v.seq, v.len, v.stamp, v.acq_ns, &out), (5, 11, 40, 41, b"abcdefghijk"));
    assert_eq!(v.flags, azos_abi::sensor_sample::SENSOR_SAMPLE_FLAG_SYNTHETIC, "a simulated value says so on the page");
    assert!(page.sensor(VTP_SENSOR_SLOTS as u32, &mut out).is_none());
}
