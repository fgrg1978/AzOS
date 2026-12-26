// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An RT submitter only enqueues. The flush path posts the fsync `CQE_F_DURABLE`.
//! No owner TID on a kernel task, so this ring cannot use `Cap<File>`. With no disk the test completes the stand-in flush.
//! `[IORING-K1]` ns are the timebase: instructions under `-icount shift=0`, plus time the CPU idled on the disk.

use super::ring_page::RingPage;
use crate::kprintln;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering::SeqCst};
use azos_ipc::io_ring::{
    self as ring, IoRingOps, OpResult, OpResult64, SharedWindow, SqEntry, CQE_F_DURABLE, CQE_F_QUEUED,
    OP_FILE_WRITE, OP_FSYNC, RING_SQ_SIZE, SQE_F_LINK,
};
use azos_rings::region::SharedMap;

/// One slot left for the fsync.
const N_WRITES: usize = RING_SQ_SIZE - 1;
/// The file the disk path writes (8.3).
const NAME: &[u8] = b"IORINGK1.BIN";
const FSYNC_UD: u64 = 0xF5;
/// Bytes of each write, all of them from the start of the data buffer.
const WRITE_LEN: usize = 64;
/// Where in the data buffer the writes' place word is, past the bytes they write: zero, the start of the file.
const PLACE_AT: u16 = 1024;

/// The probe's ring, while the probe waits for [`RELEASE`].
static RING: azos_sync::SpinLock<Option<RingPage<'static>>> = azos_sync::SpinLock::new(None);
static SUBMIT_N: AtomicI32 = AtomicI32::new(i32::MIN);
static T_SUBMIT0: AtomicU64 = AtomicU64::new(0);
static T_SUBMIT1: AtomicU64 = AtomicU64::new(0);
static T_POSTED: AtomicU64 = AtomicU64::new(0);
/// Set by the probe after its submit; the test then owns the timing.
static SUBMITTED: AtomicBool = AtomicBool::new(false);
/// The test is done with the ring: the probe may exit (its exit frees it).
static RELEASE: AtomicBool = AtomicBool::new(false);
static EXITED: AtomicBool = AtomicBool::new(false);
/// The stand-in flusher's tickets (no disk).
static ASKED: AtomicU64 = AtomicU64::new(0);
static DONE: AtomicU64 = AtomicU64::new(0);
/// A file entry ran on an RT task (the hand-off failed): the property.
static RAN_ON_RT: AtomicU32 = AtomicU32::new(0);

fn disk() -> bool {
    azos_fs::fat32_mounted()
}

fn on_rt() -> bool {
    azos_sched::scheduler::current_task_base_priority() < azos_sched::RT_PRIORITY_THRESHOLD
}

fn k1_file_io(_owner: u32, _cap: u64, _place: azos_abi::fs::Place, write: bool, buf: SharedWindow<'_>) -> OpResult {
    if on_rt() {
        RAN_ON_RT.fetch_add(1, SeqCst);
    }
    if !write {
        return Ok(-1);
    }
    if disk() {
        let mut data = [0u8; ring::RING_DATA_BUF_SIZE];
        let n = buf.copy_out(&mut data);
        use azos_fs::{FileSystem as _, FAT32_FS};
        let wrote = FAT32_FS.key_for(NAME).is_some_and(|k| FAT32_FS.write_all(&k, &data[..n]).is_ok());
        if !wrote {
            return Ok(-(azos_abi::error::Status::Io as i32));
        }
    }
    Ok(buf.len() as i32)
}

fn k1_file_fsync(_owner: u32, _cap: u64) -> OpResult64 {
    if on_rt() {
        RAN_ON_RT.fetch_add(1, SeqCst);
    }
    if canary!("ioring-fsync-inline") {
        // The synchronous answer: wait for the device here, ticket done.
        if disk() {
            let _ = azos_fs::fat32_sync();
        }
        return Ok(0);
    }
    if disk() {
        Ok(azos_fs::fat32_flush_request())
    } else {
        Ok(ASKED.fetch_add(1, SeqCst) + 1)
    }
}

fn k1_fsync_done(ticket: u64) -> Option<i32> {
    let r = if ticket == 0 {
        Some(0)
    } else if disk() {
        azos_fs::fat32_flush_done(ticket).map(|r| if r.is_ok() { 0 } else { -(azos_abi::error::Status::Io as i32) })
    } else {
        (DONE.load(SeqCst) >= ticket).then_some(0)
    };
    if r.is_some() {
        let _ = T_POSTED.compare_exchange(0, azos_time::now(), SeqCst, SeqCst);
    }
    r
}

static K1_OPS: IoRingOps = IoRingOps {
    file_io: k1_file_io,
    file_fsync: k1_file_fsync,
    fsync_done: k1_fsync_done,
    ..azos_syscall::ioring_ops::KERNEL_IORING_OPS_TABLE
};

/// A ring of the running task, by its packed reference, and its page. Both end with that task: another one looks at the page
/// only while the owner waits for it.
pub(super) fn own_ring() -> Option<(u32, RingPage<'static>)> {
    let (r, phys) = ring::io_ring_create_ref(azos_sched::current_task_tid() as usize)?;
    // SAFETY: the page of a ring made here, mapped until the running task exits, and no look is later than that (above). The
    // kernel's passes reach it through raw copies and atomics, never a reference to its plain bytes.
    let map = unsafe { SharedMap::from_mapping(azos_mm::addr::phys_to_virt(phys), RingPage::BYTES) }?;
    Some((r, RingPage::over(map)?))
}

/// Stays until the test releases the ring, which dies with its owner.
/// Not `ktest::probe`: that trampoline's done mark would land in the next test.
fn k1_probe(_: usize) {
    if let Some((r, page)) = own_ring() {
        for (i, w) in page.data[..WRITE_LEN / 8].iter().enumerate() {
            w.store(u64::from_ne_bytes(core::array::from_fn(|k| b'a' + ((i * 8 + k) % 26) as u8)), SeqCst);
        }
        for i in 0..N_WRITES {
            page.publish(SqEntry {
                opcode: OP_FILE_WRITE,
                flags: if i + 1 == N_WRITES { SQE_F_LINK } else { 0 },
                param2: WRITE_LEN as u32,
                addr: PLACE_AT,
                user_data: i as u64,
                ..SqEntry::default()
            });
        }
        page.publish(SqEntry { opcode: OP_FSYNC, user_data: FSYNC_UD, ..SqEntry::default() });
        *RING.lock() = Some(page);
        T_SUBMIT0.store(azos_time::now(), SeqCst);
        let n = ring::io_ring_submit_ref(azos_sched::current_task_tid(), r);
        T_SUBMIT1.store(azos_time::now(), SeqCst);
        SUBMIT_N.store(n.map_or(-1, |n| n as i32), SeqCst);
    }
    SUBMITTED.store(true, SeqCst);
    while !RELEASE.load(SeqCst) {
        azos_syscall::sleep::sleep_ms(10);
    }
    *RING.lock() = None;
    EXITED.store(true, SeqCst);
}

/// Completions on the ring so far: `(writes QUEUED, fsync's (result, flags))`.
fn cqes() -> (u32, Option<(i32, u32)>) {
    let ring = RING.lock();
    let Some(page) = ring.as_ref() else { return (0, None) };
    let mut queued = 0;
    let mut fsync = None;
    for c in (0..page.completed()).filter_map(|i| page.completion(i)) {
        if c.user_data == FSYNC_UD {
            fsync = Some((c.result, c.flags));
        } else if c.result == WRITE_LEN as i32 && c.flags == CQE_F_QUEUED {
            queued += 1;
        }
    }
    (queued, fsync)
}

struct Round {
    n: i32,
    submit_ns: u64,
    posted_ns: u64,
    /// The fsync had completed before the test's stand-in flush.
    early: bool,
    queued: u32,
    fsync: Option<(i32, u32)>,
}

fn round(prio: u32) -> Result<Round, &'static str> {
    for f in [&SUBMITTED, &RELEASE, &EXITED] {
        f.store(false, SeqCst);
    }
    for v in [&T_SUBMIT0, &T_SUBMIT1, &T_POSTED] {
        v.store(0, SeqCst);
    }
    SUBMIT_N.store(i32::MIN, SeqCst);
    azos_sched::task_create_affinity("ioring-k1", k1_probe, 0, prio, -1);
    crate::ktest::wait("the submitter did not finish its submit", || SUBMITTED.load(SeqCst))?;
    let mut r = Round { n: SUBMIT_N.load(SeqCst), submit_ns: 0, posted_ns: 0, early: false, queued: 0, fsync: None };
    if RING.lock().is_none() {
        RELEASE.store(true, SeqCst);
        return Err("the submitter got no ring");
    }
    let waited = (|| {
        crate::ktest::wait("the writes never completed", || cqes().0 == N_WRITES as u32)?;
        if !disk() {
            // No disk: the fsync must still be parked. This test is its flusher.
            r.early = cqes().1.is_some();
            DONE.store(ASKED.load(SeqCst), SeqCst);
            ring::io_ring_flush_posted();
        }
        crate::ktest::wait("the fsync CQE was never posted", || cqes().1.is_some())
    })();
    let per_us = (azos_time::TIMER_FREQ / 1_000_000).max(1);
    let t0 = T_SUBMIT0.load(SeqCst);
    r.submit_ns = T_SUBMIT1.load(SeqCst).saturating_sub(t0) * 1000 / per_us;
    r.posted_ns = T_POSTED.load(SeqCst).saturating_sub(t0) * 1000 / per_us;
    (r.queued, r.fsync) = cqes();
    RELEASE.store(true, SeqCst);
    // The owner's exit releases the ring (`io_ring_release_all`).
    crate::ktest::wait("the submitter did not exit", || EXITED.load(SeqCst))?;
    waited.map(|()| r)
}

azos_ktest::ktest_late! {
    fn ioring_fsync_completes_after_flush() {
        ASKED.store(0, SeqCst);
        DONE.store(0, SeqCst);
        RAN_ON_RT.store(0, SeqCst);
        ring::io_ring_register_ops(&K1_OPS);
        let rt = round(azos_sched::HARD_RT_PRIORITY);
        let ran_on_rt = RAN_ON_RT.load(SeqCst);
        let normal = round(azos_sched::DEFAULT_PRIORITY);
        ring::io_ring_register_ops(&azos_syscall::ioring_ops::KERNEL_IORING_OPS);
        let rt = rt?;
        let normal = normal?;
        for (who, r) in [("rt (hand-off)", &rt), (if azos_limits::IORING_ASYNC { "normal (hand-off)" } else { "normal (inline)" }, &normal)] {
            kprintln!(
                "[IORING-K1] {} {} writes + fsync: submit {} ns ({} completions), fsync DURABLE {} ns after the submit began, disk={}",
                who, N_WRITES, r.submit_ns, r.n, r.posted_ns, disk() as u8);
        }
        if ran_on_rt != 0 {
            Err("a file entry ran on the RT submitter (no hand-off)")
        } else if rt.n != 0 {
            Err("the RT submit completed an entry it must hand off")
        } else if rt.queued != N_WRITES as u32 {
            Err("a handed-off write did not complete CQE_F_QUEUED")
        } else if rt.early {
            Err("the fsync completed before its flush (the submitter's pass waited)")
        } else {
            match rt.fsync {
                Some((0, f)) if f == CQE_F_DURABLE => Ok(()),
                _ => Err("the fsync completed without CQE_F_DURABLE"),
            }
        }
    }
}
