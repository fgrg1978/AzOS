// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// The ring worker finds the owner of a write and stops before it reads what is kept for it. The owner ends, and a task that got its slot
// holds the same word for a file of its own. The worker goes on: the write is refused and that file stays empty. Every look-up of the
// real file operation is stopped in turn; the round in which none is left is the control, a write its living owner gets.
// Canary `ring-read-unconfirmed`: what the stopped look-up reads is not asked whose it was, and the write lands in the next task's file.

use super::tid_stamp::Held;
use azos_abi::cap::CapPerms;
use azos_abi::fs::{OpenFlags, Place};
use azos_caps::cap::{targets::File, Cap, Warrant};
use azos_caps::cap_store;
use azos_ipc::io_ring::{self, IoRingOps, OpResult, SharedWindow, SqEntry, OP_FILE_WRITE};
use azos_sched::read_stall::{self, Went};
use azos_sched::{idx_for_tid, try_task_create_affinity};
use azos_syscall::file_ops::{file_ops, FileOps, ROOT_DIR};
use azos_syscall::ioring_ops::{KERNEL_IORING_OPS, KERNEL_IORING_OPS_TABLE};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const PRIO: u32 = 16;
const TRIES: u32 = 8;
/// More look-ups of the owner than one file operation makes.
const LOOK_UPS: u32 = 16;
const LEN: u32 = 64;
/// Where the write's place word is, past the bytes it writes: zero, the start of the file.
const PLACE_AT: u16 = 1024;

static OWNER: AtomicU32 = AtomicU32::new(0);
/// The word the owner's ring names its file by; 0 before it has one.
static WORD: AtomicU64 = AtomicU64::new(0);
static OWNER_GO: AtomicBool = AtomicBool::new(false);
static NEXT_GO: AtomicBool = AtomicBool::new(false);
static NO_RING: AtomicBool = AtomicBool::new(false);
static NTH: AtomicU32 = AtomicU32::new(0);
static ANSWER: azos_sync::SpinLock<Option<(Went, OpResult)>> = azos_sync::SpinLock::new(None);

static OPS: IoRingOps = IoRingOps { file_io, ..KERNEL_IORING_OPS_TABLE };

/// The kernel's own operation, with the running worker stopped at look-up [`NTH`] of the test's owner.
fn file_io(owner: u32, cap: u64, place: Place, write: bool, buf: SharedWindow<'_>) -> OpResult {
    if owner != OWNER.load(Ordering::Acquire) {
        return (KERNEL_IORING_OPS.file_io)(owner, cap, place, write, buf);
    }
    read_stall::arm(owner, NTH.load(Ordering::Acquire), canary!("ring-read-unconfirmed"));
    let r = (KERNEL_IORING_OPS.file_io)(owner, cap, place, write, buf);
    *ANSWER.lock() = Some((read_stall::disarm(), r));
    r
}

fn stay_until(go: &AtomicBool) {
    while !go.load(Ordering::Acquire) {
        azos_syscall::sleep::sleep_ms(10);
    }
}

fn owner(_: usize) {
    let me = azos_sched::current_task_tid();
    OWNER.store(me, Ordering::Release);
    while WORD.load(Ordering::Acquire) == 0 && !OWNER_GO.load(Ordering::Acquire) {
        azos_syscall::sleep::sleep_ms(10);
    }
    let word = WORD.load(Ordering::Acquire);
    match crate::smokes::ioring_k1::own_ring() {
        Some((r, page)) => {
            page.publish(SqEntry {
                opcode: OP_FILE_WRITE,
                param0: word as u32,
                param2: LEN,
                param3: (word >> 32) as u32,
                addr: PLACE_AT,
                ..SqEntry::default()
            });
            if io_ring::io_ring_submit_ref(me, r).is_err() {
                NO_RING.store(true, Ordering::Release);
            }
        }
        None => NO_RING.store(true, Ordering::Release),
    }
    stay_until(&OWNER_GO);
}

fn next(_: usize) {
    stay_until(&NEXT_GO);
}

/// Lets everybody go, whichever way a try ends.
struct Stop;

impl Drop for Stop {
    fn drop(&mut self) {
        OWNER_GO.store(true, Ordering::Release);
        NEXT_GO.store(true, Ordering::Release);
        read_stall::let_go();
    }
}

/// The kernel's operations are the ring's again.
struct Restore;

impl Drop for Restore {
    fn drop(&mut self) {
        io_ring::io_ring_register_ops(&KERNEL_IORING_OPS);
    }
}

/// An open file of the test, closed and unlinked at the end. A capability on it may have closed it before.
struct Opened {
    ops: &'static dyn FileOps,
    path: &'static [u8],
    fd: i32,
}

impl Opened {
    fn new(ops: &'static dyn FileOps, path: &'static [u8]) -> Result<Self, &'static str> {
        let flags = OpenFlags::READ_WRITE.union(OpenFlags::CREATE).union(OpenFlags::TRUNCATE);
        let fd = ops.open_at(ROOT_DIR, path, flags);
        if fd < 0 {
            return Err("no file for the test");
        }
        Ok(Self { ops, path, fd: fd as i32 })
    }

    fn size(&self) -> Result<u64, &'static str> {
        self.ops.stat_file(self.fd).map(|st| st.size).map_err(|_| "the test's file is closed")
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        let _ = self.ops.close(self.fd);
        let _ = self.ops.unlink(ROOT_DIR, self.path);
    }
}

enum Round {
    Refused,
    /// The slot went to another task of the machine.
    NotReused,
    /// No look-up was left to stop at.
    Through,
}

fn answer() -> Option<(Went, OpResult)> {
    *ANSWER.lock()
}

fn attempt(ops: &'static dyn FileOps, nth: u32) -> Result<Round, &'static str> {
    for f in [&OWNER_GO, &NEXT_GO, &NO_RING] {
        f.store(false, Ordering::Release);
    }
    OWNER.store(0, Ordering::Release);
    WORD.store(0, Ordering::Release);
    NTH.store(nth, Ordering::Release);
    *ANSWER.lock() = None;
    let own_file = Opened::new(ops, b"/tmp/ktest-ring-own")?;
    let next_file = Opened::new(ops, b"/tmp/ktest-ring-next")?;

    let slot = try_task_create_affinity("ring-owner", owner, 0, PRIO, -1).ok_or("no task slot for the ring's owner")?;
    let _fillers = Held::below(slot);
    let _stop = Stop;
    crate::ktest::wait("the ring's owner never started", || OWNER.load(Ordering::Acquire) != 0)?;
    let tid = OWNER.load(Ordering::Acquire);
    let domain = azos_sched::domain_of_tid(tid);
    let cap: Cap<File> = cap_store::grant(tid, CapPerms::RW, own_file.fd as u32).ok_or("no capability for the ring's owner")?;
    WORD.store(azos_syscall::caps::seal_handle(tid, cap.raw()), Ordering::Release);
    crate::ktest::wait("the worker never took the write", || {
        read_stall::stopped() || answer().is_some() || NO_RING.load(Ordering::Acquire)
    })?;
    if NO_RING.load(Ordering::Acquire) {
        return Err("the owner got no ring, or its submit was refused");
    }

    if let Some((went, r)) = answer() {
        let size = own_file.size();
        OWNER_GO.store(true, Ordering::Release);
        crate::ktest::wait("the ring's owner never ended", || idx_for_tid(tid).is_none())?;
        return match went {
            Went::Through if r == Ok(LEN as i32) && size == Ok(LEN as u64) => Ok(Round::Through),
            Went::Through => Err("a write whose owner lives did not land"),
            Went::Unstoppable => Err("the ring's owner is looked up under a lock or with interrupts off"),
            Went::Stopped => Err("the stopped worker went on by itself"),
        };
    }

    OWNER_GO.store(true, Ordering::Release);
    crate::ktest::wait("the ring's owner never ended", || idx_for_tid(tid).is_none())?;
    let heir = try_task_create_affinity("ring-next", next, 0, PRIO, -1).ok_or("no task slot for the next task")?;
    let heir_tid = azos_sched::tid_for_idx(heir).ok_or("the next task is not in its slot")?;
    let reused = heir == slot;
    if reused {
        if azos_sched::domain_of_tid(heir_tid) == domain {
            return Err("the next task is in the owner's Domain: the write would be its own");
        }
        let same_word = cap_store::with_table(heir_tid, |t| {
            t.install_at(cap.raw(), CapPerms::RW, next_file.fd as u32, &Warrant::ROOT)
                && t.get_op(cap, CapPerms::WRITE, azos_abi::invoke::NODE_WRITE) == Ok(next_file.fd as u32)
        });
        if same_word != Some(true) {
            return Err("the next task cannot hold the owner's word");
        }
    }
    read_stall::let_go();
    crate::ktest::wait("the worker never finished the write", || answer().is_some())?;
    let (own, next_size) = (own_file.size(), next_file.size());
    NEXT_GO.store(true, Ordering::Release);
    crate::ktest::wait("the next task never ended", || idx_for_tid(heir_tid).is_none())?;
    judge(answer().map(|(_, r)| r), reused, own, next_size)?;
    Ok(if reused { Round::Refused } else { Round::NotReused })
}

/// What the worker made of the write of an ended owner. Only a refusal, with both files as they were, passes. The owner's own file
/// may have been closed with its capability: then its size says nothing.
fn judge(r: Option<OpResult>, reused: bool, own: Result<u64, &'static str>, next: Result<u64, &'static str>) -> Result<(), &'static str> {
    if next? != 0 {
        return Err(if reused {
            "a write whose owner had ended was made for the task that got its slot"
        } else {
            "a write whose owner had ended grew a file nobody named"
        });
    }
    if own.is_ok_and(|n| n != 0) {
        return Err("a write whose owner had ended landed in its own file");
    }
    match r {
        Some(Err(_)) => Ok(()),
        Some(Ok(n)) if n < 0 => Err("the write of an ended owner was answered as made: only the file refused it"),
        Some(Ok(_)) => Err("the write of an ended owner was answered as made, and neither file grew"),
        None => Err("the worker never finished the write"),
    }
}

fn round(ops: &'static dyn FileOps, nth: u32) -> Result<Round, &'static str> {
    for _ in 0..TRIES {
        match attempt(ops, nth)? {
            Round::NotReused => {}
            r => return Ok(r),
        }
    }
    Err("the owner's slot was never reused")
}

azos_ktest::ktest_late! {
    fn ring_write_dies_with_owner() {
        if !azos_limits::IORING_WORKER || !azos_limits::IORING_ASYNC {
            return azos_ktest::skip!("needs IORING_WORKER and IORING_ASYNC: a pass of the owner's own never outlives it");
        }
        let ops = file_ops().ok_or("no file system")?;
        io_ring::io_ring_register_ops(&OPS);
        let _restore = Restore;
        for nth in 0..LOOK_UPS {
            match round(ops, nth)? {
                Round::Through if nth == 0 => return Err("the write looked its owner up nowhere"),
                Round::Through => {
                    azos_records::kprintln!("# ring owner ended: refused at each of {} look-ups", nth);
                    return Ok(());
                }
                _ => {}
            }
        }
        Err("the write looks its owner up more often than the test follows")
    }
}
