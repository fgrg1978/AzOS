// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Two tasks that are one process: one reads a datagram from outside into memory they share while the other keeps sending what is in that
//! memory. What leaves with a byte of the datagram in it is marked, and so is all that leaves once the read has returned.
//! Both go through the handlers of `NODE_RECV` and `NODE_SEND`; the marks are read off the datagrams that arrive.
//! Canary (runtime): `canary=label-read-one-thread`, the process keeps what one thread reads from the others.

use azos_abi::ipc_msg::LABEL_REMOTE;
use azos_abi::net::SocketKind;
use azos_ipc::endpoint::label;
use azos_net::socket::{self, SockAddr, Use};
use azos_sched::group::{ktest_group, ktest_ungroup};
use azos_syscall::handlers::{sys_recv_syscall, sys_send_syscall};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};

const PRIO: u32 = 16;
const ROUNDS: u32 = 64;
/// Sends of a round back to back, before the sender sleeps between two.
const BURST: u32 = 256;
const LEN: usize = 64;
/// Loopback ports of the peer and of the reader.
const PEER: SockAddr = SockAddr::v4([127, 0, 0, 1], 7791);
const READER: SockAddr = SockAddr::v4([127, 0, 0, 1], 7792);

/// The memory both use: zero until the round's datagram lands in it.
static SHARED: [AtomicU64; LEN / 8] = [const { AtomicU64::new(0) }; LEN / 8];
static INBOX: AtomicI32 = AtomicI32::new(-1);
static READER_TID: AtomicU32 = AtomicU32::new(0);
/// Reads that have returned with a datagram.
static READS: AtomicU32 = AtomicU32::new(0);
static STOP: AtomicBool = AtomicBool::new(false);
static SENDER_TID: AtomicU32 = AtomicU32::new(0);
static VERDICT: azos_sync::SpinLock<Option<Result<(), &'static str>>> = azos_sync::SpinLock::new(None);

fn shared() -> u64 {
    SHARED.as_ptr() as u64
}

fn reader(_: usize) {
    READER_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    while !STOP.load(Ordering::Acquire) {
        if sys_recv_syscall(INBOX.load(Ordering::Acquire) as u64, shared(), LEN as u64, 0) == LEN as i64 {
            READS.fetch_add(1, Ordering::Release);
        }
        azos_sched::task_yield();
    }
}

struct Socket(i32);

impl Socket {
    fn new() -> Result<Self, &'static str> {
        match socket::socket_create(SocketKind::UDP4) {
            fd if fd >= 0 => Ok(Self(fd)),
            _ => Err("no socket for the test"),
        }
    }

    fn bound(at: &SockAddr) -> Result<Self, &'static str> {
        let s = Self::new()?;
        if socket::socket_bind(s.0, at) != 0 {
            return Err("a port of the test is taken");
        }
        Ok(s)
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        socket::socket_close(self.0);
    }
}

/// The running task and the reader, one process until this is dropped.
struct Process {
    me: u32,
    reader: u32,
    out: Socket,
    /// Sends what comes from outside, and gets what leaves.
    peer: Socket,
}

impl Process {
    fn new(me: u32, reader: u32) -> Result<Self, &'static str> {
        let peer = Socket::bound(&PEER)?;
        let out = Socket::new()?;
        if socket::socket_connect(out.0, &PEER, 0) != 0 {
            return Err("the sender's socket did not connect");
        }
        if !ktest_group(me, reader) {
            return Err("the two tasks could not be made one process");
        }
        Ok(Self { me, reader, out, peer })
    }

    /// Both threads as they were made: nothing read, nothing shared.
    fn begin(&self) {
        label::begin(self.me);
        label::begin(self.reader);
        for w in &SHARED {
            w.store(0, Ordering::Relaxed);
        }
    }

    /// One send of the shared memory, as it arrives: whether it holds a byte of the datagram, and whether it is marked.
    fn leaves(&self) -> Result<(bool, bool), &'static str> {
        if sys_send_syscall(self.out.0 as u64, shared(), LEN as u64, 0) != LEN as i64 {
            return Err("a send of the second thread was refused");
        }
        let mut got = [0u8; LEN];
        let (n, label) = socket::socket_recv_labeled(self.peer.0, &mut got);
        if n != LEN as i32 {
            return Err("what the second thread sent did not arrive");
        }
        Ok((got.iter().any(|&b| b != 0), label & LABEL_REMOTE != 0))
    }

    /// One send during the read numbered `after`, or the first one past it, which ends the round.
    fn step(&self, after: u32) -> Option<Result<(), &'static str>> {
        let returned = READS.load(Ordering::Acquire) != after;
        match (self.leaves(), returned) {
            (Err(e), _) => Some(Err(e)),
            (Ok((_, false)), true) => Some(Err("a send went unmarked after the read had returned")),
            (Ok((true, false)), false) => Some(Err("bytes of the read went unmarked before it returned")),
            (Ok((false, true)), true) => Some(Err("the read returned without its bytes")),
            (Ok((true, true)), true) => Some(Ok(())),
            (Ok(_), false) => None,
        }
    }

    fn round(&self, n: u32) -> Result<(), &'static str> {
        self.begin();
        label::set_threads_apart(self.me, canary!("label-read-one-thread"));
        if self.leaves()? != (false, false) {
            return Err("a send is marked, or not empty, before anything was read");
        }
        let after = READS.load(Ordering::Acquire);
        let data = [(n % 255) as u8 + 1; LEN];
        if socket::socket_sendto(Use::from(self.peer.0).carrying(LABEL_REMOTE), &data, &READER) != LEN as i32 {
            return Err("the datagram from outside was refused");
        }
        for _ in 0..BURST {
            if let Some(r) = self.step(after) {
                return r;
            }
            azos_sched::task_yield();
        }
        let mut end = None;
        crate::ktest::until(|| {
            end = self.step(after);
            end.is_some()
        });
        end.unwrap_or(Err("the reader never got its datagram"))
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        ktest_ungroup(self.me, self.reader);
        self.begin();
    }
}

fn scene() -> Result<(), &'static str> {
    let inbox = Socket::bound(&READER)?;
    INBOX.store(inbox.0, Ordering::Release);
    let cpu = crate::ktest::online_cpu(1).unwrap_or(-1);
    azos_sched::task_create_affinity("label-reader", reader, 0, PRIO, cpu);
    crate::ktest::wait("the reader never ran", || READER_TID.load(Ordering::Acquire) != 0)?;
    let process = Process::new(azos_sched::current_task_tid(), READER_TID.load(Ordering::Acquire))?;
    for n in 0..ROUNDS {
        if STOP.load(Ordering::Acquire) {
            return Err("the test was given up");
        }
        process.round(n)?;
    }
    Ok(())
}

fn sender(_: usize) {
    SENDER_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    let r = scene();
    STOP.store(true, Ordering::Release);
    *VERDICT.lock() = Some(r);
}

fn gone(tid: &AtomicU32) -> bool {
    match tid.load(Ordering::Acquire) {
        0 => true,
        t => azos_sched::idx_for_tid(t).is_none(),
    }
}

azos_ktest::ktest_late! {
    fn read_marks_sibling_sends() {
        if !label::ENABLED || azos_limits::IPC_LABELS_PER_THREAD {
            return azos_ktest::skip!("needs IPC_LABELS, and not IPC_LABELS_PER_THREAD");
        }
        azos_sched::task_create_affinity("label-sender", sender, 0, PRIO, crate::ktest::online_cpu(0).unwrap_or(-1));
        let bound = azos_limits::KTEST_LATE_TIMEOUT_MS as u64 * 3;
        let done = crate::ktest::until_for(bound, || VERDICT.lock().is_some());
        STOP.store(true, Ordering::Release);
        crate::ktest::wait("a thread of the test never ended", || gone(&SENDER_TID) && gone(&READER_TID))?;
        if !done {
            return Err("the sender never finished");
        }
        VERDICT.lock().unwrap_or(Err("the sender left no verdict"))
    }
}
