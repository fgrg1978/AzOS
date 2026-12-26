// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A drive ordered on a polled ring while its owner serves an agent is the agent's, though the poller runs it once the
//! owner is out of that request: refused, with a record that names the agent. The stop behind it lands.
//! The poller, the motor interface and the effect gate are the kernel's own.
//! Canary `ring-call-unlabelled-canary`: the poller judges the drive as the owner's own, `not ok`.

use super::ring_page::RingPage;
use azos_abi::ipc_msg::LABEL_AGENT;
use azos_devif::{outcome, MotorIdl as M};
use azos_ipc::endpoint::label;
use azos_ipc::io_ring::{self, IoRing, SqEntry, OP_CALL, OP_SQPOLL_START, SQ_F_NEED_WAKEUP};
use azos_syscall::motor_commander::commander;
use core::mem::offset_of;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const WHEEL: u32 = 0;
/// A fair priority: a real-time owner gets no poller.
const PRIO: u32 = 16;
const IDLE_MS: u32 = 1;
const AGENT_KIND: u8 = 3;
/// Bytes of the ring's data buffer each call has for its words.
const WINDOW: usize = 64;

static DONE: AtomicBool = AtomicBool::new(false);
static VERDICT: azos_sync::SpinLock<Result<(), &'static str>> = azos_sync::SpinLock::new(Ok(()));

/// Run `f` as a program's task: a ring made by the kernel's own work gets no poller. The user table is visible to
/// `current_user_pt` only; the task keeps running on the kernel table.
fn as_program<R>(f: impl FnOnce() -> R) -> Result<R, &'static str> {
    let pt = azos_mm::vmm::create_pagetable().map_err(|_| "no page table for the ring's owner")?;
    let Some(space) = azos_mm::aspace::create(pt) else {
        azos_mm::vmm::destroy_user_pagetable(pt);
        return Err("no address space for the ring's owner");
    };
    let satp = azos_sched::kernel_task_satp();
    azos_sched::scheduler::set_current_user_info(satp, Some(space), 0);
    let r = f();
    azos_sched::scheduler::set_current_user_info(satp, None, 0);
    azos_sched::process::destroy_user_address_space(space, azos_mm::pmm::Books::Kernel);
    Ok(r)
}

/// A ring of the running task, which dies with it, and the motor capability its calls go through.
struct Polled {
    me: u32,
    r: u32,
    page: RingPage<'static>,
    ep: u64,
}

impl Polled {
    fn start(me: u32) -> Result<Self, &'static str> {
        let cap = azos_ipc::endpoint::kernel_endpoint_cap(me, azos_caps::cap::CapPerms::RW, azos_devif::key::MOTOR, WHEEL)
            .ok_or("no capability on the motor interface")?;
        let ep = azos_syscall::caps::seal_handle(me, cap.raw());
        let (r, page) = as_program(super::ioring_k1::own_ring)?.ok_or("no ring")?;
        let ring = Self { me, r, page, ep };
        if !io_ring::io_ring_permit_sqpoll(me, IDLE_MS) {
            return Err("the poller's permit was refused");
        }
        ring.page.publish(SqEntry { opcode: OP_SQPOLL_START, ..SqEntry::default() });
        ring.enter()?;
        ring.completed(1)?;
        if !ring.page.completion(0).is_some_and(|c| (c.result, c.flags) == (0, 0)) {
            return Err("the ring got no poller");
        }
        Ok(ring)
    }

    /// Call `n` of this ring: wheel [`WHEEL`] at `pct`, 0 to stop it.
    fn order(&self, n: usize, pct: u64) {
        let header = (M::ID as u64) << 32 | (M::LEVEL as u64) << 16 | M::OP_SPEED as u64;
        for (w, v) in self.page.data[n * WINDOW / 8..].iter().zip([header, pct]) {
            w.store(v, Ordering::Relaxed);
        }
        self.page.publish(SqEntry {
            opcode: OP_CALL,
            param0: self.ep as u32,
            param1: (n * WINDOW) as u32,
            param2: 2,
            param3: (self.ep >> 32) as u32,
            ..SqEntry::default()
        });
    }

    fn enter(&self) -> Result<(), &'static str> {
        io_ring::io_ring_submit_ref(self.me, self.r).map(|_| ()).map_err(|_| "a submit was refused")
    }

    /// The poller sleeps, so what is published next waits for [`Self::enter`].
    fn parked(&self) -> Result<(), &'static str> {
        let flags = self.page.words.word::<AtomicU32, { offset_of!(IoRing, sq_flags) }>();
        crate::ktest::wait("the poller never parked", || flags.load(Ordering::SeqCst) & SQ_F_NEED_WAKEUP != 0)?;
        // The flag goes up a few instructions before the poller's last look at the queue.
        azos_syscall::sleep::sleep_ms(20);
        Ok(())
    }

    fn completed(&self, n: u32) -> Result<(), &'static str> {
        crate::ktest::wait("the poller never completed the entries", || self.page.completed() >= n)
    }

    /// The motor interface's answer to call `n`.
    fn outcome(&self, n: usize) -> Result<u32, &'static str> {
        let done = self.page.completion(n as u32 + 1).ok_or("a call has no completion")?;
        if (done.result, done.flags) != (0, 0) {
            azos_records::kprintln!("# ring call {}: result {} flags {:#x}", n, done.result, done.flags);
            return Err("a call was refused before the motor interface saw it");
        }
        Ok(self.page.data[n * WINDOW / 8 + 1].load(Ordering::Relaxed) as u32)
    }
}

/// The gate's refusals of `tid` for the data it worked on, and how many of them name an agent.
fn refusals(tid: u32) -> (u32, u32) {
    let (mut all, mut agent) = (0, 0);
    azos_decision::for_each(|r| {
        if r.rule == azos_decision::Rule::ProvenanceMeet as u8 && r.subject == tid {
            all += 1;
            agent += (r.n[1] as u32 & LABEL_AGENT != 0) as u32;
        }
    });
    (all, agent)
}

fn scene() -> Result<(), &'static str> {
    let me = azos_sched::current_task_tid();
    label::set_envelope(AGENT_KIND, label::LEVEL_MAX);
    let ring = Polled::start(me)?;

    ring.order(0, 30);
    ring.enter()?;
    ring.completed(2)?;
    if ring.outcome(0)? != outcome::OK || commander(WHEEL) != me {
        crate::smokes::wheel_guard::wheel_is_free(WHEEL)?;
        return Err("the owner's own drive did not reach the wheel");
    }

    ring.parked()?;
    label::enter(me, LABEL_AGENT);
    ring.order(1, 40);
    label::leave(me);
    ring.order(2, 0);
    ring.enter()?;
    ring.completed(4)?;
    let (drive, stop) = (ring.outcome(1)?, ring.outcome(2)?);
    let (all, agent) = refusals(me);
    azos_records::kprintln!("# ring call label: drive {} stop {} refusals {} naming an agent {}", drive, stop, all, agent);
    if stop != outcome::OK || commander(WHEEL) == me {
        return Err("the stop behind the agent's drive did not land");
    }
    if drive != outcome::REFUSED {
        return Err("a drive ordered for an agent ran as the owner's own");
    }
    if (all, agent) != (1, 1) {
        crate::smokes::wheel_guard::machine_is_free()?;
        return Err("the refusal left no single record that names the agent");
    }
    Ok(())
}

fn owner(_: usize) {
    let r = scene();
    *VERDICT.lock() = r;
    DONE.store(true, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn ioring_drive_keeps_agent_label() {
        if !azos_limits::IORING_SQPOLL || !label::ENABLED {
            return azos_ktest::skip!("needs IORING_SQPOLL and IPC_LABELS: the `ktest ring poller` rows");
        }
        if crate::ktest::online_cpu(1).is_none() {
            return azos_ktest::skip!("needs two CPUs online");
        }
        azos_sched::task_create("ring-label", owner, 0, PRIO);
        // `scene` waits four times at most, each with the runner's own bound.
        let bound = azos_limits::KTEST_LATE_TIMEOUT_MS as u64 * 5;
        if !crate::ktest::until_for(bound, || DONE.load(Ordering::Acquire)) {
            return Err("the ring's owner never finished");
        }
        *VERDICT.lock()
    }
}
