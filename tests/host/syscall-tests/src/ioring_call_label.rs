// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// An `OP_CALL` is judged on the labels its owner had when it published it: a drive ordered while serving an agent stays
// inside the agent's envelope, whoever runs the pass and whenever. A stop always lands.

use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_USER};
use azos_devif::outcome::{OK, REFUSED};
use azos_ipc::endpoint::label;
use azos_ipc::io_ring::SqpollPass;

const USER_KIND: u8 = 2;
const AGENT_KIND: u8 = 3;

/// The question the effect gate asks, and its answer for a motion: only a stop passes under a restricted label.
fn label_gate(e: &crate::motor_host::MotorEffect, op: &mut dyn FnMut() -> bool) -> bool {
    let (label, level) = label::provenance_of(e.tid);
    let runner = azos_sched::current_task_tid();
    if runner != e.tid {
        assert_eq!(label::provenance_of(runner).0, 0, "the poller's own work took the owner's label");
    }
    CALL_SEEN.lock().unwrap_or_else(|x| x.into_inner()).push((None, label));
    if level != 0 && !e.toward_safe {
        return false;
    }
    op();
    true
}

/// Users and agents are contained, and the wheels stand behind [`label_gate`].
fn agent_scene() -> (RingGate, CallScene) {
    wheels();
    let scene = call_scene();
    crate::motor_host::set_effect_gate(label_gate);
    label::__reset_for_tests();
    label::set_envelope(USER_KIND, label::LEVEL_MAX);
    label::set_envelope(AGENT_KIND, label::LEVEL_MAX);
    scene
}

/// A task the endpoint layer knows, until it drops.
pub(super) struct Bound(u32);

pub(super) fn bound(tid: u32, slot: usize) -> Bound {
    ipc_task_pool::shim_bind(tid, slot);
    Bound(tid)
}

impl Drop for Bound {
    fn drop(&mut self) {
        ipc_task_pool::shim_kill(self.0);
    }
}

unsafe fn queue_speed(ring: *mut IoRing, ep: azos_abi::cap::HandleWord, off: u32, pct: u64) {
    queue_call(ring, ep, off, &[motor_speed_hdr(), pct], off as u64);
}

unsafe fn outcome(ring: *const IoRing, off: usize) -> u32 {
    window(ring, off)[1] as u32
}

/// The poller runs what is queued, `n` entries.
unsafe fn poll_queued(ring: *mut IoRing, r: u32, n: u32) {
    let owner = azos_sched::current_task_tid();
    azos_sched::set_current_task_tid(POLLER_TID);
    let p = azos_ipc::io_ring::io_ring_sqpoll_pass(r);
    assert_eq!(label::provenance_of(owner).0, label::outgoing(owner, 0), "the poller held the label past the entry");
    azos_sched::set_current_task_tid(owner);
    assert!(matches!(p, SqpollPass::Done { ran, .. } if ran == n), "{p:?}");
    let end = (*ring).cq_tail.load(Ordering::Acquire);
    (*ring).cq_head.store(end, Ordering::Release);
}

/// **Mutants** `ring-call-label-late`, `ring-poller-call-unlabelled`, `acting-label-unasked`, `acting-label-any-task`,
/// `acting-label-outlives`.
#[test]
fn polled_drive_keeps_agent_label() {
    host_needs!(azos_limits::IORING_SQPOLL && label::ENABLED, "CONFIG_IORING_SQPOLL=y+CONFIG_IPC_LABELS=y");
    let _g = serial();
    let (_s, _p, _f, owner, ring, r) = polled_ring();
    azos_sched::scheduler::shim_set_task_filter(owner, Some(SyscallFilter::disabled()));
    let _poller = bound(POLLER_TID, SLOT + 1);
    let _scene = agent_scene();
    let ep = grant_ep(owner, azos_devif::key::MOTOR, 0, CapPerms::RW, 0);

    unsafe {
        label::enter(owner, LABEL_AGENT);
        queue_speed(ring, ep, 0, 30);
        label::enter(owner, 0);
        queue_speed(ring, ep, 64, 0);
        poll_queued(ring, r, 2);
        assert_eq!(outcome(ring, 0), REFUSED, "a drive ordered for the agent ran as the owner's own");
        assert_eq!(outcome(ring, 64), OK, "the stop behind it was refused");
        assert_eq!(pwm_calls(), vec![(PwmOp::SetDutyPct, CH[0], 0)]);
        assert_eq!(labels_seen(), vec![LABEL_AGENT, LABEL_AGENT]);
        assert_eq!(label::outgoing(owner, 0), 0, "the pass changed the owner's scope");

        queue_speed(ring, ep, 0, 30);
        poll_queued(ring, r, 1);
        assert_eq!(outcome(ring, 0), OK, "the queue ran empty, and the label stayed");
        assert_eq!(labels_seen(), vec![0]);
    }
}

/// The owner's own submit comes after it went on to other work. A drive keeps the label of any kind that has an envelope.
/// **Mutants** `ring-submit-call-label-now`, `ring-keeps-agent-only`.
#[test]
fn submitted_drive_keeps_its_label() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    const OWNER: u32 = 45;
    let _g = serial();
    let (_s, pt) = ring3_as(OWNER);
    azos_sched::shim_bind_domain(OWNER, 7);
    let _scene = agent_scene();
    let ep = grant_ep(OWNER, azos_devif::key::MOTOR, 0, CapPerms::RW, 0);
    let (cap, _va, ring) = create(pt);

    for served in [LABEL_AGENT, LABEL_USER] {
        unsafe {
            label::enter(OWNER, served);
            queue_speed(ring, ep, 0, 30);
            label::enter(OWNER, 0);
            queue_speed(ring, ep, 64, 0);
            assert_eq!(submit_queued(cap, ring).len(), 2);
            assert_eq!(outcome(ring, 0), REFUSED, "a drive ordered for {served:#x} ran as the owner's own");
            assert_eq!(outcome(ring, 64), OK, "the stop behind it was refused");
            assert_eq!(labels_seen(), vec![served, served]);
            assert_eq!(label::outgoing(OWNER, 0), 0, "the owner's scope did not come back");

            queue_speed(ring, ep, 0, 30);
            assert_eq!(submit_queued(cap, ring).len(), 1);
            assert_eq!(outcome(ring, 0), OK, "the queue ran empty, and the label stayed");
            assert_eq!(labels_seen(), vec![0]);
        }
    }
}

/// An exec by a thread gives the leader the thread's scope. What the leader had read, in a request or off a socket, holds
/// for what it had published.
/// **Mutants** `exec-sheds-silently`, `exec-sheds-request-only`.
#[test]
fn exec_keeps_published_label() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    const OWNER: u32 = 49;
    const THREAD: u32 = 0x7c1f_0003;
    let _g = serial();
    let (_s, pt) = ring3_as(OWNER);
    azos_sched::shim_bind_domain(OWNER, 7);
    let _thread = bound(THREAD, SLOT + 1);
    let _scene = agent_scene();
    let ep = grant_ep(OWNER, azos_devif::key::MOTOR, 0, CapPerms::RW, 0);
    let (cap, _va, ring) = create(pt);
    let had: [(&str, fn()); 2] = [
        ("a request", || label::enter(OWNER, LABEL_AGENT)),
        ("a socket", || label::read(OWNER, LABEL_AGENT)),
    ];

    for (what, then) in had {
        unsafe {
            then();
            queue_speed(ring, ep, 0, 30);
            label::carry(SLOT + 1, SLOT);
            assert_eq!(label::outgoing(OWNER, 0), 0, "the new image holds the old one's scope");
            assert_eq!(submit_queued(cap, ring).len(), 1);
            assert_eq!(outcome(ring, 0), REFUSED, "a drive ordered on the data of {what} ran clean after an exec");
            assert_eq!(labels_seen(), vec![LABEL_AGENT]);

            queue_speed(ring, ep, 0, 30);
            assert_eq!(submit_queued(cap, ring).len(), 1);
            assert_eq!(outcome(ring, 0), OK, "the queue ran empty, and the label stayed");
            assert_eq!(labels_seen(), vec![0]);
        }
    }
}

/// The ring is the process's and the scope the thread's: what any thread works on, went on from or ended with holds for
/// what it may have published.
/// **Mutants** `ring-threads-unread`, `ring-thread-shed-lost`, `ending-thread-sheds-nothing`,
/// `ending-thread-principal-lost`.
#[test]
fn thread_drive_keeps_agent_label() {
    host_needs!(azos_limits::IORING_SQPOLL && label::ENABLED, "CONFIG_IORING_SQPOLL=y+CONFIG_IPC_LABELS=y");
    const THREAD: u32 = 0x7c1f_0002;
    struct Joined;
    impl Drop for Joined {
        fn drop(&mut self) {
            azos_sched::group::shim_join_group(THREAD, 0);
        }
    }
    let _g = serial();
    let (_s, _p, _f, owner, ring, r) = polled_ring();
    azos_sched::scheduler::shim_set_task_filter(owner, Some(SyscallFilter::disabled()));
    let _poller = bound(POLLER_TID, SLOT + 1);
    let _thread = bound(THREAD, SLOT + 2);
    let _joined = Joined;
    azos_sched::group::shim_join_group(THREAD, owner);
    let _scene = agent_scene();
    // What the thread reads is its own, so that nothing but the thread marks the entry.
    label::set_threads_apart(owner, true);
    let ep = grant_ep(owner, azos_devif::key::MOTOR, 0, CapPerms::RW, 0);
    let ends: [(&str, fn()); 3] = [
        ("still serves the agent", || {}),
        ("went on to other work", || label::enter(THREAD, 0)),
        ("ended", || {
            label::read(THREAD, LABEL_AGENT);
            azos_ipc::endpoint::endpoint_release_all(THREAD);
        }),
    ];

    label::enter(THREAD, LABEL_AGENT);
    for (what, then) in ends {
        unsafe {
            queue_speed(ring, ep, 0, 30);
            then();
            poll_queued(ring, r, 1);
            assert_eq!(outcome(ring, 0), REFUSED, "a drive of a thread that {what} ran unlabelled");
        }
    }
    unsafe {
        assert!(label::set_principal(THREAD, AGENT_KIND));
        queue_speed(ring, ep, 0, 30);
        azos_ipc::endpoint::endpoint_release_all(THREAD);
        poll_queued(ring, r, 1);
        assert_eq!(outcome(ring, 0), REFUSED, "a drive of an agent's thread that ended ran unlabelled");

        queue_speed(ring, ep, 0, 30);
        poll_queued(ring, r, 1);
        assert_eq!(outcome(ring, 0), OK, "the thread is gone, and its label stayed");
    }
}

/// The gate of a marked output, asked as [`label_gate`] is.
fn output_label_gate(e: &crate::output_gate::OutputEffect, op: &mut dyn FnMut() -> bool) -> bool {
    let (label, level) = label::provenance_of(e.tid);
    CALL_SEEN.lock().unwrap_or_else(|x| x.into_inner()).push((None, label));
    if level != 0 && e.pct != 0 {
        return false;
    }
    op();
    true
}

/// A channel the topology marks as an actuator, by the ring.
/// **Mutant** `ring-output-label-now`.
#[test]
fn marked_channel_keeps_ring_label() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    const OWNER: u32 = 46;
    const SERVO: u32 = 3;
    struct GateGone;
    impl Drop for GateGone {
        fn drop(&mut self) {
            crate::output_gate::clear_output_gate_for_test();
        }
    }
    let _g = serial();
    super::super::subtree_policy::topology();
    let topo = azos_topology::get().expect("the test topology");
    let flight = topo.tasks().iter().position(|r| r.name.as_bytes() == b"FLIGHT.ELF").expect("a row");
    let (_s, pt) = ring3_as(OWNER);
    azos_sched::seed_row::shim_bind_row(OWNER, flight);
    azos_sched::shim_bind_domain(OWNER, 7);
    let _scene = agent_scene();
    let _gone = GateGone;
    crate::output_gate::set_output_gate(output_label_gate);
    let ep = grant_ep(OWNER, azos_devif::key::PWM, SERVO, CapPerms::RW, 0);
    let (cap, _va, ring) = create(pt);
    let duty = azos_idl::header(azos_devif::PwmIdl::ID, azos_devif::PwmIdl::LEVEL, azos_devif::PwmIdl::OP_SET_DUTY_PCT);

    unsafe {
        label::enter(OWNER, LABEL_AGENT);
        queue_call(ring, ep, 0, &[duty, 80], 0);
        queue_call(ring, ep, 64, &[duty, 0], 64);
        label::enter(OWNER, 0);
        assert_eq!(submit_queued(cap, ring).len(), 2);
        assert_eq!(outcome(ring, 0), REFUSED, "a move ordered for the agent ran as the owner's own");
        assert_eq!(outcome(ring, 64), OK, "the stop behind it was refused");
        assert_eq!(pwm_calls(), vec![(PwmOp::SetDutyPct, SERVO, 0)]);
        assert_eq!(labels_seen(), vec![LABEL_AGENT, LABEL_AGENT]);
    }
}
