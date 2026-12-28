// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel side of the cold-restart supervisor: what the kernel keeps up
//! itself. The decisions live in `azos_sched::supervisor` (a pure table with
//! host tests); this file is what acts on them.
//!
//! Every ring-3 component of the topology, drivers included, is the component
//! manager's (`userspace/services/compmgr`): it starts them with
//! `SYS_SPAWN_EX` and restarts them by their row's `restart` key and the
//! failure contract of what they serve. The kernel supervises only what no
//! ring-3 supervisor could keep up: the manager itself and the ML service
//! ([`spawn_supervised`], `SupOrigin::Spawned`), and the host task of a driver
//! placed in the kernel ([`start_kernel_host`], `SupOrigin::KernelHost`).
//! For a manager child the kernel keeps one mechanism: the exit hook holds
//! the dead server's named endpoints, unclaimed with the same generation, for
//! the successor the manager starts (`console_mode::manager_restarts`).
//!
//! # The path, from a death to a task serving again
//!
//! 1. The task dies — a fault, a seccomp kill, a stop request or its own
//!    exit. The exit hook (`task_release_all_resources`) asks
//!    [`exit_verdict`] first.
//! 2. `Restart`: the hook HOLDS what a client reaches the task through — the
//!    named endpoints (unclaimed, same generation) — and releases everything
//!    else as for any task. Then [`exit_done`] wakes the supervisor task.
//! 3. The supervisor task (created at boot, from a kernel context) spawns the
//!    successor from the same path (`respawn_spawned`: same digest check, row,
//!    class, budget and capabilities, re-claiming the named endpoints), or a
//!    new kernel task on the host's entry, and records the restart on the
//!    flight recorder.
//! 4. `GiveUp` (a failure after `SUP_RESTART_BURST` restarts within
//!    `SUP_RESTART_INTERVAL_S`): the hook releases everything; the supervisor
//!    records it. The image stays down, and when it is the component manager
//!    the machine stops or resets (`boot::manager_lost`).
//! 5. `Exited` (the task exited 0): released like any task, not restarted
//!    and not recorded — systemd's `Restart=on-failure`. Its row's `restart`
//!    key changes that: `always` restarts an exit 0 as in step 2, `no` ends
//!    every death here (`NoRestart`).
//!
//! # The interface (what a kernel caller uses)
//!
//! * [`spawn_supervised`] — the one way a kernel task starts a ring-3 image
//!   that it keeps up itself: the component manager (`boot::launch`) and the
//!   ML service. It is `SYS_SPAWN_EX`'s machinery (`spawn_path`). The entry is
//!   made before the child is released, so there is no instant at which the
//!   child runs unsupervised.
//! * [`start`] creates the supervisor task. `kernel_main` calls it once, on a
//!   boot that can start anything supervised, before any of the above.
//! * [`exit_verdict`] / [`exit_done`] are the exit hook's two calls.
//! * [`current_tid`] — the task currently standing for an image path, for a
//!   kernel client that names the service it started (the ML link).
//!
//! The policy is the same for every origin: `Restart=on-failure` within
//! `SUP_RESTART_BURST` / `SUP_RESTART_INTERVAL_S`, a give-up recorded on the
//! flight recorder (`SAFETY_DRIVER_SUPERVISOR`, `SUP_ACTION_GAVE_UP`), unless
//! the image's topology row says `restart = always` or `restart = no`
//! ([`row_restart`]). An end under `restart = no` is recorded too
//! (`SUP_ACTION_NO_RESTART`), by the same loop.
//!
//! # Why a task, and not a restart from the exit hook
//!
//! A restart reads an image, waits for memory and writes a record: none of it is for the last moments of another task.
//!
//! # The end of the supervisor task
//!
//! Where a panic of a kernel task is contained (`PANIC_POLICY_CONTAIN`) it may be this task's. Its last act is to make another one
//! ([`supervisor_ended`]), which goes on with the same table: a panic with the table's lock held is never contained, so the lock is
//! free and the table whole. It first settles what the dead one was at ([`settle_broken`]). It is no safety task: a reset in the air
//! drops the vehicle, whose landing needs its drivers started again. After `SUP_RESTART_BURST` of them within
//! `SUP_RESTART_INTERVAL_S` the machine ends as without its component manager ([`last_supervisor`]).

use core::sync::atomic::{AtomicBool, AtomicI8, AtomicU32, Ordering};

use azos_actuation::logger::{
    log_safety_violation_durable, sup_record_detail, SAFETY_DRIVER_SUPERVISOR, SUP_ACTION_CHILD_DIED,
    SUP_ACTION_GAVE_UP, SUP_ACTION_NO_RESTART, SUP_ACTION_RESPAWN_FAILED, SUP_ACTION_RESTART,
};
use azos_records::kprintln;
use azos_time::{freq, now};
use azos_sched::row_gate::Seat;
use azos_sched::supervisor::{
    sup_entry, sup_held, sup_mark_recorded, sup_next_due,
    sup_next_unrecorded, sup_note_started, sup_on_exit, sup_respawn_failed,
    sup_respawn_refused, sup_respawn_waits, sup_respawned, sup_set_restart, ExitVerdict, SupEntry, SupFall, SupOrigin, SupPolicy, SupRestart,
    sup_own_end, sup_work_began, sup_work_broken, sup_work_over, Broken, OwnEnd, SupState, DRIVER_RESTART_COOLDOWN_MS, MAX_SUPERVISED,
};
#[cfg(feature = "driver-swap")]
use azos_sched::supervisor::{
    sup_next_swap, sup_swap_abort, sup_swap_begin, sup_swap_flip, sup_swap_refused, Flip, SwapLimit,
};
use azos_sched::WaitReason;

#[cfg(all(feature = "ktest", feature = "board-io"))]
mod panic_ktest;

#[cfg(all(feature = "canary-runtime", feature = "driver-swap", feature = "board-io"))]
mod swap_lost;
#[cfg(all(feature = "canary-runtime", feature = "driver-swap", feature = "board-io"))]
pub(crate) use swap_lost::start as start_swap_flip_smoke;

const TASK_NAME: &str = "drv-supervisor";

/// The supervisor task's TID, 0 until it runs.
static SUP_TID: AtomicU32 = AtomicU32::new(0);

/// Per supervisor slot: the hart the dead kernel host was pinned to, read in
/// its exit hook, where the successor is created: the live hart, not a
/// constant, since a task pinned at run time to a hart that never started is
/// never dispatched. -1 = any hart.
static SUCCESSOR_HART: [AtomicI8; MAX_SUPERVISED] = {
    const ANY: AtomicI8 = AtomicI8::new(-1);
    [ANY; MAX_SUPERVISED]
};

/// What re-creates a supervised kernel host (`SupOrigin::KernelHost`),
/// per supervisor slot: the task's name, entry point and priority.
#[derive(Clone, Copy)]
struct KernelHost {
    name: &'static str,
    entry: fn(usize),
    priority: u32,
}

static KERNEL_HOSTS: azos_sync::SpinLock<[Option<KernelHost>; MAX_SUPERVISED]> =
    azos_sync::SpinLock::new([None; MAX_SUPERVISED]);

/// [`start`] has run.
static STARTED: AtomicBool = AtomicBool::new(false);

/// Timebase ticks per millisecond, never 0.
fn ticks_per_ms() -> u64 {
    (freq() / 1000).max(1)
}

/// Restarts allowed within [`RESTART_INTERVAL_S`] (Kconfig
/// `SUP_RESTART_BURST`, systemd's `StartLimitBurst`).
pub(crate) const RESTART_BURST: u8 = azos_limits::SUP_RESTART_BURST as u8;
/// The window [`RESTART_BURST`] is counted in (Kconfig
/// `SUP_RESTART_INTERVAL_S`, systemd's `StartLimitIntervalSec`).
pub(crate) const RESTART_INTERVAL_S: u64 = azos_limits::SUP_RESTART_INTERVAL_S as u64;

/// The restart limit in timebase ticks.
fn policy() -> SupPolicy {
    SupPolicy {
        burst: RESTART_BURST,
        interval: RESTART_INTERVAL_S.saturating_mul(freq()),
        cooldown: DRIVER_RESTART_COOLDOWN_MS.saturating_mul(ticks_per_ms()),
    }
}

/// Create the supervisor task. Called once, by `kernel_main`, on a boot that
/// can start something supervised: a topology row says `start = true` (the
/// component manager), a driver may move between hosts (the supervisor task
/// does the moves), or ML is enabled (the ML service). It blocks with
/// no deadline until a supervised task dies, so it costs no wake-ups.
pub(crate) fn start() {
    if STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    let idx = azos_sched::task_create(TASK_NAME, supervisor_task, 0,
                                          azos_sched::DEFAULT_PRIORITY);
    if let Some(tid) = azos_sched::tid_for_idx(idx) {
        // Not over the word of one that ran, or was made again, meanwhile.
        let _ = SUP_TID.compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire);
    }
}

/// Create the host task of a driver placed in the kernel (Kconfig
/// `DRV_*_PLACEMENT = kernel`) and supervise it (`SupOrigin::KernelHost`):
/// when a panic in it is contained (the panic policy, exit status
/// 134) the supervisor creates a new task on the same entry, under the same
/// restart policy as a ring-3 driver. Starts the supervisor task if no other
/// boot condition did. Returns the host's TID.
///
/// A task cannot be created stopped, so the entry is made right after the
/// creation: a death in the host's first instructions, before this returns,
/// would go unsupervised. Without a table entry (table full) the host runs
/// unsupervised.
#[cfg(feature = "board-io")]
pub(crate) fn start_kernel_host(name: &'static str, entry: fn(usize), priority: u32) -> Option<u32> {
    start();
    // A driver moves back from ring 3 with the machine running.
    let Some(idx) = azos_sched::task_create_if_room(name, entry, 0, priority, -1) else {
        azos_records::kwarn!("[SUP] no room for the kernel host {}", name);
        return None;
    };
    let tid = azos_sched::tid_for_idx(idx)?;
    match azos_sched::supervisor::sup_note_kernel_host(tid, name.as_bytes()) {
        Some(slot) => {
            KERNEL_HOSTS.lock()[slot] = Some(KernelHost { name, entry, priority });
            kprintln!("[SUP] kernel host {} tid={} supervised (slot {})", name, tid, slot);
        }
        None => azos_records::kwarn!("[SUP] kernel host {} tid={} NOT supervised: table full", name, tid),
    }
    Some(tid)
}

/// Start the ring-3 image at `path` as `SYS_SPAWN_EX` would (`spawn_path`), and
/// supervise it from its first instruction. Returns the child's TID, or what
/// `spawn_path` returns on a refusal (no entry is made then: a program that
/// never started has nothing to restart).
///
pub(crate) fn spawn_supervised(path: &[u8]) -> i64 {
    let mut slot = None;
    // The manager has no end that is one: nothing else in the machine starts it again.
    let restart = if is_manager(path) { SupRestart::Always } else { row_restart(path) };
    let mut hook = |tid| {
        slot = sup_note_started(tid, path);
        if let Some(s) = slot {
            let _ = sup_set_restart(s, restart);
        }
    };
    let rc = azos_syscall::spawn::spawn_path_hooked(path, Seat::Own, &mut hook);
    if rc > 0 {
        match slot {
            Some(_) => kprintln!("[SUP] {} tid={} supervised from its start: restart = {} ({} \
                                  within {} s)", image_str(path), rc, restart_word(restart),
                                 RESTART_BURST, RESTART_INTERVAL_S),
            None => azos_records::kwarn!("[SUP] {} tid={} NOT supervised: the table ({} entries) is full \
                               or the path does not fit", image_str(path), rc, MAX_SUPERVISED),
        }
    }
    rc
}

/// The `restart` key of the topology row named after
/// the image at `path` (`/fat/<NAME>` -> row `<NAME>`), `on-failure` when no
/// row names it or no topology is installed. (The `restart` gate row's canary
/// is the component manager's view, `boot::inspect_views::view_restart`.)
pub(crate) fn row_restart(path: &[u8]) -> SupRestart {
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    match azos_topology::get().map(|t| t.restart_of(name)) {
        Some(azos_topology::RestartPolicy::Always) => SupRestart::Always,
        Some(azos_topology::RestartPolicy::No) => SupRestart::No,
        _ => SupRestart::OnFailure,
    }
}

/// Is `path` the component manager's image?
fn is_manager(path: &[u8]) -> bool {
    crate::boot::row_of_image_path(path) == Some(azos_topology::builder::TASK_COMPMGR_IMAGE)
}

/// The row word for `r`.
fn restart_word(r: SupRestart) -> &'static str {
    match r {
        SupRestart::OnFailure => "on-failure",
        SupRestart::Always => "always",
        SupRestart::No => "no",
    }
}

/// The task standing for the image at `path`, if the supervisor has an entry
/// for it: the live one, or, while a successor is due or after a give-up,
/// the one that died last.
#[cfg(feature = "sup-smoke")]
pub(crate) fn current_tid(path: &[u8]) -> Option<u32> {
    azos_sched::supervisor::sup_find_image(path).map(|(_, e)| if e.tid != 0 { e.tid } else { e.dead_tid })
}

/// What the exit hook decided for one dying task.
#[derive(Clone, Copy)]
pub(crate) struct Exit(ExitVerdict);

impl Exit {
    /// Hold the named endpoints for a successor,
    /// instead of releasing them.
    pub(crate) fn holds(&self) -> bool {
        matches!(self.0, ExitVerdict::Restart { .. })
    }
}

/// Step 1: is `tid`, dying now with the code it passed to
/// `task_exit_with_code`, a supervised driver to restart?
///
/// `sup-canary` switches the supervisor off here — every death releases
/// everything, as before M4 — so the gate row's canary build fails on the line
/// only a driver that never came back prints.
pub(crate) fn exit_verdict(tid: u32) -> Exit {
    if cfg!(feature = "sup-canary") {
        return Exit(ExitVerdict::NotSupervised);
    }
    // The kernel host of a driver whose row may move (`stateless`) is not
    // restarted in the kernel: its death is a fault the placement controller
    // decides on, and the supervisor task starts the other host
    // (`crate::buzzer`).
    #[cfg(feature = "board-io")]
    if let Some((_, e)) = azos_sched::supervisor::sup_find_image(crate::buzzer::HOST_NAME.as_bytes()) {
        if e.tid == tid && e.origin == SupOrigin::KernelHost && crate::buzzer::host_died() {
            let _ = azos_sched::supervisor::sup_retire(tid);
            defer_wake(tid);
            return Exit(ExitVerdict::NotSupervised);
        }
    }
    Exit(sup_on_exit(tid, now(), azos_sched::current_exit_code(), policy()))
}

/// Step 2's end: everything to hand over is held; say so, and leave the
/// supervisor's wake to [`exit_after_teardown`]. The flight-recorder write is
/// the supervisor task's, not this hook's: a durable write here would put a
/// disk flush on the exit path.
pub(crate) fn exit_done(tid: u32, e: Exit) {
    match e.0 {
        ExitVerdict::NotSupervised => return,
        ExitVerdict::Restart { slot, attempt, not_before } => {
            // Still valid here: the hook runs before the slot is freed.
            let hart = azos_sched::task_cpu_affinity(tid).unwrap_or(-1);
            if let Some(h) = SUCCESSOR_HART.get(slot) {
                h.store(hart, Ordering::Relaxed);
            }
            // Everything the successor takes over is held by now (this runs
            // at the end of the hook): only from here may the supervisor
            // create it. Before, it would find no orphaned slot to adopt.
            let _ = sup_held(slot);
            let wait_ms = not_before.saturating_sub(now()) / ticks_per_ms();
            azos_records::kwarn!("[SUP] supervised driver tid={} died: restart {}/{} within {} s due in {} ms",
                      tid, attempt, RESTART_BURST, RESTART_INTERVAL_S, wait_ms);
        }
        ExitVerdict::GiveUp { restarts, .. } => {
            azos_records::kerr!("[SUP] supervised driver tid={} died with its budget spent ({} restarts \
                       within {} s, {} in total): released, it stays down",
                      tid, RESTART_BURST, RESTART_INTERVAL_S, restarts);
        }
        ExitVerdict::Exited { restarts, .. } => {
            kprintln!("[SUP] supervised driver tid={} exited 0: not restarted (on-failure only; \
                       {} restarts before); released", tid, restarts);
            return;
        }
        ExitVerdict::NoRestart { restarts, code, .. } => {
            // No return: the supervisor task writes the flight-recorder
            // record (`next_unrecorded`), and it may be blocked until woken.
            kprintln!("[SUP] supervised driver tid={} ended (exit {}): not restarted (restart = no; \
                       {} restarts before); released", tid, code, restarts);
        }
    }
    defer_wake(tid);
}

/// The dying task of `e` stopped `n` children with it: its successor waits
/// for their exit hooks (`sup_children_stopping`).
pub(crate) fn children_stopping(e: &Exit, n: usize) {
    if let ExitVerdict::Restart { slot, .. } = e.0 {
        let _ = azos_sched::supervisor::sup_children_stopping(slot, n);
    }
}

/// A child stopped by `parent`'s death has run its exit hook; the last one
/// makes `parent`'s successor due, so the supervisor looks again.
pub(crate) fn child_gone(parent: u32) {
    if azos_sched::supervisor::sup_child_gone(parent).is_some() {
        let sup = SUP_TID.load(Ordering::Acquire);
        if sup != 0 {
            azos_sched::scheduler::wake_task_by_tid(sup, &|r| matches!(r, WaitReason::Timer(_)));
        }
    }
}

/// Wake the supervisor task: a placement move is waiting for it
/// (`crate::buzzer`'s callers).
#[cfg(any(feature = "use-robot", feature = "ring3-drv-smoke", feature = "drv-contain-smoke",
          feature = "supall-smoke", feature = "hung-smoke", feature = "restart-smoke",
          all(feature = "canary-runtime", feature = "driver-swap", feature = "board-io")))]
pub(crate) fn wake() {
    let sup = SUP_TID.load(Ordering::Acquire);
    if sup != 0 {
        azos_sched::scheduler::wake_task_by_tid(sup, &|r| matches!(r, WaitReason::Timer(_)));
    }
}

/// Dying supervised drivers whose supervisor wake waits for their address
/// space to go ([`exit_after_teardown`]); 0 = free entry. One entry per
/// supervised slot is enough: a slot has at most one dying task at a time.
static WAKE_AFTER_TEARDOWN: [AtomicU32; MAX_SUPERVISED] = {
    const FREE: AtomicU32 = AtomicU32::new(0);
    [FREE; MAX_SUPERVISED]
};

/// Supervisor wakes issued while the dying task still held its address
/// space: 0 while the wake follows the teardown. The `sup-smoke` verdict
/// reads it, as `EARLY_EXIT_NOTICES` is read for the exit notice.
static EARLY_SUP_WAKES: AtomicU32 = AtomicU32::new(0);

fn defer_wake(tid: u32) {
    for w in WAKE_AFTER_TEARDOWN.iter() {
        if w.compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            return;
        }
    }
    // No free entry (cannot happen with one per slot): wake now rather than
    // never.
    wake_supervisor(tid);
}

/// The scheduler's post-teardown exit hook (`TaskHooks::exit_late`): runs
/// after the dying task's address space is gone. Wakes the supervisor if the
/// exit hook decided it has work from this death — a restart it would
/// otherwise start beside the dead driver's memory (EXIT2: the wake used to
/// come from `exit_done`, inside the exit hook, before the teardown).
pub(crate) fn exit_after_teardown(tid: u32) {
    if tid == 0 {
        return;
    }
    if tid == SUP_TID.load(Ordering::Acquire) {
        supervisor_ended();
        return;
    }
    for w in WAKE_AFTER_TEARDOWN.iter() {
        if w.compare_exchange(tid, 0, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            wake_supervisor(tid);
            return;
        }
    }
}

fn wake_supervisor(dying: u32) {
    if azos_sched::tid_holds_address_space(dying) {
        EARLY_SUP_WAKES.fetch_add(1, Ordering::Relaxed);
    }
    poke();
}

/// Wake the supervisor task to look at its work again. Nothing when it is the caller.
pub(crate) fn poke() {
    let sup = SUP_TID.load(Ordering::Acquire);
    if sup != 0 && sup != azos_sched::current_task_tid() {
        azos_sched::scheduler::wake_task_by_tid(
            sup, &|r| matches!(r, WaitReason::Timer(_)));
    }
}

/// The last act of the supervisor task: another one. The new one says who it is itself, since it may end before this returns. A wake
/// between the two is not missed: it looks at the whole table before it blocks.
///
/// Mutants `supervisor-not-remade`, `supervisor-refused-dies`, `last-supervisor-goes-on`.
fn supervisor_ended() {
    let entry: fn(usize) = match sup_own_end(now(), policy()) {
        OwnEnd::Again => supervisor_task,
        OwnEnd::Last => last_supervisor,
        OwnEnd::Over => {
            azos_records::kerr!("[SUP] the supervisor task ended for good");
            return;
        }
    };
    azos_records::kerr!("[SUP] the supervisor task ended: another one is made, the table stays");
    while azos_sched::task_create_if_room(TASK_NAME, entry, 0, azos_sched::DEFAULT_PRIORITY, -1).is_none() {
        azos_syscall::sleep::sleep_ms(DRIVER_RESTART_COOLDOWN_MS);
    }
}

/// Its restarts are spent, so nothing would start the component manager or a driver again: the machine ends as when the manager stays
/// down. Touches no driver, since that is what may have ended the others.
fn last_supervisor(_: usize) {
    SUP_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    azos_records::kerr!("[SUP] the supervisor task ended {} times within {} s: no driver is started again",
              RESTART_BURST + 1, RESTART_INTERVAL_S);
    crate::boot::manager_lost();
    while let Some(ask_again) = crate::boot::manager_lost_in_the_air() {
        azos_sched::task_block(WaitReason::Timer(ask_again));
    }
    loop {
        azos_sched::task_block(WaitReason::Timer(u64::MAX));
    }
}

/// What a supervisor task that died left half done. Nothing on a boot's first one.
fn settle_broken() {
    while let Some(b) = sup_work_broken(now(), policy()) {
        match b {
            // A budget it spent is recorded by the loop.
            Broken::Restart(v) => azos_records::kerr!("[SUP] the supervisor task died at a restart, which counts as refused: {:?}", v),
            #[cfg(feature = "driver-swap")]
            Broken::Swap { old, successor } => {
                let _ = azos_ipc::endpoint::endpoint_swap_cancel(old);
                stop_all(&[successor]);
                azos_records::kerr!("[SUP] the supervisor task died at the swap of tid={}: given up; the old server serves on", old);
            }
            // The first of them to end is charged and both hold the endpoints they serve: the exit hook's work, as after any death.
            #[cfg(feature = "driver-swap")]
            Broken::Flip { old, successor } => {
                stop_all(&[old, successor]);
                azos_records::kerr!("[SUP] the supervisor task died as tid={} took over from tid={}: both are stopped", successor, old);
            }
        }
    }
    // A give-up is on record before the machine's end is asked for: the dead one may have come between.
    if (0..MAX_SUPERVISED).filter_map(sup_entry).any(|e| e.state == SupState::Down && e.recorded && is_manager(e.image())) {
        crate::boot::manager_lost();
    }
}

/// Stop the tasks of a swap that failed and wait, for as long as a swap may, until none is there: no restart begins beside them.
#[cfg(feature = "driver-swap")]
fn stop_all(tids: &[u32]) {
    for &tid in tids.iter().filter(|&&t| t != 0) {
        azos_sched::scheduler::task_stop(tid, true, azos_abi::ushell::StopReason::SUPERVISOR);
    }
    let gone = || tids.iter().all(|&tid| azos_sched::idx_for_tid(tid).is_none());
    let patience = SwapLimit::begin(now(), azos_syscall::sleep::ms_to_ticks(SWAP_LIMIT_MS));
    let _ = patience.wait(now, || azos_syscall::sleep::sleep_ms(1), || gone().then_some(()));
}

fn supervisor_task(_: usize) {
    let me = azos_sched::current_task_tid();
    SUP_TID.store(me, Ordering::Release);
    #[cfg(feature = "driver-swap")]
    azos_sched::supervisor::sup_set_task(me);
    settle_broken();
    loop {
        #[cfg(all(feature = "ktest", feature = "board-io"))]
        panic_ktest::panic_if_asked();
        // Every `Spawned` successor is this task's child, and its death leaves
        // an exit notice addressed here. Nothing waits for them: take them, so
        // they never crowd the shared notice table a ring-3 parent's `wait`
        // reads.
        while azos_sched::take_exit_note(me).is_some() {}
        // The receipts of the manager's children the hooks queued.
        flush_child_records();
        // Give-ups and `restart = no` ends the exit hook decided: record
        // each once.
        while let Some((slot, e, fall)) = sup_next_unrecorded() {
            let img = image_str(&e.image[..e.image_len as usize]);
            match fall {
                SupFall::GaveUp => {
                    record(SUP_ACTION_GAVE_UP, &e, e.restarts);
                    azos_records::kerr!("[SUP] gave up on {} after {} restarts: recorded",
                              img, e.restarts);
                }
                SupFall::NoRestart => {
                    record(SUP_ACTION_NO_RESTART, &e, e.restarts);
                    kprintln!("[SUP] {} ended under restart = no after {} restarts: recorded",
                              img, e.restarts);
                }
            }
            sup_mark_recorded(slot);
            if is_manager(e.image()) {
                crate::boot::manager_lost();
            }
        }
        // A driver's move between hosts, asked for by a fault in its kernel
        // host or by its measured cost.
        #[cfg(feature = "board-io")]
        if crate::buzzer::work_pending() {
            crate::buzzer::run_work();
            continue;
        }
        let ask_again = crate::boot::manager_lost_in_the_air().unwrap_or(u64::MAX);
        let due = match sup_next_due(now()) {
            (Some(slot), _) => {
                sup_work_began(slot);
                respawn(slot);
                sup_work_over(slot);
                continue;
            }
            (None, due) => due,
        };
        // Behind the restarts that are due: one waits for one swap at most, however many are asked for.
        #[cfg(feature = "driver-swap")]
        if let Some(slot) = sup_next_swap() {
            sup_work_began(slot);
            swap(slot);
            sup_work_over(slot);
            continue;
        }
        // The timer sweep ends the wait at the earliest due restart; an
        // exit hook's wake ends it earlier. A wake that lands before the
        // block is stamped and the block returns at once, so the
        // re-test above never misses one.
        azos_sched::task_block(WaitReason::Timer(due.unwrap_or(u64::MAX).min(ask_again)));
    }
}

/// Step 3: create the successor for `slot`.
fn respawn(slot: usize) {
    let Some(e) = sup_entry(slot) else { return };
    if e.origin == SupOrigin::Spawned {
        respawn_spawned(slot, &e);
        return;
    }
    if e.origin == SupOrigin::KernelHost {
        respawn_kernel_host(slot, &e);
    }
}

/// Step 3 for a kernel host: a new kernel task on the dead one's entry, on
/// its hart. Nothing to hand over; the host registers itself when it starts.
fn respawn_kernel_host(slot: usize, e: &SupEntry) {
    let dead = e.dead_tid;
    let host = KERNEL_HOSTS.lock()[slot];
    let hart = SUCCESSOR_HART.get(slot).map_or(-1, |h| h.load(Ordering::Relaxed));
    let heir = host.and_then(|h| {
        azos_sched::try_task_create_affinity(h.name, h.entry, 0, h.priority, hart)
            .and_then(azos_sched::tid_for_idx)
    });
    match heir {
        Some(heir) => {
            let t = now();
            let _ = sup_respawned(slot, heir, t);
            kprintln!("[SUP] restart {}/{} of kernel host {}: successor tid={} for tid={} created \
                       {} ms after the death", e.window_n, RESTART_BURST, image_str(e.image()),
                      heir, dead, t.saturating_sub(e.died_at) / ticks_per_ms());
            record(SUP_ACTION_RESTART, e, e.restarts);
        }
        None => {
            let _ = sup_respawn_failed(slot);
            record(SUP_ACTION_RESPAWN_FAILED, e, e.restarts);
            sup_mark_recorded(slot);
            azos_records::kerr!("[SUP] restart {}/{} of kernel host {} REFUSED: no task; it stays down",
                      e.window_n, RESTART_BURST, image_str(e.image()));
        }
    }
}

/// Step 3 for a `Spawned` image: spawn it again from its path, from this
/// kernel task, and hand the successor what its predecessor held inside the
/// spawn, before it is released. A spawn that is refused before any task
/// exists (image gone, digest mismatch, no instance left, actuation gate
/// absent, safe mode) is a failure like a death: it spends budget, the next
/// attempt keeps the cooldown, and the attempt after the burst gives up. One
/// refused only because the last life's share of a CPU is still booked is
/// asked for again soon and is no failure ([`sup_respawn_waits`]).
fn respawn_spawned(slot: usize, e: &SupEntry) {
    let dead = e.dead_tid;
    let refusal = if !azos_actuation::gate::gate_installed() {
        Some("the actuation gate is not installed")
    } else if !crate::boot::safe_set::admits_row(crate::boot::row_of_image_path(e.image()).unwrap_or(b"")) {
        Some("safe mode")
    } else {
        None
    };
    let mut heir = 0u32;
    let rc = match refusal {
        Some(_) => -1,
        None => {
            let mut hook = |tid| {
                if sup_respawned(slot, tid, now()) {
                    heir = tid;
                }
            };
            azos_syscall::spawn::spawn_path_hooked(e.image(), Seat::Own, &mut hook)
        }
    };
    if rc > 0 && heir as i64 == rc {
        kprintln!("[SUP] restart {}/{} of {}: successor tid={} for tid={} spawned {} ms after \
                   the death",
                  e.window_n, RESTART_BURST, image_str(e.image()), heir, dead,
                  now().saturating_sub(e.died_at) / ticks_per_ms());
        record(SUP_ACTION_RESTART, e, e.restarts);
        return;
    }
    let is_debt = refusal.is_none() && rc == azos_abi::error::Status::Again.to_syscall_ret();
    if is_debt && sup_respawn_waits(slot, now(), policy()).is_some() {
        return;
    }
    record(SUP_ACTION_RESPAWN_FAILED, e, e.restarts);
    match sup_respawn_refused(slot, now(), policy()) {
        ExitVerdict::Restart { attempt, not_before, .. } => {
            azos_records::kwarn!("[SUP] restart {}/{} of {} REFUSED ({}): attempt {}/{} due in {} ms",
                      e.window_n, RESTART_BURST, image_str(e.image()),
                      refusal.unwrap_or("spawn refused"), attempt, RESTART_BURST,
                      not_before.saturating_sub(now()) / ticks_per_ms());
        }
        ExitVerdict::GiveUp { .. } => {
            // The give-up itself is recorded by the loop (`next_unrecorded`).
            azos_records::kerr!("[SUP] restart {}/{} of {} REFUSED ({}): budget spent, released, it \
                       stays down", e.window_n, RESTART_BURST, image_str(e.image()),
                      refusal.unwrap_or("spawn refused"));
        }
        ExitVerdict::NotSupervised | ExitVerdict::Exited { .. } | ExitVerdict::NoRestart { .. } => {}
    }
}

// ── Live update, Level 1 hooks: swap a server without draining its endpoints ──

/// How long a swap may wait in all, from its start: for the old server's calls
/// in service (after half of it they are re-presented to the successor where
/// they can be), then for a reclaim storm of the successor's Domain. Past it the
/// swap is given up and the old server stays.
#[cfg(feature = "driver-swap")]
const SWAP_LIMIT_MS: u64 = 2_000;

/// The successor `new`, not yet released, joins the Domain of `old`: from its first instruction it has the old server's table, so a
/// handle it is told for what it makes on its way in names the same thing after the flip. Two tables cannot become one later: each server
/// makes its first objects at the same slots, and one handle would name two of them. What its seed gave it goes with its own table; the
/// same row gave the old server the same handles. A refusal leaves the old server as it was.
///
/// Mutants `swap-joins-after-start`, `swap-names-unasked`.
#[cfg(feature = "driver-swap")]
fn join_domain(new: u32, old: u32, limit: &SwapLimit, nap: fn()) -> Result<(), &'static str> {
    let (Some(oi), Some(ni)) = (azos_sched::idx_for_tid(old), azos_sched::idx_for_tid(new)) else {
        return Err("a task of the swap ended");
    };
    let (Some(own), Some(joined)) = (azos_sched::tid_domain(new), azos_sched::tid_domain(old)) else {
        return Err("a task of the swap ended");
    };
    // An object both already hold cannot become one row.
    if azos_ipc::memobj::memobj_domains_share(own, joined) {
        return Err("the successor holds a memory object the old server holds");
    }
    // A storm of the successor's Domain would go on in the name of a Domain that ended.
    #[cfg(feature = "mm-reclaim")]
    let storms = limit.wait(now, nap, || crate::tasks::hold_storms(own));
    #[cfg(feature = "mm-reclaim")]
    if storms.is_none() {
        return Err("the successor's memory is still being reclaimed");
    }
    #[cfg(not(feature = "mm-reclaim"))]
    let _ = (limit, nap);
    // What both servers name stays when the old one exits, and what is the old one's own is closed then.
    azos_caps::cap::told::keep_for_successor(old, new);
    azos_caps::cap_store::reset(new);
    let Some(rings) = azos_ipc::io_ring::io_ring_rekey(new, own, joined) else {
        return Err("the old server's domain cannot take the successor's rings");
    };
    let Some(held) = azos_ipc::memobj::memobj_rekey_reserve(own, joined) else {
        return Err("the old server's domain cannot take the successor's memory");
    };
    let mut adopted = None;
    let joined_now = azos_ipc::memobj::memobj_rekey(own, joined, held, || {
        adopted = azos_sched::task_adopt_domain(new, old);
        adopted.is_some()
    });
    drop(rings);
    #[cfg(feature = "mm-reclaim")]
    drop(storms);
    if !joined_now {
        return Err("the successor's memory does not fit the old server's domain or the join was refused");
    }
    #[cfg(feature = "az-modules")]
    azos_syscall::module_ops::module_host_moved(new);
    // The successor's own Domain ended with the join: told with the MemObj lock released.
    if let Some(a) = adopted {
        a.tell();
    }
    azos_ipc::endpoint::resolve_cache::clear(oi);
    azos_ipc::endpoint::resolve_cache::clear(ni);
    Ok(())
}

/// The swap verb, for `slot` (its entry asked for it): 1) open the old
/// server's named endpoints to a successor's grant; 2) create the successor
/// from the same signed row, its endpoint grants seeded without claiming
/// anything; before its first instruction it joins the old server's Domain
/// ([`join_domain`]) and the handover begins (new calls queue, nothing is
/// delivered); 3) let the old server finish its calls in service,
/// re-presenting them to the successor halfway; 4) flip every endpoint to it
/// ([`azos_ipc::endpoint::endpoint_rebind_all`]: no drain, no new generation)
/// and make the successor the entry's task; 5) stop the old server, which is
/// no longer supervised. Any step that fails before 4 cancels: the old server
/// serves on, its queued calls delivered, the successor stopped. A death of
/// either during 4 is the entry's, charged and restarted like any other.
///
/// The successor runs from its release and must not take calls before the
/// flip: its accept finds nothing until then (the queue delivers to no one
/// during a handover). A standby protocol for state transfer is Level 2.
#[cfg(feature = "driver-swap")]
fn swap(slot: usize) {
    use azos_ipc::endpoint::{
        endpoint_handover_begin_all, endpoint_handover_in_service, endpoint_handover_represent_all,
        endpoint_rebind_all, endpoint_swap_cancel, endpoint_swap_open,
    };
    let Some(e) = sup_entry(slot) else { return };
    let limit = SwapLimit::begin(now(), azos_syscall::sleep::ms_to_ticks(SWAP_LIMIT_MS));
    let nap = || azos_syscall::sleep::sleep_ms(1);
    let old = e.tid;
    let refusal = if old == 0 || e.origin != SupOrigin::Spawned {
        Some("not a serving spawned image")
    } else if !azos_actuation::gate::gate_installed() {
        Some("the actuation gate is not installed")
    } else if !crate::boot::safe_set::admits_row(crate::boot::row_of_image_path(e.image()).unwrap_or(b"")) {
        Some("safe mode")
    } else {
        None
    };
    if let Some(why) = refusal {
        sup_swap_refused(slot);
        azos_records::kwarn!("[SUP] swap of {} REFUSED: {}", image_str(e.image()), why);
        return;
    }
    let (mut new, mut begun, mut refused) = (0u32, false, None);
    endpoint_swap_open(old);
    let rc = {
        let mut hook = |tid: u32| {
            new = tid;
            // It will serve from the old server's table, with the handles its own identical seed gave it.
            azos_caps::cap_store::inherit_handle_mask(old, tid);
            begun = sup_swap_begin(slot, tid);
            if begun {
                refused = join_domain(tid, old, &limit, nap).err();
            }
            if begun && refused.is_none() && endpoint_handover_begin_all(old, tid).is_err() {
                refused = Some("the handover was refused");
            }
        };
        azos_syscall::spawn::spawn_path_hooked(e.image(), Seat::Successor, &mut hook)
    };
    let give_up = |why: &str, new: u32| {
        let _ = endpoint_swap_cancel(old);
        let succ = sup_swap_abort(slot);
        if new != 0 || succ != 0 {
            azos_sched::scheduler::task_stop(if new != 0 { new } else { succ }, true, azos_abi::ushell::StopReason::SUPERVISOR);
        }
        azos_records::kerr!("[SUP] swap of {} (tid={}) given up: {}; the old server serves on",
                  image_str(e.image()), old, why);
    };
    if rc <= 0 || new == 0 || rc as u32 != new || !begun || refused.is_some() {
        give_up(refused.unwrap_or("the successor was not created"), new);
        return;
    }
    // 3) Quiesce.
    let mut represented = false;
    let quiet = limit.wait(now, nap, || {
        let still = matches!(sup_entry(slot), Some(x) if x.tid == old && x.successor == new);
        if !still || azos_sched::idx_for_tid(new).is_none() || azos_sched::idx_for_tid(old).is_none() {
            return Some(Err("a task of the swap ended"));
        }
        if endpoint_handover_in_service(old) == 0 {
            return Some(Ok(()));
        }
        if !represented && limit.half_gone(now()) {
            represented = true;
            let (moved, kept) = endpoint_handover_represent_all(old);
            kprintln!("[SUP] swap: {} call(s) re-presented to the successor, {} left with the old server",
                      moved, kept);
        }
        None
    });
    if let Err(why) = quiet.unwrap_or(Err("the old server's calls did not finish")) {
        give_up(why, new);
        return;
    }
    // 4) The flip. Nothing in service, nothing delivered: the queued calls'
    // capabilities are in the table both servers have.
    match sup_swap_flip(slot, now, || {
        #[cfg(all(feature = "canary-runtime", feature = "board-io"))]
        if canary!("swap-flip-kill") {
            swap_lost::stop_in_flip(new);
        }
        endpoint_rebind_all(old, new)
    }) {
        Flip::Done(n) => {
            // Calls queued during the handover wait for a server blocked in its
            // accept: the queue's wake went to the old one.
            azos_sched::wake_fast_ipc_server(new);
            kprintln!("[SUP] swap of {}: tid={} replaced by tid={} ({} endpoint(s) rebound)",
                      image_str(e.image()), old, new, n);
            // 5) The old server is nobody's: its end is not a death.
            azos_sched::scheduler::task_stop(old, true, azos_abi::ushell::StopReason::SUPERVISOR);
        }
        Flip::Back(None) => give_up("the successor ended", new),
        Flip::Back(Some(err)) => {
            azos_records::kerr!("[SUP] FAIL swap of {}: the rebind was refused after the successor joined the domain ({:?})",
                      image_str(e.image()), err);
            // Stopped like every other failure's, or it lives on,
            // unsupervised, with the server's whole authority.
            give_up("the rebind was refused", new);
        }
        // The death is charged by its exit hook. The other task goes too, and
        // the restart begins once neither is there, or with the limit.
        Flip::Lost { restarts } => {
            azos_ipc::endpoint::endpoint_swap_lost(old, new, restarts);
            for tid in [old, new] {
                if tid == old && canary!("swap-flip-old-kept") {
                    continue;
                }
                azos_sched::scheduler::task_stop(tid, true, azos_abi::ushell::StopReason::SUPERVISOR);
            }
            let gone = || [old, new].iter().all(|&tid| azos_sched::idx_for_tid(tid).is_none());
            let _ = limit.wait(now, nap, || gone().then_some(()));
            azos_records::kerr!("[SUP] swap of {} FAILED: tid={} or its successor tid={} died as it took over; {}",
                      image_str(e.image()), old, new,
                      if restarts { "a restart is due" } else { "it stays down" });
        }
    }
}

// ── The component manager's children: their deaths, restarts and give-ups ──
//
// The manager restarts its rows; the kernel keeps the receipts. A child's
// death with its endpoints held, the manager's start of a successor for a held
// row, and the manager's give-up (which releases the hold) are
// `SAFETY_DRIVER_SUPERVISOR` records under the child's topology row. The exit
// hook and the spawn path do not write to the disk: the supervisor task does
// (`flush_child_records`).

/// A record subject when the image has no topology row.
const ROW_NONE: u16 = u16::MAX;

/// The topology row named after the image of `path` (its last component).
fn row_of_image(path: &[u8]) -> u16 {
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    azos_topology::get()
        .and_then(|t| t.tasks().iter().position(|r| r.name.as_bytes() == name))
        .map_or(ROW_NONE, |i| i as u16)
}

/// The topology row of task `tid`.
fn row_of_task(tid: u32) -> u16 {
    azos_sched::task_row(tid).map_or(ROW_NONE, |r| {
        let l = r.name.iter().position(|&b| b == 0).unwrap_or(r.name.len());
        row_of_image(&r.name[..l])
    })
}

/// Records the supervisor task writes: `(action, row, count)`.
static CHILD_RECORDS: azos_sync::SpinLock<[Option<(u8, u16, u8)>; 16]> = azos_sync::SpinLock::new([None; 16]);
/// Records that did not fit [`CHILD_RECORDS`] before the supervisor wrote it.
static CHILD_RECORDS_LOST: AtomicU32 = AtomicU32::new(0);

fn defer_record(action: u8, row: u16, count: u8) {
    let queued = {
        let mut q = CHILD_RECORDS.lock();
        match q.iter_mut().find(|s| s.is_none()) {
            Some(s) => {
                *s = Some((action, row, count));
                true
            }
            None => false,
        }
    };
    if !queued {
        CHILD_RECORDS_LOST.fetch_add(1, Ordering::Relaxed);
    }
    let sup = SUP_TID.load(Ordering::Acquire);
    if sup != 0 {
        azos_sched::scheduler::wake_task_by_tid(sup, &|r| matches!(r, WaitReason::Timer(_)));
    }
}

/// The supervisor task: write what the hooks queued.
fn flush_child_records() {
    loop {
        let Some((action, row, count)) = CHILD_RECORDS.lock().iter_mut().find_map(|s| s.take()) else { break };
        record_row(action, row, count);
    }
    let lost = CHILD_RECORDS_LOST.swap(0, Ordering::Relaxed);
    if lost != 0 {
        azos_records::kerr!("[SUP] {} record(s) of the manager's children lost: the queue was full", lost);
    }
}

/// The exit hook: `tid`, a child of the manager, died and its named endpoints
/// are held for the manager's restart.
pub(crate) fn manager_child_died(tid: u32) {
    let (row, manager) = (row_of_task(tid), azos_sched::scheduler::managed_by(tid).unwrap_or(0));
    let domain = azos_sched::idx_for_tid(tid).map_or(azos_sched::domain::NONE, azos_sched::task_domain);
    let deaths = azos_sched::supervisor::sup_manager_child_died(row, domain, manager).unwrap_or(0);
    defer_record(SUP_ACTION_CHILD_DIED, row, deaths);
}

/// The spawn path: the manager started `tid`. A successor of a held row is
/// a restart.
pub(crate) fn manager_child_started(tid: u32) {
    let row = row_of_task(tid);
    if let Some(n) = azos_sched::supervisor::sup_manager_child_started(row) {
        defer_record(SUP_ACTION_RESTART, row, n);
    }
}

/// `DOMAIN_SUP_GIVE_UP`: the manager `caller` will not restart the row whose
/// task ran in Domain `dead` (the key of the handle the call named). Its held
/// endpoints are released (a call on them answers `Stale` from now on) and the
/// give-up is recorded. 0, or `NotFound` when that Domain's task holds nothing
/// the caller spawned.
pub(crate) fn manager_gives_up(caller: u32, dead: u32) -> i64 {
    let Some((row, restarts)) = azos_sched::supervisor::sup_manager_gives_up(caller, dead) else {
        return azos_abi::error::Status::NotFound.to_syscall_ret();
    };
    let freed = release_row_endpoints(row);
    kprintln!("[SUP] the manager gave up row {}: {} held endpoint(s) released", row, freed);
    defer_record(SUP_ACTION_GAVE_UP, row, restarts);
    0
}

/// Free the named endpoints row `row` serves that no task serves now.
fn release_row_endpoints(row: u16) -> usize {
    use azos_ipc::endpoint::{destroy_ref_as, endpoint_ref_by_name, UNCLAIMED};
    let Some(t) = azos_topology::get() else { return 0 };
    let Some(spec) = t.tasks().get(row as usize) else { return 0 };
    let mut n = 0;
    for c in t.caps_of(spec) {
        if c.kind != azos_abi::cap::CapKind::Endpoint || !c.perms.contains(azos_abi::cap::CapPerms::READ) {
            continue;
        }
        let Some(name) = azos_topology::types::endpoint_target(c) else { continue };
        let Some(r) = endpoint_ref_by_name(name) else { continue };
        if destroy_ref_as(r, UNCLAIMED).is_ok() {
            n += 1;
        }
    }
    n
}

// ── Block devices that stop answering ───────────────────────────────────────

/// `Rule::BlockTimeout` / `Rule::NetTimeout` subject when no `[device.*]` row
/// names the device (a board's SD card or a USB disk, whose rows are not the
/// QEMU names).
const BLOCK_NO_ROW: u32 = u32::MAX;

/// The topology row of the boot block device: the `[device.*]` row the QEMU
/// images name `virtio-blk`, `nvme` or `ahci`.
fn block_device_row() -> u32 {
    azos_topology::get()
        .and_then(|t| t.devices().iter().position(|d| matches!(d.name.as_bytes(), b"virtio-blk" | b"nvme" | b"ahci")))
        .map_or(BLOCK_NO_ROW, |i| i as u32)
}

/// Where the block request layer reports a command that did not complete in
/// time and a device it found dead (`azos_drv_block::queue::set_timeout_sink`,
/// registered by [`register_block_sink`]): the `Rule::BlockTimeout` decision
/// record (`sector`, `waited_ms`, `action` 3 failed the request / 4 took the
/// device offline; the driver's own reset and latch are 2, 5 and 6,
/// [`device_timeout_sink`]) and a line on the console.
///
/// The verdict is `Deny`, the ring only: a `Refuse` is a durable receipt, and
/// the durable sink is a block write on the device that just stopped
/// answering, from inside the request layer's own reap. The supervisor task
/// is not asked to act: every block device is kernel-placed today and its
/// driver has already reset the controller (or latched itself dead, its
/// resets spent), and no ring-3 block driver exists whose restart this could
/// request (`driver_request_stop` of a supervised block host would, the day
/// one is added).
pub(crate) fn block_timeout_sink(action: azos_drv_block::queue::TimeoutAction, sector: u64, waited_ms: u64) {
    azos_decision::record(
        azos_decision::Rule::BlockTimeout,
        azos_decision::Verdict::Deny,
        block_device_row(),
        [sector, waited_ms, action as u64],
    );
    match action {
        azos_drv_block::queue::TimeoutAction::Failed => {
            azos_records::kerr!("[BLK] command at sector {} timed out after {} ms: request failed", sector, waited_ms)
        }
        azos_drv_block::queue::TimeoutAction::Offline => {
            azos_records::kerr!("[BLK] device is dead (found at sector {}): offline, every request fails", sector)
        }
    }
}

/// The topology row of the device a driver names (`[device.<name>]`), or
/// [`BLOCK_NO_ROW`] when the image has none (a board whose rows are not the
/// QEMU names).
fn device_row(name: &str) -> u32 {
    azos_topology::get()
        .and_then(|t| t.devices().iter().position(|d| d.name.as_bytes() == name.as_bytes()))
        .map_or(BLOCK_NO_ROW, |i| i as u32)
}

/// Where a kernel-placed block, network or USB host driver reports what the
/// device timeout policy did (`azos_drv_api::recovery::set_sink`): reset the
/// device (action 2), latched it dead with its resets spent (5), or found the
/// reset did not bring it back (6). The `Rule::BlockTimeout` record (`sector`,
/// `waited_ms`, `action`), the `Rule::NetTimeout` one (`pending`, `waited_ms`,
/// `action`) or the `Rule::UsbHostFault` one (`cause_trb`, `waited_ms`,
/// `action`), subject the device's topology row, and a console line. `Deny`, the ring only, for the reason [`block_timeout_sink`] gives:
/// the durable sink may be the very disk that just timed out.
pub(crate) fn device_timeout_sink(
    class: azos_drv_api::recovery::Class,
    device: &'static str,
    action: azos_drv_api::recovery::Action,
    detail: u64,
    waited_ms: u64,
) {
    use azos_drv_api::recovery::{Action, Class};
    let rule = match class {
        Class::Block => azos_decision::Rule::BlockTimeout,
        Class::Net => azos_decision::Rule::NetTimeout,
        Class::Usb => azos_decision::Rule::UsbHostFault,
    };
    azos_decision::record(rule, azos_decision::Verdict::Deny, device_row(device), [detail, waited_ms, action as u64]);
    let tag = match class {
        Class::Block => "BLK",
        Class::Net => "NET",
        Class::Usb => "USB",
    };
    // A USB host controller's own error (`azos_usb::xhci::Fault`, the second
    // byte of `detail`: 2 host system error, 3 host controller error).
    let reported = match (class, detail >> 8) {
        (Class::Usb, 2) => Some("a host system error"),
        (Class::Usb, 3) => Some("a host controller error"),
        _ => None,
    };
    match (action, reported) {
        (Action::Reset, Some(e)) => {
            azos_records::kerr!("[{}] {} reported {}: device reset, back in service", tag, device, e)
        }
        (Action::Latched, Some(e)) => {
            azos_records::kerr!("[{}] {} reported {} with its resets spent: latched dead until reboot", tag, device, e)
        }
        (Action::Reset, None) => {
            azos_records::kerr!("[{}] {} timed out after {} ms: device reset, back in service", tag, device, waited_ms)
        }
        (Action::Latched, None) => {
            azos_records::kerr!("[{}] {} timed out again after {} ms with its resets spent: latched dead until reboot", tag, device, waited_ms)
        }
        (Action::ResetFailed, _) => {
            azos_records::kerr!("[{}] {}: the reset after a timeout did not bring it back: latched dead until reboot", tag, device)
        }
    }
}

/// Route the block layer's timeout reports to [`block_timeout_sink`], and the
/// device timeout policy's to [`device_timeout_sink`]. Called once at boot, on
/// every boot (the supervisor task is not).
pub(crate) fn register_block_sink() {
    azos_drv_block::queue::set_timeout_sink(block_timeout_sink);
    azos_drv_api::recovery::set_sink(device_timeout_sink);
}

/// A record of the supervised image of `e`, under its topology row.
fn record(action: u8, e: &SupEntry, count: u8) {
    record_row(action, row_of_image(e.image()), count);
}

fn record_row(action: u8, row: u16, count: u8) {
    let _ = log_safety_violation_durable(SAFETY_DRIVER_SUPERVISOR, action, sup_record_detail(row, count));
}

fn image_str(b: &[u8]) -> &str {
    core::str::from_utf8(b).unwrap_or("?")
}

// ── sup-smoke: the component manager's restart limit, on a driver ──────────

#[cfg(feature = "sup-smoke")]
pub(crate) fn start_smoke() {
    // Any hart: the row also boots one.
    azos_sched::task_create_affinity("sup-smoke", smoke::run, 0,
                                         azos_sched::DEFAULT_PRIORITY, -1);
}

/// The ring-3 INA219 host (`INADRV.ELF` on `endpoint.powermon`), a
/// `start = true` row of the component manager, stopped by force (exit 137)
/// under the manager's restart limit: Kconfig `SUP_RESTART_BURST` restarts
/// within `SUP_RESTART_INTERVAL_S`, the symbols this file's policy reads too.
///
/// Kills 1..=burst: a task other than the dead one must serve the endpoint and
/// answer a read within `BACK_WITHIN_MS`, and a call through the
/// capability the smoke took before the first kill must reach it: the kernel
/// holds a dead child's named endpoint (slot and generation) for the
/// successor the manager starts (`console_mode::manager_restarts`). The kill
/// after the burst: nothing may serve the endpoint or answer for
/// `DOWN_FOR_MS`, and the held capability is refused, not left waiting; the
/// manager's give-up (`DOMAIN_SUP_GIVE_UP`) then releases the endpoint, and
/// the flight recorder holds, under INADRV.ELF's topology row, burst + 1
/// deaths, burst restarts and one give-up. Then the manager itself is
/// stopped: the kernel restarts it ([`spawn_supervised`]) and its successor
/// starts a new host. The manager's own lines (`[compmgr] restart INADRV.ELF ...
/// attempt=N`, `[compmgr] give-up INADRV.ELF`) are the gate row's to check.
///
/// `sup-window-smoke` (built, kernel and COMPMGR.ELF, with a short
/// `SUP_RESTART_INTERVAL_S`): kill, wait the interval out, kill again; both
/// must be served again, and the row checks that the manager counted the
/// second restart as attempt 1 of a fresh window.
///
/// Verdict lines `[SUP] PASS ...` / `[SUP] FAIL ...`. Only a manager that does
/// not restart its rows prints `[SUP] FAIL not restarted after kill 1`
/// (`supall-canary`); only a kernel that frees a dying child's named
/// endpoints prints `[SUP] FAIL kill 1: the capability taken before the kills
/// is refused` (runtime canary `manager-hold-skip`).
#[cfg(feature = "sup-smoke")]
mod smoke {
    use super::*;
    use azos_abi::cap::HandleWord;
    use azos_devif::powermon::ENDPOINT_NAME;
    use azos_devif::{PowerMonCall as _, PowerMonClient};
    use azos_syscall::kcall::{self, KernelEndpoint, KernelNamed, Purpose};

    /// How long the host may take to be serving at boot (the launcher reads
    /// the manager's ELF off FAT32, and the manager starts the driver).
    const SETUP_MS: u64 = 60_000;
    /// How long a killed host may take to answer again (TCG, loaded host, the
    /// manager's poll and its restart cooldown).
    const BACK_WITHIN_MS: u64 = 20_000;
    /// How long the host must stay down after the kill past the burst: more
    /// than the manager's cooldown, so a restart it should not make is seen.
    #[cfg(not(feature = "sup-window-smoke"))]
    const DOWN_FOR_MS: u64 = 3_000;
    const STEP_MS: u64 = 5;

    fn sleep_ms(ms: u64) {
        let end = now() + ms * ticks_per_ms();
        while now() < end {
            azos_sched::task_block(WaitReason::Timer(end));
        }
    }

    fn ms_since(t: u64) -> u64 {
        now().saturating_sub(t) / ticks_per_ms()
    }

    /// The task serving the endpoint now.
    fn host() -> Option<u32> {
        crate::powermon::ring3_host_tid()
    }

    /// The call's own deadline: longer than any reservation a ring-3 host holds
    /// (an admitted call must leave the server its whole deadline).
    const CALL_BOUND_MS: u64 = 1_000;

    /// A call by the endpoint's name that gives up after `CALL_BOUND_MS`.
    struct Bounded;

    impl azos_devif::Transport for Bounded {
        fn call(&self, msg: &mut azos_devif::MsgDesc) -> azos_devif::IdlResult {
            let now = azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ);
            msg.deadline = now + CALL_BOUND_MS * 1_000_000;
            KernelNamed(ENDPOINT_NAME.as_bytes(), Purpose::Observe).call(msg)
        }
    }

    /// A read through the endpoint's name.
    fn answers() -> bool {
        matches!(PowerMonClient::new(Bounded).stats(), Ok(o) if o.is_ok())
    }

    /// A call through the capability `h`, held since before the first kill.
    fn held_answers(h: HandleWord) -> bool {
        matches!(PowerMonClient::new(KernelEndpoint(h)).stats(), Ok(o) if o.is_ok())
    }

    /// A task other than `not` serves the endpoint and answers, within `ms`.
    fn serving(not: u32, ms: u64) -> Option<u32> {
        let t0 = now();
        loop {
            if let Some(t) = host().filter(|&t| t != not) {
                if answers() {
                    return Some(t);
                }
            }
            if ms_since(t0) > ms {
                return None;
            }
            sleep_ms(STEP_MS);
        }
    }

    /// Stop the host by force and wait until it no longer serves. The dead
    /// TID, or `None` with a `[SUP] FAIL` printed.
    fn kill(step: u32) -> Option<u32> {
        let Some(victim) = host() else {
            kprintln!("[SUP] FAIL kill {}: no INA219 host to stop", step);
            return None;
        };
        azos_sched::scheduler::task_stop(victim, true, azos_abi::ushell::StopReason::SUPERVISOR);
        let t0 = now();
        while host() == Some(victim) {
            if ms_since(t0) > BACK_WITHIN_MS {
                kprintln!("[SUP] FAIL kill {}: tid={} asked to stop, still serving after {} ms",
                          step, victim, BACK_WITHIN_MS);
                return None;
            }
            sleep_ms(1);
        }
        Some(victim)
    }

    /// Kill `step`, which must be restarted: the successor's TID and the ms
    /// from the death to its first answer, or `None` with a FAIL printed.
    fn kill_and_back(step: u32, h: HandleWord) -> Option<(u32, u32, u64)> {
        let victim = kill(step)?;
        let t0 = now();
        let Some(heir) = serving(victim, BACK_WITHIN_MS) else {
            kprintln!("[SUP] FAIL not restarted after kill {}: tid={} stopped, no host answered \
                       within {} ms", step, victim, BACK_WITHIN_MS);
            return None;
        };
        let back = ms_since(t0);
        if !held_answers(h) {
            kprintln!("[SUP] FAIL kill {}: the capability taken before the kills is refused by \
                       tid={}", step, heir);
            return None;
        }
        kprintln!("[SUP] kill {}: tid={} died -> tid={} serving after {} ms; the held capability \
                   reaches it", step, victim, heir, back);
        Some((victim, heir, back))
    }

    pub(super) fn run(_: usize) {
        let Some(t0) = serving(0, SETUP_MS) else {
            kprintln!("[SUP] FAIL setup: the INA219 host {:?} is not serving within {} ms",
                      host(), SETUP_MS);
            return;
        };
        let Some(h) = kcall::endpoint_handle(ENDPOINT_NAME.as_bytes()).filter(|&h| held_answers(h)) else {
            kprintln!("[SUP] FAIL setup: no capability on endpoint.{} that answers", ENDPOINT_NAME);
            return;
        };
        kprintln!("[SUP] INA219 host tid={} serving; restart limit {} within {} s",
                  t0, RESTART_BURST, RESTART_INTERVAL_S);
        #[cfg(feature = "sup-window-smoke")]
        window(h);
        #[cfg(not(feature = "sup-window-smoke"))]
        if canary!("sup-manager-spent") {
            manager_spent();
        } else {
            budget(h);
        }
    }

    /// Every restart of the manager used up, then one more death: the machine's own answer (`MANAGER_LOST_*`).
    /// A machine that resets prints no verdict here: the row reads the boot after it.
    #[cfg(not(feature = "sup-window-smoke"))]
    fn manager_spent() {
        for _ in 0..RESTART_BURST {
            if manager_restarted().is_none() { return }
        }
        let mut path = [0u8; azos_sched::supervisor::SUP_IMAGE_MAX];
        let n = manager_path(&mut path);
        let Some(last) = current_tid(&path[..n]) else {
            kprintln!("[SUP] FAIL manager spent: it is not supervised by the kernel");
            return;
        };
        kprintln!("[SUP] {} restarts of the manager spent: tid={} stopped for the last time", RESTART_BURST, last);
        azos_sched::scheduler::task_stop(last, true, azos_abi::ushell::StopReason::SUPERVISOR);
        let t0 = now();
        while !azos_actuation::estop::safe_mode_active() {
            if ms_since(t0) > SETUP_MS {
                kprintln!("[SUP] FAIL manager spent: neither safe mode nor a reset within {} ms", SETUP_MS);
                return;
            }
            sleep_ms(20);
        }
        if !azos_actuation::estop::estop_is_active() {
            kprintln!("[SUP] FAIL manager spent: safe mode with the actuators free");
            return;
        }
        // Safe mode starts no ring-3 program: the manager stays down.
        sleep_ms(DOWN_FOR_MS);
        match current_tid(&path[..n]).filter(|&t| t != last) {
            Some(t) => kprintln!("[SUP] FAIL manager spent: tid={} was started in safe mode", t),
            None => kprintln!("[SUP] PASS manager spent: {} restarts, then safe mode with the e-stop latched", RESTART_BURST),
        }
    }

    /// `/fat/COMPMGR.ELF`, and its length.
    #[cfg(not(feature = "sup-window-smoke"))]
    fn manager_path(path: &mut [u8; azos_sched::supervisor::SUP_IMAGE_MAX]) -> usize {
        const DIR: &[u8] = b"/fat/";
        let name = azos_topology::builder::TASK_COMPMGR_IMAGE;
        let n = DIR.len() + name.len();
        path[..DIR.len()].copy_from_slice(DIR);
        path[DIR.len()..n].copy_from_slice(name);
        n
    }

    /// Kills 1..=burst restarted, the next one final.
    #[cfg(not(feature = "sup-window-smoke"))]
    fn budget(h: HandleWord) {
        let mut back = [0u64; azos_sched::supervisor::SUP_BURST_MAX];
        for step in 1..=RESTART_BURST as u32 {
            let Some((_, _, ms)) = kill_and_back(step, h) else { return };
            back[step as usize - 1] = ms;
        }
        let last = RESTART_BURST as u32 + 1;
        let Some(victim) = kill(last) else { return };
        let t0 = now();
        let mut refused = 0u32;
        while ms_since(t0) < DOWN_FOR_MS {
            if let Some(t) = host() {
                kprintln!("[SUP] FAIL restarted past the limit: tid={} serves after kill {}", t, last);
                return;
            }
            if answers() || held_answers(h) {
                kprintln!("[SUP] FAIL restarted past the limit: a read was answered after kill {}", last);
                return;
            }
            refused += 1;
            sleep_ms(100);
        }
        kprintln!("[SUP] kill {}: tid={} died past the limit: no host and {} reads refused over \
                   {} ms", last, victim, refused, DOWN_FOR_MS);
        // The manager's give-up released the hold: the endpoint is gone.
        let t1 = now();
        while azos_ipc::endpoint::endpoint_ref_by_name(ENDPOINT_NAME.as_bytes()).is_some() {
            if ms_since(t1) > BACK_WITHIN_MS {
                kprintln!("[SUP] FAIL give-up: endpoint.{} still held {} ms after kill {}",
                          ENDPOINT_NAME, BACK_WITHIN_MS, last);
                return;
            }
            sleep_ms(20);
        }
        let burst = RESTART_BURST as u32;
        let want = (burst + 1, burst, 1);
        let row = row_of_image(azos_topology::builder::TASK_INADRV_IMAGE);
        let t2 = now();
        let got = loop {
            let _ = azos_actuation::logger::logger_flush();
            let got = count_records(row);
            if got == want || ms_since(t2) > BACK_WITHIN_MS {
                break got;
            }
            sleep_ms(100);
        };
        if got != want {
            kprintln!("[SUP] FAIL flight recorder, row {}: {} death(s), {} restart(s), {} give-up(s) \
                       recorded, want {}, {} and 1", row, got.0, got.1, got.2, want.0, want.1);
            return;
        }
        let Some(m) = manager_restarted() else { return };
        let s = &mut back[..RESTART_BURST as usize];
        s.sort_unstable();
        kprintln!("[SUP] PASS budget {}: {} restarts served, the kill past them stays down and its \
                   hold is released; recorded {} deaths, {} restarts and the give-up; the manager \
                   restarted by the kernel serves it again after {} ms; death -> first answer \
                   {} / {} / {} ms min/median/max",
                  RESTART_BURST, RESTART_BURST, want.0, want.1, m, s[0], s[s.len() / 2], s[s.len() - 1]);
    }

    /// `SAFETY_DRIVER_SUPERVISOR` records of topology row `row` in THIS
    /// session's file: (deaths, restarts, give-ups).
    #[cfg(not(feature = "sup-window-smoke"))]
    fn count_records(row: u16) -> (u32, u32, u32) {
        use azos_actuation::logger as lg;
        let (mut d, mut r, mut g) = (0u32, 0u32, 0u32);
        let mut path = [0u8; 17];
        lg::make_log_path(lg::logger_current_serial(), &mut path);
        let Ok(vol) = azos_fs::fat32_mount_volume() else { return (0, 0, 0) };
        let Ok(file) = azos_fs::fat32_open(vol, &path, azos_fs::open_flags::READ) else { return (0, 0, 0) };
        let mut hdr = [0u8; lg::LOG_FILE_HEADER_BYTES];
        let _ = azos_fs::fat32_read(file, &mut hdr);
        loop {
            let mut raw = [0u8; lg::LOG_RECORD_SIZE];
            match azos_fs::fat32_read(file, &mut raw) {
                Ok(n) if n == lg::LOG_RECORD_SIZE => {
                    let rec = lg::LogRecord::decode(&raw);
                    let detail = u32::from_le_bytes([rec.payload[4], rec.payload[5], rec.payload[6], rec.payload[7]]);
                    if rec.kind == lg::LOG_EVT_SAFETY_VIOLATION
                        && rec.payload[0] == SAFETY_DRIVER_SUPERVISOR
                        && (detail >> 16) as u16 == row
                    {
                        match rec.payload[1] {
                            SUP_ACTION_CHILD_DIED => d += 1,
                            SUP_ACTION_RESTART => r += 1,
                            SUP_ACTION_GAVE_UP => g += 1,
                            _ => {}
                        }
                    }
                }
                _ => break,
            }
        }
        let _ = azos_fs::fat32_close(file);
        (d, r, g)
    }

    /// The component manager itself, which only the kernel restarts
    /// ([`spawn_supervised`]): stopped by force, a successor must start, and
    /// with it a new INA219 host that answers a capability taken on its
    /// endpoint. Its wake must follow the dead manager's teardown
    /// ([`EARLY_SUP_WAKES`]). The ms from the kill to the host's first answer,
    /// or `None` with a FAIL printed.
    #[cfg(not(feature = "sup-window-smoke"))]
    fn manager_restarted() -> Option<u64> {
        let mut path = [0u8; azos_sched::supervisor::SUP_IMAGE_MAX];
        let n = manager_path(&mut path);
        let Some(old) = current_tid(&path[..n]) else {
            kprintln!("[SUP] FAIL manager: {} is not supervised by the kernel", image_str(&path[..n]));
            return None;
        };
        azos_sched::scheduler::task_stop(old, true, azos_abi::ushell::StopReason::SUPERVISOR);
        let t0 = now();
        let back = loop {
            let mgr = current_tid(&path[..n]).filter(|&t| t != old);
            if mgr.is_some() && host().is_some() && answers() {
                break ms_since(t0);
            }
            if ms_since(t0) > SETUP_MS {
                kprintln!("[SUP] FAIL manager: tid={} killed, manager {:?} and no INA219 host \
                           serving within {} ms", old, mgr, SETUP_MS);
                return None;
            }
            sleep_ms(20);
        };
        if !kcall::endpoint_handle(ENDPOINT_NAME.as_bytes()).is_some_and(held_answers) {
            kprintln!("[SUP] FAIL manager: the new host does not answer a capability on endpoint.{}",
                      ENDPOINT_NAME);
            return None;
        }
        let early = EARLY_SUP_WAKES.load(Ordering::Relaxed);
        if early != 0 {
            kprintln!("[SUP] FAIL the supervisor was woken {} time(s) while the dead manager still \
                       held its address space", early);
            return None;
        }
        Some(back)
    }

    /// A restart older than the interval no longer counts.
    #[cfg(feature = "sup-window-smoke")]
    fn window(h: HandleWord) {
        if RESTART_INTERVAL_S > 30 {
            kprintln!("[SUP] FAIL window smoke needs SUP_RESTART_INTERVAL_S <= 30, built with {}",
                      RESTART_INTERVAL_S);
            return;
        }
        let Some(_) = kill_and_back(1, h) else { return };
        let t1 = now();
        sleep_ms((RESTART_INTERVAL_S + 2) * 1000);
        let Some((_, heir, _)) = kill_and_back(2, h) else { return };
        kprintln!("[SUP] PASS window: kill 2 {} ms after the first restart (interval {} s) \
                   served by tid={}", ms_since(t1), RESTART_INTERVAL_S, heir);
    }
}

// ── supall-smoke: the gate row ──────────────────────────────────────

#[cfg(feature = "supall-smoke")]
pub(crate) fn start_supall_smoke() {
    azos_sched::task_create_affinity("supall-smoke", supall::run, 0,
                                         azos_sched::DEFAULT_PRIORITY, 1);
}

#[cfg(feature = "hung-smoke")]
pub(crate) fn start_hung_smoke() {
    azos_sched::task_create_affinity("hung-smoke", hung_act::run, 0,
                                         azos_sched::DEFAULT_PRIORITY, -1);
}

/// See [`hung_act::setup_from_cmdline`]. `early_main`.
#[cfg(feature = "hung-smoke")]
pub(crate) fn hung_setup_from_cmdline(read: impl FnOnce(&mut [u8]) -> Option<usize>) {
    hung_act::setup_from_cmdline(read);
}

/// The hung-task detector's action, end to end (Kconfig `HUNG_ACTION`, the
/// watchdog's own pass, no test hook in between). The ring-3 buzzer driver is
/// hung: pinned to a CPU a kernel task keeps busy above it, it neither accepts
/// nor answers. A client calls it with no deadline. After `HUNG_TASK_TIMEOUT_MS`
/// the sys-wdt pass reports the call and the configured action must follow:
/// restart (the driver is stopped and the component manager brings a new one up),
/// safe stop (the e-stop latches) or none (nothing of either). Verdict line
/// `[HUNGACT] PASS` or `[HUNGACT] FAIL`; the gate row builds the kernel with the
/// action under test (`hung_row`). Runtime canary `canary=hung-action-skip`:
/// the report is made and the action is not run.
#[cfg(feature = "hung-smoke")]
mod hung_act {
    use super::*;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    /// How long the driver may take to serve. The gate row gives it as `hung_setup_s=`, a part of its own timeout, so a slow host gets both.
    static SETUP_S: AtomicU32 = AtomicU32::new(60);

    pub(super) fn setup_from_cmdline(read: impl FnOnce(&mut [u8]) -> Option<usize>) {
        let mut line = [0u8; azos_limits::KERNEL_CMDLINE_MAX as usize];
        let n = read(&mut line).unwrap_or(0).min(line.len());
        let asked = line[..n].split(|&b| b == b' ').find_map(|w| w.strip_prefix(b"hung_setup_s="));
        if let Some(s) = asked.and_then(|w| core::str::from_utf8(w).ok()).and_then(|w| w.parse().ok()) {
            SETUP_S.store(s, Ordering::Relaxed);
        }
    }

    /// The report plus the action, with the watchdog's 500 ms pass and a loaded host.
    const ACT_WITHIN_MS: u64 = 20_000;

    static HOGGING: AtomicBool = AtomicBool::new(false);
    static CALLING: AtomicBool = AtomicBool::new(false);
    static FREE: AtomicBool = AtomicBool::new(false);

    fn sleep_ms(ms: u64) {
        let end = now() + ms * ticks_per_ms();
        while now() < end {
            azos_sched::task_block(WaitReason::Timer(end));
        }
    }

    /// A task other than `not` serves `endpoint.buzzer` and answers, within `ms`.
    fn buzzer_serving(not: u32, ms: u64) -> Option<u32> {
        let t0 = now();
        loop {
            if let Some(t) = crate::buzzer::driver_tid() {
                if t != not && crate::buzzer::buzzer_off() {
                    return Some(t);
                }
            }
            if now() - t0 > ms * ticks_per_ms() {
                return None;
            }
            sleep_ms(20);
        }
    }

    /// Keeps the driver's CPU until the driver is told to end, which it can only do there, or the check is over.
    fn hog(_: usize) {
        HOGGING.store(true, Ordering::SeqCst);
        while !FREE.load(Ordering::SeqCst) && !azos_sched::scheduler::forced_stop_pending() {
            core::hint::spin_loop();
        }
    }

    /// Calls the driver and waits for as long as it takes.
    fn client(_: usize) {
        CALLING.store(true, Ordering::SeqCst);
        let _ = crate::buzzer::buzzer_off();
    }

    /// The CPU the watchdog's pass runs on, and another one.
    fn cpus() -> Option<(usize, usize)> {
        let n = azos_percpu::nr_cpu_ids();
        let wdt = (0..azos_sched::MAX_TASKS)
            .filter_map(azos_sched::scheduler::task_row_at)
            .find(|r| r.name.starts_with(b"sys-wdt"))
            .and_then(|r| usize::try_from(azos_sched::task_cpu_affinity(r.tid)?).ok())?;
        (0..n).rev().find(|&c| c != wdt).map(|c| (wdt, c))
    }

    /// Every CPU but the driver's is left to the rest of the system, this task and the client on the watchdog's.
    fn hang(driver: u32) -> Result<(), &'static str> {
        let (kept, taken) = cpus().ok_or("the watchdog has no CPU of its own, or there is one CPU")?;
        azos_sched::scheduler::set_task_cpu_affinity(azos_sched::current_task_tid(), kept as i8);
        sleep_ms(5);
        azos_sched::scheduler::set_task_cpu_affinity(driver, taken as i8);
        azos_sched::task_create_affinity("hung-hog", hog, 0, azos_sched::RT_PRIORITY_THRESHOLD - 1, taken as i8);
        until(&HOGGING).then_some(()).ok_or("the driver's CPU was never taken")?;
        azos_sched::task_create_affinity("hung-client", client, 0, azos_sched::DEFAULT_PRIORITY, kept as i8);
        until(&CALLING).then_some(()).ok_or("the client never called")
    }

    fn until(flag: &AtomicBool) -> bool {
        let t0 = now();
        while !flag.load(Ordering::SeqCst) {
            if now() - t0 > ACT_WITHIN_MS * ticks_per_ms() {
                return false;
            }
            sleep_ms(5);
        }
        true
    }

    pub(super) fn run(_: usize) {
        if canary!("hung-action-skip") {
            azos_actuation::sys_wdt::canary_skip_action();
        }
        let setup_s = SETUP_S.load(Ordering::Relaxed);
        let Some(b0) = buzzer_serving(0, u64::from(setup_s) * 1_000) else {
            kprintln!("[HUNGACT] FAIL setup: buzzer not serving within {} s", setup_s);
            return;
        };
        if let Err(why) = hang(b0) {
            FREE.store(true, Ordering::SeqCst);
            kprintln!("[HUNGACT] FAIL setup: {}", why);
            return;
        }
        kprintln!("[HUNGACT] a client calls the hung buzzer tid={}; action {:?}", b0, azos_actuation::sys_wdt::HUNG_ACTION);
        let t1 = now();
        let within = |ms: u64| now() - t1 <= ms * ticks_per_ms();
        let passed = match azos_actuation::sys_wdt::HUNG_ACTION {
            azos_actuation::sys_wdt::HungAction::Restart => {
                while within(ACT_WITHIN_MS) && crate::buzzer::driver_tid() == Some(b0) {
                    sleep_ms(10);
                }
                match buzzer_serving(b0, ACT_WITHIN_MS) {
                    Some(b1) => {
                        kprintln!("[HUNGACT] driver tid={} stopped, tid={} serving again", b0, b1);
                        true
                    }
                    None => {
                        kprintln!("[HUNGACT] driver tid={} not stopped and replaced within {} ms", b0, ACT_WITHIN_MS);
                        false
                    }
                }
            }
            azos_actuation::sys_wdt::HungAction::SafeStop => {
                while within(ACT_WITHIN_MS) && !azos_actuation::estop::estop_is_active() {
                    sleep_ms(10);
                }
                azos_actuation::estop::estop_is_active()
            }
            azos_actuation::sys_wdt::HungAction::None => {
                sleep_ms(ACT_WITHIN_MS / 4);
                crate::buzzer::driver_tid() == Some(b0) && !azos_actuation::estop::estop_is_active()
            }
        };
        FREE.store(true, Ordering::SeqCst);
        if passed {
            kprintln!("[HUNGACT] PASS: action {:?} done", azos_actuation::sys_wdt::HUNG_ACTION);
        } else {
            kprintln!("[HUNGACT] FAIL: action {:?} not done", azos_actuation::sys_wdt::HUNG_ACTION);
        }
    }
}

/// The ring-3 host of the buzzer, the one driver whose row moves between
/// hosts, killed under the component manager's supervision (its row is the
/// manager's like any `start = true` row; the placement controller only
/// routes calls to it).
///
/// The buzzer is stopped once (a forced stop, the kernel's kill): a new task
/// must own `endpoint.buzzer` and answer `buzzer_off` through it.
///
/// Every verdict that is not a pass prints `[SUPALL] FAIL`; the one only a
/// manager that does not restart what it started prints is
/// `[SUPALL] FAIL buzzer not restarted` (`supall-canary`: the manager is
/// shown every row as `restart = no`).
#[cfg(feature = "supall-smoke")]
mod supall {
    use super::*;

    /// How long the driver may take to be serving at boot (the launcher reads
    /// the manager's ELF off FAT32 after the volume is mounted, and the
    /// manager starts the buzzer).
    const SETUP_MS: u64 = 60_000;
    /// How long a killed driver may take to answer again (TCG, loaded host,
    /// the manager's poll and its restart cooldown).
    const BACK_WITHIN_MS: u64 = 20_000;

    fn sleep_ms(ms: u64) {
        let end = now() + ms * ticks_per_ms();
        while now() < end {
            azos_sched::task_block(WaitReason::Timer(end));
        }
    }

    /// The buzzer's [`serving`]: a task other than `not` serves
    /// `endpoint.buzzer` and answers `buzzer_off`, within `ms`.
    fn buzzer_serving(not: u32, ms: u64) -> Option<u32> {
        let t0 = now();
        loop {
            if let Some(t) = crate::buzzer::driver_tid() {
                if t != not && crate::buzzer::buzzer_off() {
                    return Some(t);
                }
            }
            if now() - t0 > ms * ticks_per_ms() {
                return None;
            }
            sleep_ms(20);
        }
    }

    /// Stop the buzzer's ring-3 host (a forced stop) and wait until it no
    /// longer serves the endpoint. The dead TID, or `None` with a
    /// `[SUPALL] FAIL` printed.
    fn kill_buzzer(step: u32) -> Option<u32> {
        let Some(victim) = crate::buzzer::driver_tid() else {
            kprintln!("[SUPALL] FAIL buzzer kill {}: no driver to stop", step);
            return None;
        };
        azos_sched::scheduler::task_stop(victim, true, azos_abi::ushell::StopReason::SUPERVISOR);
        let t0 = now();
        loop {
            if crate::buzzer::driver_tid() != Some(victim) {
                return Some(victim);
            }
            if now() - t0 > BACK_WITHIN_MS * ticks_per_ms() {
                kprintln!("[SUPALL] FAIL buzzer kill {}: tid={} asked to stop, still serving after \
                           {} ms", step, victim, BACK_WITHIN_MS);
                return None;
            }
            sleep_ms(2);
        }
    }

    pub(super) fn run(_: usize) {
        let Some(b0) = buzzer_serving(0, SETUP_MS) else {
            kprintln!("[SUPALL] FAIL setup: buzzer {:?} not serving within {} ms",
                      crate::buzzer::driver_tid(), SETUP_MS);
            return;
        };
        kprintln!("[SUPALL] buzzer tid={} serving", b0);

        // One kill, one restart.
        let Some(v) = kill_buzzer(1) else { return };
        let t0 = now();
        let Some(b1) = buzzer_serving(v, BACK_WITHIN_MS) else {
            kprintln!("[SUPALL] FAIL buzzer not restarted: tid={} killed, no new driver answered \
                       within {} ms", v, BACK_WITHIN_MS);
            return;
        };
        kprintln!("[SUPALL] buzzer: tid={} killed -> tid={} answering after {} ms",
                  v, b1, (now() - t0) / ticks_per_ms());
        kprintln!("[SUPALL] PASS: buzzer killed and restarted by the component manager");
    }
}

/// The `restart-smoke` task (see [`restart`]).
#[cfg(feature = "restart-smoke")]
pub(crate) fn start_restart_smoke() {
    azos_sched::task_create_affinity("restart-smoke", restart::run, 0,
                                         azos_sched::DEFAULT_PRIORITY, 1);
}

/// The topology row key `restart`, honoured by the component manager (which
/// reads it from its `inspect.components` view). The drv disk's ring-3 buzzer driver,
/// the one driver whose row moves between hosts, under the `restart-smoke`
/// topology: BUZZDRV.ELF says `restart = no`.
///
/// The buzzer is killed (a forced stop): under `on-failure` the manager
/// restarts it; under `no` nothing may serve `endpoint.buzzer` or answer
/// `buzzer_off` for [`restart::DOWN_FOR_MS`]. (The manager's reading of the
/// key, `always` included, is host-tested in `tests/host/compmgr-tests`.)
///
/// `restart-canary` (the manager is shown every row as `on-failure`, whatever
/// the topology says) fails on
/// `[RESTART] FAIL buzzer restarted under restart = no`, which only a manager
/// that treats `no` as `on-failure` prints.
#[cfg(feature = "restart-smoke")]
mod restart {
    use super::*;

    /// How long the driver may take to be serving at boot.
    const SETUP_MS: u64 = 60_000;
    /// How long a killed driver may take to die (TCG, loaded host).
    const BACK_WITHIN_MS: u64 = 20_000;
    /// How long the buzzer must stay down after its death under `no`.
    pub(super) const DOWN_FOR_MS: u64 = 3_000;

    fn sleep_ms(ms: u64) {
        let end = now() + ms * ticks_per_ms();
        while now() < end {
            azos_sched::task_block(WaitReason::Timer(end));
        }
    }

    /// The buzzer is serving `endpoint.buzzer` and answers, within `ms`: its
    /// TID.
    fn buzzer_serving(ms: u64) -> Option<u32> {
        let t0 = now();
        loop {
            if let Some(t) = crate::buzzer::driver_tid() {
                if crate::buzzer::buzzer_off() {
                    return Some(t);
                }
            }
            if now() - t0 > ms * ticks_per_ms() {
                return None;
            }
            sleep_ms(20);
        }
    }

    pub(super) fn run(_: usize) {
        let Some(b0) = buzzer_serving(SETUP_MS) else {
            kprintln!("[RESTART] FAIL setup: buzzer {:?} not serving within {} ms",
                      crate::buzzer::driver_tid(), SETUP_MS);
            return;
        };
        kprintln!("[RESTART] buzzer tid={}", b0);

        // `no`: a kill is final.
        azos_sched::scheduler::task_stop(b0, true, azos_abi::ushell::StopReason::SUPERVISOR);
        let t1 = now();
        let mut refused = 0u32;
        // The dead TID can still own the endpoint until its release lands.
        while now() - t1 < BACK_WITHIN_MS * ticks_per_ms()
            && crate::buzzer::driver_tid() == Some(b0)
        {
            sleep_ms(5);
        }
        let t2 = now();
        while now() - t2 < DOWN_FOR_MS * ticks_per_ms() {
            // Only a different owner than the dead one is a restart.
            if let Some(t) = crate::buzzer::driver_tid().filter(|&t| t != b0) {
                kprintln!("[RESTART] FAIL buzzer restarted under restart = no: tid={} serves it", t);
                return;
            }
            if crate::buzzer::buzzer_off() {
                kprintln!("[RESTART] FAIL buzzer restarted under restart = no: a call was answered");
                return;
            }
            refused += 1;
            sleep_ms(100);
        }
        kprintln!("[RESTART] PASS: buzzer (restart = no) tid={} killed and not restarted: no server \
                   and {} calls refused over {} ms", b0, refused, DOWN_FOR_MS);
    }
}
