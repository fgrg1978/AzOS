// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Apply a topology row's scheduling class and priority to a ring-3 task
//!.
//!
//! Has every user-space task take its scheduler class from the
//! signed topology. The rows used to be read for admission only; the
//! autorun loader, `SYS_SPAWN_EX` and `fork` created every ring-3 task at
//! `DEFAULT_PRIORITY`, whatever its row said.
//!
//! # Which row
//!
//! A program's row is the one named after its IMAGE (`profile.image`, the same
//! key `SYS_SPAWN_EX` seeds capabilities from). The autorun loader falls back to
//! the generic `autorun` row when the image has none. A fork child has no row:
//! it inherits its parent's (`crates/core/sched/src/process.rs`). Kernel daemons
//! are not user-space tasks and are never looked up — a row naming one
//! changes nothing.
//!
//! # What is applied
//!
//! The row's priority clamped into its class's `priority_range`
//! (`azos_topology::RowSched`), then raised to at least
//! [`MIN_TASK_PRIORITY`] (12: nothing in ring 3 above the tick-preempted
//! band) and capped at `IDLE_PRIORITY - 1`: 31 is
//! how the scheduler recognises the per-hart idle task (the tickless hooks
//! compare against it), and a ring-3 task there would be taken for it.
//!
//! A class this build's scheduler does not have (`SchedClass::from_name` is
//! `None`) is REFUSED: the task keeps the priority it was created with, and
//! the refusal is recorded in the flight recorder by the caller
//! (`SAFETY_TOPO_CLASS_REFUSED`).

use azos_sched::class::SchedClass;
use azos_topology::RowSched;

/// The highest priority number a topology may give a ring-3 task.
pub const MAX_TASK_PRIORITY: u32 = azos_sched::IDLE_PRIORITY - 1;
/// The most urgent priority a topology may give a ring-3 task:
/// `RT_PRIORITY_THRESHOLD`, 12. Below it the timer tick
/// never preempts a task, so a ring-3 loop there would starve `net-poll` (12)
/// and `sys-wdt` (11) on its hart — the starvation that already failed the
/// `userspace: the companion lies` row once. A row asking for less is raised to
/// this and the raise is recorded; kernel daemons can always preempt ring 3.
pub const MIN_TASK_PRIORITY: u32 = azos_sched::RT_PRIORITY_THRESHOLD;

/// What looking a task's row up decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopoSched {
    /// No topology is installed, or no row has this name.
    NoRow,
    /// The row names a class this build does not schedule. Nothing applied.
    Refused,
    /// Apply these.
    Apply {
        /// Final priority (clamped to the class range, capped below idle).
        priority: u32,
        /// `SchedClass` discriminant.
        class: SchedClass,
        /// The row's `priority` as written, for the log line.
        declared: u8,
        /// The row asked for a priority below [`MIN_TASK_PRIORITY`] and was
        /// raised to it. The caller records it (`SITE_*_FLOOR`).
        floored: bool,
        /// The row declares a real-time profile in a class
        /// with `admission_control`. The task must be given this reservation
        /// (`azos_sched::rt::reserve`) BEFORE it runs at `priority`; when
        /// `priority` is in the band (below [`MIN_TASK_PRIORITY`]) the
        /// reservation is what admits it there (a
        /// ring-3 row may enter the band only with a CBS reservation that
        /// passes admission). If the reservation is refused, the caller runs
        /// the task at [`band_refused_priority`] without one, or fails.
        rt: Option<azos_sched::rt::Reservation>,
    },
}

/// Resolve the row named `name`.
pub fn resolve(name: &[u8]) -> TopoSched {
    let Some(topo) = azos_topology::get() else { return TopoSched::NoRow };
    match topo.row_sched(name) {
        RowSched::NoRow => TopoSched::NoRow,
        // An installed topology passed `admission_check`, which refuses a row
        // naming an undeclared class; if one got here anyway it is refused
        // the same way as a class the build lacks.
        RowSched::UndeclaredClass => TopoSched::Refused,
        RowSched::Apply { class_name, declared, priority } => {
            match SchedClass::from_name(class_name.as_bytes()) {
                Some(class) => {
                    let rt = row_reservation(name);
                    // A row with a reservation keeps its class priority, band
                    // included; one without stays at or above the floor.
                    let floor = if rt.is_some() { 0 } else { MIN_TASK_PRIORITY };
                    let (priority, floored) = azos_topology::ring3_priority(
                        priority as u32, floor, MAX_TASK_PRIORITY);
                    TopoSched::Apply { priority, class, declared, floored, rt }
                }
                None => TopoSched::Refused,
            }
        }
    }
}

/// The priority a ring-3 task whose band reservation was refused runs at
/// instead: its row's priority raised to the ring-3 floor, exactly what a row
/// without a profile gets (that rule stands for every task that
/// holds no admitted reservation).
pub fn band_refused_priority(priority: u32) -> u32 {
    azos_topology::ring3_priority(priority, MIN_TASK_PRIORITY, MAX_TASK_PRIORITY).0
}

/// The EDF + CBS reservation the row named `name` declares,
/// or `None` when it has no profile or its class has no `admission_control`
/// (a best-effort class's profile is neither admitted nor enforced).
///
/// Wired to boot admission: the row's task is pinned to the CPU the
/// topology's partitioned check placed it on (`deadline_admission` with the
/// online hart count, the same run `install_topology` makes at boot), so the
/// set that was proven feasible is the set that runs. The band flag follows
/// the row's priority clamped into its class (`priority < 12`); the CBS is
/// hard (throttle on overrun), the real-time default for admitted classes.
pub fn row_reservation(name: &[u8]) -> Option<azos_sched::rt::Reservation> {
    let topo = azos_topology::get()?;
    let (ti, task) = topo.tasks().iter().enumerate().find(|(_, t)| t.name.as_bytes() == name)?;
    if !task.profile.is_declared() {
        return None;
    }
    // In the band only with locked memory too; an
    // installed topology already refused such a row, this keeps it so.
    if topo.row_band_entry(ti) == azos_topology::BandEntry::NotLocked {
        return None;
    }
    let class = topo.find_class(&task.class_name)?;
    if !class.admission_control {
        return None;
    }
    let online = azos_sched::smp::NUM_ONLINE_CPUS
        .load(core::sync::atomic::Ordering::Acquire).max(1);
    // The placement boot admission made: same hart count, same dispatch order.
    let order = azos_sched::classes::level_order();
    let cpu_mask = match topo.deadline_admission(online, order).ok()?.cpu_of(ti as u16) {
        // The core types came after that placement (x86): a built-in row goes to
        // the biggest class, as `tie_profiled_rows_to_class` does where they came
        // before it. A signed row without a class was refused.
        Some(_) if azos_sched::topo::ASYM && azos_sched::topo::differs() && task.profile.core_class.is_none()
            && !azos_sched::rt::canary_row_any_class() => azos_sched::topo::class_mask(0),
        Some(cpu) => 1u64 << cpu,
        None => return None,
    };
    let (lo, hi) = class.priority_range;
    let prio = task.priority.clamp(lo, hi.max(lo)) as u32;
    let p = task.profile;
    // The level boot admission booked for this row (cross-level rule).
    let level = topo.row_level(ti);
    Some(azos_sched::rt::Reservation {
        runtime_us: p.runtime_us as u64,
        period_us: p.period_us as u64,
        deadline_us: p.deadline_us as u64,
        cpu_mask,
        band: prio < MIN_TASK_PRIORITY,
        // What `resolve` applies to a row with a reservation (floor 0).
        level,
    })
}

/// [`azos_topology::BandEntry`] of the row named `name`, `None` with no
/// topology or no such row. `NotLocked` is refused at spawn (`Denied`) and
/// keeps the autorun program at the ring-3 floor; topology admission refuses
/// it first, so with an installed topology it is defence in depth.
pub fn row_band_entry(name: &[u8]) -> Option<azos_topology::BandEntry> {
    let topo = azos_topology::get()?;
    let ti = topo.tasks().iter().position(|t| t.name.as_bytes() == name)?;
    Some(topo.row_band_entry(ti))
}

// The topology's band threshold is the scheduler's.
const _: () = assert!(azos_topology::RT_BAND_THRESHOLD as u32 == azos_sched::RT_PRIORITY_THRESHOLD);
// The level boot admission books a row at is the one `reserve` is handed.
const _: () = assert!(azos_topology::deadline::MAX_ROW_LEVEL == MAX_TASK_PRIORITY);

/// [`resolve`] for a program: its image's row, else `fallback`'s (if given).
/// Returns the decision and the row name it came from.
pub fn resolve_image(image: &'static str, fallback: Option<&'static str>) -> (TopoSched, &'static str) {
    match resolve(image.as_bytes()) {
        TopoSched::NoRow => match fallback {
            Some(f) => (resolve(f.as_bytes()), f),
            None => (TopoSched::NoRow, image),
        },
        other => (other, image),
    }
}

/// Does the row a program runs under ([`resolve_image`]) give it a real-time class?
pub fn image_is_realtime(image: &'static str, fallback: Option<&'static str>) -> bool {
    matches!(resolve_image(image, fallback).0, TopoSched::Apply { class, .. } if class.is_realtime())
}

/// May a task exec into the row named `row`? Not when the row declares a
/// real-time reservation: admission (`azos_sched::rt::check`/`reserve`, the
/// hart it is pinned to) is a spawn's, and an exec gives the reservation to no
/// one.
///
/// Plan: broader than needed; the precise rule is `rt::check` of the row's
/// reservation before the image is built and `rt::reserve` after the commit.
pub fn exec_may_enter(row: &str) -> bool {
    !matches!(resolve(row.as_bytes()), TopoSched::Apply { rt: Some(_), .. })
}

/// What the row of `profile`'s image, whose budget is `mem`, asks of the task `tid` of row `own`, which would exec into it and keep
/// `kept`: what a spawn refuses of the row, and what only a spawn can give.
#[cfg(feature = "personality-linux")]
pub(crate) fn exec_asks(
    tid: u32, own: &str, mem: azos_sched::MemSpec, profile: &azos_caps::seccomp::ImageProfile, kept: &crate::row_seed::Kept<'_>,
) -> crate::exec_grant::RowAsks {
    let key = azos_sched::tid_domain(tid).unwrap_or(azos_sched::domain::NONE);
    crate::exec_grant::RowAsks {
        reserved: !exec_may_enter(profile.image),
        other_trust: !crate::families::exec_keeps_trust(key, profile.image),
        shadow: azos_topology::get().is_some_and(|t| crate::row_seed::any_shadow(t, &[own, profile.image])),
        locked_forks: !mem_row_admissible(mem, profile),
        partition: !partition_admissible(mem),
        no_room: !crate::spawn::caps_fit(tid, profile.image, kept),
    }
}

/// The task `tid`, which has just exec'd into row `row`, runs as the row says
/// and not as the row it left: the reservation it held and the hart it pinned
/// go (`exec_pin`: a row with no reservation pins nothing); its class, priority, timer slack and call budget are the row's, as a
/// spawn of the row gives them. A row the topology does not name, or no
/// topology, changes nothing; a class this build does not schedule leaves the
/// default priority, as a spawn does.
pub fn apply_exec_row(tid: u32, row: &str) {
    let Some(idx) = azos_sched::idx_for_tid(tid) else { return };
    let (params, slack, budget) = match resolve(row.as_bytes()) {
        TopoSched::NoRow => return,
        TopoSched::Refused => ((azos_sched::DEFAULT_PRIORITY, azos_sched::task::DEFAULT_SCHED_CLASS_RAW), false, 0),
        TopoSched::Apply { priority, class, .. } => {
            let topo = azos_topology::get();
            let place = topo.and_then(|t| t.row_place(row.as_bytes()));
            (
                (priority, class as u8),
                topo.is_some_and(|t| t.row_timer_slack(row.as_bytes())),
                place.map_or(0, |p| p.call_budget_us as u64),
            )
        }
    };
    if azos_sched::rt::task_reservation(idx).is_some() {
        azos_sched::rt::withdraw(idx, azos_sched::current_sched_params().0);
    }
    // `withdraw` clears the reservation, not the hart it pinned the task to.
    azos_sched::scheduler::set_task_cpu_affinity(tid, azos_sched::row_gate::exec_pin(None));
    azos_sched::set_current_sched_params(params.0, params.1);
    if let Some(sc) = azos_sched::classes::sc_of(idx) {
        sc.set_timer_slack_row(slack);
        sc.set_call_budget(budget);
    }
}

/// QoS timer tolerance: record on task `tid`'s scheduling context that its
/// row (`row`, the name `resolve_image` answered with) says
/// `timer_slack = true`. Where the row is applied, once, so the timer heap
/// reads a bit of the SC and never looks a name up. No topology, no row, or
/// no such task: nothing recorded (and a slot's reuse clears the bit).
/// Whether the bit gives the task any slack is the scheduler's decision
/// (`QOS_TIMER_TOLERANCE_ROWS_ONLY`, the task's class and QoS hint).
pub fn apply_timer_slack(tid: u32, row: &str) {
    let on = azos_topology::get().is_some_and(|t| t.row_timer_slack(row.as_bytes()));
    if !on {
        return;
    }
    if let Some(sc) = azos_sched::idx_for_tid(tid).and_then(azos_sched::classes::sc_of) {
        sc.set_timer_slack_row(true);
    }
}

/// A passive server's budget per call: record on task `tid`'s scheduling
/// context the `call_budget_us` of its row (`row`, as for
/// [`apply_timer_slack`]), the budget a call with a deadline is admitted
/// against when the task holds no reservation of its own
/// (`ipc_deadline::admit`), and the most each call then spends on its caller's reservation (`rt::call_is_over`). No topology, no row, no budget declared, or no
/// such task: nothing recorded (a slot's reuse clears it).
pub fn apply_call_budget(tid: u32, row: &str) {
    let place = azos_topology::get().and_then(|t| t.row_place(row.as_bytes()));
    let Some(us) = place.map(|p| p.call_budget_us).filter(|&us| us != 0) else { return };
    if let Some(sc) = azos_sched::idx_for_tid(tid).and_then(azos_sched::classes::sc_of) {
        sc.set_call_budget(us as u64);
    }
}

/// Innovation B4: give task `tid` its principal kind and publish the envelope
/// each kind is held to, once per spawn where the row is applied. The kind is,
/// in order: the one the row declares for itself (`principal = ...` in its
/// `[task.NAME]`, CAPS.TOML); the one its class declares (SCHED.TOML) when that
/// is not `System`; the one of `spawner` (a task started by an agent, a user's
/// session or a service stays that, unless its own row says otherwise: it
/// cannot leave its spawner's provenance by being spawned); `System`. What the
/// spawner had read goes to the child by `label::descend`. The send path then reads a
/// bit, never a name (`azos_ipc::endpoint::label`). No topology, no row or no
/// such class: the task has no principal and the table is left as it was.
///
/// The row's `requests_apart` (`label::request`) and `threads_apart` (`label::read`) are published beside the principal.
///
/// The envelope of a kind is the meet over every class that declares it: the
/// table only ever tightens, so applying it again for each spawn is harmless.
pub fn apply_principal(tid: u32, row: &str, spawner: Option<u32>) {
    use azos_ipc::endpoint::label;
    use azos_topology::{Envelope, PrincipalKind};
    // The label bits and the topology's kinds are numbered alike.
    const _: () = assert!(
        PrincipalKind::System as u8 == 0
            && PrincipalKind::Service as u8 == 1
            && PrincipalKind::User as u8 == 2
            && PrincipalKind::Agent as u8 == 3
    );
    const _: () = assert!(Envelope::Contained as u8 == label::LEVEL_MAX);
    let Some(topo) = azos_topology::get() else { return };
    if !label::ENABLED {
        return;
    }
    for c in topo.classes() {
        label::set_envelope(c.principal as u8, c.envelope as u8);
    }
    label::set_apart(tid, topo.row_requests_apart(row.as_bytes()));
    label::set_threads_apart(tid, topo.row_threads_apart(row.as_bytes()));
    let class = topo.row_class(row.as_bytes());
    let named = topo.named_principal(row.as_bytes()).map(|k| k as u8);
    let inherited = || spawner.and_then(|p| azos_abi::ipc_msg::inherited_principal(label::principal_of(p)));
    // A class that declares `System` (the default) says nothing: the row is
    // then the spawner's. No row and no class, no principal.
    let kind = named.or_else(inherited).or(class.map(|c| c.principal as u8));
    if let Some(kind) = kind {
        label::set_principal(tid, kind);
    }
}

/// The principal the row named `row` names, for an exec into it (`exec_grant::principal_check`); `None` too in a build that labels nobody.
pub fn exec_principal(row: &str) -> Option<u8> {
    if !azos_ipc::endpoint::label::ENABLED {
        return None;
    }
    azos_topology::get()?.named_principal(row.as_bytes()).map(|k| k as u8)
}

/// The class name a task's raw discriminant stands for, for log lines.
pub fn class_name_of(raw: u8) -> &'static str {
    match SchedClass::from_raw(raw) {
        Some(c) => c.name(),
        None => "?",
    }
}

/// Refusal site codes, the `action_code` of `SAFETY_TOPO_CLASS_REFUSED`.
pub const SITE_AUTORUN: u8 = 0;
/// See [`SITE_AUTORUN`].
pub const SITE_SPAWN: u8 = 1;
/// The autorun row asked for a priority below [`MIN_TASK_PRIORITY`] and was
/// raised: applied, not refused, and recorded under the same code.
pub const SITE_AUTORUN_FLOOR: u8 = 2;
/// See [`SITE_AUTORUN_FLOOR`], for `SYS_SPAWN_EX`.
pub const SITE_SPAWN_FLOOR: u8 = 3;
/// A `sqpoll` topology permit refused because the machine has one online
/// hart: the poller would only take turns with its owner (`ioring_sqpoll.rs`).
pub const SITE_SQPOLL_SHARED_HART: u8 = 4;
/// A wait-graph boost of a ring-3 task (a user-driver proxy client onto its
/// driver, a mutex waiter onto its owner) was held at [`MIN_TASK_PRIORITY`]:
/// the waiter was more urgent than a ring-3 task may run. `detail` is the
/// target's TID; recorded once per target task (`azos_sched::set_pi_floor_recorder`).
pub const SITE_DONATION_FLOOR: u8 = 5;
/// A row's real-time reservation was refused by run-time
/// admission (`detail` = the task's TID, 0 when no task was created). The
/// task never enters the band without one.
pub const SITE_SPAWN_RT: u8 = 6;
/// See [`SITE_SPAWN_RT`], for the autorun loader.
pub const SITE_AUTORUN_RT: u8 = 7;
/// An SQ poller refused because its ring's owner is real-time: the poller runs fair and
/// could not keep the owner's reservation (`ioring_sqpoll.rs`). `detail` is the owner's TID.
pub const SITE_SQPOLL_RT_OWNER: u8 = 8;

azos_common::ro_hook! {
    /// Where a refusal goes, installed by the kernel at boot: this crate does not
    /// depend on the flight recorder (`azos_behavior`), same arrangement as
    /// `handlers::set_cap_deny_typed_recorder`.
    static REFUSAL_RECORDER: fn(u8, u32);
}
/// Install the refusal recorder. Called once at boot.
pub fn set_refusal_recorder(f: fn(site: u8, tid: u32)) {
    REFUSAL_RECORDER.set(f);
}

/// Record that the row for task `tid` was refused at `site`. The lock is
/// released before the recorder runs.
pub fn record_refusal(site: u8, tid: u32) {
    let r = REFUSAL_RECORDER.get();
    if let Some(f) = r {
        f(site, tid);
    }
}

// ── The row's memory budget ─────────────────────────────────────────────────

/// The frame budget a program's row gives it: `(MemSpec, row name)`.
///
/// Same lookup order as [`resolve_image`]: the image's own row, else
/// `fallback`'s. With no row at all, the profile default ceiling
/// (`RING3_MEM_PAGES_DEFAULT`), unlocked: no ring-3 program runs unbounded.
/// No topology installed (early bring-up, host shims): no limit.
pub fn resolve_mem(image: &'static str, fallback: Option<&'static str>) -> (azos_sched::MemSpec, &'static str) {
    let default = azos_topology::RING3_DEFAULT_PAGES;
    let Some(topo) = azos_topology::get() else {
        return (azos_sched::MemSpec { limit: 0, locked: false, row: 0, instances: 0, huge_mib: 0, kmem_kib: 0, partition: 0, ceiling: 0, wide_va: false }, image);
    };
    match topo.row_mem(image.as_bytes(), fallback.map(str::as_bytes), default) {
        Some(m) => {
            let row = if m.row == image.as_bytes() { image } else { fallback.unwrap_or(image) };
            (mem_spec(m), row)
        }
        None => (azos_sched::MemSpec { limit: budget_frames(default), locked: false, row: 0, instances: 0, huge_mib: 0, kmem_kib: 0, partition: 0, ceiling: 0, wide_va: false }, image),
    }
}

/// A topology budget (4 KiB pages, `azos_topology::TOPOLOGY_PAGE`) as
/// the frames `azos_sched` charges: identical at a 4 KiB base page,
/// rounded up to whole frames under an aarch64 16/64 KiB granule. `0`
/// (unlimited) stays `0`.
fn budget_frames(units: u32) -> u32 {
    let f = azos_topology::frames_for(units as u64, azos_arch_api::PAGE_SIZE as u64);
    f.min(u32::MAX as u64) as u32
}

/// A row's budget as `azos_sched` applies it: the row index travels as
/// index + 1, so `0` can mean "no row" (nothing counted against `instances`).
fn mem_spec(m: azos_topology::RowMem<'_>) -> azos_sched::MemSpec {
    azos_sched::MemSpec {
        limit: budget_frames(m.limit),
        ceiling: budget_frames(m.ceiling),
        locked: m.locked,
        row: m.index + 1,
        instances: m.instances,
        huge_mib: m.huge_mib,
        kmem_kib: m.kmem_kib,
        partition: m.partition_id,
        wide_va: m.wide_va,
    }
}

/// Kconfig `QOS_PARTITION_REFUSE`: a row that declares a cache partition the
/// hardware cannot isolate is refused at its spawn or exec, as at the boot
/// admission (whose `partition` record says why). `true` without the option,
/// for a row with no partition, or for an isolated one.
pub fn partition_admissible(mem: azos_sched::MemSpec) -> bool {
    use azos_arch::Cpu;
    use azos_arch_api::qos;
    if !azos_limits::QOS_PARTITION_REFUSE || mem.partition == 0 {
        return true;
    }
    qos::isolation(mem.partition, azos_arch::ARCH.qos_controller(), qos::PLAN.rank(mem.partition)).is_ok()
}

/// P2: refuse a locked row whose image's seccomp profile could fork or ask
/// for demand pages (`azos_caps::seccomp::locked_compatible`). `true`
/// when `mem` is not locked.
pub fn mem_row_admissible(mem: azos_sched::MemSpec, profile: &azos_caps::seccomp::ImageProfile) -> bool {
    !mem.locked || azos_caps::seccomp::locked_compatible(profile)
}
