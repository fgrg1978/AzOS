// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a task that starts takes from its row, in one order for a spawn and for the autorun loader ([`apply`]).

use azos_ipc::endpoint::label;
use azos_sched::class::SchedClass;
use azos_sched::rt::Reservation;
use azos_topology::{BandEntry, Envelope, PrincipalKind, RowSched, Topology};

/// The highest priority number a topology may give a ring-3 task.
pub const MAX_TASK_PRIORITY: u32 = azos_sched::IDLE_PRIORITY - 1;
/// The most urgent priority a topology may give a ring-3 task:
/// `RT_PRIORITY_THRESHOLD`, 12. Below it the timer tick
/// never preempts a task, so a ring-3 loop there would starve `net-poll` (12)
/// and `sys-wdt` (11) on its hart. A row asking for less is raised to
/// this and the raise is recorded; kernel daemons can always preempt ring 3.
pub const MIN_TASK_PRIORITY: u32 = azos_sched::RT_PRIORITY_THRESHOLD;

/// What looking a task's row up decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopoSched {
    /// No topology is installed, or no row has this name.
    NoRow,
    /// The row names a class this build does not schedule. Nothing of scheduling is applied.
    Refused,
    /// Apply these.
    Apply {
        /// Final priority (clamped to the class range, capped below idle).
        priority: u32,
        /// `SchedClass` discriminant.
        class: SchedClass,
        /// The row's `priority` as written, for the log line.
        declared: u8,
        /// The priority was raised to [`MIN_TASK_PRIORITY`]. Recorded ([`Refusal::Floor`]).
        floored: bool,
        /// The row declares a real-time profile in a class with `admission_control`. The task runs at a `priority` in the band
        /// (below [`MIN_TASK_PRIORITY`]) only once this reservation is its, and at [`band_refused_priority`] without it.
        rt: Option<Reservation>,
    },
}

/// What a row's answer (`Topology::row_sched`) means to this scheduler. `reservation` is asked for a class it has.
pub fn judge(row: RowSched<'_>, reservation: impl FnOnce() -> Option<Reservation>) -> TopoSched {
    let (class_name, declared, priority) = match row {
        RowSched::NoRow => return TopoSched::NoRow,
        // Admission refuses such a topology; one that got here is refused as a class the build lacks.
        RowSched::UndeclaredClass => return TopoSched::Refused,
        RowSched::Apply { class_name, declared, priority } => (class_name, declared, priority),
    };
    let Some(class) = SchedClass::from_name(class_name.as_bytes()) else { return TopoSched::Refused };
    let rt = reservation();
    // A row with a reservation keeps its class priority, band included; one without stays at or above the floor.
    let floor = if rt.is_some() { 0 } else { MIN_TASK_PRIORITY };
    let (priority, floored) = azos_topology::ring3_priority(priority as u32, floor, MAX_TASK_PRIORITY);
    TopoSched::Apply { priority, class, declared, floored, rt }
}

/// The priority a ring-3 task whose band reservation was refused runs at
/// instead: its row's priority raised to the ring-3 floor, exactly what a row
/// without a profile gets.
pub fn band_refused_priority(priority: u32) -> u32 {
    azos_topology::ring3_priority(priority, MIN_TASK_PRIORITY, MAX_TASK_PRIORITY).0
}

/// May a task start from the row `row`? Not when its reservation would take it into the real-time band with memory that is not
/// locked. Admission refuses a topology with such a row; every way to start one asks again.
pub fn may_start(topo: &Topology<'_>, row: &str) -> bool {
    let at = topo.tasks().iter().position(|t| t.name.as_bytes() == row.as_bytes());
    at.is_none_or(|ti| topo.row_band_entry(ti) != BandEntry::NotLocked)
}

/// How the task starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// A child of the task `by`, which has not run.
    Spawn { by: u32 },
    /// The task that runs this becomes the program. Nobody started it.
    Autorun,
}

/// What of a row its task does not get.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The class: this build does not schedule it.
    Class,
    /// A priority above the ring-3 floor.
    Floor,
    /// The reservation.
    Reservation,
}

/// The scheduler's half of a start.
pub trait Scheduler {
    /// Admit the reservation of the task's row. `false`: it has none.
    fn reserve(&self, r: Reservation) -> bool;
    /// The CPU the row's reservation named holds the task no longer.
    fn unpin(&self);
    /// The task runs in `class` at `priority`, `reserved` on an admitted reservation, with the row's other scheduling keys.
    fn settle(&self, priority: u32, class: SchedClass, reserved: bool);
    fn refused(&self, what: Refusal);
}

/// Give the task `tid`, which starts from the row `row`, what the row says. `sched` is [`judge`]'s answer; what comes back is what
/// was applied of it.
///
/// Who the task is comes first and for every answer: a class nobody schedules leaves the row's principal as it is, and the
/// reservation is judged on that principal and on the data the task starts with.
pub fn apply(topo: Option<&Topology<'_>>, tid: u32, row: &str, sched: TopoSched, start: Start, on: &impl Scheduler) -> TopoSched {
    let by = match start {
        Start::Spawn { by } => {
            label::descend(by, tid);
            Some(by)
        }
        Start::Autorun => {
            label::begin(tid);
            None
        }
    };
    if let Some(topo) = topo {
        apply_principal(topo, tid, row, by);
    }
    let (priority, class, declared, floored, rt) = match sched {
        TopoSched::NoRow => return sched,
        TopoSched::Refused => {
            on.refused(Refusal::Class);
            return sched;
        }
        TopoSched::Apply { priority, class, declared, floored, rt } => (priority, class, declared, floored, rt),
    };
    let given = rt.filter(|r| on.reserve(*r));
    let (priority, floored) = if rt.is_some() && given.is_none() {
        on.refused(Refusal::Reservation);
        // A row pins its task by the reservation it holds, and by nothing else.
        on.unpin();
        let without = band_refused_priority(priority);
        (without, floored || without != priority)
    } else {
        (priority, floored)
    };
    on.settle(priority, class, given.is_some());
    if floored {
        on.refused(Refusal::Floor);
    }
    TopoSched::Apply { priority, class, declared, floored, rt: given }
}

/// Innovation B4: give task `tid` its principal kind and publish the envelope
/// each kind is held to, once per start where the row is applied. The kind is,
/// in order: the one the row declares for itself (`principal = ...` in its
/// `[task.NAME]`, CAPS.TOML); the one its class declares (SCHED.TOML) when that
/// is not `System`; the one of `spawner` (a task started by an agent, a user's
/// session or a service stays that, unless its own row says otherwise: it
/// cannot leave its spawner's provenance by being spawned); `System`. What the
/// spawner had read goes to the child by `label::descend`. The send path then reads a
/// bit, never a name (`azos_ipc::endpoint::label`). No row or no
/// such class: the task has no principal and the table is left as it was.
///
/// The row's `requests_apart` (`label::request`) and `threads_apart` (`label::read`) are published beside the principal.
///
/// The envelope of a kind is the meet over every class that declares it: the
/// table only ever tightens, so applying it again for each start is harmless.
fn apply_principal(topo: &Topology<'_>, tid: u32, row: &str, spawner: Option<u32>) {
    // The label bits and the topology's kinds are numbered alike.
    const _: () = assert!(
        PrincipalKind::System as u8 == 0
            && PrincipalKind::Service as u8 == 1
            && PrincipalKind::User as u8 == 2
            && PrincipalKind::Agent as u8 == 3
    );
    const _: () = assert!(Envelope::Contained as u8 == label::LEVEL_MAX);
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
