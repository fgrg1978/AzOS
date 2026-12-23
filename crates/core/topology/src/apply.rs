// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Class and priority a topology row asks for. `priority` is absolute (lower = more urgent). A value outside its class's `priority_range` is clamped into it, never rejected: the parser accepts any `u8`, and `0` in `best_effort` is the bottom of that range.

use crate::types::{MaybeStr, Topology};

/// The scheduler parameters a topology row resolves to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowSched<'a> {
    /// No row is named `name`. The task keeps the priority it was created with.
    NoRow,
    /// Class name the topology does not declare. Admission refuses that topology, so an installed one never yields this.
    UndeclaredClass,
    /// The row's class and its priority clamped into the class's range.
    Apply {
        /// Class name as declared. Whether the scheduler has that class is the kernel's question.
        class_name: MaybeStr<'a>,
        /// The row's `priority`, as written.
        declared: u8,
        /// `declared` clamped into the class's inclusive `priority_range`.
        priority: u8,
    },
}

impl<'a> Topology<'a> {
    /// The class and priority the row named `name` asks for.
    pub fn row_sched(&self, name: &[u8]) -> RowSched<'a> {
        // By bytes: `find_task` wants a name of the topology's own lifetime.
        let Some(task) = self.tasks().iter().find(|t| t.name.as_bytes() == name) else {
            return RowSched::NoRow;
        };
        let Some(class) = self.find_class(&task.class_name) else {
            return RowSched::UndeclaredClass;
        };
        let (lo, hi) = class.priority_range;
        RowSched::Apply {
            class_name: task.class_name,
            declared: task.priority,
            priority: task.priority.clamp(lo, hi.max(lo)),
        }
    }
}

/// Bound a ring-3 priority to `[floor, ceil]` (lower = more urgent). Returns the value and whether it was raised to `floor`.
/// `floor` is `RT_PRIORITY_THRESHOLD` (12): below it the tick never preempts, so a ring-3 task there starves `net-poll` and `sys-wdt`. `ceil` is `IDLE_PRIORITY - 1` (31 is how the scheduler recognises idle).
pub const fn ring3_priority(priority: u32, floor: u32, ceil: u32) -> (u32, bool) {
    if priority < floor {
        (floor, true)
    } else if priority > ceil {
        (ceil, false)
    } else {
        (priority, false)
    }
}

/// One service relation of a topology: row `server` serves the endpoint
/// `endpoint` and row `client` calls it (indices into [`Topology::tasks`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceEdge<'a> {
    /// The row holding `READ` on `endpoint.<endpoint>`: it accepts the calls.
    pub server: usize,
    /// A row that calls it: a call right (`WRITE` or `EXEC`, the badged form
    /// the power service holds) without `READ` on the same endpoint, an
    /// `imports` entry naming it, or a `receives` entry (it calls through the
    /// right its spawner hands it).
    pub client: usize,
    /// The endpoint name, without the `endpoint.` prefix.
    pub endpoint: &'a [u8],
}

impl<'a> Topology<'a> {
    /// Every server/client pair the rows declare, in row order. An endpoint
    /// the kernel serves has no server row and yields nothing; the name
    /// server's lendable grants (`WRITE` + `transfer` on what it lends) are
    /// not calls, so it is not a client of what it lends.
    pub fn for_each_service_edge(&self, mut f: impl FnMut(ServiceEdge<'a>)) {
        use azos_abi::cap::{CapKind, CapPerms};
        let tasks = self.tasks();
        let names = self.names_server_row();
        for (si, s) in tasks.iter().enumerate() {
            for sc in self.caps_of(s) {
                let Some(ep) = crate::types::endpoint_target(sc) else { continue };
                if sc.kind != CapKind::Endpoint || !sc.perms.contains(CapPerms::READ) {
                    continue;
                }
                for (ci, c) in tasks.iter().enumerate() {
                    if ci == si {
                        continue;
                    }
                    let calls = self.caps_of(c).iter().any(|cc| {
                        cc.kind == CapKind::Endpoint
                            && (cc.perms.contains(CapPerms::WRITE) || cc.perms.contains(CapPerms::EXEC))
                            && !cc.perms.contains(CapPerms::READ)
                            && !(Some(ci) == names && cc.transfer)
                            && crate::types::endpoint_target(cc) == Some(ep)
                    });
                    let imports = self.imports_of(c).iter().any(|n| n.as_bytes() == ep);
                    let receives = self.receives_of(c).iter().any(|n| n.as_bytes() == ep);
                    if calls || imports || receives {
                        f(ServiceEdge { server: si, client: ci, endpoint: ep });
                    }
                }
            }
        }
    }

    /// The first pair whose server does not outrank its client (a priority
    /// number equal to or larger than the client's, as
    /// [`row_sched`](Self::row_sched) applies it), or `None`.
    ///
    /// Every server strictly outranks every client it serves:
    /// a client never preempts the request it is waiting on, a
    /// request is never served below its caller, and a server never competes
    /// with its clients in their own bucket. A row whose class the topology
    /// does not declare is skipped: `admission_check` refuses it first.
    pub fn server_not_above_client(&self) -> Option<ServiceEdge<'a>> {
        let prio = |i: usize| match self.row_sched(self.tasks()[i].name.as_bytes()) {
            RowSched::Apply { priority, .. } => Some(priority),
            _ => None,
        };
        let mut found = None;
        self.for_each_service_edge(|e| {
            if found.is_none() {
                if let (Some(s), Some(c)) = (prio(e.server), prio(e.client)) {
                    if s >= c {
                        found = Some(e);
                    }
                }
            }
        });
        found
    }

    /// Check the reply wait (ms) on kernel and reserved caller edges at load.
    pub fn edge_deadline_admission(&self, wait_ms: u64) -> Result<(), crate::AdmissionError> {
        if cfg!(all(feature = "topo-edge-deadline-ignored-canary", not(target_os = "none"))) {
            return Ok(());
        }
        let rows = self.tasks();
        let reserved = |i: usize| {
            let row = &rows[i];
            row.profile.is_declared() && self.find_class(&row.class_name).is_some_and(|c| c.admission_control)
        };
        let limit = crate::builder::proxy_server_deadline_us(u32::MAX, wait_ms);
        let check = |server: usize, caller: Option<usize>| {
            let p = rows[server].profile;
            let deadline = p.relative_deadline_us();
            if wait_ms == 0 || deadline > limit || p.runtime_us > deadline {
                return Err(crate::AdmissionError::EdgeDeadline { server, caller, deadline, wait: wait_ms });
            }
            Ok(())
        };
        let mut reservations = 0;
        for (i, row) in rows.iter().enumerate() {
            let has_reservation = reserved(i);
            if row.kernel_proxy && (has_reservation || wait_ms == 0) {
                check(i, None)?;
            }
            if has_reservation {
                reservations += 1;
            }
        }
        let mut result = Ok(());
        if reservations >= 2 {
            self.for_each_service_edge(|e| {
                if result.is_ok() && reserved(e.client) && reserved(e.server) {
                    result = check(e.server, Some(e.client));
                }
            });
        }
        result
    }
}
