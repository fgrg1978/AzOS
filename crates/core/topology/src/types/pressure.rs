// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `[pressure_service]` row: its type, its declaration and the checks of the rows it names.

use super::{MaybeStr, Topology, dev_name_ok};
use crate::{AdmissionError, RowKind};

/// The target of a `kind = "domain"` grant of a row's Domain is this prefix and the row's name. The same bytes as
/// `azos_ipc::cap_seed::VICTIM_PREFIX`, which this crate cannot depend on (`tests/host/topology-tests` compares them).
pub const VICTIM_PREFIX: &str = "victim.";

/// The most rows a `[pressure_service]` row may name to end.
pub const PRESSURE_TERMINATES_MAX: usize = 8;

/// The `[pressure_service]` row, at most one: the ring-3 task that decides, when memory or CPU
/// stalls, which Domain is asked to shrink and then ended. The task's own row holds the reserve
/// (`mem = "locked"` frames and a declared CPU profile, `pressure-service-needs-reserve`); this row
/// names it, how long a request to shrink waits, and the only rows it may end. The authority to end a
/// row's Domain is given for those rows alone.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PressureSpec<'a> {
    /// `task`: the `[task.NAME]` row that is the service.
    pub task: MaybeStr<'a>,
    /// `trim_wait_ms`: how long a Domain asked to shrink has before it is ended, at least 1.
    pub trim_wait_ms: u32,
    terminates: [MaybeStr<'a>; PRESSURE_TERMINATES_MAX],
    terminates_len: u8,
}

impl<'a> PressureSpec<'a> {
    /// A row naming `terminates` (at most [`PRESSURE_TERMINATES_MAX`]); `None` for more.
    pub fn new(task: MaybeStr<'a>, trim_wait_ms: u32, terminates: &[MaybeStr<'a>]) -> Option<Self> {
        if terminates.len() > PRESSURE_TERMINATES_MAX {
            return None;
        }
        let mut list = [MaybeStr::from_bytes(&[]); PRESSURE_TERMINATES_MAX];
        list[..terminates.len()].copy_from_slice(terminates);
        Some(Self { task, trim_wait_ms, terminates: list, terminates_len: terminates.len() as u8 })
    }

    /// `terminates`: the task rows whose Domains the service may end, in the order the row gives.
    pub fn terminates(&self) -> &[MaybeStr<'a>] {
        &self.terminates[..self.terminates_len as usize]
    }
}

impl<'a> Topology<'a> {
    /// The `[pressure_service]` row, if there is one.
    pub fn pressure_service(&self) -> Option<&PressureSpec<'a>> {
        self.pressure.as_ref()
    }

    /// Declare the `[pressure_service]` row. `Err(DuplicateRow(PressureService))` for a second one;
    /// `Err(BadRow(PressureService))` for a name outside the endpoint alphabet, no wait, no row to end,
    /// a row named twice, or the service among the rows it ends. That the rows exist and may be ended
    /// is checked by [`Topology::admission_check`].
    pub fn set_pressure_service(&mut self, spec: PressureSpec<'a>) -> Result<(), AdmissionError> {
        let ends = spec.terminates();
        let bad = |n: &MaybeStr<'_>| !dev_name_ok(n.as_bytes());
        if bad(&spec.task)
            || spec.trim_wait_ms == 0
            || ends.is_empty()
            || ends.iter().any(|n| bad(n) || *n == spec.task)
            || ends.iter().enumerate().any(|(i, n)| ends[..i].contains(n))
        {
            return Err(AdmissionError::BadRow(RowKind::PressureService));
        }
        if self.pressure.is_some() {
            return Err(AdmissionError::DuplicateRow(RowKind::PressureService));
        }
        self.pressure = Some(spec);
        Ok(())
    }

    /// The rows the pressure service may end, the most expendable first: by the priority band of the
    /// class the topology gives the row (the numerically larger band is the less urgent), then in the
    /// order the row lists them. Never by anything a running task chooses. Returns how many `out` holds.
    pub fn pressure_victims(&self, out: &mut [MaybeStr<'a>; PRESSURE_TERMINATES_MAX]) -> usize {
        let Some(p) = &self.pressure else { return 0 };
        let band = |n: &MaybeStr<'a>| {
            self.find_task(n).and_then(|t| self.find_class(&t.class_name)).map_or(0, |c| c.priority_range.0)
        };
        let ends = p.terminates();
        for (slot, n) in out.iter_mut().zip(ends) {
            *slot = *n;
        }
        for i in 1..ends.len() {
            let mut j = i;
            while j > 0 && band(&out[j - 1]) < band(&out[j]) {
                out.swap(j - 1, j);
                j -= 1;
            }
        }
        ends.len()
    }

    /// The task row `row` when it is the `[pressure_service]` task.
    fn pressure_service_task(&self, row: Option<usize>) -> Option<&crate::TaskSpec<'a>> {
        let task = row.and_then(|r| self.tasks().get(r))?;
        self.pressure.as_ref().is_some_and(|p| p.task == task.name).then_some(task)
    }

    /// `trim_wait_ms` of the `[pressure_service]` row, for the task row `row` that is the service; `NotFound` for any other.
    pub fn pressure_wait_ms(&self, row: Option<usize>) -> Result<u32, azos_abi::error::Status> {
        self.pressure_service_task(row).and(self.pressure.as_ref()).map(|p| p.trim_wait_ms).ok_or(azos_abi::error::Status::NotFound)
    }

    /// The row the pressure service's `index`th victim is (the order of [`Topology::pressure_victims`]), for the task row `row`:
    /// `Invalid` past the list; `NotFound` when `row` is not the service or holds no `victim.<ROW>` grant for it (`READ` and `WRITE`, not to hand on).
    /// Canary `victim-grant-unchecked-canary`: the grant is not asked for.
    pub fn pressure_victim(&self, row: Option<usize>, index: usize) -> Result<MaybeStr<'a>, azos_abi::error::Status> {
        use azos_abi::error::Status;
        let task = self.pressure_service_task(row).ok_or(Status::NotFound)?;
        let mut order = [MaybeStr::from_bytes(&[]); PRESSURE_TERMINATES_MAX];
        let n = self.pressure_victims(&mut order);
        if index >= n {
            return Err(Status::Invalid);
        }
        let name = order[index];
        let granted = cfg!(feature = "victim-grant-unchecked-canary")
            || self.caps_of(task).iter().any(|c| {
                c.kind == azos_abi::cap::CapKind::Domain
                    && c.perms == azos_abi::cap::CapPerms::RW
                    && !c.transfer
                    && c.target.as_str().strip_prefix(VICTIM_PREFIX).is_some_and(|r| r.as_bytes() == name.as_bytes())
            });
        if granted { Ok(name) } else { Err(Status::NotFound) }
    }

    /// May the pressure service end row `name`? Only a ring-3 row in a class that is not real time,
    /// never the component manager.
    fn may_be_ended(&self, name: &MaybeStr<'a>) -> bool {
        let Some(t) = self.find_task(name) else { return false };
        t.is_ring3()
            && t.name.as_bytes() != crate::builder::TASK_COMPMGR_IMAGE
            && !crate::neverallow::REALTIME_CLASSES.contains(&t.class_name.as_bytes())
            && !t.profile.is_declared()
    }

    /// The cross-row half: the service's task and every row it ends exist and may be ended.
    pub(super) fn pressure_admission(&self) -> Result<(), AdmissionError> {
        match &self.pressure {
            Some(p) if self.find_task(&p.task).is_none() || !p.terminates().iter().all(|n| self.may_be_ended(n)) => {
                Err(AdmissionError::BadRow(RowKind::PressureService))
            }
            _ => Ok(()),
        }
    }
}
