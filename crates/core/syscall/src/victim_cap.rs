// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `CAP_INFO_VICTIM`: the pressure service asks, row by row, for the handle it may end a Domain with.
//! The topology says which rows it may end and in what order (`Topology::pressure_victim`); the kernel resolves the row to its live
//! Domain at the time of the ask, so a row that restarted is a new Domain and a row not running yet is `NotFound`, not an alarm.

use azos_abi::cap::CapHandle;
use azos_abi::error::Status;

/// `(tid, row)`: grants `tid` `READ|WRITE` on the live Domain of the task whose image is `row`, the handle it already holds on that Domain if it has one.
pub type Minter = fn(u32, &str) -> Option<CapHandle>;

azos_common::ro_hook! {
    /// Unset: no victim can be found.
    static MINTER: Minter;
}

/// Once, before any task is seeded.
pub fn set_minter(f: Minter) {
    MINTER.set(f);
}

/// The handle `tid` (topology row `row`) gets on its `index`th victim of `topo`.
pub fn lookup_in(topo: &azos_topology::Topology<'_>, tid: u32, row: Option<usize>, index: usize) -> Result<CapHandle, Status> {
    let name = topo.pressure_victim(row, index)?;
    let mint = MINTER.get().ok_or(Status::NotFound)?;
    mint(tid, name.as_str()).ok_or(Status::NotFound)
}

/// A trim or a stop by the pressure service's row: the kernel's last resort counts its deadline from it. `stopped`: the Domain a
/// stop reached, and whether by force. The kernel ends nobody else while that one goes.
pub(crate) fn note_if_service(tid: u32, stopped: Option<(azos_sched::domain::Key, bool)>) {
    let row = crate::seed_row::row_of(tid);
    if azos_topology::get().is_some_and(|t| t.pressure_wait_ms(row).is_ok()) {
        let now = azos_time::now();
        azos_mm::last_resort::note_service_act(now);
        if let Some((key, force)) = stopped {
            azos_mm::last_resort::note_ended(key, now, force);
        }
    }
}

/// What `a3` of `CAP_INFO_VICTIM` asks for: the handle.
const WHAT_HANDLE: u64 = 0;
/// What `a3` of `CAP_INFO_VICTIM` asks for: the row's `trim_wait_ms`.
const WHAT_WAIT_MS: u64 = 1;

/// `SYS_CAP_INFO` with `CAP_INFO_VICTIM`: `index` is `a2`, `what` is `a3`.
pub(crate) fn sys_lookup(index: u64, what: u64) -> i64 {
    let me = azos_sched::current_task_tid();
    let Some(topo) = azos_topology::get() else { return Status::NotFound.to_syscall_ret() };
    let row = crate::seed_row::row_of(me);
    match what {
        WHAT_HANDLE => match lookup_in(topo, me, row, index as usize) {
            Ok(h) => crate::caps::seal_ret(me, h),
            Err(e) => e.to_syscall_ret(),
        },
        WHAT_WAIT_MS if index == 0 => match topo.pressure_wait_ms(row) {
            Ok(ms) => i64::from(ms),
            Err(e) => e.to_syscall_ret(),
        },
        _ => Status::Invalid.to_syscall_ret(),
    }
}
