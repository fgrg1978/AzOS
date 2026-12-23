// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The second listener of a Domain's pressure: the holder of its capability that bound a Port with `PORT_SRC_PRESSURE` on that handle.
//! It hears the level the Domain's own Port hears. A Port that is gone drops the binding.

use azos_caps_ipc_api::{BoundPortEvents, PortEvent};
use azos_sched::domain;

/// Tell the observer of `key` the event its own Port heard: pressure event `kind` at `level`, `code` the stalled share. True when a live Port took it.
pub(crate) fn tell(key: domain::Key, kind: u8, level: u64, code: u16) -> bool {
    let Some(bind) = domain::pressure_observer(key) else { return false };
    let event = PortEvent { key: bind.key, source_type: kind, source_id: level, code, cpu: 0 };
    let live = azos_ipc::port::BoundPort::queue_event_bound(bind.port, bind.epoch, event);
    if !live {
        domain::clear_pressure_observer(key, |now| *now == bind);
    }
    live
}

/// The live Domain of the task whose image is `row`, other than `except`. A row that is not running, or a name past the 15 bytes the task table keeps, has none.
pub(crate) fn live_domain_of(row: &str, except: Option<domain::Key>) -> Option<domain::Key> {
    (0..azos_sched::MAX_TASKS).find_map(|i| {
        let r = azos_sched::task_row_at(i)?;
        let live = r.state != b'Z' && r.name.split(|b| *b == 0).next() == Some(row.as_bytes());
        let key = azos_sched::task_domain(i);
        (live && key != domain::NONE && Some(key) != except && domain::held(key)).then_some(key)
    })
}

/// `tid`'s `READ|WRITE` `Cap<Domain>` on [`live_domain_of`] `row` (`azos_syscall::victim_cap`): the one it already holds when it holds one.
/// Handles on Domains that ended are closed first. The caller's own Domain: none.
pub(crate) fn mint_victim(tid: u32, row: &str) -> Option<azos_abi::cap::CapHandle> {
    use azos_abi::cap::{ty, CapPerms};
    let own = azos_sched::idx_for_tid(tid).map(azos_sched::task_domain);
    let key = live_domain_of(row, own)?;
    let perms = CapPerms::RW;
    let mut mine = [None; 8];
    azos_caps::cap_store::with_table(tid, |t| {
        for (slot, h) in mine.iter_mut().zip(t.handles_where(ty::DOMAIN, |_, _, p| p == perms)) {
            *slot = t.peek_raw(h).map(|(_, _, r)| (h, r));
        }
    });
    let mut held = None;
    for (h, r) in mine.into_iter().flatten() {
        if r == key {
            held = Some(h);
        } else if !domain::held(r) {
            let _ = azos_caps::cap_store::close(tid, h, ty::DOMAIN);
        }
    }
    held.or_else(|| azos_caps::cap_store::grant::<azos_caps::cap::targets::Domain>(tid, perms, key).map(|c| c.raw()))
}

/// Before any task is seeded.
pub(crate) fn install() {
    azos_syscall::victim_cap::set_minter(mint_victim);
}
