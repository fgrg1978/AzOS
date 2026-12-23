// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The four hooks a port's asynchronous lend reaches the scheduler through (`azos_ipc::lend::set_hooks`).
//! An urgency is `1 + priority number`, 0 for none: it carries no deadline and no bandwidth, so neither can be lent.

use azos_sched_core::pi_attr::{port_attr, port_urge};

/// A port has no warrant level: the server's floor ([`crate::classes::async_floor`]) is its only hold-back.
const PORT_CEILING: u32 = 0;

/// The calling task's urgency now. 0 in an interrupt handler (the task it interrupted is not the publisher) and on a CPU the interrupt depth does not cover: it cannot know there, so it lends nothing.
pub fn publisher() -> u16 {
    if !task_context() {
        return 0;
    }
    crate::scheduler::current_class_priority().map_or(0, |(class, prio)| port_urge(class, prio))
}

/// Is the CPU outside an interrupt handler? `false` on a CPU the interrupt depth does not cover: it cannot know there.
fn task_context() -> bool {
    crate::scheduler::on_this_hart(|cpu| cpu < azos_sync::isr_depth::MAX_HARTS && !azos_sync::isr_depth::in_isr(cpu))
}

/// The urgency of the task in slot `idx` by its own class and base priority, never one a boost or a lend holds it at: what a ring's owner and the holder of a reservation publish. 0 for a fair, idle or gone task.
pub fn urge_of(idx: usize) -> u16 {
    crate::scheduler::slot_class_base_priority(idx).map_or(0, |(class, prio)| port_urge(class, prio))
}

/// Lend `server` the priority `urge` stands for, under `source`, for `bound_ns` (`async_lend` caps it at one fair slice).
/// A full table or a gone server lends nothing, and neither does an interrupt handler: the urgency it was handed waits for the take.
pub fn lend(server: u32, source: usize, urge: u16, bound_ns: u64) {
    if !task_context() {
        return;
    }
    if let Some(attr) = port_attr(urge) {
        let _ = crate::async_lend(server, source, attr, PORT_CEILING, bound_ns);
    }
}

/// `server` is back on `source`.
pub fn unlend(server: u32, source: usize) {
    let _ = crate::async_unlend(server, source);
}
