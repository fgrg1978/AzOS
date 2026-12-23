// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Empty-queue calls hand back the port link. Poll accept and `MSG_MORE` are answered. The port alternates queued events and table sources.
//! A wait with no deadline returns and counts. A test's bounded turns are its timeout.

#[path = "../../../../crates/core/ipc/src/ep_queue.rs"]
pub mod ep_queue;

#[path = "../../../../crates/core/ipc/src/port_link.rs"]
pub mod port_link;

// The dispatch integration fixture queues undonated calls to one server.
#[cfg(not(test))]
extern crate self as azos_sched;
#[cfg(not(test))]
pub fn idx_for_tid(_: u32) -> Option<usize> {
    unreachable!("dispatch has no donated call to retarget")
}
#[cfg(not(test))]
mod fastcall {
    pub fn retarget_donation(_: usize, _: u32, _: usize) -> Option<u32> {
        unreachable!("dispatch has no donated call to retarget")
    }
    pub fn wake_members(_: u32, _: &[u32]) {
        unreachable!("dispatch has no group")
    }
}
#[cfg(not(test))]
mod endpoint {
    pub fn group_emptied(_: usize, _: u32) {
        unreachable!("dispatch has no group")
    }
}
