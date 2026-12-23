// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The real call queues and the real fast call over them, outside `cfg(test)`: an integration test that pulled them itself
//! would run their own tests too. The endpoint table, ports and capabilities around them are stand-ins.

extern crate self as azos_trace;

#[path = "../../../../../../crates/core/ipc/src/ep_queue.rs"]
pub mod ep_queue;
#[path = "../../../../../../crates/core/ipc/src/lend.rs"]
pub mod lend;
#[path = "../../../../../../crates/core/ipc/src/fastcall.rs"]
pub mod fastcall;
#[path = "../../../../../../crates/core/ipc/src/port_link.rs"]
pub mod port_link;

/// The kernel's own step in front of the published end of a call. Before the first call, once per process.
pub fn boot() {
    azos_sched::boot();
    ep_queue::on_retire(Some(|rec, donee| {
        azos_sched::reach(azos_sched::At::CallEnds);
        fastcall::retire_edge(rec, donee);
    }));
}

pub mod endpoint {
    pub fn group_emptied(_: usize, _: u32) {
        unreachable!("this fixture has single-server endpoints")
    }

    /// `endpoint::Dest`, for an endpoint slot this crate's caller opened itself.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Dest {
        pub r: u32,
        pub owner: u32,
        pub badge: u32,
        pub grouped: bool,
    }

    impl Dest {
        /// An unbadged capability to endpoint slot `ep` of generation `gen`, served by `owner`.
        pub fn new(ep: usize, gen: u32, owner: u32) -> Dest {
            Dest { r: ep as u32 | gen << 8, owner, badge: 0, grouped: false }
        }
        pub fn index(&self) -> usize {
            (self.r & 0xFF) as usize
        }
        pub fn generation(&self) -> u32 {
            self.r >> 8
        }
    }

    /// No call here owes a use.
    pub fn refund_if_refused<T, E>(_caller_tid: u32, _d: &Dest, outcome: Result<T, E>) -> Result<T, E> {
        outcome
    }

    pub fn post_call_notice(_ep: usize, _handle: u64, _code: u16, _hand: crate::lend::Hand) {}
}

pub mod port {
    pub enum PortSourceKind {
        Calls(u32),
    }

    /// No endpoint of these tests has a port.
    pub fn port_signal(_link: crate::port_link::PortLink, _kind: PortSourceKind) -> bool {
        false
    }
}

pub mod cap_store {
    /// No call of these tests moves a capability.
    pub fn delete_moved(_tid: u32, _handle: azos_abi::cap::CapHandle) -> bool {
        false
    }
}

/// The tracer, off.
pub fn ipc_call(_caller: u32, _server: u32, _label: u32) {}
pub const fn ipc_on() -> bool {
    false
}
pub mod raw {
    pub fn ipc_reply(_server: u32, _caller: u32, _status: u32) {}
}
