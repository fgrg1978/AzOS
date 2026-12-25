// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The error enums live in the real files, so those files are pulled whole. Their `#[cfg(test)]` modules stay out: Cargo passes `--cfg test` only to the crate under test.
//! `signal` is `todo!()`, so a test that reaches it fails loudly.

// One host stand-in serves the driver crates the sources name.
extern crate syscall_test_ipc_drivers as azos_drv_base;
extern crate syscall_test_ipc_drivers as azos_drv_bus;
extern crate syscall_test_ipc_drivers as azos_drv_block;
extern crate syscall_test_ipc_drivers as azos_drv_irqchip;

#[path = "../../../../../../crates/core/caps/src/cap.rs"]
pub mod cap;
#[path = "../../../../../../crates/core/caps/src/authority_policy.rs"]
pub mod authority_policy;

#[path = "../../../../../../crates/core/caps/src/cap_store.rs"]
pub mod cap_store;

#[path = "../../../../../../crates/core/ipc/src/port.rs"]
pub mod port;

#[path = "../../../../../../crates/core/ipc/src/port_link.rs"]
pub mod port_link;

#[path = "../../../../../../crates/core/ipc/src/lazy_wake.rs"]
pub mod lazy_wake;

#[path = "../../../../../../crates/core/ipc/src/lend.rs"]
pub mod lend;

// The authority check lives here. A stand-in would make the denial test assert the stand-in.
#[path = "../../../../../../crates/core/ipc/src/endpoint.rs"]
pub mod endpoint;

pub use azos_mm::memobj as memobj_core;
#[path = "../../../../../../crates/core/ipc/src/memobj_cap.rs"]
pub mod memobj_cap;
pub mod memobj {
    pub use super::memobj_cap::*;
    pub use super::memobj_core::*;
}

#[path = "../../../../../../crates/core/ipc/src/inspect_region.rs"]
pub mod inspect_region;
#[path = "../../../../../../crates/core/ipc/src/kregion.rs"]
pub mod kregion;

#[path = "../../../../../../crates/core/ipc/src/io_ring.rs"]
pub mod io_ring;

// `PORT_SRC_IRQ` stores its binding through `irq_bind_port`.
#[path = "../../../../../../crates/core/ipc/src/irq_bind.rs"]
pub mod irq_bind;
#[path = "../../../../../../crates/core/ipc/src/msi_bind.rs"]
pub mod msi_bind;

#[path = "../../../../../../crates/core/ipc/src/irq_shared.rs"]
pub mod irq_shared;

// Both sides of the syscall see one bus.
#[path = "../../../../../../crates/core/ipc/src/mmio_cap.rs"]
pub mod mmio_cap;

#[path = "../../../../../../crates/core/ipc/src/ioport_cap.rs"]
pub mod ioport_cap;

#[path = "../../../../../../crates/core/ipc/src/dma_bind.rs"]
pub mod dma_bind;


#[path = "../../../../../../crates/core/caps/src/file_cap.rs"]
pub mod file_cap;

#[path = "../../../../../../crates/core/caps/src/swap_cap.rs"]
pub mod swap_cap;

#[path = "../../../../../../crates/core/ipc/src/launch_cap.rs"]
pub mod launch_cap;

// What a row's grants are minted by (`foreign_fork_tests`).
#[path = "../../../../../../crates/core/ipc/src/cap_seed.rs"]
pub mod cap_seed;


// `hart_id` is inline asm. This records the category and the four words only, in call order.
pub const TRACE_SYSCALL: u8 = 3;

static TRACE_EVENTS: std::sync::Mutex<Vec<(u8, u32, u32, u32, u32)>> =
    std::sync::Mutex::new(Vec::new());

pub fn trace_event(category: u8, d0: u32, d1: u32, d2: u32, d3: u32) {
    TRACE_EVENTS.lock().unwrap_or_else(|e| e.into_inner()).push((category, d0, d1, d2, d3));
}

pub fn shim_take_trace_events() -> Vec<(u8, u32, u32, u32, u32)> {
    std::mem::take(&mut *TRACE_EVENTS.lock().unwrap_or_else(|e| e.into_inner()))
}

/// Stand-in for `azos_ipc::fastcall`'s `warrant_peer` (the sound host asks it
/// who made the call a server says it is serving). The real one is
/// `ep_queue::warrant_peer`, tested with its queues in `tests/host/ipc-fast-tests`
/// (the holder alone, the call unanswered); here a test says which calls are
/// being served.
pub mod fastcall {
    /// `(handle, holder, caller)` of every call a test set up as accepted and
    /// unanswered.
    static SERVING: std::sync::Mutex<Vec<(u64, u32, u32)>> = std::sync::Mutex::new(Vec::new());

    /// `(caller, is v2)` of the unanswered call `handle` names, when `holder`
    /// holds its warrant.
    pub fn warrant_peer(handle: u64, holder: u32) -> Option<(u32, bool)> {
        let v = SERVING.lock().unwrap_or_else(|e| e.into_inner());
        v.iter().find(|&&(h, s, _)| h == handle && s == holder).map(|&(_, _, caller)| (caller, true))
    }

    /// Test-only: `holder` has accepted the call `handle` of task `caller`.
    pub fn shim_serve(handle: u64, holder: u32, caller: u32) {
        SERVING.lock().unwrap_or_else(|e| e.into_inner()).push((handle, holder, caller));
    }

    /// What a call in service says of itself (`azos_ipc::ep_queue::Served`).
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Served {
        pub caller: u32,
        pub told: Option<Told>,
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Told {
        pub label: u32,
        pub origin: u64,
        pub request: u64,
    }

    /// What a test says the descriptor-form calls took along, by handle.
    static TOLD: std::sync::Mutex<Vec<(u64, Told)>> = std::sync::Mutex::new(Vec::new());

    /// Stand-in for `ep_queue::served`, tested with its queues in `tests/host/ipc-fast-tests`.
    pub fn served(handle: u64, holder: u32) -> Option<Served> {
        let (caller, _) = warrant_peer(handle, holder)?;
        let told = TOLD.lock().unwrap_or_else(|e| e.into_inner()).iter().rev().find(|t| t.0 == handle).map(|t| t.1);
        Some(Served { caller, told })
    }

    /// Test-only: the call `handle` took `told` along.
    pub fn shim_tell(handle: u64, told: Told) {
        TOLD.lock().unwrap_or_else(|e| e.into_inner()).push((handle, told));
    }

    /// What a warrant move came to (`azos_ipc::ep_queue::Delegated`).
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Delegated {
        Moved,
        Stale,
        Refused,
        Gone,
    }

    /// Stand-in for the warrant move (`ep_queue::delegate`, tested with its
    /// queues in `tests/host/ipc-fast-tests`): the call `handle` that `holder`
    /// serves is from then on served by `to`.
    pub fn delegate(handle: u64, holder: u32, to: u32) -> Delegated {
        let mut v = SERVING.lock().unwrap_or_else(|e| e.into_inner());
        match v.iter_mut().find(|s| s.0 == handle && s.1 == holder) {
            Some(s) => {
                s.1 = to;
                Delegated::Moved
            }
            None => Delegated::Refused,
        }
    }

    /// Stand-in for the deadline hold's move (`ep_queue::move_hold`, tested in
    /// `tests/host/ipc-fast-tests`): a move carries no [`shim_hold`] ceiling.
    pub fn move_hold(_from: usize, _from_tid: u32, _to: usize, _to_tid: u32, _handle: u64) {}

    /// Test-only: every call is answered.
    pub fn shim_answer_all() {
        SERVING.lock().unwrap_or_else(|e| e.into_inner()).clear();
        TOLD.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// What [`held`] found (`azos_ipc::ep_queue::Held`).
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Held {
        None,
        Live { handle: u64, ceiling: u64 },
    }

    /// `(slot, holder, ceiling)` of every deadline warrant a test set as held.
    static HOLDS: std::sync::Mutex<Vec<(usize, u32, u64)>> = std::sync::Mutex::new(Vec::new());

    /// Stand-in for `ep_queue::held` (tested in `tests/host/ipc-fast-tests`): the
    /// earliest ceiling a test set for `holder` in `slot`; the handle is its row.
    pub fn held(slot: usize, holder: u32) -> Held {
        let v = HOLDS.lock().unwrap_or_else(|e| e.into_inner());
        v.iter()
            .enumerate()
            .filter(|(_, &(s, h, _))| s == slot && h == holder)
            .min_by_key(|(_, &(_, _, c))| c)
            .map_or(Held::None, |(i, &(_, _, ceiling))| Held::Live { handle: i as u64 + 1, ceiling })
    }

    /// Test-only: `holder` in `slot` works under a deadline warrant of `ceiling`.
    pub fn shim_hold(slot: usize, holder: u32, ceiling: u64) {
        HOLDS.lock().unwrap_or_else(|e| e.into_inner()).push((slot, holder, ceiling));
    }

    /// `(slot, holder, ceiling)` of every ceiling a test set as kept for a call its caller withdrew.
    static KEPT: std::sync::Mutex<Vec<(usize, u32, u64)>> = std::sync::Mutex::new(Vec::new());

    /// Stand-in for `ep_queue::retained::ceiling` (tested in `tests/host/ipc-fast-tests`): the
    /// lowest ceiling a test kept for `holder` in `slot`, 0 for none.
    pub fn retained_ceiling(slot: usize, holder: u32) -> u64 {
        let v = KEPT.lock().unwrap_or_else(|e| e.into_inner());
        v.iter().filter(|&&(s, h, _)| s == slot && h == holder).map(|&(_, _, c)| c).min().unwrap_or(0)
    }

    /// Test-only: `holder` in `slot` keeps `ceiling` for a call its caller withdrew.
    pub fn shim_retain(slot: usize, holder: u32, ceiling: u64) {
        KEPT.lock().unwrap_or_else(|e| e.into_inner()).push((slot, holder, ceiling));
    }

    /// Test-only: no task holds a deadline warrant or keeps a ceiling.
    pub fn shim_unhold_all() {
        HOLDS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        KEPT.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

/// Stand-in for `azos_ipc::trace`'s region: no tracer region on
/// the host, so the tracer's ops answer `Unsupported` once its capability
/// check has passed. The check itself is the real one.
pub mod trace {
    pub fn region_ref() -> Option<(u32, usize)> {
        None
    }
    /// The mask door (static keys are kernel-only): the real tracer's mask.
    pub fn set_mask(m: u32) -> u32 {
        azos_trace::set_mask(m)
    }
}
