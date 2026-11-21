// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host stand-in for `azos_ipc`, used only by `tests/host/syscall-tests`.
//!
//! **Real, not stand-ins:** `cap`, `cap_store`, `port`, `shm`,
//! (the minters that remain) are the actual files from
//! `crates/core/ipc/src`, pulled in with `#[path]` the same way `tests/host/cap-tests`
//! already does for `cap.rs`/`cap_store.rs`. Target 1's `errno_for_*_err`
//! functions are pure matches over the error enums these files define
//! (`PortCapError`, `MemObjError`); getting the real enum
//! types means pulling the whole file, so this crate does. Their internal
//! `crate::cap::...` / `crate::cap_store::...` paths resolve correctly
//! because those names are `#[path]`-pulled at this crate's own root, same
//! as `tests/host/cap-tests`.
//!
//! **`io_ring` is pulled too, — the reported blocker was not
//! real.** This doc used to say `io_ring.rs` could not be
//! pulled because its embedded `#[cfg(test)]` module needs
//! `azos_mm::shim_reset` / `shim_free_count` / `shim_pages_in_use` and
//! `azos_sched::shim_set_current`. It does need those — but that module
//! is never compiled here. Cargo passes `--cfg test` only to the crate being
//! tested, never to its dependencies, and `syscall_test_ipc` is a dependency
//! of `azos_syscall_tests`. Pulling the real file changed nothing else:
//! it compiled unmodified on the first try, so `errno_for_ioring_err` is
//! covered like the others.
//!
//! **`signal` is still a hand-written stand-in.** The
//! legacy signal syscalls are not reached by any test here;
//! every function is `todo!()` rather than a plausible return value, so a
//! future test that does reach one fails loudly instead of quietly observing
//! a fabrication.

// The driver class crates the compiled sources name, all served by the
// one host stand-in `syscall_test_ipc_drivers`.
extern crate syscall_test_ipc_drivers as azos_drv_base;
extern crate syscall_test_ipc_drivers as azos_drv_bus;
extern crate syscall_test_ipc_drivers as azos_drv_block;
extern crate syscall_test_ipc_drivers as azos_drv_irqchip;

#[allow(dead_code)]
#[path = "../../../../../../crates/core/caps/src/cap.rs"]
pub mod cap;
// The authority table `crate::power` asks (dependency-free).
#[path = "../../../../../../crates/core/caps/src/authority_policy.rs"]
pub mod authority_policy;

#[allow(dead_code)]
#[path = "../../../../../../crates/core/caps/src/cap_store.rs"]
pub mod cap_store;

#[allow(dead_code)]

#[allow(dead_code)]
#[path = "../../../../../../crates/core/ipc/src/port.rs"]
pub mod port;

#[path = "../../../../../../crates/core/ipc/src/port_link.rs"]
pub mod port_link;

#[path = "../../../../../../crates/core/ipc/src/lazy_wake.rs"]
pub mod lazy_wake;

// Endpoints. The real module, like every other name here: the authority
// check `SYS_IPC_CALL` delegates to lives in it, and `unit6_contain`
// asserts that a forged endpoint handle records exactly one denial under
// `ty::ENDPOINT`. A stand-in would assert the stand-in.
#[path = "../../../../../../crates/core/ipc/src/endpoint.rs"]
pub mod endpoint;

pub use azos_mm::memobj as memobj_core;
#[allow(dead_code)]
#[path = "../../../../../../crates/core/ipc/src/memobj_cap.rs"]
pub mod memobj_cap;
pub mod memobj {
    pub use super::memobj_cap::*;
    pub use super::memobj_core::*;
}

// Kconfig INSPECT: `sys_cap_lookup` also translates an introspection key. The
// real module, which needs only the capability table.
#[path = "../../../../../../crates/core/ipc/src/inspect_region.rs"]
pub mod inspect_region;
// The terminal server's regions (`input.events`, `console.screen`): `sys_cap_lookup`
// translates their keys too.
#[path = "../../../../../../crates/core/ipc/src/kregion.rs"]
pub mod kregion;

#[allow(dead_code)]
#[path = "../../../../../../crates/core/ipc/src/io_ring.rs"]
pub mod io_ring;

// `PORT_SRC_IRQ` stores its binding through the real
// `irq_bind::irq_bind_port`.
#[path = "../../../../../../crates/core/ipc/src/irq_bind.rs"]
pub mod irq_bind;

// `DOMAIN_MMIO_MAP`'s argument check (MMIO region index), real: `mmio_resolve` and the
// grant rule. It reads the hardware bus through `azos_drv_bus::hwbus`, which
// `shims/ipc_drivers` re-exports from `shims/drivers` so both sides of the
// syscall see one bus.
#[path = "../../../../../../crates/core/ipc/src/mmio_cap.rs"]
pub mod mmio_cap;

// `DEVICE_IOPORT_ENABLE`'s refusal record and the port-range grant, over the same bus.
#[path = "../../../../../../crates/core/ipc/src/ioport_cap.rs"]
pub mod ioport_cap;

// `DEVICE_DMA_MAP`'s bindings, over the hardware bus above.
#[path = "../../../../../../crates/core/ipc/src/dma_bind.rs"]
pub mod dma_bind;


// The directory-tree `Cap<File>` the tree-modifying calls check.
#[path = "../../../../../../crates/core/caps/src/file_cap.rs"]
pub mod file_cap;

// The launch grant `SYS_SPAWN_EX` checks.
#[path = "../../../../../../crates/core/ipc/src/launch_cap.rs"]
pub mod launch_cap;


// ── Hand-written stand-ins (see module doc) ────────────────────────────────

// ── Hand-written stand-in: trace ring ───────────────────────────────
//
// The real `trace_event` (`crates/core/ipc/src/trace.rs`) reads
// `azos_arch::cpu::hart_id()` and `azos_time::now()`;
// the former resolves to nothing on this host target at all
// (`arch/facade/src/lib.rs`'s own `target_os = "none"` guard — see that
// file's doc for why calling the real thing here would either fail to link
// or execute a privileged instruction). This records category and the four
// data words only, in call order, which is exactly what
// `handlers::seccomp_deny_kill`'s host test needs: that the record exists
// and precedes the kill. It claims nothing about timestamps or hart IDs.
pub const TRACE_SYSCALL: u8 = 3;

static TRACE_EVENTS: std::sync::Mutex<Vec<(u8, u32, u32, u32, u32)>> =
    std::sync::Mutex::new(Vec::new());

pub fn trace_event(category: u8, d0: u32, d1: u32, d2: u32, d3: u32) {
    TRACE_EVENTS.lock().unwrap_or_else(|e| e.into_inner()).push((category, d0, d1, d2, d3));
}

/// Test-only control surface: every trace event recorded since the last call.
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
    /// `tests/host/ipc-fast-tests`): the shim keeps no ceilings.
    pub fn move_hold(_from: usize, _to: usize, _to_tid: u32, _handle: u64) {}

    /// Test-only: every call is answered.
    pub fn shim_answer_all() {
        SERVING.lock().unwrap_or_else(|e| e.into_inner()).clear();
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
