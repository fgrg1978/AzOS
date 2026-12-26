// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `azos_ipc` crate cannot be built for the host, so each module is pulled in with `#[path]`.

#[cfg(test)]
#[macro_use]
#[path = "../../host_skip.rs"]
mod host_skip;

// The compiled sources name driver crates. One host stand-in serves them.
extern crate ipc_test_drivers as azos_drv_irqchip;

// `port.rs` names `crate::cap` and `crate::cap_store`, so both paths must exist.
#[path = "../../../../crates/core/caps/src/cap.rs"]
pub mod cap;

#[path = "../../../../crates/core/caps/src/cap_store.rs"]
pub mod cap_store;

#[path = "../../../../crates/core/caps/src/file_cap.rs"]
pub mod file_cap;

pub use cap::objref;
#[path = "../../../../crates/core/ipc/src/inspect_region.rs"]
pub mod inspect_region;
#[path = "../../../../crates/core/ipc/src/kregion.rs"]
pub mod kregion;

#[path = "../../../../crates/core/ipc/src/port.rs"]
pub mod port;

#[path = "../../../../crates/core/ipc/src/lazy_wake.rs"]
pub mod lazy_wake;

#[path = "../../../../crates/core/ipc/src/lend.rs"]
pub mod lend;

#[path = "../../../../crates/core/ipc/src/port_link.rs"]
pub mod port_link;

#[path = "../../../../crates/core/ipc/src/irq_bind.rs"]
pub mod irq_bind;
#[path = "../../../../crates/core/ipc/src/msi_bind.rs"]
pub mod msi_bind;

#[path = "../../../../crates/core/ipc/src/irq_shared.rs"]
pub mod irq_shared;

// `memobj` names `crate::pmm` and `crate::cow`. Those are the shim's.
pub use azos_mm::{addr, aspace, cow, frame, pager, pmm, slot};
#[path = "../../../../crates/core/mm/src/memobj.rs"]
pub mod memobj_core;
#[path = "../../../../crates/core/ipc/src/memobj_cap.rs"]
pub mod memobj_cap;
pub mod memobj {
    pub use super::memobj_cap::*;
    pub use super::memobj_core::*;
}

#[cfg(test)]
mod endpoint_group;
#[cfg(test)]
mod move_undo;
#[cfg(test)]
mod refcount_wrap;
#[cfg(all(test, feature = "driver-swap"))]
mod swap_bill;
#[cfg(all(test, feature = "driver-swap"))]
mod swap_handles;

#[path = "../../../../crates/core/sched/src/futex_table.rs"]
pub mod futex_table;

#[path = "../../../../crates/core/ipc/src/io_ring.rs"]
pub mod io_ring;

// A generation wrap walks every cap table the other suites share.
#[path = "../../../../crates/core/ipc/src/endpoint.rs"]
pub mod endpoint;

// `cargo test` runs functions on several threads. One lock, or one suite's reset lands inside another's.
#[cfg(test)]
pub(crate) mod harness {
    use std::sync::{Mutex, MutexGuard};

    pub static SERIAL: Mutex<()> = Mutex::new(());

    /// Resets both shims. Each suite then sets the identity it needs.
    pub fn serial() -> MutexGuard<'static, ()> {
        let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        azos_sched::shim_reset();
        azos_mm::shim_reset();
        g
    }
}

// Fork inherits where `owner_tid == parent_tid`, not every endpoint cap the parent holds.
// TIDs 55/56/57 are unused by the other suites in this process.
#[cfg(test)]
mod fork_grant_tests {
    use crate::cap::{targets::Endpoint, Cap, CapError, CapPerms};
    use crate::cap_store;
    use crate::endpoint;
    use azos_abi::cap::{CapHandle, ty};

    const PARENT: u32 = 55;
    const CHILD: u32 = 56;
    const THIRD: u32 = 57;

    fn setup() -> std::sync::MutexGuard<'static, ()> {
        let g = crate::harness::serial();
        endpoint::__endpoint_reset_for_tests();
        cap_store::reset(PARENT);
        cap_store::reset(CHILD);
        cap_store::reset(THIRD);
        g
    }

    /// A virgin slot is generation 1 at index 0. `get_uncontained` reads only those.
    fn first_grant_handle() -> CapHandle {
        CapHandle::pack_checked(ty::ENDPOINT, 1, 0).expect("handle fields fit")
    }

    #[test]
    fn a_child_inherits_a_capability_to_its_parents_own_endpoint() {
        let _g = setup();
        assert!(
            endpoint::endpoint_create_cap(PARENT, CapPerms::RW).is_some(),
            "a fresh pool has room"
        );

        let minted = endpoint::endpoint_inherit_at_fork(PARENT, CHILD);
        assert_eq!(minted, 1, "exactly one endpoint was the parent's own");
        assert_eq!(cap_store::occupied(CHILD), 1);

        let child_cap: Cap<Endpoint> = Cap::from_raw(first_grant_handle());
        assert_eq!(
            endpoint::endpoint_dest_for(CHILD, child_cap.raw().to_word()),
            Ok(PARENT),
            "the inherited capability does not reach the parent",
        );
        assert!(
            cap_store::get(CHILD, child_cap, CapPerms::WRITE).is_ok(),
            "the child cannot even send with the capability it inherited",
        );
        assert_eq!(
            cap_store::get(CHILD, child_cap, CapPerms::READ),
            Err(CapError::MissingPerms),
            "the child got more than WRITE — it could act as the server",
        );
    }

    #[test]
    fn a_capability_the_parent_only_holds_is_not_inherited() {
        let _g = setup();
        // `grant` with the raw resource, the shape a move leaves the receiver.
        let third_ref = endpoint::endpoint_create(THIRD).expect("pool has room");
        let held_on_third: Cap<Endpoint> =
            cap_store::grant(PARENT, CapPerms::WRITE, third_ref).expect("table has room");
        assert_eq!(
            endpoint::endpoint_dest_for(PARENT, held_on_third.raw().to_word()),
            Ok(THIRD),
            "test setup: PARENT must actually reach THIRD's endpoint",
        );

        assert!(endpoint::endpoint_create_cap(PARENT, CapPerms::RW).is_some());

        let minted = endpoint::endpoint_inherit_at_fork(PARENT, CHILD);
        assert_eq!(minted, 1, "only the OWNED endpoint should be inherited, not the held one");
        assert_eq!(cap_store::occupied(CHILD), 1, "a second, unowned capability leaked through");

        let child_cap: Cap<Endpoint> = Cap::from_raw(first_grant_handle());
        assert_eq!(
            endpoint::endpoint_dest_for(CHILD, child_cap.raw().to_word()),
            Ok(PARENT),
            "the child's only capability must reach its parent",
        );
    }

    /// Canary. Drop the `DUP` check from `move_cap`: this test's `Err` assertion fails with `Ok(_)`.
    #[test]
    fn a_forked_childs_endpoint_capability_cannot_be_moved_to_a_third_party() {
        let _g = setup();
        assert!(endpoint::endpoint_create_cap(PARENT, CapPerms::READ).is_some());
        let minted = endpoint::endpoint_inherit_at_fork(PARENT, CHILD);
        assert_eq!(minted, 1, "precondition: the child inherited the endpoint");

        let child_cap: Cap<Endpoint> = Cap::from_raw(first_grant_handle());
        assert!(
            cap_store::get(CHILD, child_cap, CapPerms::WRITE).is_ok(),
            "precondition: CHILD's inherited capability works"
        );

        let moved = cap_store::move_cap(CHILD, THIRD, child_cap.raw(), None);
        assert_eq!(moved, Err(CapError::MissingPerms), "no DUP: the move is refused");
        assert_eq!(cap_store::occupied(THIRD), 0, "THIRD received nothing");
        // Refused before either table is touched.
        assert!(
            cap_store::get(CHILD, child_cap, CapPerms::WRITE).is_ok(),
            "CHILD keeps its own capability to its parent"
        );
    }
}

