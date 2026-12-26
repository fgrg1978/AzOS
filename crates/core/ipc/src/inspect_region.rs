// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Rows `inspect.public`, `inspect.admin` and `inspect.<view>` mint `READ|MAP` on a kernel MemObj.
//! `inspect.admin` needs the task view already in the table. A mapping outlives that check.
//!
//! Gate canary: `inspect-view-canary` grants every published view along with
//! the public region, to a row that declares none of them.

use crate::cap::{ty, CapHandle, CapPerms};
use core::sync::atomic::{AtomicU32, Ordering};

/// No region published.
const NONE: u32 = u32::MAX;
static PUBLIC: AtomicU32 = AtomicU32::new(NONE);
static ADMIN: AtomicU32 = AtomicU32::new(NONE);
static VIEWS: [AtomicU32; ViewKind::ALL.len()] = [const { AtomicU32::new(NONE) }; ViewKind::ALL.len()];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ViewKind {
    Names = 0,
    Rpc = 1,
    Mcp = 2,
    Components = 3,
    Logins = 4,
    Clock = 5,
    Device = 6,
    Usb = 7,
}

impl ViewKind {
    pub const ALL: [ViewKind; 8] = [
        ViewKind::Names, ViewKind::Rpc, ViewKind::Mcp, ViewKind::Components, ViewKind::Logins, ViewKind::Clock,
        ViewKind::Device, ViewKind::Usb,
    ];

    pub const fn target(self) -> &'static str {
        match self {
            ViewKind::Names => "inspect.names",
            ViewKind::Rpc => "inspect.rpc",
            ViewKind::Mcp => "inspect.mcp",
            ViewKind::Components => "inspect.components",
            ViewKind::Logins => "inspect.logins",
            ViewKind::Clock => "inspect.clock",
            ViewKind::Device => "inspect.device",
            ViewKind::Usb => "inspect.usb",
        }
    }

    pub const fn key(self) -> u32 {
        use azos_abi::cap::*;
        match self {
            ViewKind::Names => SHM_INSPECT_NAMES,
            ViewKind::Rpc => SHM_INSPECT_RPC,
            ViewKind::Mcp => SHM_INSPECT_MCP,
            ViewKind::Components => SHM_INSPECT_COMPONENTS,
            ViewKind::Logins => SHM_INSPECT_LOGINS,
            ViewKind::Clock => SHM_INSPECT_CLOCK,
            ViewKind::Device => SHM_INSPECT_DEVICE,
            ViewKind::Usb => SHM_INSPECT_USB,
        }
    }

    fn of_target(t: &str) -> Option<ViewKind> {
        ViewKind::ALL.into_iter().find(|v| v.target() == t)
    }

    fn of_key(k: u32) -> Option<ViewKind> {
        ViewKind::ALL.into_iter().find(|v| v.key() == k)
    }
}

/// Boot, once per view, before any task is seeded.
pub fn publish_view(v: ViewKind, region: u32) {
    VIEWS[v as usize].store(region, Ordering::Release);
}

/// `READ|MAP` and nothing else.
pub const VIEW: CapPerms = CapPerms::READ.union(CapPerms::MAP);

pub const TARGET_PUBLIC: &str = "inspect.public";
pub const TARGET_ADMIN: &str = "inspect.admin";

/// Boot, once, before any task is seeded. `admin` absent stores the unpublished sentinel.
pub fn publish(public: u32, admin: Option<u32>) {
    PUBLIC.store(public, Ordering::Release);
    ADMIN.store(admin.unwrap_or(NONE), Ordering::Release);
}

fn published(a: &AtomicU32) -> Option<u32> {
    let r = a.load(Ordering::Acquire);
    (r != NONE).then_some(r)
}

/// `None` for another target, an unpublished region, rights other than `READ|MAP`, admin without the task view, or a full table.
pub fn seed_mint(tid: u32, target: &str, perms: CapPerms) -> Option<CapHandle> {
    seed_mint_in(tid, target, perms, || {})
}

fn holds_task_view(t: &crate::cap::CapTable) -> bool {
    t.holds_kind_resource_with(ty::TASK, 0, CapPerms::READ)
}

/// [`seed_mint`] with `window` run where a capability change of `tid` could land between the admin check and the grant.
fn seed_mint_in(tid: u32, target: &str, perms: CapPerms, window: impl FnOnce()) -> Option<CapHandle> {
    if perms != VIEW {
        return None;
    }
    let (region, needs_view) = match target {
        TARGET_PUBLIC => {
            // Gate canary: every view goes with the public region.
            if cfg!(feature = "inspect-view-canary") {
                for v in &VIEWS {
                    if let Some(r) = published(v) {
                        let _ = crate::cap::objref::grant_packed::<crate::cap::targets::Shm>(tid, perms, r);
                    }
                }
            }
            (published(&PUBLIC)?, false)
        }
        TARGET_ADMIN => (published(&ADMIN)?, true),
        t => (published(&VIEWS[ViewKind::of_target(t)? as usize])?, false),
    };
    // Gate canary: the task view is looked at in a hold of its own, before the grant.
    let apart = cfg!(feature = "inspect-admin-check-apart-canary");
    if needs_view && apart && !crate::cap_store::with_table(tid, holds_task_view).unwrap_or(false) {
        return None;
    }
    window();
    // The task view is checked in the hold of the table that grants, so one dropped in between is not honoured.
    let allowed = |t: &crate::cap::CapTable| !needs_view || apart || holds_task_view(t);
    crate::cap_store::grant_live::<crate::cap::targets::Shm>(tid, perms, region, 0, false, &allowed).map(|c| c.raw())
}

/// An `SHM_INSPECT_*` key becomes the published region's index. Anything else, including an unpublished key, is returned unchanged.
pub fn lookup_resource(resource: u32) -> u32 {
    use azos_abi::cap::{SHM_INSPECT_ADMIN, SHM_INSPECT_PUBLIC};
    let slot = match resource {
        SHM_INSPECT_PUBLIC => &PUBLIC,
        SHM_INSPECT_ADMIN => &ADMIN,
        k => match ViewKind::of_key(k) {
            Some(v) => &VIEWS[v as usize],
            None => return resource,
        },
    };
    match published(slot) {
        Some(r) => crate::cap::objref::resource_index(ty::SHM, r),
        None => resource,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use azos_abi::cap::{SHM_INSPECT_ADMIN, SHM_INSPECT_PUBLIC};
    use std::sync::{Mutex, MutexGuard};

    /// Process-wide statics: one test at a time.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    fn serial() -> MutexGuard<'static, ()> {
        ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn bound(tid: u32) -> u32 {
        azos_sched::shim_bind(tid, tid as usize);
        tid
    }

    #[test]
    fn an_unpublished_region_is_neither_minted_nor_translated() {
        let _g = serial();
        publish(NONE, None);
        assert!(seed_mint(bound(24), TARGET_PUBLIC, VIEW).is_none());
        assert!(seed_mint(24, TARGET_ADMIN, VIEW).is_none());
        assert_eq!(lookup_resource(SHM_INSPECT_PUBLIC), SHM_INSPECT_PUBLIC);
        assert_eq!(lookup_resource(SHM_INSPECT_ADMIN), SHM_INSPECT_ADMIN);
        assert_eq!(lookup_resource(3), 3);
    }

    #[test]
    fn only_read_is_granted_and_only_for_a_known_target() {
        let _g = serial();
        publish(0, Some(1));
        let tid = bound(25);
        for perms in [CapPerms::RW, CapPerms::WRITE, CapPerms::READ, CapPerms::MAP, VIEW.union(CapPerms::DUP), VIEW.union(CapPerms::TRANSFER)] {
            assert!(seed_mint(tid, TARGET_PUBLIC, perms).is_none(), "{perms:?}");
        }
        assert!(seed_mint(tid, "inspect.root", CapPerms::READ).is_none());
        assert!(seed_mint(tid, "inspect.", CapPerms::READ).is_none());
        assert!(seed_mint(tid, TARGET_PUBLIC, VIEW).is_some());
        publish(NONE, None);
    }

    #[test]
    fn the_admin_region_needs_the_task_view() {
        let _g = serial();
        publish(0, Some(1));
        let tid = bound(26);
        assert!(seed_mint(tid, TARGET_ADMIN, VIEW).is_none(), "no warrant, no admin region");
        assert!(seed_mint(tid, TARGET_PUBLIC, VIEW).is_some());
        assert!(seed_mint(tid, TARGET_ADMIN, VIEW).is_none());
        crate::cap_store::grant::<crate::cap::targets::Task>(tid, CapPerms::READ, 0).expect("the task view");
        assert!(seed_mint(tid, TARGET_ADMIN, VIEW).is_some(), "the warrant opens it");
        publish(NONE, None);
    }

    /// The admin region is not granted once the task view is gone, even if it was there when the seed began.
    ///
    /// **Canary** `inspect-admin-check-apart-canary`: the view is checked in a hold of its own, before the grant.
    #[test]
    fn admin_grant_after_drop_refused() {
        let _g = serial();
        publish(0, Some(1));
        let tid = bound(28);
        let view = crate::cap_store::grant::<crate::cap::targets::Task>(tid, CapPerms::READ, 0).expect("the task view");
        let granted = seed_mint_in(tid, TARGET_ADMIN, VIEW, || crate::cap_store::revoke(tid, view));
        assert!(granted.is_none(), "no task view, no admin region");
        publish(NONE, None);
    }

    #[test]
    fn a_view_is_granted_by_its_own_target_only() {
        let _g = serial();
        publish(0, Some(1));
        publish_view(ViewKind::Names, 2);
        let tid = bound(27);
        assert!(seed_mint(tid, "inspect.rpc", VIEW).is_none(), "an unpublished view is not granted");
        assert!(seed_mint(tid, "inspect.names", CapPerms::READ).is_none(), "READ|MAP only");
        assert!(seed_mint(tid, "inspect.names", VIEW).is_some());
        assert_eq!(lookup_resource(azos_abi::cap::SHM_INSPECT_NAMES), crate::cap::objref::resource_index(ty::SHM, 2));
        assert_eq!(lookup_resource(azos_abi::cap::SHM_INSPECT_RPC), azos_abi::cap::SHM_INSPECT_RPC);
        publish_view(ViewKind::Names, NONE);
        publish(NONE, None);
    }

    /// With one view published, its target alone is granted and its key alone names a region.
    ///
    /// Mutant `usb-view-under-device-target`.
    #[test]
    fn each_view_has_its_own_target_and_key() {
        let _g = serial();
        publish(0, None);
        let tid = bound(29);
        for v in ViewKind::ALL {
            publish_view(v, 2);
            for other in ViewKind::ALL {
                assert_eq!(seed_mint(tid, other.target(), VIEW).is_some(), other == v, "{other:?} with {v:?} published");
                assert_eq!(lookup_resource(other.key()) != other.key(), other == v, "{other:?} with {v:?} published");
            }
            assert!(azos_abi::cap::is_inspect_key(v.key()), "{v:?}: a program cannot map it");
            publish_view(v, NONE);
        }
        publish(NONE, None);
    }

    #[test]
    fn a_key_translates_to_the_region_index() {
        let _g = serial();
        publish(0, Some(1));
        assert_eq!(lookup_resource(SHM_INSPECT_PUBLIC), crate::cap::objref::resource_index(ty::SHM, 0));
        assert_eq!(lookup_resource(SHM_INSPECT_ADMIN), crate::cap::objref::resource_index(ty::SHM, 1));
        publish(NONE, None);
    }
}
