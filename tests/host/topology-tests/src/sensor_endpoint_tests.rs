// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::cap::CapPerms;
use crate::cap_seed::seed_one_cap;
use crate::cap_store;
use azos_abi::cap::CapKind;
use azos_topology::MaybeStr;

use super::cap_seed_bridge_tests::fresh_tid;

fn holds(tid: u32, ty: u32, need: CapPerms) -> bool {
    cap_store::with_table(tid, |t| {
        crate::endpoint::table_holds_host_badge_right(t, azos_devif::key::SENSOR, ty, need)
    })
    .unwrap_or(false)
}

/// `default_minimal()`'s autorun entry mints all ten sensor types, and
/// each one is findable by its OWN type -- not merely "some sensor
/// endpoint exists".
///
/// **Canary.** Make the `sensor` resource parser ignore its type and always
/// answer 0: this must go red, because nine of the ten lookups would then
/// find nothing at their own badge.
#[test]
fn the_topology_seeds_every_sensor_type_at_its_own_badge() {
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    let topo = azos_topology::default_minimal();
    let task = topo
        .find_task(&MaybeStr::from_bytes(b"autorun"))
        .expect("autorun declared");
    let tid = fresh_tid();
    for cap in topo.caps_of(task) {
        let _ = seed_one_cap(tid, cap.kind, cap.perms, cap.target.as_str());
    }

    let held = (0u32..=9).filter(|&ty| holds(tid, ty, CapPerms::READ)).count();
    assert_eq!(held, 10, "all ten sensor types must be seeded READ");

    // And NOT with WRITE: a sensor read is a read, and a grant carrying
    // WRITE would be authority the interface never asks for.
    let writable = (0u32..=9).filter(|&ty| holds(tid, ty, CapPerms::WRITE)).count();
    assert_eq!(writable, 0, "sensor endpoints must be READ-only");
    assert!(!holds(tid, 10, CapPerms::READ), "the row grants no sensor 10");
}

/// A sensor type the kernel does not serve, or a spelling that is not a
/// type, cannot be minted.
///
/// The bound is the interface's own (`azos_devif::sensor::INSTANCES_MAX`). An
/// instance past what the image keeps (Kconfig `SENSOR_INSTANCES`) is refused
/// by the server. The temperature sensors follow the board's own numbers.
#[test]
fn a_sensor_type_the_kernel_does_not_serve_cannot_be_minted() {
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    let tid = fresh_tid();
    for good in ["sensor.9", "sensor.11", "sensor.254"] {
        assert!(seed_one_cap(tid, CapKind::Endpoint, CapPerms::READ, good).is_some(), "{good}");
    }
    for bad in ["sensor.255", "sensor.256", "sensor.4294967295", "sensor.imu", "sensor"] {
        assert!(
            seed_one_cap(tid, CapKind::Endpoint, CapPerms::READ, bad).is_none(),
            "{bad} must not be mintable"
        );
    }
    // The camera the kernel serves is `frame.0`: a camera past it, or a
    // spelling that is not an index, cannot be minted either.
    assert!(seed_one_cap(tid, CapKind::Endpoint, CapPerms::READ, "frame.0").is_some());
    for bad in ["frame.1", "frame.255", "frame.cam", "frame"] {
        assert!(
            seed_one_cap(tid, CapKind::Endpoint, CapPerms::READ, bad).is_none(),
            "{bad} must not be mintable"
        );
    }
}
