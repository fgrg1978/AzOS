// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Drivers serve `endpoint.pm-<device>`. `POWER.ELF` calls them. The kernel badges that grant with the device key.

use azos_abi::cap::{CapKind, CapPerms};
use azos_devif::power::runtime::{self, badge_key, ENDPOINT_PREFIX, DEVICES};

use crate::cap_seed::seed_one_cap;
use crate::cap_store;
use crate::cap_seed_bridge_tests::fresh_tid;

const SERVERS: [(&str, &[u8]); 2] = [("gpio", b"GPIODRV.ELF"), ("ina", b"INADRV.ELF")];

fn grants_of<'a>(
    topo: &'a azos_topology::Topology,
    target: &'a str,
) -> impl Iterator<Item = (&'a [u8], CapPerms)> + 'a {
    topo.tasks().iter().flat_map(move |r| {
        topo.caps_of(r)
            .iter()
            .filter(move |c| c.kind == CapKind::Endpoint && c.target.as_str() == target)
            .map(move |c| (r.name.as_bytes(), c.perms))
    })
}

/// One serving row and one calling row (`POWER.ELF` EXEC). The `ina` pair exists only where the monitor has a ring-3 row.
/// **Canary.** Rename a device in `runtime::DEVICES`, or drop either row's grant in `builder.rs`: this goes red.
#[test]
fn every_device_has_one_server_row_and_the_power_row_calls_it() {
    let topo = azos_topology::default_minimal();
    for (name, server) in SERVERS {
        assert!(DEVICES.contains(&name), "{name} is not in runtime::DEVICES");
        let target = format!("{ENDPOINT_PREFIX}{name}");
        let grants: Vec<_> = grants_of(&topo, &target).collect();
        if name == "ina" && !azos_topology::builder::INADRV_ROW {
            assert!(grants.is_empty(), "{target} is granted though no row serves it: {grants:?}");
            continue;
        }
        let serving: Vec<_> = grants.iter().filter(|(_, p)| p.contains(CapPerms::READ)).collect();
        let ships = name == "ina" || azos_limits::USERSPACE_GPIODRV;
        assert_eq!(serving.len(), usize::from(ships), "{target}: one server where its driver ships, got {grants:?}");
        if ships {
            assert_eq!(serving[0].0, server, "{target} is served by the device's own driver row");
        }
        let calling: Vec<_> = grants.iter().filter(|(_, p)| !p.contains(CapPerms::READ)).collect();
        if crate::optional_row(&topo, b"POWER.ELF", azos_limits::USERSPACE_POWER).is_none() {
            assert!(calling.is_empty(), "{target}: a caller without the power service: {grants:?}");
            continue;
        }
        assert_eq!(calling.len(), 1, "{target}: one caller, got {grants:?}");
        assert_eq!(calling[0].0, b"POWER.ELF", "{target} is called by the power service");
        assert_eq!(calling[0].1, CapPerms::EXEC, "the power service controls the device, nothing more");
    }
    for r in topo.tasks() {
        for c in topo.caps_of(r) {
            if c.kind == CapKind::Endpoint && c.target.as_str().starts_with(ENDPOINT_PREFIX) {
                assert!(runtime::endpoint_key(c.target.as_str()).is_some(), "{} names no device", c.target.as_str());
            }
        }
    }
}

/// The calling badge carries the device key and read|exec, not `WRITE`. Keys differ. The driver's grant is unbadged.
/// **Canary.** Remove the `grant_badge` arm of `cap_seed.rs`: the badge is 0 and every key lookup fails.
#[test]
fn the_power_row_is_badged_with_each_devices_key_and_its_classes() {
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    let topo = azos_topology::default_minimal();
    let Some(row) = crate::optional_row(&topo, b"POWER.ELF", azos_limits::USERSPACE_POWER) else { return };
    let tid = fresh_tid();
    for c in topo.caps_of(row) {
        let _ = seed_one_cap(tid, c.kind, c.perms, c.target.as_str());
    }
    let mut keys = Vec::new();
    for (name, _) in SERVERS {
        if name == "ina" && !azos_topology::builder::INADRV_ROW {
            continue;
        }
        let key = runtime::device_key(name).unwrap();
        let found = cap_store::with_table(tid, |t| {
            t.lookup_where(crate::cap::ty::ENDPOINT, |_, b, _| badge_key(b) == key).map(|h| {
                let badge = t.ext_of(h).map_or(0, |e| e.badge);
                badge
            })
        })
        .flatten()
        .unwrap_or_else(|| panic!("no capability carries the key of {name}"));
        assert_eq!(
            (found & 0xFF) as u8,
            runtime::CLASS_READ | runtime::CLASS_EXEC,
            "{name}: observe and control, not act for a caller"
        );
        keys.push(key);
    }
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), if azos_topology::builder::INADRV_ROW { 2 } else { 1 }, "one key per device");
}

#[test]
fn only_the_calling_grant_of_a_device_endpoint_carries_a_badge() {
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    let server = fresh_tid();
    assert!(seed_one_cap(server, CapKind::Endpoint, CapPerms::READ, "endpoint.pm-gpio").is_some());
    assert!(cap_store::with_table(server, |t| {
        t.lookup_where(crate::cap::ty::ENDPOINT, |_, b, _| b != 0).is_none()
    })
    .unwrap());
    let other = fresh_tid();
    assert!(seed_one_cap(other, CapKind::Endpoint, CapPerms::WRITE, "endpoint.demo-not-pm").is_some());
    assert!(cap_store::with_table(other, |t| {
        t.lookup_where(crate::cap::ty::ENDPOINT, |_, b, _| b != 0).is_none()
    })
    .unwrap());
    let third = fresh_tid();
    assert!(seed_one_cap(third, CapKind::Endpoint, CapPerms::EXEC, "endpoint.pm-nothing").is_some());
    assert!(cap_store::with_table(third, |t| {
        t.lookup_where(crate::cap::ty::ENDPOINT, |_, b, _| b != 0).is_none()
    })
    .unwrap());
}
