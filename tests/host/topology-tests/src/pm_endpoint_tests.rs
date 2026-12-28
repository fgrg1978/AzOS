// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Drivers serve `endpoint.pm-<class>-<device>`. `POWER.ELF` calls them. The kernel badges that grant with the class.

use azos_abi::cap::{CapKind, CapPerms};
use azos_devif::power::runtime::{self, badge_class, DeviceClass, ENDPOINT_PREFIX};

use crate::cap_seed::seed_one_cap;
use crate::cap_store;
use crate::cap_seed_bridge_tests::fresh_tid;

struct Server {
    device: &'static str,
    image: &'static [u8],
    row: bool,
    /// Is the caller's grant there without the driver's row?
    dormant: bool,
}

const SERVERS: [Server; 3] = [
    Server { device: "io-gpio", image: b"GPIODRV.ELF", row: azos_limits::USERSPACE_GPIODRV, dormant: true },
    Server { device: "monitor-ina", image: b"INADRV.ELF", row: azos_topology::builder::INADRV_ROW, dormant: false },
    Server { device: "io-rng", image: b"RNGDRV.ELF", row: azos_topology::builder::RNGDRV_ROW, dormant: false },
];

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

/// One serving row and one calling row (`POWER.ELF` EXEC), the pair only where the driver has a ring-3 row.
/// **Canary.** Rename a class in `DeviceClass::name`, or drop either row's grant in `builder.rs`: this goes red.
#[test]
fn every_device_has_one_server_row_and_the_power_row_calls_it() {
    let topo = azos_topology::default_minimal();
    for Server { device, image, row, dormant } in SERVERS {
        let target = format!("{ENDPOINT_PREFIX}{device}");
        let grants: Vec<_> = grants_of(&topo, &target).collect();
        if !row && !dormant {
            assert!(grants.is_empty(), "{target} is granted though no row serves it: {grants:?}");
            continue;
        }
        let serving: Vec<_> = grants.iter().filter(|(_, p)| p.contains(CapPerms::READ)).collect();
        assert_eq!(serving.len(), usize::from(row), "{target}: one server where its driver ships, got {grants:?}");
        if row {
            assert_eq!(serving[0].0, image, "{target} is served by the device's own driver row");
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
                assert!(runtime::endpoint_device(c.target.as_str()).is_some(), "{} names no device", c.target.as_str());
            }
        }
    }
}

/// The calling badges carry each device's class and read|exec, not `WRITE`. The driver's grant is unbadged.
/// **Canary.** Remove the `grant_badge` arm of `cap_seed.rs`: the badges are 0 and no device is found.
#[test]
fn power_badges_carry_the_classes() {
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    let topo = azos_topology::default_minimal();
    host_needs!(crate::optional_row(&topo, b"POWER.ELF", azos_limits::USERSPACE_POWER).is_some(), "CONFIG_USERSPACE_POWER=y");
    let row = crate::shipped_row(&topo, b"POWER.ELF");
    let tid = fresh_tid();
    for c in topo.caps_of(row) {
        let _ = seed_one_cap(tid, c.kind, c.perms, c.target.as_str());
    }
    let mut badges = Vec::new();
    cap_store::with_table(tid, |t| {
        let _ = t.lookup_where(crate::cap::ty::ENDPOINT, |_, b, _| {
            badges.push(b);
            false
        });
    })
    .unwrap();
    for class in DeviceClass::ALL {
        let of_class = badges.iter().filter(|b| badge_class(**b) == Some(class));
        let ops: Vec<_> = of_class.map(|b| *b as u8).collect();
        let want = SERVERS.iter().filter(|s| (s.row || s.dormant) && s.device.starts_with(class.name())).count();
        assert_eq!(ops, vec![runtime::CLASS_READ | runtime::CLASS_EXEC; want], "{class:?}: observe and control, not act for a caller");
    }
}

#[test]
fn only_the_calling_grant_of_a_device_endpoint_carries_a_badge() {
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    let server = fresh_tid();
    assert!(seed_one_cap(server, CapKind::Endpoint, CapPerms::READ, "endpoint.pm-io-gpio").is_some());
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

/// The row of the ring-3 random driver holds the device the build names, and a line only where ring 3 may have it.
/// **Mutants** `rngdrv-pci-as-mmio`, `rngdrv-pci-with-a-line`: red.
// covers: CONFIG_RNGDRV_PCI test
#[test]
fn rng_row_holds_its_device() {
    use azos_topology::builder::{rng_device, RNGDRV_ROW};
    assert_eq!(rng_device(true), (&b"mmio.pci:1af4:1044"[..], None));
    assert_eq!(rng_device(false), (&b"mmio.virtio:4"[..], Some(&b"irq.virtio:4"[..])));
    let topo = azos_topology::default_minimal();
    let held: Vec<&str> = topo.tasks().iter().filter(|r| r.name.as_bytes() == b"RNGDRV.ELF")
        .flat_map(|r| topo.caps_of(r).iter().filter(|c| c.kind == CapKind::Device).map(|c| c.target.as_str())).collect();
    let (registers, line) = rng_device(azos_limits::RNGDRV_PCI);
    let want: Vec<&str> = [Some(registers), line].into_iter().flatten().map(|t| core::str::from_utf8(t).unwrap()).collect();
    assert_eq!(held, if RNGDRV_ROW { want } else { vec![] });
}
