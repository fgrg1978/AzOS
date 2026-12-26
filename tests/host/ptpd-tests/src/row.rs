// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::link;
use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::default_minimal;

/// Grant clock WRITE without transfer, the clock view, and optional READ/WRITE on NIC queue 0.
/// Canary: adding clock READ lets the daemon claim the service and fails the permission assertion.
#[test]
fn the_daemon_row_writes_clock_and_reads_the_clock_view() {
    let t = default_minimal();
    assert_eq!(t.admission_check(), Ok(()));
    let row = t.tasks().iter().find(|r| r.name.as_bytes() == azos_topology::builder::TASK_PTPD_IMAGE);
    assert_eq!(row.is_some(), azos_topology::builder::PTPD_ROW, "a row exactly when Kconfig PTPD");
    if row.is_none() {
        assert_eq!(t.clock().ptp_domain, None, "no daemon, no PTP domain declared");
    }
    host_needs!(azos_topology::builder::PTPD_ROW, "CONFIG_PTPD=y");
    let row = row.expect("the row the option adds");
    let caps = t.caps_of(row);
    let nic = match (azos_limits::PTPD_NIC_PATH, azos_limits::PTPD_NIC_QUEUE) {
        ("", 0) => None,
        ("", n) => Some(format!("eth{n}")),
        (path, _) => Some(format!("pci@{path}")),
    };
    assert_eq!(caps.len(), 4);
    assert_eq!((caps[0].kind, caps[0].perms, caps[0].transfer), (CapKind::Endpoint, CapPerms::WRITE, false));
    assert_eq!(caps[0].target.as_bytes(), b"clock.ptp");
    assert_eq!((caps[1].kind, caps[1].perms, caps[1].transfer), (CapKind::Endpoint, CapPerms::WRITE, false));
    assert_eq!(caps[1].target.as_bytes(), b"clock.ptp.pinned", "the label of a master the [clock] row pins");
    assert_eq!((caps[2].kind, caps[2].perms), (CapKind::MemObj, CapPerms::READ.union(CapPerms::MAP)), "the [clock] view");
    assert_eq!(caps[2].target.as_bytes(), b"inspect.clock");
    if nic.is_none() {
        assert_eq!((caps[3].kind, caps[3].target.as_bytes()), (CapKind::Net, &b"dgram:319-320>224.0.1.129:319-320"[..]), "UDP, without a NIC queue");
    }
    if let Some(nic) = nic {
        assert_eq!((caps[3].kind, caps[3].perms, caps[3].transfer), (CapKind::Device, CapPerms::RW, false));
        assert_eq!(caps[3].target.as_bytes(), format!("nicq.{nic}.0").as_bytes(), "queue 0 of the configured NIC");
    }
    assert!(row.start, "the kernel starts it with the row");
    assert_eq!(t.clock().ptp_domain, Some(azos_limits::PTPD_DOMAIN as u8), "the domain it serves is the [clock] row's");
}

/// A typo in `RESOURCE_CLOCK_PTP` would prevent the row from seeding; the badge is the source the daemon's samples carry.
#[test]
fn row_names_the_ptp_source() {
    let (iface, badge) = azos_devif::parse_target("clock.ptp").expect("clock.ptp names an interface");
    assert_eq!((iface.id, badge), (azos_devif::CLOCK_ID, azos_devif::clock::SOURCE_PTP));
    let (iface, badge) = azos_devif::parse_target("clock.ptp.pinned").expect("clock.ptp.pinned names an interface");
    assert_eq!((iface.id, badge), (azos_devif::CLOCK_ID, azos_devif::clock::SOURCE_PTP_PINNED));
    assert!(azos_devif::parse_target("clock.ptp.other").is_none());
}

/// The kernel's [clock] view encodes the topology domain as a number.
#[test]
fn every_declarable_domain_reads_back_from_the_view() {
    for d in 0..=azos_topology::PTP_DOMAIN_MAX {
        assert_eq!(link::domain_of(Some(d as u64)), Some(d));
    }
}
