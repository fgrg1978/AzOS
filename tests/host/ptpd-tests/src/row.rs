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
    let Some(row) = row else {
        assert_eq!(t.clock().ptp_domain, None, "no daemon, no PTP domain declared");
        return;
    };
    let caps = t.caps_of(row);
    let nicq = azos_limits::PTPD_NIC_QUEUE;
    assert_eq!(caps.len(), if nicq == 0 { 2 } else { 3 }, "a NIC queue exactly when Kconfig PTPD_NIC_QUEUE names one");
    assert_eq!((caps[0].kind, caps[0].perms, caps[0].transfer), (CapKind::Endpoint, CapPerms::WRITE, false));
    assert_eq!(caps[0].target.as_bytes(), b"clock");
    assert_eq!((caps[1].kind, caps[1].perms), (CapKind::MemObj, CapPerms::READ.union(CapPerms::MAP)), "the [clock] view");
    assert_eq!(caps[1].target.as_bytes(), b"inspect.clock");
    if nicq != 0 {
        assert_eq!((caps[2].kind, caps[2].perms, caps[2].transfer), (CapKind::Device, CapPerms::RW, false));
        assert_eq!(caps[2].target.as_bytes(), format!("nicq.eth{nicq}.0").as_bytes(), "queue 0 of the configured interface");
    }
    assert!(row.start, "the kernel starts it with the row");
    assert_eq!(t.clock().ptp_domain, Some(azos_limits::PTPD_DOMAIN as u8), "the domain it serves is the [clock] row's");
}

/// A typo in `RESOURCE_CLOCK` would prevent the row from seeding.
#[test]
fn the_clock_endpoint_the_row_names_is_a_kernel_interface() {
    let (iface, badge) = azos_devif::parse_target("clock").expect("clock names an interface");
    assert_eq!((iface.id, badge), (azos_devif::CLOCK_ID, 0));
}

/// The kernel's [clock] view encodes the topology domain as a number.
#[test]
fn every_declarable_domain_reads_back_from_the_view() {
    for d in 0..=azos_topology::PTP_DOMAIN_MAX {
        assert_eq!(link::domain_of(Some(d as u64)), Some(d));
    }
}
