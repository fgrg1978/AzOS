// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::default_minimal;

/// The daemon's whole authority: the right to offer a measurement as the NTP source and one UDP port grant.
/// Canary: adding clock READ lets the daemon claim the service and fails the permission assertion.
#[test]
fn ntpd_row_holds_two_caps() {
    let t = default_minimal();
    assert_eq!(t.admission_check(), Ok(()));
    let row = t.tasks().iter().find(|r| r.name.as_bytes() == azos_topology::builder::TASK_NTPD_IMAGE);
    assert_eq!(row.is_some(), azos_topology::builder::NTPD_ROW, "a row exactly when Kconfig NTPD");
    host_needs!(azos_topology::builder::NTPD_ROW, "CONFIG_NTP_CLIENT=n+CONFIG_NTPD=y");
    let row = row.expect("the row the option adds");
    let caps = t.caps_of(row);
    assert_eq!(caps.len(), 2);
    assert_eq!((caps[0].kind, caps[0].perms, caps[0].transfer), (CapKind::Endpoint, CapPerms::WRITE, false));
    assert_eq!(caps[0].target.as_bytes(), b"clock.ntp");
    assert_eq!((caps[1].kind, caps[1].target.as_bytes()), (CapKind::Net, &b"dgram"[..]), "UDP and nothing else");
    assert!(row.start, "the kernel starts it with the row");
}

/// A typo in `RESOURCE_CLOCK_NTP` would keep the row from seeding; the badge is the source the daemon's samples carry.
#[test]
fn row_names_the_ntp_source() {
    let (iface, badge) = azos_devif::parse_target("clock.ntp").expect("clock.ntp names an interface");
    assert_eq!((iface.id, badge), (azos_devif::CLOCK_ID, azos_devif::clock::SOURCE_NTP));
    assert!(azos_devif::parse_target("clock.ntp.other").is_none());
}

/// The kernel's SNTP client and the daemon both offer the NTP source: Kconfig never has both.
#[test]
fn row_excludes_the_kernel_client() {
    assert!(!(azos_limits::NTPD && azos_limits::NTP_CLIENT));
}
