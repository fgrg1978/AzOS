// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::builder::decisd_caps;
use azos_topology::default_minimal;

fn grants(caps: &[azos_topology::CapSpec], target: &[u8]) -> Vec<(CapPerms, bool)> {
    caps.iter().filter(|c| c.kind == CapKind::MemObj && c.target.as_bytes() == target).map(|c| (c.perms, c.transfer)).collect()
}

/// **On, the row also maps the security ring alone (`klog.sec`),
/// read-only and not to hand on, and never the whole record region
/// (`klog.ring`); off, or without the decision records to mark, it maps
/// neither**, and the built-in row is the one its Kconfig asks for.
///
/// **Canary** `decisd-whole-record-region-canary`: the row is granted
/// `klog.ring` instead.
#[test]
fn the_seal_mark_grants_the_security_ring_alone_read_only() {
    let view = vec![(CapPerms::READ.union(CapPerms::MAP), false)];
    assert_eq!(grants(decisd_caps(true, true), b"klog.sec"), view);
    assert!(grants(decisd_caps(true, true), b"klog.ring").is_empty(), "not the kernel log and telemetry beside it");
    for (admin, seal) in [(true, false), (false, true), (false, false)] {
        let caps = decisd_caps(admin, seal);
        assert!(grants(caps, b"klog.sec").is_empty() && grants(caps, b"klog.ring").is_empty(), "admin {admin}, seal {seal}");
    }
    let named = |caps: &[azos_topology::CapSpec]| caps.iter().map(|c| (c.kind, c.perms, c.target.as_bytes().to_vec())).collect::<Vec<_>>();
    assert_eq!(named(&decisd_caps(true, true)[..4]), named(decisd_caps(true, false)), "the rest of the row is unchanged");
    let t = default_minimal();
    if let Some(row) = t.tasks().iter().find(|r| r.name.as_bytes() == azos_topology::builder::TASK_DECISD_IMAGE) {
        let admin = azos_limits::INSPECT && azos_limits::INSPECT_ADMIN_PAGES != 0;
        assert_eq!(grants(t.caps_of(row), b"klog.sec").len(), (admin && azos_limits::DECISD_SEAL_MARK) as usize);
        assert!(grants(t.caps_of(row), b"klog.ring").is_empty());
    }
}

/// **The whole record region is the sink's alone**: no row of the
/// built-in topology but logd's asks for `klog.ring`, and none but the
/// decision server's and the auditors' for `klog.sec`.
#[test]
fn only_the_sink_maps_the_whole_record_region() {
    let t = default_minimal();
    for row in t.tasks() {
        let name = row.name.as_bytes();
        let caps = t.caps_of(row);
        let label = core::str::from_utf8(name).unwrap_or("?");
        if !grants(caps, b"klog.ring").is_empty() {
            assert_eq!(name, azos_topology::builder::TASK_LOGD_IMAGE, "{label}");
        }
        if !grants(caps, b"klog.sec").is_empty() {
            assert!(name == azos_topology::builder::TASK_DECISD_IMAGE || row.auditor, "{label}");
        }
    }
}
