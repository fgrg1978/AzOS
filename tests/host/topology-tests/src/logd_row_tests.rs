// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::default_minimal;

/// **The row is the whole of the sink's authority**: the kernel's log ring
/// `READ|MAP` (it can neither write the ring nor hand it on) and the `/fat`
/// tree its files are written in, its own directory. No endpoint, to serve or to call; it starts exactly with
/// Kconfig `KLOG`, and the supervisor restarts it on failure.
///
/// **Canary.** Add `WRITE` to the ring grant: the permission assertion goes
/// red (and `azos_ipc::kregion` would refuse the row at boot). Give it an
/// endpoint: the kind assertion goes red.
#[test]
fn the_sink_row_reads_the_ring_and_writes_its_tree() {
    let t = default_minimal();
    assert_eq!(t.admission_check(), Ok(()));
    host_needs!(crate::optional_row(&t, azos_topology::builder::TASK_LOGD_IMAGE, azos_limits::USERSPACE_LOGD).is_some(), "CONFIG_USERSPACE_LOGD=y");
    let row = crate::shipped_row(&t, azos_topology::builder::TASK_LOGD_IMAGE);
    let caps = t.caps_of(row);
    // With the sealed security log, its page comes after the ring.
    let page = usize::from(azos_limits::SEC_LOG);
    assert_eq!(caps.len(), 2 + page);
    assert_eq!((caps[0].kind, caps[0].perms, caps[0].transfer), (CapKind::MemObj, CapPerms::READ.union(CapPerms::MAP), false));
    assert_eq!(caps[0].target.as_bytes(), b"klog.ring");
    if page == 1 {
        let rwm = CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::MAP);
        assert_eq!((caps[1].kind, caps[1].perms, caps[1].transfer, caps[1].target.as_bytes()), (CapKind::MemObj, rwm, false, &b"klog.ack"[..]));
    }
    assert_eq!((caps[1 + page].kind, caps[1 + page].perms, caps[1 + page].target.as_bytes()), (CapKind::Node, CapPerms::RW, &b"/fat/LOG"[..]));
    assert!(caps.iter().all(|c| c.kind != CapKind::Endpoint), "it serves and calls nothing");
    assert_eq!(row.start, azos_limits::KLOG, "it starts exactly with the log");
    assert_eq!(row.restart, azos_topology::RestartPolicy::OnFailure);
}

/// **The sink's page is logd's alone**: no other row of the built-in
/// topology asks for `MemObj klog.ack`.
#[test]
fn only_the_sink_is_granted_its_page() {
    let t = default_minimal();
    for row in t.tasks() {
        let asks = t.caps_of(row).iter().any(|c| c.target.as_bytes() == b"klog.ack");
        let logd = row.name.as_bytes() == azos_topology::builder::TASK_LOGD_IMAGE;
        assert_eq!(asks, logd && azos_limits::SEC_LOG, "{:?}", core::str::from_utf8(row.name.as_bytes()));
    }
}
