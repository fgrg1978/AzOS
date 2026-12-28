// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::cap::{CapKind, CapPerms};

/// Endpoints a row serves that carry no IDL interface: raw message
/// endpoints (demo and bench servers, the native tests' meeting point), and the RPC proxy faces.
const NO_INTERFACE: &[&str] = &[
    "endpoint.demo",
    "endpoint.bench",
    "endpoint.ntest",
    "endpoint.rpc-decisions",
];

#[test]
fn every_served_endpoint_is_classified() {
    let topo = azos_topology::default_minimal();
    let mut seen = 0;
    for row in topo.tasks() {
        for c in topo.caps_of(row) {
            // Task-hosted endpoints only: `pwm.6` and the like are
            // kernel-hosted interfaces, whose `READ` is an op class.
            if c.kind != CapKind::Endpoint
                || !c.perms.contains(CapPerms::READ)
                || azos_topology::types::endpoint_target(c).is_none()
            {
                continue;
            }
            seen += 1;
            let ep = c.target.as_str();
            let in_table = crate::contracts::ops_of(ep.as_bytes()).is_some();
            let exempt = NO_INTERFACE.contains(&ep);
            assert!(
                in_table != exempt,
                "{} serves {ep}: it must be in compmgr's contracts::SERVED (it has an IDL \
                     interface) or in NO_INTERFACE above, and not in both", row.name.as_str()
            );
        }
    }
    assert!(seen > 0, "no row serves an endpoint: the test looks at nothing");
}

/// The table names only endpoints the topology declares (a renamed
/// endpoint leaves a dead entry), when the build has the serving row.
#[test]
fn served_table_names_declared_endpoints() {
    let topo = azos_topology::default_minimal();
    let declared = |ep: &[u8]| {
        topo.tasks().iter().any(|r| {
            topo.caps_of(r).iter().any(|c| c.kind == CapKind::Endpoint && c.target.as_bytes() == ep)
        })
    };
    let declared_any = crate::contracts::SERVED.iter().filter(|(e, _)| declared(e)).count();
    assert!(declared_any > 0);
    for (ep, ops) in crate::contracts::SERVED {
        assert!(!ops.is_empty());
        // Rows exist only under some features (PKGD_ROW, VMMD_ROW, INPUTD_ROW, LOGIND_ROW,
        // COMPOSITOR_ROW, AUDIOD_ROW, EXT4D_ROW): a table
        // entry without its row is dead only when the row is built.
        let row_built = match *ep {
            b"endpoint.packages" => azos_topology::builder::PKGD_ROW,
            b"endpoint.vmctl" => azos_topology::builder::VMMD_ROW,
            b"endpoint.input" => azos_topology::builder::INPUTD_ROW,
            b"endpoint.acpi" => azos_topology::builder::ACPID_ROW,
            b"endpoint.login" => azos_topology::builder::LOGIND_ROW,
            b"endpoint.compositor" => azos_topology::builder::COMPOSITOR_ROW,
            b"endpoint.powermon" => azos_topology::builder::INADRV_ROW,
            b"endpoint.buzzer" => azos_topology::builder::BUZZDRV_ROW,
            b"endpoint.audio" => azos_topology::builder::AUDIOD_ROW,
            b"endpoint.ext4" => azos_topology::builder::EXT4D_ROW,
            b"endpoint.names" => azos_limits::USERSPACE_NAMESD,
            b"endpoint.term" => azos_limits::USERSPACE_TERMD,
            b"endpoint.decisions" => azos_limits::USERSPACE_DECISD,
            b"endpoint.infer" => azos_limits::USERSPACE_MLSRV,
            _ => true,
        };
        if row_built {
            assert!(declared(ep), "SERVED names {} but no row declares it", String::from_utf8_lossy(ep));
        }
    }
}
