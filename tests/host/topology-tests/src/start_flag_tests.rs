// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::{default_minimal, parse_caps, ParseError, Topology};

/// **`start` reaches the row it is declared on, and only that row**
/// (what the kernel starts at boot is declared in
/// the signed topology). A row that says nothing is not started; only the
/// words `true` and `false` are accepted.
///
/// **Canaries.** Drop the reset when a new `[task.*]` section starts: `b`
/// inherits `a`'s `true`. Drop `set_last_task_start` from the final
/// commit: `c` reads `false` while it declares `true`. Accept `parse_bool`
/// with a tail: `trueish` parses as `true`.
#[test]
fn start_is_per_row_and_off_by_default() {
    let mut topo = Topology::empty();
    parse_caps(b"[task.A.ELF]\nstart = true\ncaps = []\n[task.B.ELF]\ncaps = []\n", &mut topo).unwrap();
    assert!(topo.tasks()[0].start);
    assert!(!topo.tasks()[1].start, "b inherited a's start flag");

    let mut topo = Topology::empty();
    parse_caps(b"[task.C.ELF]\ncaps = []\nstart = true   # boot it\n", &mut topo).unwrap();
    assert!(topo.tasks()[0].start, "the last row's value was dropped");

    let mut topo = Topology::empty();
    parse_caps(b"[task.D.ELF]\nstart = false\n", &mut topo).unwrap();
    assert!(!topo.tasks()[0].start);

    for bad in [&b"[task.E.ELF]\nstart = yes\n"[..], b"[task.E.ELF]\nstart = trueish\n",
                b"[task.E.ELF]\nstart = 1\n", b"[task.E.ELF]\nstart = \"true\"\n"] {
        let mut topo = Topology::empty();
        assert_eq!(parse_caps(bad, &mut topo), Err(ParseError::BadValue),
            "{:?}", core::str::from_utf8(bad));
    }
}

/// QoS timer tolerance: `timer_slack = true` in a row lets its task's
/// timers be coalesced by its QoS tier. Per row, off by default, kept on
/// the last row, only the words `true`/`false`, and the emitter writes it
/// back: a signed file regenerated from the topology says the same thing.
///
/// **Canaries.** Drop the reset when a new `[task.*]` section starts: `B`
/// inherits `A`'s `true`. Drop `set_last_task_timer_slack` from the final
/// commit: `C` reads `false`. Drop the `timer_slack` line from `emit_caps`:
/// the round trip differs in "task timer_slack".
#[test]
fn timer_slack_is_per_row_and_off_by_default() {
    use azos_topology::emit::{emit_caps, first_difference};
    use azos_topology::Binding;
    let mut topo = Topology::empty();
    parse_caps(b"format = 1\n[task.A.ELF]\ntimer_slack = true\ncaps = []\n[task.B.ELF]\ncaps = []\n", &mut topo).unwrap();
    assert!(topo.tasks()[0].timer_slack);
    assert!(!topo.tasks()[1].timer_slack, "B inherited A's timer_slack");
    assert!(topo.row_timer_slack(b"A.ELF"));
    assert!(!topo.row_timer_slack(b"B.ELF"));
    assert!(!topo.row_timer_slack(b"NONE.ELF"), "no row, no slack");

    let mut topo = Topology::empty();
    parse_caps(b"format = 1\n[task.C.ELF]\ncaps = []\ntimer_slack = true   # housekeeping\n", &mut topo).unwrap();
    assert!(topo.tasks()[0].timer_slack, "the last row's value was dropped");

    for bad in [&b"format = 1\n[task.E.ELF]\ntimer_slack = yes\n"[..],
                b"format = 1\n[task.E.ELF]\ntimer_slack = trueish\n",
                b"format = 1\n[task.E.ELF]\ntimer_slack = 1\n"] {
        let mut topo = Topology::empty();
        assert_eq!(parse_caps(bad, &mut topo), Err(ParseError::BadValue),
            "{:?}", core::str::from_utf8(bad));
    }

    let mut topo = Topology::empty();
    parse_caps(b"format = 1\n[task.A.ELF]\ntimer_slack = true\ncaps = []\n[task.B.ELF]\ncaps = []\n", &mut topo).unwrap();
    let mut caps = String::new();
    emit_caps(&topo, &Binding::default(), &mut caps).unwrap();
    assert_eq!(caps.matches("timer_slack = true").count(), 1, "{caps}");
    let mut back = Topology::empty();
    parse_caps(caps.as_bytes(), &mut back).unwrap();
    assert_ne!(first_difference(&topo, &back), Some("task timer_slack"));
    assert!(back.row_timer_slack(b"A.ELF") && !back.row_timer_slack(b"B.ELF"));
}

/// The placement keys are per row, default to ring 3 fixed there and
/// survive the emitter.
/// **Canary.** Stop the parser committing `current_task_place` at the end
/// of the file: the last-row assertion goes red.
#[test]
fn placement_keys_are_per_row_and_round_trip() {
    use azos_topology::emit::{emit_caps, first_difference};
    use azos_topology::placement::{Host, PlaceSpec};
    use azos_topology::Binding;
    let mut topo = Topology::empty();
    parse_caps(b"format = 1\n[task.A.ELF]\nplace = \"kernel\"\nstateless = true\ncall_budget_us = 250\ncaps = []\n[task.B.ELF]\ncaps = []\n[task.C.ELF]\nstateless = true # last row\n", &mut topo).unwrap();
    assert_eq!(topo.tasks()[0].place, PlaceSpec { host: Host::Kernel, stateless: true, call_budget_us: 250 });
    assert_eq!(topo.tasks()[1].place, PlaceSpec::DEFAULT, "B inherited A's placement");
    assert_eq!(topo.row_place(b"C.ELF"), Some(PlaceSpec { host: Host::Ring3, stateless: true, call_budget_us: 0 }), "the last row's value was dropped");
    assert_eq!(topo.row_place(b"NONE.ELF"), None);
    assert!(PlaceSpec::DEFAULT.is_default() && !PlaceSpec::DEFAULT.elastic());
    assert!(topo.tasks()[0].place.elastic() && !topo.tasks()[0].place.is_default());

    for bad in [&b"format = 1\n[task.A.ELF]\nplace = \"cloud\"\n"[..], b"format = 1\n[task.A.ELF]\nplace = kernel\n"] {
        let mut topo = Topology::empty();
        assert!(parse_caps(bad, &mut topo).is_err(), "{:?}", core::str::from_utf8(bad));
    }
    for bad in [&b"format = 1\n[task.A.ELF]\nstateless = 1\n"[..],
                b"format = 1\n[task.A.ELF]\ncall_budget_us = 4294967296\n",
                b"format = 1\n[task.A.ELF]\ncall_budget_us = 12 34\n"] {
        let mut topo = Topology::empty();
        assert_eq!(parse_caps(bad, &mut topo), Err(ParseError::BadValue), "{:?}", core::str::from_utf8(bad));
    }

    let mut topo = Topology::empty();
    parse_caps(b"format = 1\n[task.A.ELF]\nplace = \"kernel\"\nstateless = true\ncall_budget_us = 250\ncaps = []\n[task.B.ELF]\ncaps = []\n", &mut topo).unwrap();
    let mut caps = String::new();
    emit_caps(&topo, &Binding::default(), &mut caps).unwrap();
    assert_eq!(caps.matches("place = ").count() + caps.matches("stateless = ").count() + caps.matches("call_budget_us = ").count(), 3, "{caps}");
    let mut back = Topology::empty();
    parse_caps(caps.as_bytes(), &mut back).unwrap();
    assert_eq!(first_difference(&topo, &back), None);
    // The comparison itself sees a placement.
    let mut other = Topology::empty();
    parse_caps(b"format = 1\n[task.A.ELF]\nplace = \"ring3\"\nstateless = true\ncall_budget_us = 250\ncaps = []\n[task.B.ELF]\ncaps = []\n", &mut other).unwrap();
    assert_eq!(first_difference(&topo, &other), Some("task placement"));
}

/// Which rows of the built-in topology the kernel starts. A board build
/// (this crate's default features, as `vf2`/`k1`) starts only the user
/// shell, and only with a console program (Kconfig `CONSOLE_PROGRAM`); the
/// `qemu` shape (`ring3-driver-start`) adds exactly the two ring-3 driver
/// images, and nothing else — least of all a row that names a role, not
/// an image.
#[test]
fn only_the_ring3_driver_rows_start_and_only_under_qemu() {
    let topo = default_minimal();
    let started: Vec<&str> = topo.tasks().iter().filter(|t| t.start).map(|t| t.name.as_str()).collect();
    // The native shell session is two images (the Terminal object): the
    // shell, and the terminal server that is the console program.
    // The power service's row sits between the two (Kconfig `POWER_SERVICE_START`).
    let (shell, servers): (&[&str], &[&str]) =
        if !azos_limits::CONSOLE_PROGRAM_NONE { (&["SH.ELF"], &["TERMD.ELF", "NAMESD.ELF"]) } else { (&[], &[]) };
    let power: &[&str] = if azos_limits::POWER_SERVICE_START { &["POWER.ELF"] } else { &[] };
    // The decision server starts when the kernel keeps decisions to serve
    // (Kconfig `DECISION_REFUSALS_DURABLE` or `DECISION_RECORDS_DEV`) and its image is on the volume.
    let records = azos_limits::DECISION_REFUSALS_DURABLE || azos_limits::DECISION_RECORDS_DEV;
    let decisions: &[&str] = if azos_limits::USERSPACE_DECISD && records { &["DECISD.ELF"] } else { &[] };
    if let Some(row) = topo.find_task(&azos_topology::MaybeStr::from_bytes(b"COMPSRV.ELF")) {
        use azos_abi::cap::{CapKind, CapPerms};
        let mut grants = topo.caps_of(row).iter().filter(|c| c.target.as_bytes() == b"endpoint.decisions");
        let expected = started.contains(&"DECISD.ELF").then_some((CapKind::Endpoint, CapPerms::WRITE, false, 0));
        assert_eq!(grants.next().map(|c| (c.kind, c.perms, c.transfer, c.ops)), expected);
        assert!(grants.next().is_none(), "duplicate compositor decisions grant");
    }
    // The package installer starts wherever it has a row.
    let packages: &[&str] = if azos_topology::builder::PKGD_ROW { &["PKGD.ELF"] } else { &[] };
    // The RPC server starts when a peer is configured (Kconfig `RPC_PEER_NODE`).
    let rpc: &[&str] = if azos_limits::RPC_PEER_NODE != 0 { &["RPCSRV.ELF"] } else { &[] };
    // The component manager has a row, and starts, when the volume carries its image.
    let compmgr: &[&str] = if azos_topology::builder::COMPMGR_ROW { &["COMPMGR.ELF"] } else { &[] };
    // The Zenoh gateway has a row, and starts, only with Kconfig `ZENOH_GW`.
    let zenoh: &[&str] = if azos_topology::builder::ZENOH_GW_ROW { &["ZENOHD.ELF"] } else { &[] };
    // The PTP daemon has a row, and starts, only with Kconfig `PTPD`.
    let ptpd: &[&str] = if azos_topology::builder::PTPD_ROW { &["PTPD.ELF"] } else { &[] };
    // The NTP daemon has a row, and starts, only with Kconfig `NTPD`.
    let ntpd: &[&str] = if azos_topology::builder::NTPD_ROW { &["NTPD.ELF"] } else { &[] };
    // The audio server has a row, and starts, only with Kconfig `AUDIOD`.
    let audiod: &[&str] = if azos_topology::builder::AUDIOD_ROW { &["AUDIOD.ELF"] } else { &[] };
    // The relay of the QUIC link has a row, and starts, only with Kconfig `RPC_QUIC`.
    let rpcquic: &[&str] = if azos_topology::builder::RPCQUIC_ROW { &["RPCQUIC.ELF"] } else { &[] };
    // The MCP bridge has a row, and starts, only with Kconfig `MCP_BRIDGE`.
    let mcp: &[&str] = if azos_topology::builder::MCP_BRIDGE_ROW { &["MCPD.ELF"] } else { &[] };
    // The SSH server has a row, and starts, with Kconfig `SSHD` (default n).
    let sshd: &[&str] = if azos_topology::builder::SSHD_ROW { &["SSHD.ELF"] } else { &[] };
    // The login service has a row, and starts, with Kconfig `CONSOLE_LOGIN`.
    let logind: &[&str] = if azos_topology::builder::LOGIND_ROW { &["LOGIND.ELF"] } else { &[] };
    // The kernel log's sink starts with the log (Kconfig `KLOG`).
    let klog: &[&str] = if azos_limits::KLOG { &["LOGD.ELF"] } else { &[] };
    // The inference service starts by its own row (Kconfig USERSPACE_MLSRV).
    let mlsrv: &[&str] = if azos_limits::USERSPACE_MLSRV { &["MLSRV.ELF"] } else { &[] };
    let mut want = Vec::new();
    let drivers = cfg!(feature = "ring3-driver-start");
    if drivers && azos_limits::USERSPACE_GPIODRV { want.push("GPIODRV.ELF"); }
    want.extend_from_slice(mlsrv);
    if drivers && azos_topology::builder::BUZZDRV_ROW { want.push("BUZZDRV.ELF"); }
    if drivers && azos_topology::builder::INADRV_ROW { want.push("INADRV.ELF"); }
    if drivers && azos_topology::builder::RNGDRV_ROW { want.push("RNGDRV.ELF"); }
    if drivers && azos_topology::builder::RTCDRV_ROW { want.push("RTCDRV.ELF"); }
    want.extend_from_slice(shell);
    want.extend_from_slice(power);
    want.extend_from_slice(servers);
    want.extend_from_slice(decisions);
    want.extend_from_slice(packages);
    want.extend_from_slice(rpc);
    if cfg!(feature = "lx-server") { want.push("LXSRV.ELF"); }
    if azos_topology::builder::VMMD_ROW { want.push("VMMD.ELF"); }
    for service in [zenoh, ptpd, ntpd, audiod, rpcquic, mcp, sshd, logind, klog] {
        want.extend_from_slice(service);
    }
    if azos_topology::builder::ACPID_ROW { want.push("ACPID.ELF"); }
    if azos_topology::builder::INPUTD_ROW { want.push("INPUTD.ELF"); }
    if azos_limits::COMPOSITOR { want.push("COMPSRV.ELF"); }
    if azos_topology::builder::EXT4D_ROW { want.push("EXT4D.ELF"); }
    if azos_topology::builder::AUDREF_ROW { want.push("AUDREF.ELF"); }
    // The component manager is pushed last of the rows that start:
    // its launch grants name every one of them.
    want.extend_from_slice(compmgr);
    assert_eq!(started, want);
}
