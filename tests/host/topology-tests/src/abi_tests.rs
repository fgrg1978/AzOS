// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::{default_minimal, foreign_row_may_hold, parse_caps, AdmissionError, ParseError, PersonalityId, Topology};

/// **`abi` selects the Linux personality.** A row is native unless it says
/// `abi = "linux"`, reset at each new row; any other word is refused.
///
/// **Canaries.** Drop the reset at a new `[task.*]` section: B inherits
/// A's `linux`. Drop `set_last_task_abi` from the final commit: C stays
/// native.
#[test]
fn abi_is_per_row_native_by_default() {
    let caps = b"format = 1\n[task.A.ELF]\nabi = \"linux\"\n[task.B.ELF]\n[task.C.ELF]\nabi = \"linux\"\n";
    let mut topo = Topology::empty();
    parse_caps(caps, &mut topo).unwrap();
    let abis: Vec<_> = topo.tasks().iter().map(|t| t.abi).collect();
    assert_eq!(abis, [PersonalityId::LINUX, PersonalityId::NATIVE, PersonalityId::LINUX]);
    assert_eq!(topo.abi_of(b"B.ELF"), PersonalityId::NATIVE);
    assert_eq!(topo.abi_of(b"NOROW.ELF"), PersonalityId::NATIVE, "no row: native");

    let mut topo = Topology::empty();
    assert_eq!(parse_caps(b"format = 1\n[task.A.ELF]\nabi = \"freebsd\"\n", &mut topo),
               Err(ParseError::UnknownEnumValue));
    let mut topo = Topology::empty();
    assert!(parse_caps(b"format = 1\n[task.A.ELF]\nabi = linux\n", &mut topo).is_err());
}

/// **A Linux row holds no hardware capability.** File trees
/// and launch grants are admitted; a GPIO line refuses
/// the whole topology, wherever the row sits. The same capability on a
/// native row is admitted.
///
/// **Canary.** Let `foreign_row_may_hold` answer `true` for every
/// kind: the GPIO row parses.
#[test]
fn a_linux_row_with_a_hardware_capability_is_refused() {
    let ok = b"format = 1\n[task.L.ELF]\nabi = \"linux\"\ncaps = [ { kind = \"node\", target = \"/fat\", perm = \"rw\" }, { kind = \"node\", target = \"L.ELF\", perm = \"x\" } ]\n";
    let mut topo = Topology::empty();
    parse_caps(ok, &mut topo).unwrap();
    assert_eq!(topo.abi_of(b"L.ELF"), PersonalityId::LINUX);

    let gpio_linux = b"format = 1\n[task.L.ELF]\nabi = \"linux\"\ncaps = [ { kind = \"endpoint\", target = \"gpio.3\", perm = \"rw\" } ]\n[task.N.ELF]\n";
    let mut topo = Topology::empty();
    assert_eq!(parse_caps(gpio_linux, &mut topo),
               Err(ParseError::Admission(AdmissionError::ForeignRowHoldsHardware)));
    // Last row too (the final commit, not only the section switch).
    let gpio_last = b"format = 1\n[task.N.ELF]\n[task.L.ELF]\nabi = \"linux\"\ncaps = [ { kind = \"endpoint\", target = \"gpio.3\", perm = \"rw\" } ]\n";
    let mut topo = Topology::empty();
    assert_eq!(parse_caps(gpio_last, &mut topo),
               Err(ParseError::Admission(AdmissionError::ForeignRowHoldsHardware)));
    let gpio_native = b"format = 1\n[task.N.ELF]\ncaps = [ { kind = \"endpoint\", target = \"gpio.3\", perm = \"rw\" } ]\n";
    let mut topo = Topology::empty();
    parse_caps(gpio_native, &mut topo).unwrap();
    use azos_abi::cap::CapKind;
    for kind in (0..=u8::MAX).filter_map(CapKind::from_raw) {
        assert_eq!(foreign_row_may_hold(kind), kind == CapKind::Node, "{kind:?}");
    }
}

/// Exactly the configured Linux images have the Linux personality.
#[test]
fn built_in_rows_are_native_but_the_linux_test_row() {
    let topo = default_minimal();
    use azos_topology::builder::{BUSYBOX_ROW, LXTHR_ROW};
    let hello = cfg!(feature = "linux-abi-test") && azos_limits::PERSONALITY_LINUX;
    let rows = [("LXHELLO.ELF", hello), ("BUSYBOX.ELF", BUSYBOX_ROW), ("LXTHR.ELF", LXTHR_ROW)];
    for (name, enabled) in rows {
        let row = topo.tasks().iter().find(|t| t.name.as_str() == name);
        assert_eq!(row.map(|t| t.abi), enabled.then_some(PersonalityId::LINUX), "{name}");
    }
    assert!(topo.tasks().iter().filter(|t| !rows.iter().any(|(name, _)| *name == t.name.as_str()))
        .all(|t| t.abi == PersonalityId::NATIVE));
}

/// The BusyBox row is not gate-only. It is there exactly when the
/// `.config` says `BUSYBOX` (or the gate asks), with the personality; it
/// holds its writable scratch and no hardware; and the shell holds the grant to start
/// it exactly then. A deployment that ships BusyBox can run it from the
/// shell; one that does not has neither the row nor the grant.
///
/// **Canary:** drop `azos_limits::BUSYBOX` from `BUSYBOX_ROW` and run
/// with a `.config` that sets `BUSYBOX`: red.
#[test]
fn the_busybox_row_and_the_shell_grant_follow_the_config() {
    use azos_abi::cap::{CapKind, CapPerms};
    let expect = (cfg!(feature = "linux-busybox-test") || azos_limits::BUSYBOX) && azos_limits::PERSONALITY_LINUX;
    assert_eq!(azos_topology::builder::BUSYBOX_ROW, expect);
    let topo = default_minimal();
    let row = topo.tasks().iter().find(|t| t.name.as_bytes() == b"BUSYBOX.ELF");
    assert_eq!(row.is_some(), expect, "the BUSYBOX.ELF row");
    if let Some(r) = row {
        assert_eq!(r.abi, PersonalityId::LINUX);
        let scratch: &[u8] = if azos_limits::SHARED_TMP { azos_topology::builder::SCRATCH_ROOT } else { b"/tmp/BUSYBOX" };
        assert!(topo.caps_of(r).iter().any(|c| c.kind == CapKind::Node && c.target.as_bytes() == scratch && c.grant_perms() == CapPerms::RW));
        assert!(topo.caps_of(r).iter().all(|c| foreign_row_may_hold(c.kind)));
    }
    let sh = topo.tasks().iter().find(|t| t.name.as_bytes() == b"SH.ELF");
    let Some(sh) = sh else {
        assert!(!azos_limits::USERSPACE_SH, "configured shell row missing");
        return;
    };
    let grant = topo.caps_of(sh).iter().any(|c| {
        c.kind == CapKind::Node && c.perms.contains(CapPerms::EXEC) && c.target.as_bytes() == b"BUSYBOX.ELF"
    });
    assert_eq!(grant, expect && azos_limits::USERSPACE_SH && !azos_limits::CONSOLE_LOCKDOWN, "the shell's launch grant for BUSYBOX.ELF");
}
