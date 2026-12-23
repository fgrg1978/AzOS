// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::{default_minimal, parse_caps, ParseError, RestartPolicy, Topology};

/// `restart` is per row, reset at each new row, and `on-failure` when the
/// row does not say. A file with no `format` line is read the same way.
/// Refused: a format older than 1.0, a second `format` line, a value
/// outside the three words, and anything after the value.
///
/// **Canaries.** Drop the reset at a new `[task.*]` section: B inherits
/// A's `always`. Drop `set_last_task_restart` from the final commit: C
/// reads `on-failure`. Let a second `format` line through:
/// `UnsupportedFormat` goes red.
#[test]
fn restart_is_per_row_with_on_failure_by_default() {
    // Format 1 (no `format` line): the earlier file.
    let mut topo = Topology::empty();
    parse_caps(b"[task.A.ELF]\nstart = true\ncaps = []\n", &mut topo).unwrap();
    assert_eq!(topo.tasks()[0].restart, RestartPolicy::OnFailure);
    let mut topo = Topology::empty();
    parse_caps(b"format = 1\n[task.A.ELF]\ncaps = []\n", &mut topo).unwrap();
    assert_eq!(topo.tasks()[0].restart, RestartPolicy::OnFailure);

    // Format 2: per row, reset at each row, the last row committed.
    let mut topo = Topology::empty();
    parse_caps(b"# a comment first\nformat = 1   # first line\n\
[task.A.ELF]\nrestart = \"always\"\ncaps = []\n\
[task.B.ELF]\ncaps = []\n\
[task.N.ELF]\nrestart = \"no\"\n\
[task.O.ELF]\nrestart = \"on-failure\"\n\
[task.C.ELF]\ncaps = []\nrestart = \"always\"  # last row\n", &mut topo).unwrap();
    let r: Vec<RestartPolicy> = topo.tasks().iter().map(|t| t.restart).collect();
    assert_eq!(r, [RestartPolicy::Always, RestartPolicy::OnFailure, RestartPolicy::No,
                   RestartPolicy::OnFailure, RestartPolicy::Always]);
    assert_eq!(topo.restart_of(b"N.ELF"), RestartPolicy::No);
    assert_eq!(topo.restart_of(b"NOROW.ELF"), RestartPolicy::OnFailure, "no row: the default");

    // A format that never existed, and a second declaration (a later
    // major is `format_version`'s).
    for bad in [&b"format = 0\n[task.A.ELF]\n"[..],
                b"format = 1\nformat = 1\n[task.A.ELF]\n"] {
        let mut topo = Topology::empty();
        assert_eq!(parse_caps(bad, &mut topo), Err(ParseError::UnsupportedFormat),
            "{:?}", core::str::from_utf8(bad));
    }
    // Not a number, or something after it.
    for bad in [&b"format = two\n"[..], b"format = 2x\n", b"format = \"2\"\n"] {
        let mut topo = Topology::empty();
        assert_eq!(parse_caps(bad, &mut topo), Err(ParseError::BadValue),
            "{:?}", core::str::from_utf8(bad));
    }
    // Values: the three words, quoted, nothing after.
    let mut topo = Topology::empty();
    assert_eq!(parse_caps(b"format = 1\n[task.A.ELF]\nrestart = \"sometimes\"\n", &mut topo),
               Err(ParseError::UnknownEnumValue));
    for bad in [&b"format = 1\n[task.A.ELF]\nrestart = always\n"[..],
                b"format = 1\n[task.A.ELF]\nrestart = \"no\" extra\n"] {
        let mut topo = Topology::empty();
        assert!(parse_caps(bad, &mut topo).is_err(), "{:?}", core::str::from_utf8(bad));
    }
    // A `format` line inside a section is a task key, and not one.
    let mut topo = Topology::empty();
    assert_eq!(parse_caps(b"[task.A.ELF]\nformat = 1\n", &mut topo), Err(ParseError::UnknownField));
}

/// The built-in topology: every row restarts on failure, the user shell
/// included (its "exit gives the console back" depends on it), but the
/// one-shot accelerator example, memory-pressure and stress tools, and the buzzer's
/// ring-3 row under the gate's `restart-smoke` topology.
#[test]
fn built_in_rows_restart_on_failure() {
    let topo = default_minimal();
    for t in topo.tasks() {
        let want = match t.name.as_bytes() {
            #[cfg(feature = "restart-smoke")]
            b"BUZZDRV.ELF" => RestartPolicy::No,
            b"ACCEL.ELF" | b"MEMPRESS.ELF" | b"STRESS.ELF" => RestartPolicy::No,
            _ => RestartPolicy::OnFailure,
        };
        assert_eq!(t.restart, want, "{}", t.name.as_str());
    }
    assert_eq!(topo.restart_of(b"SH.ELF"), RestartPolicy::OnFailure);
}

/// The INA219's ring-3 row exists exactly when the
/// driver is placed in ring 3.
#[test]
fn the_inadrv_row_follows_the_placement() {
    let topo = default_minimal();
    let has = topo.tasks().iter().any(|t| t.name.as_bytes() == b"INADRV.ELF");
    assert_eq!(has, azos_topology::builder::INADRV_ROW);
    #[cfg(not(feature = "ina219-kernel"))]
    assert_eq!(has, azos_limits::USERSPACE_INADRV, "ring-3 placement without its row");
    #[cfg(feature = "ina219-kernel")]
    assert!(!has, "kernel placement still declares INADRV.ELF");
}

/// The buzzer's ring-3 row exists in every build, and says where the
/// driver starts and that it may move: `place` follows the kernel
/// feature `buzzer-kernel` (Kconfig `DRV_BUZZER_PLACEMENT`), `stateless`
/// is set, and the call budget is Kconfig's.
///
/// **Canary.** Make `BUZZER_START_HOST` ring 3 regardless: the
/// `buzzer-kernel` run (gate `topology(drvplace)`) goes red.
#[test]
fn the_buzzdrv_row_declares_where_the_driver_starts_and_that_it_may_move() {
    use azos_topology::placement::Host;
    if !azos_topology::builder::BUZZDRV_ROW {
        return; // no board I/O, no buzzer
    }
    let topo = default_minimal();
    let task = topo.find_task(&azos_topology::MaybeStr::from_bytes(b"BUZZDRV.ELF")).expect("the row is there with board I/O");
    assert_eq!(task.place.host, azos_topology::builder::BUZZER_START_HOST);
    #[cfg(not(feature = "buzzer-kernel"))]
    assert_eq!(task.place.host, Host::Ring3);
    #[cfg(feature = "buzzer-kernel")]
    assert_eq!(task.place.host, Host::Kernel);
    assert!(task.place.stateless && task.place.elastic(), "the buzzer keeps nothing a restart cannot rebuild");
    assert_eq!(task.place.call_budget_us as u64, azos_limits::DRV_BUZZER_CALL_BUDGET_US);
    assert_eq!(topo.row_place(b"BUZZDRV.ELF"), Some(task.place));
}
