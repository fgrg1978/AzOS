// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::{default_minimal, parse_sched, MaybeStr, RowSched, Topology};

fn applied(t: &Topology<'_>, name: &[u8]) -> (String, u8, u8) {
    match t.row_sched(name) {
        RowSched::Apply { class_name, declared, priority } => {
            (class_name.as_str().to_string(), declared, priority)
        }
        other => panic!("{:?}: expected a row, got {:?}", core::str::from_utf8(name), other),
    }
}

#[test]
fn default_rows_resolve_to_the_documented_class_and_priority() {
    let t = default_minimal();
    // The generic loader row: what every image without a row of its own
    // runs at, one below the servers it calls.
    assert_eq!(applied(&t, b"autorun"), ("soft_rt".into(), 17, 17));
    // The three board programs: best_effort at the service number, 24,
    // declared as such (no row relies on the clamp).
    use azos_topology::builder::{BEHAVIOR_ROW, COMPCLI_ROW, FLIGHT_ROW, REFLEX_ROW};
    for (n, present) in [(&b"GPIODRV.ELF"[..], azos_limits::USERSPACE_GPIODRV), (b"REFLEX.ELF", REFLEX_ROW), (b"COMPCLI.ELF", COMPCLI_ROW)] {
        if present {
            assert_eq!(applied(&t, n), ("best_effort".into(), 24, 24));
        } else {
            assert_eq!(t.row_sched(n), RowSched::NoRow, "{:?} is not this domain's", core::str::from_utf8(n));
        }
    }
    // The ML service: one above `autorun`, its client.
    if azos_limits::USERSPACE_MLSRV {
        assert_eq!(applied(&t, b"MLSRV.ELF"), ("soft_rt".into(), 16, 16));
    } else {
        assert_eq!(t.row_sched(b"MLSRV.ELF"), RowSched::NoRow);
    }
    // The buzzer's ring-3 host: best_effort 24, like GPIODRV.ELF
    // (it was soft_rt 16), above the shell.
    if azos_topology::builder::BUZZDRV_ROW {
        assert_eq!(applied(&t, b"BUZZDRV.ELF"), ("best_effort".into(), 24, 24));
    }
    // The INA219's: hard_rt 15 with its reservation
    // (`ring3_priority_order`). Placed in the kernel (DRVPLACE): no row.
    if azos_topology::builder::INADRV_ROW {
        assert_eq!(applied(&t, b"INADRV.ELF"), ("hard_rt".into(), 15, 15));
    }
    // The user shell below the servers it calls and above every tool it
    // starts, all scheduled as best_effort (the shell's class is
    // `session`, which has the same range), so ^C does not depend on
    // equal-priority slicing.
    let (sh, tool) = (26, 27);
    use azos_limits as k;
    for (n, present, class, prio) in [
        (&b"TERMD.ELF"[..], k::USERSPACE_TERMD, "best_effort", 25),
        (b"NAMESD.ELF", k::USERSPACE_NAMESD, "best_effort", 24),
        (b"SH.ELF", k::USERSPACE_SH, "session", sh),
        (b"TOOLBOX.ELF", k::USERSPACE_TOOLBOX, "best_effort", tool),
        (b"CAT.ELF", k::USERSPACE_CAT, "best_effort", tool),
        (b"UUTILS.ELF", k::USERSPACE_UUTILS, "best_effort", tool),
        (b"POWER.ELF", k::USERSPACE_POWER, "best_effort", tool),
        (b"FLIGHT.ELF", FLIGHT_ROW, "best_effort", tool),
        (b"BEHAVIOR.ELF", BEHAVIOR_ROW, "best_effort", tool),
        (b"CONFIG.ELF", k::USERSPACE_CONFIG, "best_effort", tool),
        (b"OTA.ELF", k::USERSPACE_OTA, "best_effort", tool),
    ] {
        if present {
            assert_eq!(applied(&t, n), (class.into(), prio, prio));
        } else {
            assert_eq!(t.row_sched(n), RowSched::NoRow, "{:?} is not this domain's", core::str::from_utf8(n));
        }
    }
    // Rows that name no task the kernel creates; resolved all the same.
    assert_eq!(applied(&t, b"supervisor"), ("best_effort".into(), 24, 24));
    if azos_topology::builder::COMPANION_LINK_ROW {
        assert_eq!(applied(&t, b"companion_link"), ("best_effort".into(), 24, 24));
    } else {
        assert_eq!(t.row_sched(b"companion_link"), RowSched::NoRow, "the companion link is the robot extension's");
    }
    // Gate-only rows: the servers of `autorun`, one above it.
    #[cfg(feature = "ipc-endpoint-canary")]
    {
        for (image, enabled) in [(b"VSSRV.ELF", azos_topology::builder::VSSRV_ROW), (b"EPSRV.ELF", azos_limits::USERSPACE_EPSRV)] {
            if enabled { assert_eq!(applied(&t, image), ("soft_rt".into(), 16, 16)); }
            else { assert_eq!(t.row_sched(image), RowSched::NoRow); }
        }
    }
}

#[test]
fn a_name_without_a_row_is_no_row() {
    let t = default_minimal();
    for n in [&b"ABITEST.ELF"[..], b"forked", b"net-poll", b""] {
        assert_eq!(t.row_sched(n), RowSched::NoRow);
    }
    if !cfg!(feature = "vsbench-row") {
        assert_eq!(t.row_sched(b"VSBENCH.ELF"), RowSched::NoRow);
    }
}

/// The autorun row must stay out of the band the tick never preempts
/// (`RT_PRIORITY_THRESHOLD` = 12 in `crates/core/sched/src/task.rs`): at 8 it
/// starved `net-poll` off hart 3 (see `builder.rs`).
#[test]
fn the_autorun_row_is_preemptible() {
    let t = default_minimal();
    let (_, _, p) = applied(&t, b"autorun");
    assert!(p >= 12, "autorun resolves to {}, inside the non-preemptible band", p);
}

/// Clamping at both ends of a parsed range, and a value inside it kept.
#[test]
fn priority_is_clamped_into_the_class_range_both_ways() {
    const SCHED: &[u8] = b"\
[class.soft_rt]
cpu_budget_min_pct  = 50
cpu_budget_max_pct  = 100
policy              = \"fair\"
priority_range      = [16, 23]

[class.gpu_batch]
cpu_budget_min_pct  = 50
cpu_budget_max_pct  = 100
policy              = \"fair\"
priority_range      = [24, 30]

";
    let mut t = Topology::empty();
    parse_sched(SCHED, &mut t).expect("parse");
    // Tasks come from CAPS.TOML; pushed directly, with no caps.
    for (name, class, prio) in [
        (&b"low"[..], &b"soft_rt"[..], 3u8),
        (b"high", b"soft_rt", 200),
        (b"mid", b"soft_rt", 19),
        (b"odd", b"gpu_batch", 26),
    ] {
        t.push_task(MaybeStr::from_bytes(name), MaybeStr::from_bytes(class), prio, &[]).expect("push");
    }
    assert!(t.admission_check().is_ok());
    assert_eq!(applied(&t, b"low"), ("soft_rt".into(), 3, 16));
    assert_eq!(applied(&t, b"high"), ("soft_rt".into(), 200, 23));
    assert_eq!(applied(&t, b"mid"), ("soft_rt".into(), 19, 19));
    // A class this crate declares but the kernel's scheduler has no
    // counterpart for: resolved here; the refusal is the kernel's
    // (`SchedClass::from_name` is `None`).
    assert_eq!(applied(&t, b"odd"), ("gpu_batch".into(), 26, 26));
}

/// A row naming a class the topology never declares resolves to
/// `UndeclaredClass` (admission refuses such a topology; the kernel treats
/// it as a refusal if one ever reached it).
#[test]
fn an_undeclared_class_is_not_applied() {
    let mut t = Topology::empty();
    t.push_task(MaybeStr::from_bytes(b"ghost"), MaybeStr::from_bytes(b"nope"), 5, &[]).expect("push");
    assert_eq!(t.row_sched(b"ghost"), RowSched::UndeclaredClass);
}
