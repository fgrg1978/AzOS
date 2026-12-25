// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Canary. Delete the `push_policy` in `builder::default_minimal_topology`: the first test reads no row and the emitted file holds no `[policy.`.

use azos_topology::emit::{emit_caps, emit_sched, first_difference};
use azos_topology::{default_minimal, parse_caps, parse_sched, Binding, PolicyScope, Topology};

#[test]
fn the_default_topology_limits_the_shells_jobs() {
    let t = default_minimal();
    assert_eq!(t.admission_check(), Ok(()), "a `domain` that names no task row is refused at admission");
    let rows: Vec<_> = t.policies().iter().filter(|p| p.domain.as_bytes() == b"SH.ELF").collect();
    if crate::optional_row(&t, b"SH.ELF", azos_limits::USERSPACE_SH).is_none() {
        assert!(rows.is_empty(), "a `subtree` row for a shell this configuration does not ship");
        return;
    }
    assert_eq!(rows.len(), 1, "one `subtree` row for the shell");
    let p = rows[0];
    assert_eq!(p.name.as_str(), "shjobs");
    assert_eq!(p.scope, PolicyScope::Subtree, "a `self` row would leave its jobs unbound");
    assert!(!p.create_endpoints && !p.create_ports, "endpoints and ports are what a job must not create");
    assert_eq!(p.memobj_max_pages, 0, "no ceiling: AZPKG.ELF sizes a MemObj by the package");
}

/// Canary. Drop the policy loop in `emit::emit_caps`: the file has no row and the comparison reports the policy count.
#[test]
fn the_shell_row_survives_emit_and_parse() {
    let mut t = default_minimal();
    if azos_topology::builder::SSHD_ROW {
        t.push_login(azos_topology::MaybeStr::from_bytes(b"alice"), 1, &[[7u8; 32]]).unwrap();
    }
    let mut sched = String::new();
    emit_sched(&t, &mut sched).expect("SCHED.TOM");
    let mut caps = String::new();
    emit_caps(&t, &Binding::default(), &mut caps).expect("CAPS.TOM");
    assert!(
        !azos_limits::USERSPACE_SH ||
        caps.contains("[policy.shjobs]\ndomain = \"SH.ELF\"\nscope = \"subtree\"\ncreate_endpoints = false\ncreate_ports = false\n"),
        "{caps}"
    );
    let mut back = Box::new(Topology::empty());
    parse_sched(sched.as_bytes(), &mut back).expect("SCHED.TOM parses back");
    parse_caps(caps.as_bytes(), &mut back).expect("CAPS.TOM parses back");
    assert_eq!(back.admission_check(), Ok(()));
    assert_eq!(first_difference(&t, &back), None);
}
