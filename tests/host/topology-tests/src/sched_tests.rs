// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::{
    parse_sched, AdmissionError, ParseError, PolicyKind, Preemption, Topology,
};

/// A minimal but realistic SCHED.TOML — three classes summing to 100 %.
const SCHED_OK: &[u8] = b"\
[class.safety_critical]
cpu_budget_min_pct  = 15
cpu_budget_max_pct  = 100
policy              = \"fifo\"
priority_range      = [0, 7]
preemption          = \"always\"

[class.hard_rt]
cpu_budget_min_pct  = 30
cpu_budget_max_pct  = 50
policy              = \"edf\"
admission_control   = true

[class.best_effort]
cpu_budget_min_pct  = 5
cpu_budget_max_pct  = 100
policy              = \"fair\"
priority_range      = [16, 30]

[sched]
partition_window_us = 5000
";

/// Energy-aware scheduling, answer I4, on a kernel built without Kconfig ENERGY (this crate builds
/// the topology without its `energy` feature): a SCHED.TOML that declares
/// an energy mode and model parses, its classes are read, and the energy
/// sections are skipped, not refused. Refusing would let a signed model
/// stop a board from booting on a kernel that ignores models anyway.
#[test]
fn energy_sections_are_skipped_without_the_energy_feature() {
    let mut text = SCHED_OK.to_vec();
    text.extend_from_slice(b"
[energy]
mode = \"endurance\"

[energy.domain.all]
cpus = 15
opps = [
  { freq_khz = 1000000, capacity = 1024, power_mw = 500 },
]
idle = [ { name = \"wfi\", exit_latency_us = 1, target_residency_us = 1 } ]
");
    let text: &'static [u8] = Box::leak(text.into_boxed_slice());
    let mut topo = Topology::empty();
    parse_sched(text, &mut topo).unwrap();
    assert_eq!(topo.classes_len(), 3);
    assert_eq!(topo.sched_config().partition_window_us, 5000);
    // An unknown top-level section is still refused: only the energy ones
    // are known-and-skipped.
    let mut topo = Topology::empty();
    assert_eq!(parse_sched(b"[watts]\nmode = 1\n", &mut topo), Err(ParseError::UnknownSection));
}

#[test]
fn parse_three_classes() {
    let mut topo = Topology::empty();
    parse_sched(SCHED_OK, &mut topo).unwrap();
    assert_eq!(topo.classes_len(), 3);
    let safety = topo.classes()[0];
    assert_eq!(safety.cpu_budget_min_pct, 15);
    assert_eq!(safety.policy, PolicyKind::Fifo);
    assert_eq!(safety.preemption, Preemption::Always);
    let hard = topo.classes()[1];
    assert_eq!(hard.policy, PolicyKind::Edf);
    assert!(hard.admission_control);
    let be = topo.classes()[2];
    assert_eq!(be.policy, PolicyKind::Fair);
    assert_eq!(be.priority_range, (16, 30));
    assert_eq!(topo.sched_config().partition_window_us, 5000);
}

// REQ-005
#[test]
fn budget_overflow_rejected_by_admission() {
    let toml = b"\
[class.a]
cpu_budget_min_pct = 60
policy             = \"fifo\"

[class.b]
cpu_budget_min_pct = 60
policy             = \"fifo\"
";
    let mut topo = Topology::empty();
    parse_sched(toml, &mut topo).unwrap();
    assert_eq!(
        topo.admission_check(),
        Err(AdmissionError::BudgetOverflow)
    );
}

#[test]
fn unknown_policy_rejected() {
    let toml = b"\
[class.weird]
cpu_budget_min_pct = 10
policy             = \"made_up\"
";
    let mut topo = Topology::empty();
    let r = parse_sched(toml, &mut topo);
    assert!(matches!(r, Err(ParseError::UnknownEnumValue)));
}

#[test]
fn unterminated_section_rejected() {
    let toml = b"[class.broken\n";
    let mut topo = Topology::empty();
    let r = parse_sched(toml, &mut topo);
    assert!(matches!(r, Err(ParseError::UnterminatedSection)));
}

#[test]
fn unknown_section_rejected() {
    let toml = b"[unknown.thing]\n";
    let mut topo = Topology::empty();
    let r = parse_sched(toml, &mut topo);
    assert!(matches!(r, Err(ParseError::UnknownSection)));
}

#[test]
fn unknown_field_rejected() {
    let toml = b"\
[class.x]
cpu_budget_min_pct = 5
made_up_field = 1
";
    let mut topo = Topology::empty();
    let r = parse_sched(toml, &mut topo);
    assert!(matches!(r, Err(ParseError::UnknownField)));
}

#[test]
fn priority_range_parses() {
    let toml = b"\
[class.x]
cpu_budget_min_pct = 5
policy = \"fifo\"
priority_range = [3, 9]
time_slice_ms = 12
";
    let mut topo = Topology::empty();
    parse_sched(toml, &mut topo).unwrap();
    let c = topo.classes()[0];
    assert_eq!(c.priority_range, (3, 9));
    assert_eq!(c.time_slice_ms, 12);
}

#[test]
fn comments_and_blank_lines_ok() {
    let toml = b"\
# Top of file comment.

# Another comment.
[class.x]    # inline comment
cpu_budget_min_pct = 5  # trailing comment
policy             = \"fifo\"

# Trailing comment.
";
    let mut topo = Topology::empty();
    parse_sched(toml, &mut topo).unwrap();
    assert_eq!(topo.classes_len(), 1);
}

#[test]
fn duplicate_class_caught() {
    let toml = b"\
[class.x]
cpu_budget_min_pct = 1
policy = \"fifo\"

[class.x]
cpu_budget_min_pct = 2
policy = \"fair\"
";
    let mut topo = Topology::empty();
    let r = parse_sched(toml, &mut topo);
    assert!(matches!(
        r,
        Err(ParseError::Admission(AdmissionError::DuplicateClass))
    ));
}
