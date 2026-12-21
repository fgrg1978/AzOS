// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::{parse_caps, parse_sched, AdmissionError, CapSpec, MaybeStr, ParseError, Topology};

const SCHED_PRIMER: &[u8] = b"\
[class.safety_critical]
cpu_budget_min_pct = 15
policy             = \"fifo\"

[class.hard_rt]
cpu_budget_min_pct = 30
policy             = \"edf\"

[class.best_effort]
cpu_budget_min_pct = 5
policy             = \"fair\"
";

/// A row declares a message-signalled interrupt slot with the `msi.<k>`
/// device target (`cap_seed.rs` mints it as a `Cap<Irq>` where the
/// platform has MSI for ring 3): the parser takes a device target as an
/// opaque string, so the convention needs nothing on the declaration side.
///
/// **Canary.** Make `parse_caps` validate a device target against
/// `irq.`/`mmio.`: this row is refused.
#[test]
fn an_msi_slot_is_declared_by_a_device_row() {
    let caps = b"[task.nic_drv]\ncaps = [ { kind = \"device\", target = \"msi.0\", perm = \"r\" } ]\n";
    let mut topo = Topology::empty();
    parse_caps(caps, &mut topo).unwrap();
    let task = topo.tasks()[0];
    let list = topo.caps_of(&task);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].kind, CapKind::Device);
    assert_eq!(list[0].target.as_str(), "msi.0");
}

// `motor` is a profile word; without `profile-actuation`
// the parser refuses it and no Motor cap mints — this test is profile-only.
#[cfg(feature = "profile-actuation")]
#[test]
fn parse_one_task_with_three_caps() {
    let caps = b"\
[task.rt_motor]
class    = \"hard_rt\"
priority = 5
caps = [
    { kind = \"endpoint\",    target = \"motor.0\", perm = \"rw\" },
    { kind = \"endpoint\",    target = \"motor.1\", perm = \"rw\" },
    { kind = \"endpoint\", target = \"endpoint.motor_cmd\", perm = \"r\" },
]
";
    let mut topo = Topology::empty();
    parse_sched(SCHED_PRIMER, &mut topo).unwrap();
    parse_caps(caps, &mut topo).unwrap();
    assert_eq!(topo.tasks_len(), 1);
    let task = topo.tasks()[0];
    assert_eq!(task.priority, 5);
    let caps_slice = topo.caps_of(&task);
    assert_eq!(caps_slice.len(), 3);
    assert_eq!(caps_slice[0].kind, CapKind::Endpoint);
    assert_eq!(caps_slice[0].perms, CapPerms::RW);
    assert_eq!(caps_slice[2].kind, CapKind::Endpoint);
    assert_eq!(caps_slice[2].perms, CapPerms::READ);
}

#[test]
fn cross_reference_unknown_class_rejected() {
    let caps = b"\
[task.lonely]
class = \"does_not_exist\"
caps = []
";
    let mut topo = Topology::empty();
    parse_sched(SCHED_PRIMER, &mut topo).unwrap();
    parse_caps(caps, &mut topo).unwrap();
    assert_eq!(
        topo.admission_check(),
        Err(AdmissionError::UnknownClass)
    );
}

#[test]
fn null_kind_rejected_with_admission_error() {
    // "null" is not in the kind table → UnknownEnumValue from parser.
    let caps = b"\
[task.bad]
caps = [
    { kind = \"unknown_kind\", target = \"x\", perm = \"r\" },
]
";
    let mut topo = Topology::empty();
    parse_sched(SCHED_PRIMER, &mut topo).unwrap();
    let r = parse_caps(caps, &mut topo);
    assert!(matches!(r, Err(ParseError::UnknownEnumValue)));
}

#[test]
fn empty_caps_array_ok() {
    let caps = b"\
[task.passive]
caps = []
";
    let mut topo = Topology::empty();
    parse_sched(SCHED_PRIMER, &mut topo).unwrap();
    parse_caps(caps, &mut topo).unwrap();
    assert_eq!(topo.tasks_len(), 1);
    assert_eq!(topo.caps_of(&topo.tasks()[0]).len(), 0);
}

/// **One writer per motor.** Two tasks each holding WRITE on motor 0 are
/// two command sources for one wheel, with nothing between them.
// `motor` is a profile word; without `profile-actuation`
// the parser refuses it and no Motor cap mints — this test is profile-only.
#[cfg(feature = "profile-actuation")]
#[test]
fn two_tasks_declaring_write_on_one_motor_are_rejected() {
    let caps = b"\
[task.a]
class = \"hard_rt\"
caps = [ { kind = \"endpoint\", target = \"motor.0\", perm = \"rw\" } ]

[task.b]
class = \"best_effort\"
caps = [ { kind = \"endpoint\", target = \"motor.0\", perm = \"w\" } ]
";
    let mut topo = Topology::empty();
    parse_sched(SCHED_PRIMER, &mut topo).unwrap();
    assert_eq!(parse_caps(caps, &mut topo), Err(ParseError::MotorWriteConflict));
}

/// The id, not the spelling: `motor.00` and `motor.+0` mint motor 0
/// (`cap_seed::parse_dotted` is a `u32` parse), so they conflict with it.
// `motor` is a profile word; without `profile-actuation`
// the parser refuses it and no Motor cap mints — this test is profile-only.
#[cfg(feature = "profile-actuation")]
#[test]
fn a_second_spelling_of_the_same_motor_is_the_same_motor() {
    for alias in ["motor.00", "motor.+0"] {
        let caps = format!(
            "[task.a]\ncaps = [ {{ kind = \"endpoint\", target = \"motor.0\", perm = \"rw\" }} ]\n\n\
                 [task.b]\ncaps = [ {{ kind = \"endpoint\", target = \"{alias}\", perm = \"rw\" }} ]\n"
        );
        let mut topo = Topology::empty();
        parse_sched(SCHED_PRIMER, &mut topo).unwrap();
        assert_eq!(
            parse_caps(caps.as_bytes(), &mut topo),
            Err(ParseError::MotorWriteConflict),
            "{alias}"
        );
    }
}

/// What the rule does not refuse: readers alongside the writer, one
/// writer per wheel, and one task naming its own motor twice.
// `motor` is a profile word; without `profile-actuation`
// the parser refuses it and no Motor cap mints — this test is profile-only.
#[cfg(feature = "profile-actuation")]
#[test]
fn one_writer_per_motor_with_readers_is_accepted() {
    let caps = b"\
[task.drive]
class = \"hard_rt\"
caps = [
    { kind = \"endpoint\", target = \"motor.0\", perm = \"rw\" },
    { kind = \"endpoint\", target = \"motor.0\", perm = \"rw\" },
]

[task.other_wheel]
caps = [ { kind = \"endpoint\", target = \"motor.1\", perm = \"rw\" } ]

[task.observer]
caps = [
    { kind = \"endpoint\", target = \"motor.0\", perm = \"r\" },
    { kind = \"endpoint\", target = \"motor.1\", perm = \"r\" },
]
";
    let mut topo = Topology::empty();
    parse_sched(SCHED_PRIMER, &mut topo).unwrap();
    assert_eq!(parse_caps(caps, &mut topo), Ok(()));
    assert_eq!(topo.tasks_len(), 3);
}

#[test]
fn duplicate_task_rejected() {
    let caps = b"\
[task.x]
caps = []

[task.x]
caps = []
";
    let mut topo = Topology::empty();
    parse_sched(SCHED_PRIMER, &mut topo).unwrap();
    let r = parse_caps(caps, &mut topo);
    assert!(matches!(
        r,
        Err(ParseError::Admission(AdmissionError::DuplicateTask))
    ));
}

/// A full task table or grant pool is refused for that reason, not as a
/// duplicate name.
#[test]
fn a_full_table_is_not_a_duplicate_task() {
    let names: Vec<String> = (0..=azos_topology::MAX_TASKS).map(|i| format!("T{i}")).collect();
    let mut topo = Box::new(Topology::empty());
    for n in &names[..azos_topology::MAX_TASKS] {
        topo.push_task(MaybeStr::from_bytes(n.as_bytes()), MaybeStr::from_bytes(b"c"), 0, &[]).unwrap();
    }
    let last = MaybeStr::from_bytes(names[azos_topology::MAX_TASKS].as_bytes());
    assert_eq!(topo.push_task(last, MaybeStr::from_bytes(b"c"), 0, &[]), Err(AdmissionError::TooManyTasks));
    let grants = vec![CapSpec { kind: CapKind::Endpoint, perms: CapPerms::WRITE, target: MaybeStr::from_bytes(b"endpoint.x"), transfer: false, ops: 0 }; azos_topology::MAX_CAPS_TOTAL + 1];
    let mut topo = Box::new(Topology::empty());
    assert_eq!(topo.push_task(MaybeStr::from_bytes(b"T"), MaybeStr::from_bytes(b"c"), 0, &grants), Err(AdmissionError::TooManyCaps));
}

#[test]
fn perm_string_combinations() {
    let caps = b"\
[task.x]
caps = [
    { kind = \"memobj\", target = \"a\", perm = \"r\" },
    { kind = \"memobj\", target = \"b\", perm = \"rw\" },
    { kind = \"memobj\", target = \"c\", perm = \"rwx\" },
    { kind = \"memobj\", target = \"d\", perm = \"rwxd\" },
]
";
    let mut topo = Topology::empty();
    parse_sched(SCHED_PRIMER, &mut topo).unwrap();
    parse_caps(caps, &mut topo).unwrap();
    let task_caps = topo.caps_of(&topo.tasks()[0]);
    assert_eq!(task_caps[0].perms, CapPerms::READ);
    assert_eq!(task_caps[1].perms, CapPerms::RW);
    assert!(task_caps[2].perms.contains(CapPerms::EXEC));
    assert!(task_caps[3].perms.contains(CapPerms::DUP));
}

#[test]
fn missing_kind_field_rejected() {
    let caps = b"\
[task.x]
caps = [
    { target = \"a\", perm = \"r\" },
]
";
    let mut topo = Topology::empty();
    parse_sched(SCHED_PRIMER, &mut topo).unwrap();
    let r = parse_caps(caps, &mut topo);
    assert!(matches!(r, Err(ParseError::MissingField)));
}

// `motor` is a profile word; without `profile-actuation`
// the parser refuses it and no Motor cap mints — this test is profile-only.
#[cfg(feature = "profile-actuation")]
#[test]
fn realistic_caps_example_from_the_format_spec() {
    // Adapted from the original static topology format example (slightly trimmed).
    let caps = b"\
[task.rt_motor]
class    = \"hard_rt\"
priority = 5
caps = [
    { kind = \"endpoint\",    target = \"motor.0\",     perm = \"rw\" },
    { kind = \"endpoint\",    target = \"motor.1\",     perm = \"rw\" },
    { kind = \"endpoint\",    target = \"sensor.2\",    perm = \"r\" },
    { kind = \"endpoint\",    target = \"sensor.1\",    perm = \"r\" },
    { kind = \"endpoint\", target = \"endpoint.motor_cmd\",  perm = \"r\" },
    { kind = \"endpoint\", target = \"endpoint.motor_state\",perm = \"w\" },
]

[task.sensor_ahrs]
class    = \"hard_rt\"
priority = 4
caps = [
    { kind = \"endpoint\",    target = \"i2c.0.0x68\",  perm = \"rw\" },
    { kind = \"endpoint\",    target = \"i2c.0.0x76\",  perm = \"rw\" },
    { kind = \"endpoint\", target = \"endpoint.sensors_imu\",perm = \"w\" },
    { kind = \"endpoint\", target = \"endpoint.sensors_baro\",perm = \"w\" },
]

[task.behavior]
class    = \"best_effort\"
priority = 0
caps = [
    { kind = \"endpoint\", target = \"endpoint.sensors_imu\",  perm = \"r\" },
    { kind = \"endpoint\", target = \"endpoint.sensors_baro\", perm = \"r\" },
    { kind = \"endpoint\", target = \"endpoint.motor_cmd\",    perm = \"w\" },
    { kind = \"endpoint\",     target = \"endpoint.policy\", perm = \"rw\" },
]
";
    let mut topo = Topology::empty();
    parse_sched(SCHED_PRIMER, &mut topo).unwrap();
    parse_caps(caps, &mut topo).unwrap();
    assert_eq!(topo.tasks_len(), 3);
    let admitted = topo.admission_check();
    if azos_limits::USE_DESKTOP {
        // The example drives motors; a desktop image holds none
        // (`desktop-grants-no-motor`, rule 1 of `neverallow::RULES`).
        assert!(matches!(admitted, Err(azos_topology::AdmissionError::Neverallow(r)) if r.rule == 1), "{admitted:?}");
    } else {
        admitted.unwrap();
    }
}
