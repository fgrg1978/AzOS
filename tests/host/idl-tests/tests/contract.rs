// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use azos_devif::block::BlockIdl;
use azos_devif::motor::MotorIdl;
use azos_devif::power::PowerIdl;
use azos_idl::{OnFailure, OpInfo};

fn op<'a>(t: &'a [OpInfo], name: &str) -> &'a OpInfo {
    t.iter().find(|o| o.name == name).unwrap_or_else(|| panic!("no op {name}"))
}

#[test]
fn every_op_declares_a_policy() {
    for (iface, t) in [("motor", &MotorIdl::OPS[..]), ("power", &PowerIdl::OPS[..]), ("block", &BlockIdl::OPS[..])] {
        for o in t {
            assert!(o.on_failure.is_some(), "{iface}::{} declares no on_failure", o.name);
            assert!(!o.once_only() || o.on_failure.is_some());
        }
    }
}

#[test]
fn motor_policies() {
    let t = &MotorIdl::OPS[..];
    for n in ["speed", "drive", "direction", "pid_target", "pid_tick", "pid_enable", "pid_gains", "pid_reset"] {
        assert_eq!(op(t, n).on_failure, Some(OnFailure::SafeState), "{n}");
    }
    assert_eq!(op(t, "estop").on_failure, Some(OnFailure::Escalate));
    for n in ["angle", "pid_enabled"] {
        assert_eq!(op(t, n).on_failure, Some(OnFailure::Degrade), "{n}");
        assert!(op(t, n).idempotent());
    }
    // The e-stop writes the durable record, so its deadline sits above a reader's.
    assert!(op(t, "estop").deadline_ns > op(t, "angle").deadline_ns);
    for o in t {
        assert!(o.deadline_ns > 0 && o.budget_us > 0, "{} is unbounded", o.name);
        assert!(u64::from(o.budget_us) * 1000 <= o.deadline_ns, "{}", o.name);
    }
}

#[test]
fn power_policies() {
    let t = &PowerIdl::OPS[..];
    for n in ["shutdown", "reboot"] {
        assert_eq!(op(t, n).on_failure, Some(OnFailure::Escalate), "{n}");
        // Shutdown and reboot do not return, so they declare no deadline.
        assert_eq!(op(t, n).deadline_ns, 0, "{n}");
        assert!(op(t, n).budget_us > 0, "{n}");
    }
    for o in t.iter().filter(|o| o.name != "shutdown" && o.name != "reboot") {
        assert_eq!(o.on_failure, Some(OnFailure::Degrade), "{}", o.name);
    }
    assert_eq!(op(t, "suspend").deadline_ns, 0, "a suspend lasts until the next interrupt");
}

#[test]
fn block_policy() {
    let o = op(&BlockIdl::OPS[..], "sectors");
    assert_eq!((o.on_failure, o.deadline_ns > 0, o.budget_us > 0, o.idempotent()), (Some(OnFailure::Degrade), true, true, true));
}
