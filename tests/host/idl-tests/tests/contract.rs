// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use azos_devif::block::BlockIdl;
use azos_devif::motor::MotorIdl;
use azos_devif::power::{EnergyPolicyIdl, PowerIdl};
use azos_idl::{azos_interface, OnFailure, OpInfo, EFFECT_IRREVERSIBLE, EFFECT_UNDECLARED};

fn op<'a>(t: &'a [OpInfo], name: &str) -> &'a OpInfo {
    t.iter().find(|o| o.name == name).unwrap_or_else(|| panic!("no op {name}"))
}

#[test]
fn every_op_declares_a_policy() {
    for (iface, t) in [("motor", &MotorIdl::OPS[..]), ("power", &PowerIdl::OPS[..]), ("energypolicy", &EnergyPolicyIdl::OPS[..]), ("block", &BlockIdl::OPS[..])] {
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
    for o in t.iter().chain(&EnergyPolicyIdl::OPS).filter(|o| o.name != "shutdown" && o.name != "reboot") {
        assert_eq!(o.on_failure, Some(OnFailure::Degrade), "{}", o.name);
    }
    assert_eq!(op(t, "suspend").deadline_ns, 0, "a suspend lasts until the next interrupt");
}

#[test]
fn block_policy() {
    let o = op(&BlockIdl::OPS[..], "sectors");
    assert_eq!((o.on_failure, o.deadline_ns > 0, o.budget_us > 0, o.idempotent()), (Some(OnFailure::Degrade), true, true, true));
}

#[azos_interface(id = 0x7E57_0007, level = 1)]
pub trait Undeclared {
    fn bare(&mut self);
}

/// **An op that declares nothing is read at its strictest.** The generator writes no delivery, no
/// failure policy, no deadline, no budget and no effect bit for it, and the reading of an absent
/// effect class is irreversible. Mutation: let `agent_effect_class` pass `EFFECT_UNDECLARED`
/// through, or make the macro default an effect bit, and this is red.
#[test]
fn undeclared_op_reads_strictest() {
    let [bare] = UndeclaredIdl::OPS;
    assert_eq!(bare.flags, 0, "the generator adds no declaration of its own");
    assert_eq!((bare.on_failure, bare.deadline_ns, bare.budget_us), (None, 0, 0));
    assert_eq!(bare.delivery(), None);
    assert_eq!(bare.effect_class(), EFFECT_UNDECLARED);
    assert_eq!(bare.agent_effect_class(), EFFECT_IRREVERSIBLE);
    assert!(!bare.physical() && !bare.retry_safe() && !bare.once_only());
}

/// The most capabilities a request carries is the largest `req_caps` of the op table.
#[test]
fn most_request_caps_is_named() {
    use azos_devif::{infer::InferIdl, sound::SoundIdl};
    assert_eq!((InferIdl::REQ_CAPS_MAX, SoundIdl::REQ_CAPS_MAX, MotorIdl::REQ_CAPS_MAX), (3, 3, 0));
    assert!(InferIdl::TAKES_CAPS && !MotorIdl::TAKES_CAPS);
    for t in [&InferIdl::OPS[..], &SoundIdl::OPS[..]] {
        assert!(t.iter().all(|o| o.req_caps <= 3) && t.iter().any(|o| o.req_caps == 3));
    }
}
