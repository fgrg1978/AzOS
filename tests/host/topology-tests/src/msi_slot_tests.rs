// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::neverallow::{self, Env, RULES};
use azos_topology::{CapSpec, MaybeStr, SchedProfile, Topology};

fn dev(target: &'static [u8]) -> CapSpec<'static> {
    CapSpec { kind: CapKind::Device, perms: CapPerms::RW, target: MaybeStr::from_bytes(target), transfer: false, actuator: false, ops: 0 }
}

fn two(a: &[CapSpec<'static>], b: &[CapSpec<'static>]) -> Box<Topology<'static>> {
    let mut t = Box::new(Topology::empty());
    for (name, caps) in [(&b"NICA.ELF"[..], a), (b"NICB.ELF", b)] {
        t.push_task_profiled(MaybeStr::from_bytes(name), MaybeStr::from_bytes(b"best_effort"), 0, caps, SchedProfile::NONE).unwrap();
    }
    t
}

#[test]
fn two_rows_of_one_msi_slot_drive_one_device() {
    let env = Env { desktop: false, certifiable: false };
    let id = RULES.iter().position(|r| r.id == "msi-slot-one-device").expect("the rule") as u8;
    let (slot0, slot1) = (dev(b"msi.0"), dev(b"msi.1"));
    let (nic, disk) = (dev(b"mmio.pci:8086:100e"), dev(b"mmio.pci:1b36:0010"));
    let refused = |t: &Topology<'_>| neverallow::check(t, &env).err().map(|r| r.rule);
    assert_eq!(refused(&two(&[slot0, nic], &[slot0, disk])), Some(id), "one slot, two devices");
    assert_eq!(refused(&two(&[slot0, nic], &[slot0])), Some(id), "a row that names no device beside one that does");
    assert_eq!(refused(&two(&[slot0, nic], &[slot0, nic])), None, "one slot, one device");
    assert_eq!(refused(&two(&[slot0, nic], &[slot1, disk])), None, "two slots, two devices");
    assert_eq!(refused(&two(&[slot0, nic, disk], &[slot0, disk, nic])), None, "the same set in another order");
    // Port-only drivers: the ports they hold name the device.
    let (p1, p2) = (dev(b"ioport.768.32"), dev(b"ioport.832.32"));
    assert_eq!(refused(&two(&[slot0, p1], &[slot0, p2])), Some(id), "one slot, two port ranges");
    assert_eq!(refused(&two(&[slot0, p1], &[slot0, p1])), None);
}

/// **A slot grant, and the device registers of a row that holds one, are
/// not transferable or duplicable**, and the two `msi` rules are among the
/// always-on ones.
///
/// **Canaries.** `msi-slot-shared-canary` for the slot rule; the
/// transfer rule: drop the `grant_perms` test.
#[test]
fn an_msi_slot_cannot_be_handed_on_and_its_rules_hold_with_the_option_off() {
    let env = Env { desktop: false, certifiable: false };
    let id = RULES.iter().position(|r| r.id == "msi-grant-not-transferable").expect("the rule") as u8;
    let slot = dev(b"msi.0");
    let nic = dev(b"mmio.pci:8086:100e");
    let with = |c: CapSpec<'static>, perms: CapPerms, transfer: bool| CapSpec { perms, transfer, ..c };
    let refused = |t: &Topology<'_>| neverallow::check(t, &env).err().map(|r| r.rule);
    let row = |caps: &[CapSpec<'static>]| two(caps, &[]);
    assert_eq!(refused(&row(&[with(slot, CapPerms::RW, true), nic])), Some(id), "TRANSFER on the slot");
    assert_eq!(refused(&row(&[with(slot, CapPerms::RW.union(CapPerms::DUP), false), nic])), Some(id), "DUP on the slot");
    assert_eq!(refused(&row(&[slot, with(nic, CapPerms::RW, true)])), Some(id), "TRANSFER on its device registers");
    assert_eq!(refused(&row(&[with(nic, CapPerms::RW, true)])), None, "with no slot anywhere, registers may be handed on");
    assert_eq!(refused(&row(&[slot, nic])), None);
    // The `always` rules are the safety ones.
    let always: Vec<_> = RULES.iter().filter(|r| r.always).map(|r| r.id).collect();
    assert_eq!(always, ["msi-slot-one-device", "msi-grant-not-transferable", "safety-read-device-not-ring3", "record-objects-designated-rows", "decision-records-readers", "ssh-row-needs-login", "linux-row-native-only", "projection-endpoint-reserved", "input-regions-designated-rows", "agent-row-needs-egress-limit", "safe-row-minimal-authority", "required-row-system", "install-target-installer-only", "bus-actuator-outside-actuation-row", "device-allow-not-on-certifiable", "net-grant-stays", "trace-readers", "ssh-row-starts-no-shell", "root-directory-named-rows", "usb-names-named-rows"]);
    let bad = two(&[slot, nic], &[slot, dev(b"mmio.pci:1b36:0010")]);
    assert!(neverallow::check_always(&bad, &env).is_err(), "the always-on rules alone refuse it");
    assert!(neverallow::check_always(&row(&[slot, nic]), &env).is_ok());
}

/// **No device register grant carries TRANSFER or DUP while any row holds
/// a slot:** a row's registers could move into the slot's holder, which
/// would program that device with the slot's message.
///
/// **Canary.** `msi-register-scope-canary`: only a slot-holding row's own
/// registers are held to it.
#[test]
fn a_device_register_grant_is_not_transferable_while_any_row_holds_a_slot() {
    let env = Env { desktop: false, certifiable: false };
    let id = RULES.iter().position(|r| r.id == "msi-grant-not-transferable").expect("the rule") as u8;
    let (slot, nic) = (dev(b"msi.0"), dev(b"mmio.pci:8086:100e"));
    let with = |c: CapSpec<'static>, transfer: bool| CapSpec { perms: CapPerms::RW, transfer, ..c };
    let refused = |t: &Topology<'_>| neverallow::check(t, &env).err().map(|r| r.rule);
    let other = [slot, nic];
    assert_eq!(refused(&two(&other, &[with(dev(b"mmio.pci:1b36:0010"), true)])), Some(id), "another row's registers while a row holds a slot");
    assert_eq!(refused(&two(&other, &[with(dev(b"ioport.768.32"), true)])), Some(id), "ports too");
    assert_eq!(refused(&two(&other, &[with(dev(b"ioport.768.32"), false)])), None, "held, not handed on");
    assert_eq!(refused(&two(&[with(nic, true)], &[with(dev(b"ioport.768.32"), true)])), None, "no slot anywhere");
}

/// **A topology may name at most `IRQ_MSI_SLOTS` distinct `msi.<k>`
/// slots; a slot two rows share counts once.** A vector kept for a slot is
/// never freed, so a slot past the table could never bind.
///
/// **Canary.** `msi-slots-unbounded-canary`: any number is admitted.
#[test]
fn a_topology_names_no_more_msi_slots_than_the_kernel_keeps_vectors_for() {
    let slot = |k: u32| -> CapSpec<'static> {
        let name: &'static str = Box::leak(format!("msi.{k}").into_boxed_str());
        dev(name.as_bytes())
    };
    let three = [slot(0), slot(1), slot(2)];
    let t = two(&three, &[slot(1), slot(2)]);
    assert_eq!(t.msi_slots_admission(3), Ok(()), "three distinct slots, two shared");
    assert_eq!(t.msi_slots_admission(2), Err(azos_topology::AdmissionError::TooManyMsiSlots));
    assert_eq!(two(&[slot(0), slot(0)], &[]).msi_slots_admission(1), Ok(()), "one slot named twice");
    assert_eq!(two(&[], &[]).msi_slots_admission(0), Ok(()));
}

/// **`neverallow_admission` asked for the always-on rules refuses a
/// topology that breaks an `always` rule, and only those.**
///
/// **Canary.** `admission-always-skip-canary`: that arm checks nothing.
#[test]
fn admission_with_the_option_off_applies_the_always_rules_only() {
    let env = Env { desktop: false, certifiable: false };
    let (slot, nic) = (dev(b"msi.0"), dev(b"mmio.pci:8086:100e"));
    let handed = CapSpec { perms: CapPerms::RW, transfer: true, ..slot };
    let always = two(&[handed, nic], &[]);
    assert!(always.neverallow_admission(&env, true).is_err());
    let rule = |t: &Topology<'_>| match t.neverallow_admission(&env, false) {
        Err(azos_topology::AdmissionError::Neverallow(r)) => Some(RULES[r.rule as usize].id),
        other => {
            assert!(other.is_ok(), "{other:?}");
            None
        }
    };
    assert_eq!(rule(&always), Some("msi-grant-not-transferable"), "refused by the always-on rules");
    let mut t = Box::new(Topology::empty());
    let motor = CapSpec { kind: CapKind::Endpoint, perms: CapPerms::WRITE, target: MaybeStr::from_bytes(b"motor.0"), transfer: false, actuator: false, ops: 0 };
    t.push_task_profiled(MaybeStr::from_bytes(b"STRAY.ELF"), MaybeStr::from_bytes(b"best_effort"), 0, &[motor], SchedProfile::NONE).unwrap();
    assert!(t.neverallow_admission(&env, true).is_err(), "every rule refuses it");
    assert_eq!(rule(&t), None, "the always-on rules do not");
    assert!(two(&[slot, nic], &[]).neverallow_admission(&env, false).is_ok());
}
