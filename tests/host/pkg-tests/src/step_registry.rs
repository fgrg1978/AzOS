// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The refusal steps are one list: each has the name the installer's client prints, and the reserved
//! numbers follow the last.

use azos_pkg::step::{Step, RESERVED};
use azos_pkg::Refusal;

#[test]
fn step_names_follow_the_registry() {
    for (i, s) in Step::ALL.iter().enumerate() {
        assert_eq!(s.number() as usize, i + 1, "{s:?}");
        assert_eq!(azos_packages::step_name(s.number() << 24), s.name(), "{s:?}");
    }
    for (k, (n, _)) in RESERVED.iter().enumerate() {
        assert_eq!(*n as usize, Step::ALL.len() + 1 + k);
    }
}

#[test]
fn refusal_codes_carry_registry_steps() {
    assert_eq!(Refusal::Signature.code() >> 24, Step::Signature.number());
    assert_eq!(Refusal::Required(3).code(), Step::Required.number() << 24 | 3);
    use azos_pkg::step::{WARRANT_CLASS, WARRANT_PRINCIPAL};
    assert_eq!(Refusal::OutsideClass(2).code(), Step::OutsideWarrants.number() << 24 | 2 << 12 | WARRANT_CLASS);
    assert_eq!(Refusal::OutsidePrincipal(2).code(), Step::OutsideWarrants.number() << 24 | 2 << 12 | WARRANT_PRINCIPAL);
    assert_eq!(Refusal::OutsideReceives { row: 1, receive: 2 }.code() >> 24, Step::OutsideReceives.number());
}

#[test]
fn admission_names_survive_transport() {
    use azos_packages::{StepName, UNRECORDED};
    use azos_topology::{neverallow::NeverallowRefusal, AdmissionError};

    let why = AdmissionError::Neverallow(NeverallowRefusal { rule: 0, row: 1, grant: 1, kind: 1 });
    let word = Refusal::Admission(why).code();
    assert_eq!(format!("{}", StepName(word)), "admission neverallow");
    let other = Refusal::Admission(AdmissionError::UnknownClass).code() | UNRECORDED;
    assert_eq!(format!("{}", StepName(other)), "admission unknown-class (decision not recorded)");
    assert_eq!(format!("{}", StepName(Step::Admission.number() << 24)), "admission");
}
