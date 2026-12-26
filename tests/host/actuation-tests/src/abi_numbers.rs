// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Frozen effect-record numbers: kinds a later minor reserves, and the permit id a reader refuses.

use crate::effect_gate::{Class, Effect, KIND_ESC, KIND_MACHINE_POWER, KIND_OS_FIRST, KIND_OS_LAST, KIND_OUTPUT};

fn effect() -> Effect {
    Effect { kind: 5, class: Class::Reversible, subject: 0x0102, tid: 7, a0: 0x1111, a1: 0x2222 }
}

#[test]
fn effect_kinds_14_to_21() {
    assert_eq!((KIND_ESC, KIND_OS_FIRST, KIND_OS_LAST), (13, 14, 21));
}

#[test]
fn output_kind_is_22() {
    assert_eq!((KIND_OUTPUT, KIND_MACHINE_POWER), (22, 23));
}

/// A record that carries a permit id is refused, whatever the id, and the same record without it decodes. The
/// reader never reads it as if it carried none.
///
/// **Canary** `effect-permit-ignored-canary`: the reader skips the id, red.
#[test]
fn a_payload_permit_is_refused() {
    let e = effect();
    let zero = e.payload();
    assert_eq!(zero[16..20], [0; 4]);
    assert_eq!(Effect::from_payload(&zero), Some(e));
    for id in [1u32, 0x100, 0x8000_0000, u32::MAX] {
        let mut set = zero;
        set[16..20].copy_from_slice(&id.to_le_bytes());
        assert_eq!(Effect::from_payload(&set), None, "id {id:#x}");
    }
}

/// The records named by a permit take kinds no writer uses, and the file version that may carry an id is past the
/// one written today. Mutant: `action-record-kind-taken`.
#[test]
fn the_intent_kind_is_free() {
    use crate::logger::*;
    let used = [
        LOG_EVT_SENSOR_SNAPSHOT, LOG_EVT_ACTUATOR_CMD, LOG_EVT_SAFETY_VIOLATION, LOG_EVT_MODE_CHANGE, LOG_EVT_SKILL_START,
        LOG_EVT_SKILL_END, LOG_EVT_WAYPOINT, LOG_EVT_ERROR,
    ];
    for kept in [LOG_EVT_EFFECT_INTENT, LOG_EVT_EFFECT_ACTION, LOG_EVT_EFFECT_STEP] {
        assert!(!used.contains(&kept), "kind {kept}");
    }
    assert_eq!(LOG_EVT_EFFECT_INTENT, azos_abi::permit::INTENT_RECORD_KIND);
    assert!(LOG_FILE_VERSION < azos_abi::permit::EFFECT_RECORD_RESERVED_PERMIT);
}
