// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The effect record's frozen numbers: the kinds a later minor reserves and
//! the payload bytes a reader ignores.

use crate::effect_gate::{Class, Effect, KIND_ESC, KIND_OS_FIRST, KIND_OS_LAST};

fn effect() -> Effect {
    Effect { kind: 5, class: Class::Reversible, subject: 0x0102, tid: 7, a0: 0x1111, a1: 0x2222 }
}

#[test]
fn effect_kinds_14_to_21_follow_the_esc() {
    assert_eq!((KIND_ESC, KIND_OS_FIRST, KIND_OS_LAST), (13, 14, 21));
}

/// **Canary** `canary-effect-tail-compared`: the reader compares bytes
/// 16..20, red.
#[test]
fn effect_payload_tail_is_ignored() {
    let e = effect();
    let zero = e.payload();
    assert_eq!(zero[16..20], [0; 4]);
    let mut set = zero;
    set[16..20].copy_from_slice(&[0xFF; 4]);
    assert_eq!(Effect::from_payload(&set), Some(e));
    assert_eq!(Effect::from_payload(&set), Effect::from_payload(&zero));
}
