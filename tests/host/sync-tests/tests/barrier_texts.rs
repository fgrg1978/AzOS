// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The barrier macros of `azos_common` emit a listed barrier and nothing else.

const SRC: &str = include_str!("../../../../crates/core/common/src/order.rs");

/// **Canary** `barrier-any-text`: a last arm takes whatever the others do not.
#[test]
fn barriers_are_listed() {
    let (_, list) = SRC.split_once("macro_rules! barrier_text {\n").expect("the list");
    let (list, _) = list.split_once("\n}\n").expect("its end");
    for arm in list.lines().map(str::trim) {
        let text = arm.strip_prefix("(\"").and_then(|a| a.split('"').next()).unwrap_or("");
        assert_eq!(arm, format!("(\"{text}\") => {{ \"{text}\" }};"));
        assert!(["fence ", "dmb ", "dsb "].iter().any(|op| text.starts_with(op)), "{arm}");
    }
    assert_eq!(SRC.matches("asm!(").count(), 1);
    assert!(SRC.contains("asm!($crate::barrier_text!($text), options(nostack, preserves_flags))"));
}
