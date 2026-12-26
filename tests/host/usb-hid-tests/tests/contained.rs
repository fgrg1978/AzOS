// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the kernel and the ring-3 HID driver do about containment around the USB core. No host build has them, so their sources are read.

/// `parts`, in this order.
fn in_order(source: &str, parts: &[&str]) {
    let mut rest = source;
    for part in parts {
        rest = rest.split_once(part).unwrap_or_else(|| panic!("missing, or out of its place: {part}")).1;
    }
}

/// Before the core's turn, so what came since is held to it in the same one.
/// Mutant `usb-kernel-containment-unsaid`.
#[test]
fn kernel_tells_core_of_containment() {
    in_order(include_str!("../../../../kernel/src/boot/usb.rs"), &[
        "let contained = azos_caps::cap::degraded_active() && !canary!(\"usb-contained-unsaid\");",
        "st.usb.set_contained(contained);",
        "st.usb.service(&mut reg);",
    ]);
}

/// Mutant `usb-kernel-contained-second-unasked`.
#[test]
fn contained_kernel_asks_second_keyboard() {
    in_order(include_str!("../../../../kernel/src/boot/usb.rs"), &[
        "fn keyboard() -> (bool, bool) {",
        "(has, (!has || azos_caps::cap::degraded_active()) && super::gate::can_ask())",
        "st.usb.set_keyboard(has, can_ask);",
    ]);
}

/// Mutant `usb-kernel-containment-no-kick`.
#[test]
fn containment_wakes_the_usb_task() {
    in_order(include_str!("../../../../kernel/src/tasks/contain.rs"), &[
        "loop {",
        "azos_mm::contain::contain_serve(&mut applied, azos_caps::cap::degraded_active);",
        "#[cfg(feature = \"usb-hc\")]\n        crate::boot::usb::usb_kick();\n    }",
    ]);
}

/// Mutants `usb-kernel-approval-under-containment`, `usb-kernel-lock-untold`, `usb-kernel-prompt-no-time`.
#[test]
fn kernel_prompt_tells_the_person() {
    let gate = include_str!("../../../../kernel/src/boot/usb/gate.rs");
    in_order(gate, &["fn contained(&self) -> bool {", "azos_caps::cap::degraded_active()"]);
    in_order(gate, &["fn locked(&mut self,", "*ASKED.lock() = say_locked(at, left_ms.div_ceil(1000));", "{at} is locked for {left_s} s:", "Another port works now."]);
    in_order(gate, &["Within {left_s} s. Not yours?", "Type {} on it within {left_s} s", "&trusted_screen::spaced(code.ascii()),", "last.bytes(),"]);
}

/// Mutants `usb-hiddrv-contained-ends`, `usb-hiddrv-contained-silent`.
#[test]
fn contained_ring3_driver_waits() {
    in_order(include_str!("../../../../userspace/drivers/hid_drv/src/main.rs"), &[
        "Ok(region) => break region,",
        "Err(MemError::Cap(CapError::Contained)) => {\n                if !told {",
        "log(b\"[HIDDRV] the machine is contained: no USB keyboard works until that ends\\n\");",
        "let _ = sys::futex::wait(&never, 0, IDLE_PARK_MS * 1_000_000);\n            }\n            Err(_) => {",
        "sys::exit(0);",
    ]);
}
