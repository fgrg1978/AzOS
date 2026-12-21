// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A bridge whose UART does not answer, or fails a one-byte loopback, boots with the e-stop latched until the operator's signed release. The far side (the ESP32 relay) is not probed.

use core::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Line {
    /// The SoC's UART answered and carried a byte of its own back: the kernel reads e-stop frames from it.
    Ready,
    /// This build has no bridge hardware (QEMU, K1): there is no line, and the other e-stop sources are the ones in force.
    NoBridge,
    Dead,
}

pub const fn line(bridge_in_build: bool, initialised: bool) -> Line {
    if cfg!(feature = "estop-line-dead-ready-canary") {
        return if bridge_in_build { Line::Ready } else { Line::NoBridge };
    }
    match (bridge_in_build, initialised) {
        (_, true) => Line::Ready,
        (false, false) => Line::NoBridge,
        (true, false) => Line::Dead,
    }
}

pub fn report(line: Line) -> bool {
    match line {
        Line::Ready => azos_records::kprintln!("[SAFETY] UART e-stop line ready (the SoC UART answered; the far side is not probed)"),
        Line::NoBridge => azos_records::kwarn!("[SAFETY] UART e-stop line ABSENT: no bridge hardware in this build"),
        Line::Dead => azos_records::kerr!("[SAFETY] UART e-stop line DEAD: the SoC UART does not answer or fails its loopback; the e-stop is latched until the operator's signed release"),
    }
    line != Line::Dead
}

static DEAD: AtomicU8 = AtomicU8::new(0);

/// Remember a dead line for the enforcer's first pass (the latch's stop work and the flight recorder are not up when the line is claimed).
pub fn mark_dead() {
    DEAD.store(1, Ordering::Release);
}

pub fn take_dead() -> bool {
    DEAD.swap(0, Ordering::AcqRel) != 0
}
