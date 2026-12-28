// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which watchdog guards the boot, as the boot line and the power view say it, and the one busy-tick path.

use super::timer_arm::{next_event, Cap};
use super::watchdog::Armed;
use azos_abi::power::{WATCHDOG_HARDWARE, WATCHDOG_SIMULATED};

/// A block that armed 0 ms armed nothing; a simulated watchdog is never taken for hardware. Mutant `watchdog-zero-is-hardware`.
#[test]
fn decision_names_what_is_armed() {
    assert_eq!(Armed::decide(Some(2_000), false, 1_000), Armed::Hardware(2_000));
    assert_eq!(Armed::decide(Some(2_000), true, 1_000), Armed::Hardware(2_000));
    assert_eq!(Armed::decide(Some(0), false, 1_000), Armed::None);
    assert_eq!(Armed::decide(Some(0), true, 1_000), Armed::Simulated(1_000));
    assert_eq!(Armed::decide(None, false, 1_000), Armed::None);
    assert_eq!(Armed::decide(None, true, 0), Armed::None);
}

#[test]
fn power_view_word_round_trips() {
    assert_eq!(Armed::None.word(), 0);
    assert_eq!(Armed::Hardware(1_500).word(), 1_500 | WATCHDOG_HARDWARE << 32);
    assert_eq!(Armed::Simulated(700).word(), 700 | WATCHDOG_SIMULATED << 32);
    for a in [Armed::None, Armed::Hardware(1), Armed::Hardware(u32::MAX), Armed::Simulated(700)] {
        assert_eq!(Armed::from_word(a.word()), a);
    }
    assert_eq!(Armed::from_word(9 << 32 | 5), Armed::None, "an unknown kind claims nothing");
    assert_eq!(Armed::from_word(WATCHDOG_HARDWARE << 32), Armed::None, "a hardware kind with no timeout is none");
}

const TIME_RS: &str = include_str!("../../../../crates/core/time/src/lib.rs");
const WDT_RS: &str = include_str!("../../../../crates/drivers/wdt/src/lib.rs");
const BOOT_RS: &str = include_str!("../../../../crates/core/actuation/src/watchdog.rs");

/// The body of the top-level `fn name(`, without white space.
fn body(src: &str, name: &str) -> String {
    let at = src.find(&format!("fn {name}(")).unwrap_or_else(|| panic!("fn {name} not found"));
    let end = src[at..].find("\n}\n").expect("a top-level function");
    src[at..at + end].split_whitespace().collect()
}

/// Every busy tick goes through `busy_event`, which saturates. Mutant `tick-unsaturated`.
#[test]
fn no_tick_entry_can_wrap() {
    assert_eq!(next_event(u64::MAX - 5, None, Cap::Busy, 100, 0, 0), u64::MAX);
    assert_eq!(next_event(u64::MAX - 5, Some(7), Cap::Busy, 100, 0, 0), 7);
    assert!(body(TIME_RS, "busy_event").contains("timer_arm::next_tick_event(from,nearest,timer_arm::Cap::Busy,"));
    for entry in ["set_next_tick", "set_next_tick_from", "set_next_tick_smart", "tick_restart"] {
        assert!(body(TIME_RS, entry).contains("program(busy_event("), "{entry}");
    }
    assert!(!TIME_RS.contains("now() +") && !TIME_RS.contains("wrapping_add("));
}

/// Every arm records the tick's own instant beside the comparator, so a stopped or idle arm clears it. Mutant `tick-due-unrecorded`.
#[test]
fn every_arm_records_the_tick() {
    assert!(body(TIME_RS, "program").contains("due.store(event.tick,Ordering::Relaxed);"));
    assert!(body(TIME_RS, "tick_due").contains("TICK_DUE.get(ARCH.hart_id())"));
}

/// The driver publishes one decision and the boot line reads it back, so it follows what was armed, not what was found.
/// Mutants `wdt-boot-line-blind`, `watchdog-zero-hides-armed`.
#[test]
fn boot_line_reads_the_decision() {
    let init = body(WDT_RS, "wdt_init");
    assert!(init.contains("set_watchdog(azos_time::watchdog::Armed::decide(armed_ms,cfg!(feature=\"wdt-sim\"),timeout_ms))"));
    assert!(init.contains("chain(starfive_ms).filter(|&ms|ms!=0).min();"), "a block that armed nothing hides the armed one");
    assert!(body(WDT_RS, "wdt_disable").contains("set_watchdog(azos_time::watchdog::Armed::None)"));
    let boot = body(BOOT_RS, "hw_init");
    assert!(boot.contains("matchazos_time::watchdog(){"));
    assert!(boot.contains("Armed::None=>{azos_records::kwarn!(\"[WDT]NohardwareWDTarmed"));
}
