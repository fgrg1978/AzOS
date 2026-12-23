// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::manager_lost::{manager_lost, FirstStart, Machine};

struct Steps {
    done: Vec<&'static str>,
    recorded: bool,
    flying: bool,
}

impl Machine for Steps {
    fn stop_actuators(&mut self) -> bool {
        self.done.push(if self.flying { "land" } else { "stop" });
        !self.flying
    }
    fn count_failed_boot(&mut self) -> bool {
        self.done.push("count");
        self.recorded
    }
    fn enter_safe_mode(&mut self) {
        self.done.push("safe mode");
    }
    fn reset(&mut self) {
        self.done.push("reset");
    }
}

fn steps(in_safe_mode: bool, reset: bool, recorded: bool) -> Vec<&'static str> {
    let mut m = Steps { done: Vec::new(), recorded, flying: false };
    assert!(manager_lost(&mut m, in_safe_mode, reset), "nothing flies: there is nothing to wait for");
    m.done
}

#[test]
fn lost_manager_stops_actuators_first() {
    assert_eq!(steps(false, true, true), ["stop", "count", "reset"]);
    assert_eq!(steps(false, false, true), ["stop", "count", "safe mode"]);
}

/// Mutant `manager-lost-reset-in-air`: the machine is reset, or enters safe mode, under a vehicle in the air.
#[test]
fn lost_manager_waits_for_landing() {
    for (reset, end) in [(true, "reset"), (false, "safe mode")] {
        let mut m = Steps { done: Vec::new(), recorded: true, flying: true };
        for _ in 0..3 {
            assert!(!manager_lost(&mut m, false, reset), "nobody asks again");
        }
        assert_eq!(m.done, ["land"; 3]);
        m.done.clear();
        m.flying = false;
        assert!(manager_lost(&mut m, false, reset));
        assert_eq!(m.done, ["stop", "count", end]);
    }
}

#[test]
fn safe_mode_is_left_alone() {
    assert!(steps(true, true, true).is_empty(), "a reset here would loop");
    assert!(steps(true, false, true).is_empty());
}

#[test]
fn uncounted_boot_never_resets() {
    assert_eq!(steps(false, true, false), ["stop", "count", "safe mode"], "nothing would end the resets");
}

#[test]
fn manager_never_ran_is_lost() {
    for dev in [false, true] {
        assert!(!FirstStart::Started.lost(dev));
        assert!(FirstStart::Refused.lost(dev));
    }
    assert!(FirstStart::NoImage.lost(false));
    assert!(!FirstStart::NoImage.lost(true), "a development volume may leave it out");
}

fn code(src: &str) -> String {
    src.lines().map(|l| l.split("//").next().unwrap()).flat_map(str::chars).filter(|c| !c.is_whitespace()).collect()
}

/// The kernel's side of each step, and the two ways a manager is lost: it never started, or the supervisor gave it up after its
/// record. What only a boot shows is the reset and the count on the medium.
///
/// Mutants `manager-lost-giveup-unheard`, `manager-lost-start-unheard`, `manager-lost-no-stop`,
/// `manager-lost-count-assumed`, `manager-lost-never-asked-again`.
#[test]
fn kernel_acts_on_lost_manager() {
    let machine = code(include_str!("../../../../kernel/src/boot/manager_lost.rs"));
    let step = |name: &str| {
        let at = machine.find(&format!("fn{name}(&mutself)")).unwrap_or_else(|| panic!("no {name}"));
        &machine[at..at + machine[at + 2..].find("fn").map_or(machine.len() - at, |e| e + 2)]
    };
    let stop = step("stop_actuators");
    assert!(stop.contains("letoutcome=fault_stop::stop(Fault{source:estop::ESTOP_ACTION_MANAGER_LOST,detail:0,durable:!azos_limits::MANAGER_LOST_RESET,});"),
            "nothing stops: {stop}");
    assert!(stop.contains("!matches!(outcome,Outcome::Landing{..})"), "{stop}");
    let count = step("count_failed_boot");
    assert!(count.contains("letcounted=azos_ota::ota_fail_boot();") && count.contains("letcounted=false;"), "{count}");
    assert!(step("enter_safe_mode").contains("estop::safe_mode_enter();"));
    assert!(step("reset").contains("reboot_orderly()"));
    assert!(machine.contains("manager_lost(&mutKernel,estop::safe_mode_active(),azos_limits::MANAGER_LOST_RESET);"));

    let sup = code(include_str!("../../../../kernel/src/drv_supervisor.rs"));
    let task = &sup[sup.find("fnsupervisor_task(").expect("the supervisor")..];
    let recorded = task.find("sup_mark_recorded(slot);").expect("the give-up is on record");
    assert!(task[recorded..].starts_with("sup_mark_recorded(slot);ifis_manager(e.image()){crate::boot::manager_lost();}"),
            "a manager given up is nobody's business");
    assert!(task.contains("letask_again=crate::boot::manager_lost_in_the_air().unwrap_or(u64::MAX);")
            && task.contains("WaitReason::Timer(due.unwrap_or(u64::MAX).min(ask_again))"),
            "a manager lost in the air is forgotten");
    let launch = code(include_str!("../../../../kernel/src/boot/launch.rs"));
    assert!(launch.contains("ifis_component_manager(row)&&start_manager(row).lost(azos_limits::BUILD_TYPE_DEV){super::manager_lost();}"),
            "a manager that never started is nobody's business");
}

/// The kernel's order on the way down, and what each ISA does when the firmware returns: neither runs on a host.
///
/// Mutants `power-down-unasked`, `power-off-refused-unwatched`.
#[test]
fn power_down_order() {
    let seams = code(include_str!("../../../../kernel/src/boot/seams.rs"));
    let at = |s: &str| seams.find(s).unwrap_or_else(|| panic!("no {s}"));
    assert!(at("fnorderly_power_off()->bool{if!azos_actuation::power_down::begin(){") < at("seal_at_power_off();"), "the actuators rest first");
    assert!(at("crate::boot::tpm::shutdown();") < at("wdt_going_down(power_off&&"), "the watchdog guards the storage");
    assert!(seams.contains("azos_wdt::wdt_power_off_refused();"));
    assert!(seams.contains("set_power_off_refused(power_off_refused);"));
    for (isa, src, ask) in [
        ("aarch64", include_str!("../../../../arch/aarch64/src/firmware.rs"), "psci_call(PSCI_SYSTEM_OFF,0,0,0);"),
        ("riscv64", include_str!("../../../../arch/riscv/src/firmware.rs"), "system_reset(SRST_TYPE_SHUTDOWN,0);"),
        ("x86_64", include_str!("../../../../arch/x86_64/src/api_impl.rs"), "&mutfirmware::platform::HwPower);"),
    ] {
        let src = code(src);
        let after = &src[src.find(ask).unwrap_or_else(|| panic!("{isa}: no power-off")) + ask.len()..];
        assert!(after.starts_with("azos_arch_api::power_refused::power_off_refused();"), "{isa} parks unwatched");
    }
}
