// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Suspend tests cover ordering, gates, sleep accounting, and decision records.
//! Canaries check resume order, CPU and preset gates, and monotonic sleep accounting.

#[path = "../../../../crates/drivers/power/src/pm.rs"]
pub mod pm;

use pm::suspend::*;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

/// A platform whose every answer the test sets and whose every step is logged.
struct Script {
    log: Mutex<Vec<String>>,
    enabled: bool,
    support: Result<(), Reason>,
    assertions: u32,
    cpus: u32,
    /// A CPU is changing: they cannot be held.
    changing: bool,
    /// Holds of the CPUs not given back.
    held: AtomicU32,
    one_cpu: bool,
    wake: u32,
    notify: Result<(), u32>,
    unnotify_failed: u32,
    masked: Option<u32>,
    freeze: Result<(), ()>,
    quiesce: Result<(), u32>,
    unquiesce_failed: u32,
    save: Result<(), ()>,
    enter: Result<(), i32>,
    effects: Mutex<VecDeque<u32>>,
    vcpus: Mutex<VecDeque<u32>>,
    wake_pending: bool,
    wakes: Mutex<VecDeque<Wake>>,
    darks: Mutex<VecDeque<Dark>>,
    clocks: Mutex<VecDeque<Clocks>>,
    boot_added: Mutex<Vec<u64>>,
    records: Mutex<Vec<(u32, Record)>>,
}

const MS: u64 = 1_000_000;

fn clocks(mono_ms: u64, persistent_ms: Option<u64>) -> Clocks {
    Clocks { mono_ns: mono_ms * MS, persistent_ns: persistent_ms.map(|p| p * MS), persistent_step_ns: 0 }
}

impl Script {
    /// All gates open; both clocks advance 1000 ms.
    fn working() -> Script {
        Script {
            log: Mutex::new(Vec::new()),
            enabled: true,
            support: Ok(()),
            assertions: 0,
            cpus: 1,
            changing: false,
            held: AtomicU32::new(0),
            one_cpu: true,
            wake: 1,
            notify: Ok(()),
            unnotify_failed: 0,
            masked: None,
            freeze: Ok(()),
            quiesce: Ok(()),
            unquiesce_failed: 0,
            save: Ok(()),
            enter: Ok(()),
            effects: Mutex::new(VecDeque::new()),
            vcpus: Mutex::new(VecDeque::new()),
            wake_pending: false,
            wakes: Mutex::new(VecDeque::new()),
            darks: Mutex::new(VecDeque::new()),
            clocks: Mutex::new(VecDeque::from([clocks(100, Some(5_000)), clocks(1_100, Some(6_000))])),
            boot_added: Mutex::new(Vec::new()),
            records: Mutex::new(Vec::new()),
        }
    }

    fn with_clocks(self, before: Clocks, after: Clocks) -> Script {
        *self.clocks.lock().unwrap() = VecDeque::from([before, after]);
        self
    }

    fn step(&self, what: &str) {
        self.log.lock().unwrap().push(what.to_string());
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    fn records(&self) -> Vec<(u32, Record)> {
        self.records.lock().unwrap().clone()
    }
}

impl Platform for Script {
    fn enabled(&self) -> bool {
        self.enabled
    }
    fn support(&self) -> Result<(), Reason> {
        self.support
    }
    fn assertions(&self) -> u32 {
        self.assertions
    }
    fn hold_cpus(&self) -> bool {
        if !self.changing {
            self.held.fetch_add(1, Ordering::Relaxed);
        }
        !self.changing
    }
    fn release_cpus(&self) {
        self.held.fetch_sub(1, Ordering::Relaxed);
    }
    fn online_cpus(&self) -> u32 {
        assert_eq!(self.held.load(Ordering::Relaxed), 1, "the CPUs were counted while they could change");
        self.cpus
    }
    fn one_cpu(&self) -> bool {
        self.one_cpu
    }
    fn wake_sources(&self, _caller: u32) -> u32 {
        self.wake
    }
    fn masked_wake_line(&self, _caller: u32) -> Option<u32> {
        self.masked
    }
    fn live_effects(&self) -> u32 {
        self.effects.lock().unwrap().pop_front().unwrap_or(0)
    }
    fn running_vcpus(&self) -> u32 {
        self.vcpus.lock().unwrap().pop_front().unwrap_or(0)
    }
    fn wake_pending(&self) -> bool {
        self.wake_pending
    }
    fn stay_dark(&self) -> Dark {
        self.step("dark");
        self.darks.lock().unwrap().pop_front().unwrap_or(Dark::Full)
    }
    fn hold_storage(&self) {
        self.step("storage");
    }
    fn release_storage(&self) {
        self.step("unstorage");
    }
    fn notify(&self) -> Result<(), u32> {
        self.step("notify");
        self.notify
    }
    fn unnotify(&self) -> u32 {
        self.step("unnotify");
        self.unnotify_failed
    }
    fn freeze(&self) -> Result<(), ()> {
        self.step("freeze");
        self.freeze
    }
    fn freeze_drivers(&self) {
        self.step("freeze drivers");
    }
    fn thaw(&self) {
        self.step("thaw");
    }
    fn quiesce(&self) -> Result<(), u32> {
        self.step("quiesce");
        self.quiesce
    }
    fn unquiesce(&self) -> u32 {
        self.step("unquiesce");
        self.unquiesce_failed
    }
    fn save(&self) -> Result<(), ()> {
        self.step("save");
        self.save
    }
    fn restore(&self) {
        self.step("restore");
    }
    fn enter(&self) -> Result<Wake, i32> {
        assert_eq!(self.held.load(Ordering::Relaxed), 1, "a CPU could come online in the sleep");
        self.step("enter");
        self.enter?;
        Ok(self.wakes.lock().unwrap().pop_front().unwrap_or(Wake::Full))
    }
    fn clocks(&self) -> Clocks {
        self.clocks.lock().unwrap().pop_front().expect("the sequence read the clocks more than twice")
    }
    fn add_boot_ns(&self, ns: u64) {
        self.step("boot");
        self.boot_added.lock().unwrap().push(ns);
    }
    fn record(&self, subject: u32, r: Record) {
        self.step(&format!(
            "record {} state={:#x} blockers={} reason={:#x}",
            match r.verdict {
                Verdict::Admit => "admit",
                Verdict::Refuse => "refuse",
            },
            r.state, r.blockers, r.reason,
        ));
        self.records.lock().unwrap().push((subject, r));
    }
}

const CALLER: u32 = 7;
const DOMAIN: u32 = 0x5155;

fn run_script(s: &Script) -> Outcome {
    run(s, CALLER, DOMAIN)
}

mod order {
    use super::*;

    /// Manual canary: swap `thaw` and `unquiesce` on resume. The full-order tests must fail.
    #[test]
    fn a_suspend_goes_down_in_order_and_comes_back_in_reverse() {
        let s = Script::working();
        let o = run_script(&s);
        assert_eq!(o, Outcome::Resumed { slept_ns: 0, unresumed: 0 });
        assert_eq!(o.code(), 0);
        assert_eq!(s.log(), [
            "record admit state=0x1 blockers=0 reason=0x0",
            "freeze", "storage", "notify", "freeze drivers",
            "quiesce",
            "save",
            "enter",
            "restore",
            "unquiesce",
            "thaw",
            "unnotify", "unstorage",
            "record admit state=0x3e802 blockers=0 reason=0x0",
        ]);
        assert!(s.records().iter().all(|(subject, _)| *subject == DOMAIN), "every record is about the caller's domain");
    }

    /// On failure unwind completed steps newest first and record the refusal.
    /// Run no later suspend steps.
    #[test]
    fn a_freeze_that_fails_undoes_nothing_and_stops() {
        let s = Script { freeze: Err(()), ..Script::working() };
        let o = run_script(&s);
        assert_eq!(o, Outcome::Refused(Refusal { reason: Reason::FreezeFailed, blockers: 0, detail: 0 }));
        assert_eq!(s.log(), [
            "record admit state=0x1 blockers=0 reason=0x0",
            "freeze",
            "record refuse state=0x1 blockers=0 reason=0x7",
        ]);
    }

    #[test]
    fn a_device_that_will_not_go_down_thaws_and_counts_the_blockers() {
        let s = Script { quiesce: Err(2), ..Script::working() };
        let o = run_script(&s);
        assert_eq!(o, Outcome::Refused(Refusal { reason: Reason::DeviceBusy, blockers: 2, detail: 0 }));
        assert_eq!(o.code(), Reason::DeviceBusy.code());
        assert_eq!(s.log(), [
            "record admit state=0x1 blockers=0 reason=0x0",
            "freeze", "storage", "notify", "freeze drivers",
            "quiesce",
            "thaw",
            "unnotify", "unstorage",
            "record refuse state=0x1 blockers=2 reason=0x8",
        ]);
    }

    #[test]
    fn a_save_that_fails_brings_the_devices_and_the_tasks_back() {
        let s = Script { save: Err(()), ..Script::working() };
        assert_eq!(run_script(&s), Outcome::Refused(Refusal { reason: Reason::SaveFailed, blockers: 0, detail: 0 }));
        assert_eq!(s.log(), [
            "record admit state=0x1 blockers=0 reason=0x0",
            "freeze", "storage", "notify", "freeze drivers",
            "quiesce",
            "save",
            "unquiesce",
            "thaw",
            "unnotify", "unstorage",
            "record refuse state=0x1 blockers=0 reason=0x9",
        ]);
    }

    /// Firmware refusal unwinds without adding sleep to BOOTTIME and records the firmware's error code.
    #[test]
    fn a_firmware_that_refuses_is_undone_in_full_and_its_code_recorded() {
        let s = Script { enter: Err(-3), ..Script::working() };
        let o = run_script(&s);
        assert_eq!(o, Outcome::Refused(Refusal { reason: Reason::EnterFailed, blockers: 0, detail: -3 }));
        let reason = Reason::EnterFailed.code() as u64 | (-3i32 as u32 as u64) << 8;
        assert_eq!(s.log(), [
            "record admit state=0x1 blockers=0 reason=0x0".to_string(),
            "freeze".into(),
            "storage".into(),
            "notify".into(),
            "freeze drivers".into(),
            "quiesce".into(),
            "save".into(),
            "enter".into(),
            "restore".into(),
            "unquiesce".into(),
            "thaw".into(),
            "unnotify".into(),
            "unstorage".into(),
            format!("record refuse state=0x1 blockers=0 reason={reason:#x}"),
        ]);
        assert!(s.boot_added.lock().unwrap().is_empty());
    }

    /// Resume continues after a device fails and records the failure.
    #[test]
    fn a_device_that_does_not_come_back_is_counted_and_the_rest_resumes() {
        let s = Script { unquiesce_failed: 1, ..Script::working() };
        assert_eq!(run_script(&s), Outcome::Resumed { slept_ns: 0, unresumed: 1 });
        let log = s.log();
        let back = log.iter().position(|l| l == "restore").expect("the resume restores");
        assert_eq!(&log[back..], [
            "restore",
            "unquiesce",
            "thaw",
            "unnotify", "unstorage",
            "record admit state=0x3e802 blockers=1 reason=0x0",
        ]);
    }
}

mod notice {
    use super::pm::notice::{Answer, Drivers, Notified};
    use super::*;

    /// A ring-3 driver that stays up means no freeze. The kernel's own devices are not touched.
    /// **Canary** `suspend-skips-notice-canary`: nobody asks the drivers, red.
    #[test]
    fn a_busy_driver_refuses_suspend() {
        let s = Script { notify: Err(1), ..Script::working() };
        assert_eq!(run_script(&s), Outcome::Refused(Refusal { reason: Reason::DriverBusy, blockers: 1, detail: 0 }));
        assert_eq!(s.log(), [
            "record admit state=0x1 blockers=0 reason=0x0",
            "freeze", "storage", "notify", "thaw", "unstorage",
            "record refuse state=0x1 blockers=1 reason=0x10",
        ]);
        assert_eq!(Reason::of(16), Some(Reason::DriverBusy));
    }

    /// An effect that went live after the gates (a program's before the freeze, a driver's while it answered) refuses, and the drivers come back.
    #[test]
    fn a_late_effect_refuses_suspend() {
        let s = Script { effects: Mutex::new(VecDeque::from([0, 3])), ..Script::working() };
        assert_eq!(run_script(&s), Outcome::Refused(Refusal { reason: Reason::EffectLive, blockers: 3, detail: 0 }));
        assert_eq!(s.log(), [
            "record admit state=0x1 blockers=0 reason=0x0",
            "freeze", "storage", "notify", "freeze drivers", "thaw", "unnotify", "unstorage",
            "record refuse state=0x1 blockers=3 reason=0xe",
        ]);
    }

    /// A volume or swap on a ring-3 disk is written while that driver still runs: the storage step comes before the
    /// drivers are told, and its writers are let go only after they run again, on every way out.
    /// The programs stop before it: what one writes after the sync lives only in RAM through the sleep.
    /// **Canary** `suspend-storage-late-canary`: the storage step after the notice, red.
    /// Mutants `suspend-storage-stays-held`, `suspend-busy-driver-keeps-storage`, `suspend-syncs-before-freeze`.
    #[test]
    fn storage_held_before_drivers_stop() {
        let scripts = [
            Script::working(),
            Script { notify: Err(1), ..Script::working() },
            Script { effects: Mutex::new(VecDeque::from([0, 3])), ..Script::working() },
            Script { quiesce: Err(1), ..Script::working() },
            Script { save: Err(()), ..Script::working() },
            Script { wake_pending: true, ..Script::working() },
            Script { enter: Err(-1), ..Script::working() },
        ];
        for s in scripts {
            let _ = run_script(&s);
            let log = s.log();
            let at = |what: &str| log.iter().position(|l| l == what);
            let held = at("storage").expect("no storage step");
            assert!(held < at("notify").expect("no notice"), "{log:?}");
            assert!(at("freeze").expect("no freeze") < held, "a program writes after the sync: {log:?}");
            assert!(at("freeze drivers").map_or(true, |d| at("notify").unwrap() < d), "a driver was told after it stopped: {log:?}");
            let freed = at("unstorage").expect("the writers stay held");
            assert_eq!(log.iter().filter(|l| *l == "unstorage").count(), 1, "{log:?}");
            assert!(at("unnotify").map_or(true, |u| u < freed) && at("thaw").map_or(true, |t| t < freed), "{log:?}");
            assert!(log[freed + 1..].iter().all(|l| l.starts_with("record")), "{log:?}");
        }
    }

    fn flat(s: &str) -> String {
        s.lines().filter(|l| !l.trim_start().starts_with("//")).flat_map(str::chars).filter(|c| !c.is_whitespace()).collect()
    }

    /// The kernel's storage step is the sync and the hold of write-back and swap; its device step holds no writer of its own. Its freeze leaves the drivers running.
    /// Mutants `suspend-quiesce-syncs-late`, `suspend-swap-runs-on`, `suspend-swap-stays-held`, `suspend-parks-its-drivers`, `suspend-freeze-unawaited`, `suspend-refused-stays-frozen`.
    #[test]
    fn kernel_storage_step_stands_apart() {
        let energy = flat(include_str!("../../../../kernel/src/boot/energy.rs"));
        let hwbus = flat(include_str!("../../../../kernel/src/boot/hwbus.rs"));
        let body = |src: &str, f: &str| -> String {
            let at = src.find(&format!("fn{f}(")).unwrap_or_else(|| panic!("fn {f}"));
            src[at..].split("\n").next().unwrap().chars().take(400).collect()
        };
        assert!(body(&energy, "hold_storage").starts_with("fnhold_storage(&self){super::hwbus::sync_volumes();if!Self::TO_IDLE{super::hwbus::hold_storage_writers();}}"));
        assert!(body(&energy, "release_storage").starts_with("fnrelease_storage(&self){if!Self::TO_IDLE{super::hwbus::release_storage_writers();}}"));
        let one = |f: &str| -> String { body(&hwbus, f).split("pub(crate)fn").next().unwrap().to_string() };
        let hold = one("hold_storage_writers");
        assert!(hold.contains("super::fs_wb_hold(true)") && hold.contains("super::swap::hold_for_suspend()"), "{hold}");
        assert!(one("release_storage_writers").starts_with("fnrelease_storage_writers(){super::swap::release_after_suspend();super::fs_wb_hold(false);}"));
        let freeze = body(&energy, "freeze");
        let place = |what: &str| freeze.find(what).unwrap_or_else(|| panic!("no {what} in {freeze}"));
        let (frozen, stale) = (place("azos_sched::scheduler::freezer::freeze();"), place("azos_devhost::bus_stale::apply();"));
        assert!(frozen < stale && stale < place("azos_syscall::suspend_notice::each_server(azos_sched::scheduler::freezer::let_run);"));
        assert!(energy.contains("freezer::call_in();letleft=freezer::still_running();ifleft==0{returnOk(());}"), "the sync does not wait for a program on another CPU");
        assert!(energy.contains("freezer::thaw_all();returnErr(());"), "a refused suspend leaves the programs frozen");
        assert!(energy.contains("fnfreeze_drivers(&self){azos_sched::scheduler::freezer::freeze_rest();}"));
        let quiesce = body(&hwbus, "quiesce");
        let quiesce = &quiesce[..quiesce.find("pub(crate)fn").unwrap_or(quiesce.len())];
        assert!(!quiesce.contains("sync_volumes") && !quiesce.contains("fs_wb_hold") && !quiesce.contains("swap::"), "{quiesce}");
    }

    /// The resume counts the devices of both halves that stayed down.
    #[test]
    fn lost_devices_are_added_up() {
        let s = Script { unquiesce_failed: 1, unnotify_failed: 2, ..Script::working() };
        assert_eq!(run_script(&s), Outcome::Resumed { slept_ns: 0, unresumed: 3 });
    }

    struct Fake {
        answers: Vec<Answer>,
        back: bool,
        log: Mutex<String>,
    }

    impl Fake {
        fn new(answers: &[Answer], back: bool) -> Fake {
            Fake { answers: answers.to_vec(), back, log: Mutex::new(String::new()) }
        }
        fn log(&self) -> String {
            std::mem::take(&mut *self.log.lock().unwrap())
        }
    }

    impl Drivers for Fake {
        fn suspend(&self, slot: usize) -> Answer {
            *self.log.lock().unwrap() += &format!("-{slot}");
            self.answers[slot]
        }
        fn resume(&self, slot: usize) -> bool {
            *self.log.lock().unwrap() += &format!("+{slot}");
            self.back
        }
    }

    /// What went down comes back once, newest first; what had nothing to bring back is left alone.
    #[test]
    fn drivers_come_back_in_reverse() {
        let n = Notified::<4>::new();
        let d = Fake::new(&[Answer::Down, Answer::Idle, Answer::Down, Answer::Idle], false);
        assert_eq!(n.down(&d), Ok(()));
        assert_eq!(d.log(), "-0-1-2-3");
        assert_eq!(n.up(&d), 2, "neither came back");
        assert_eq!(d.log(), "+2+0");
        assert_eq!((n.up(&d), d.log()), (0, String::new()), "once");
    }

    /// A driver that stays up stops the round. The ones before it come back, and so does it: its suspend may land late.
    #[test]
    fn stuck_driver_undoes_the_round() {
        let n = Notified::<3>::new();
        let d = Fake::new(&[Answer::Down, Answer::Up, Answer::Down], true);
        assert_eq!(n.down(&d), Err(1));
        assert_eq!(d.log(), "-0-1+1+0");
        assert_eq!(n.up(&d), 0);
        assert!(d.log().is_empty());
    }
}

mod partial {
    use super::*;

    /// A wake on the way down unwinds without recording sleep.
    #[test]
    fn pending_wake_undoes_the_steps() {
        let s = Script { wake_pending: true, ..Script::working() };
        assert_eq!(run_script(&s), Outcome::Refused(Refusal { reason: Reason::WakePending, blockers: 0, detail: 0 }));
        assert_eq!(s.log(), [
            "record admit state=0x1 blockers=0 reason=0x0",
            "freeze", "storage", "notify", "freeze drivers", "quiesce", "save", "restore", "unquiesce", "thaw", "unnotify", "unstorage",
            "record refuse state=0x1 blockers=0 reason=0xf",
        ]);
    }

    /// A partial wake records its root row, then redarks and records time awake before a later full resume.
    #[test]
    fn partial_wake_goes_back_down() {
        let s = Script {
            wakes: Mutex::new(VecDeque::from([Wake::Partial { root: 5 }, Wake::Full])),
            darks: Mutex::new(VecDeque::from([Dark::Idle { up_ms: 40 }])),
            ..Script::working()
        };
        assert!(matches!(run_script(&s), Outcome::Resumed { .. }));
        assert_eq!(s.log(), [
            "record admit state=0x1 blockers=0 reason=0x0",
            "freeze", "storage", "notify", "freeze drivers", "quiesce", "save",
            "enter", "record admit state=0x503 blockers=0 reason=0x0", "dark",
            "record admit state=0x2804 blockers=0 reason=0x0",
            "enter", "restore", "unquiesce", "thaw", "unnotify", "unstorage",
            "record admit state=0x3e802 blockers=0 reason=0x0",
        ]);
    }

    /// A partial wake that ends in a full one comes up without a redark.
    #[test]
    fn partial_wake_can_become_full() {
        let s = Script { wakes: Mutex::new(VecDeque::from([Wake::Partial { root: 1 }])), ..Script::working() };
        assert!(matches!(run_script(&s), Outcome::Resumed { .. }));
        let states: Vec<u64> = s.records().iter().map(|(_, r)| r.state).collect();
        assert_eq!(states, [STATE_ENTER, STATE_WAKE_PARTIAL | 1 << 8, STATE_RESUME | 1_000 << 8]);
    }

    /// A live effect prevents redark so its row is not left frozen.
    /// **Canary** `suspend-effect-gate-canary`: the machine goes back down, red.
    #[test]
    fn live_effect_refuses_redark() {
        let s = Script {
            wakes: Mutex::new(VecDeque::from([Wake::Partial { root: 2 }])),
            darks: Mutex::new(VecDeque::from([Dark::Idle { up_ms: 9 }])),
            effects: Mutex::new(VecDeque::from([0, 0, 1])),
            ..Script::working()
        };
        assert!(matches!(run_script(&s), Outcome::Resumed { .. }));
        let enters = s.log().iter().filter(|l| *l == "enter").count();
        assert_eq!(enters, 1, "the machine did not go back down");
        let r = s.records()[2].1;
        assert_eq!((r.verdict, r.state, r.blockers, r.reason), (Verdict::Refuse, STATE_REDARK, 1, Reason::EffectLive.code() as u64));
    }
}

mod gates {
    use super::*;

    fn refused(s: &Script, reason: Reason, blockers: u32) {
        assert_eq!(run_script(s), Outcome::Refused(Refusal { reason, blockers, detail: 0 }), "{reason:?}");
        // One record, the refusal; no step ran.
        let log = s.log();
        assert_eq!(log.len(), 1, "{log:?}");
        assert_eq!(
            log[0],
            format!("record refuse state=0x1 blockers={blockers} reason={:#x}", reason.code()),
        );
    }

    /// Manual canary: drop the `enabled()` gate. Both disabled-preset tests must fail.
    /// Robot, industrial and automotive builds omit `SYSTEM_SUSPEND` and must refuse before touching tasks or devices.
    #[test]
    fn a_build_without_the_option_refuses_and_touches_nothing() {
        refused(&Script { enabled: false, ..Script::working() }, Reason::Disabled, 0);
    }

    /// The build gate takes precedence over other refusal reasons.
    #[test]
    fn the_refusal_comes_first_whatever_else_is_missing() {
        let s = Script { enabled: false, support: Err(Reason::NoFirmware), cpus: 4, wake: 0, ..Script::working() };
        refused(&s, Reason::Disabled, 0);
    }

    #[test]
    fn a_machine_that_cannot_suspend_says_why() {
        for why in [Reason::NoFirmware, Reason::NoResumeEntry, Reason::NoAcpiS3, Reason::NoFreezer] {
            refused(&Script { support: Err(why), ..Script::working() }, why, 0);
        }
    }

    /// Both firmware calls require all other CPUs offline. Report the number still online as the blocker.
    /// Manual canary: remove the `others > 0` gate. A second online CPU would reach suspend.
    #[test]
    fn a_second_cpu_online_refuses_before_anything_is_touched() {
        refused(&Script { cpus: 2, ..Script::working() }, Reason::CpusOnline, 1);
        refused(&Script { cpus: 8, ..Script::working() }, Reason::CpusOnline, 7);
        // The caller's own CPU is the one that stays.
        assert!(matches!(run_script(&Script::working()), Outcome::Resumed { .. }));
    }

    /// The CPUs are held from the count to the last step, and given back whatever the end. While one is changing there is no suspend.
    ///
    /// Mutants `suspend-counts-cpus-unheld`, `suspend-keeps-the-cpus`.
    #[test]
    fn suspend_holds_the_cpus() {
        refused(&Script { changing: true, ..Script::working() }, Reason::CpusOnline, 1);
        for s in [
            Script::working(),
            Script { cpus: 2, ..Script::working() },
            Script { wake: 0, ..Script::working() },
            Script { freeze: Err(()), ..Script::working() },
            Script { quiesce: Err(1), ..Script::working() },
            Script { save: Err(()), ..Script::working() },
            Script { wake_pending: true, ..Script::working() },
            Script { enter: Err(-1), ..Script::working() },
        ] {
            let _ = run_script(&s);
            assert_eq!(s.held.load(Ordering::Relaxed), 0, "hotplug is refused for good after {:?}", s.log());
        }
    }

    /// Canary `s2idle-needs-one-cpu`: suspend to idle with the other CPUs online is refused, so no machine of several sleeps.
    #[test]
    fn idle_sleep_keeps_cpus() {
        let s = Script { cpus: 4, one_cpu: false, ..Script::working() };
        assert_eq!(run_script(&s), Outcome::Resumed { slept_ns: 0, unresumed: 0 });
    }

    /// Without a wake capability, suspend would be a shutdown.
    #[test]
    fn a_caller_without_a_wake_source_is_refused() {
        refused(&Script { wake: 0, ..Script::working() }, Reason::NoWakeSource, 1);
    }

    /// The caller's line fired and is masked until it acknowledges: nothing could end the sleep. The record names the line.
    /// Mutant `suspend-masked-line-ignored`.
    #[test]
    fn masked_wake_line_refuses() {
        let s = Script { masked: Some(0x2A), ..Script::working() };
        assert_eq!(run_script(&s), Outcome::Refused(Refusal { reason: Reason::WakePending, blockers: 1, detail: 0x2A }));
        assert_eq!(s.log(), ["record refuse state=0x1 blockers=1 reason=0x2a0f"], "a step ran");
    }

    /// Live assertions refuse suspend before any platform step. Record their count as blockers.
    /// **Canary.** Drop the `held > 0` gate in `suspend::run`: red.
    #[test]
    fn a_live_power_assertion_refuses_before_anything_is_touched() {
        refused(&Script { assertions: 1, ..Script::working() }, Reason::Asserted, 1);
        refused(&Script { assertions: 3, ..Script::working() }, Reason::Asserted, 3);
        // Before the CPU gate: an assertion is the answer even with other CPUs up.
        refused(&Script { assertions: 2, cpus: 4, ..Script::working() }, Reason::Asserted, 2);
        assert!(matches!(run_script(&Script::working()), Outcome::Resumed { .. }));
    }

    #[test]
    fn the_reason_codes_are_the_record_format() {
        for code in (1..=16u8).chain([18]) {
            let r = Reason::of(code).unwrap_or_else(|| panic!("code {code} has no reason"));
            assert_eq!(r.code(), code as u32);
            assert!(!r.name().is_empty());
        }
        assert_eq!(Reason::of(0), None);
        assert_eq!(Reason::of(17), None, "the endpoint's own refusal: no suspend was asked for");
    }

    #[test]
    fn partial_wake_states_follow_resume() {
        assert_eq!((STATE_ENTER, STATE_RESUME, STATE_WAKE_PARTIAL, STATE_REDARK), (1, 2, 3, 4));
    }

    /// Refuse before touching the platform when freeze would stop a row with a live effect. Record those rows as blockers.
    /// **Canary** `suspend-effect-gate-canary`: the gate is skipped, red.
    #[test]
    fn live_effect_refuses_suspend() {
        let s = Script { effects: Mutex::new(VecDeque::from([2])), ..Script::working() };
        refused(&s, Reason::EffectLive, 2);
        assert_eq!(s.log(), ["record refuse state=0x1 blockers=2 reason=0xe"]);
    }

    /// No freeze stops a vCPU's thread: a guest would compute through the sleep. Asked at the gates, once the programs and the drivers stopped, and before each redark.
    /// Mutants `suspend-guest-ungated`, `suspend-late-guest-ungated`, `redark-guest-ungated`, `suspend-guests-uncounted`.
    #[test]
    fn running_guest_refuses_suspend() {
        refused(&Script { vcpus: Mutex::new(VecDeque::from([2])), ..Script::working() }, Reason::GuestRuns, 2);

        let late = Script { vcpus: Mutex::new(VecDeque::from([0, 1])), ..Script::working() };
        assert_eq!(run_script(&late), Outcome::Refused(Refusal { reason: Reason::GuestRuns, blockers: 1, detail: 0 }));
        assert_eq!(late.log(), [
            "record admit state=0x1 blockers=0 reason=0x0",
            "freeze", "storage", "notify", "freeze drivers", "thaw", "unnotify", "unstorage",
            "record refuse state=0x1 blockers=1 reason=0x12",
        ]);

        let woken = Script {
            wakes: Mutex::new(VecDeque::from([Wake::Partial { root: 2 }])),
            darks: Mutex::new(VecDeque::from([Dark::Idle { up_ms: 9 }])),
            vcpus: Mutex::new(VecDeque::from([0, 0, 1])),
            ..Script::working()
        };
        assert!(matches!(run_script(&woken), Outcome::Resumed { .. }));
        assert_eq!(woken.log().iter().filter(|l| *l == "enter").count(), 1, "the machine went down over a guest");
        let r = woken.records()[2].1;
        assert_eq!((r.verdict, r.state, r.blockers, r.reason), (Verdict::Refuse, STATE_REDARK, 1, Reason::GuestRuns.code() as u64));

        let energy = include_str!("../../../../kernel/src/boot/energy.rs");
        assert!(energy.contains("            azos_syscall::vm::running_vcpus()\n"), "the kernel counts no vCPU");
    }
}

mod boottime {
    use super::*;

    /// Manual canary: omit the monotonic delta from `slept_ns`. BOOTTIME and resume records overcount sleep.
    /// Only time not counted by the monotonic clock enters the boot offset.
    #[test]
    fn a_sleep_the_counter_did_not_count_reaches_the_boot_offset() {
        let s = Script::working().with_clocks(clocks(1_000, Some(5_000)), clocks(1_010, Some(65_000)));
        let o = run_script(&s);
        assert_eq!(o, Outcome::Resumed { slept_ns: 59_990 * MS, unresumed: 0 });
        assert_eq!(*s.boot_added.lock().unwrap(), [59_990 * MS]);
        // Add the boot offset before writing the resume record. It packs sleep milliseconds above the state byte.
        let log = s.log();
        let (boot, rec) = (log.iter().position(|l| l == "boot").unwrap(), log.len() - 1);
        assert!(boot < rec);
        assert_eq!(s.records().last().unwrap().1.state, STATE_RESUME | 59_990 << 8);
    }

    /// When the monotonic clock counts all sleep, leave the BOOTTIME offset unchanged so both clocks agree in this test.
    #[test]
    fn a_sleep_the_counter_counted_adds_nothing() {
        let s = Script::working().with_clocks(clocks(1_000, Some(5_000)), clocks(61_000, Some(65_000)));
        assert_eq!(run_script(&s), Outcome::Resumed { slept_ns: 0, unresumed: 0 });
        assert!(s.boot_added.lock().unwrap().is_empty());
    }

    /// Canary `rtc-rounding-slept`: a real-time clock of seconds moved the boot clock by its rounding.
    #[test]
    fn rounding_is_not_sleep() {
        let rtc = |mono, secs: u64| Clocks { persistent_step_ns: 1_000 * MS, ..clocks(mono, Some(secs * 1_000)) };
        assert_eq!(slept_ns(rtc(0, 5), rtc(1_100, 7)), 0, "0.9 s apart: the counter ran");
        assert_eq!(slept_ns(rtc(0, 5), rtc(100, 65)), 59_900 * MS);
    }

    /// Canary `resume-record-without-time`: a sleep the counter counted is recorded as none.
    #[test]
    fn record_says_counted_sleep() {
        let s = Script::working().with_clocks(clocks(1_000, None), clocks(4_000, None));
        assert_eq!(run_script(&s), Outcome::Resumed { slept_ns: 0, unresumed: 0 });
        assert_eq!(s.records().last().unwrap().1.state, STATE_RESUME | 3_000 << 8);
    }

    /// Without a persistent clock, unknown sleep must not be invented.
    #[test]
    fn without_a_persistent_clock_nothing_is_invented() {
        let s = Script::working().with_clocks(clocks(1_000, None), clocks(1_010, None));
        assert_eq!(run_script(&s), Outcome::Resumed { slept_ns: 0, unresumed: 0 });
        assert!(s.boot_added.lock().unwrap().is_empty());
        // A clock on one side only is as good as none.
        let s = Script::working().with_clocks(clocks(1_000, Some(5)), clocks(1_010, None));
        assert_eq!(run_script(&s), Outcome::Resumed { slept_ns: 0, unresumed: 0 });
    }

    #[test]
    fn the_delta_saturates_both_ways() {
        // The persistent clock behind the monotonic one (a wrong RTC): 0.
        assert_eq!(slept_ns(clocks(0, Some(100)), clocks(50, Some(120))), 0);
        // The persistent clock stepped back: 0, not a wrap.
        assert_eq!(slept_ns(clocks(0, Some(100)), clocks(0, Some(10))), 0);
        // The monotonic clock behind where it started (a counter reset).
        assert_eq!(slept_ns(clocks(500, Some(0)), clocks(10, Some(70))), 70 * MS);
        // No overflow at the top of the range.
        let big = Clocks { mono_ns: 0, persistent_ns: Some(u64::MAX), persistent_step_ns: 0 };
        assert_eq!(slept_ns(Clocks { persistent_ns: Some(0), ..big }, big), u64::MAX);
    }
}

/// The platform slot is process-wide and installed once, so phases run in order.
mod records {
    use super::*;
    use azos_decision::{Rule, Verdict as DVerdict};

    /// Shared platform state lets the test change answers between calls.
    struct Shared {
        reason: Mutex<Option<Reason>>,
        reenter: Mutex<Option<u32>>,
    }

    impl Platform for Shared {
        fn enabled(&self) -> bool {
            true
        }
        fn support(&self) -> Result<(), Reason> {
            self.reason.lock().unwrap().map_or(Ok(()), Err)
        }
        fn assertions(&self) -> u32 {
            0
        }
        fn hold_cpus(&self) -> bool {
            true
        }
        fn release_cpus(&self) {}
        fn online_cpus(&self) -> u32 {
            1
        }
        fn one_cpu(&self) -> bool {
            true
        }
        fn wake_sources(&self, _caller: u32) -> u32 {
            1
        }
        fn masked_wake_line(&self, _caller: u32) -> Option<u32> {
            None
        }
        fn live_effects(&self) -> u32 {
            0
        }
        fn running_vcpus(&self) -> u32 {
            0
        }
        fn wake_pending(&self) -> bool {
            false
        }
        fn stay_dark(&self) -> Dark {
            Dark::Full
        }
        fn hold_storage(&self) {}
        fn release_storage(&self) {}
        fn notify(&self) -> Result<(), u32> {
            Ok(())
        }
        fn unnotify(&self) -> u32 {
            0
        }
        fn freeze(&self) -> Result<(), ()> {
            Ok(())
        }
        fn freeze_drivers(&self) {}
        fn thaw(&self) {}
        fn quiesce(&self) -> Result<(), u32> {
            // A second suspend asked while this one runs.
            if let Some(subject) = *self.reenter.lock().unwrap() {
                let code = pm::pm_suspend(1, subject);
                assert_eq!(code, Reason::InProgress.code());
            }
            Ok(())
        }
        fn unquiesce(&self) -> u32 {
            0
        }
        fn save(&self) -> Result<(), ()> {
            Ok(())
        }
        fn restore(&self) {}
        fn enter(&self) -> Result<Wake, i32> {
            Ok(Wake::Full)
        }
        fn clocks(&self) -> Clocks {
            clocks(0, None)
        }
        fn add_boot_ns(&self, _ns: u64) {}
        fn record(&self, subject: u32, r: Record) {
            pm::record(subject, &r);
        }
    }

    static SHARED: Shared = Shared { reason: Mutex::new(None), reenter: Mutex::new(None) };

    /// The suspend records of `subject`, oldest first: (verdict, state, blockers, reason).
    fn about(subject: u32) -> Vec<(u8, u64, u64, u64)> {
        let mut out = Vec::new();
        azos_decision::for_each(|r| {
            if r.rule == Rule::Suspend as u8 && r.subject == subject {
                out.push((r.verdict, r.n[0], r.n[1], r.n[2]));
            }
        });
        out
    }

    const ADMIT: u8 = DVerdict::Admit as u8;
    const REFUSE: u8 = DVerdict::Refuse as u8;

    #[test]
    fn suspend_is_recorded_both_ways_refused_and_guarded() {
        const NONE: u32 = 0xA001;
        assert_eq!(pm::pm_suspend(1, NONE), Reason::Disabled.code());
        assert_eq!(about(NONE), [(REFUSE, STATE_ENTER, 0, Reason::Disabled.code() as u64)]);

        // The process-wide platform can be installed only once. A second install must be ignored.
        pm::install(&SHARED);
        pm::install(&SHARED);

        const OK: u32 = 0xA002;
        assert_eq!(pm::pm_suspend(1, OK), 0);
        assert_eq!(about(OK), [(ADMIT, STATE_ENTER, 0, 0), (ADMIT, STATE_RESUME, 0, 0)]);

        const NO: u32 = 0xA003;
        *SHARED.reason.lock().unwrap() = Some(Reason::NoResumeEntry);
        assert_eq!(pm::pm_suspend(1, NO), Reason::NoResumeEntry.code());
        assert_eq!(about(NO), [(REFUSE, STATE_ENTER, 0, Reason::NoResumeEntry.code() as u64)]);
        *SHARED.reason.lock().unwrap() = None;

        // A concurrent suspend is refused without disturbing the first.
        const BUSY: u32 = 0xA004;
        *SHARED.reenter.lock().unwrap() = Some(BUSY);
        assert_eq!(pm::pm_suspend(1, 0xA005), 0);
        *SHARED.reenter.lock().unwrap() = None;
        assert_eq!(about(BUSY), [(REFUSE, STATE_ENTER, 0, Reason::InProgress.code() as u64)]);
        assert_eq!(about(0xA005), [(ADMIT, STATE_ENTER, 0, 0), (ADMIT, STATE_RESUME, 0, 0)]);

        assert_eq!(pm::pm_suspend(1, 0xA006), 0);
    }

    /// The rule's field names must match the fields the suspend path writes and the console displays.
    #[test]
    fn the_rule_names_the_numbers_the_sequence_writes() {
        let info = &azos_decision::RULES[Rule::Suspend as usize];
        assert_eq!(info.name, "suspend");
        assert_eq!(info.fields, ["state", "blockers", "reason"]);
    }
}
