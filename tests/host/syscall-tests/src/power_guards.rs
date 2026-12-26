// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A refusal is one `SAFETY_CAP_DENIED_TYPED` record. Reboot and shutdown do not return.

use super::harness::serial;
use azos_abi::cap::{CapPerms, ty};
use azos_abi::power::*;
use azos_common::envelope::{self, Ask, PowerOp};
use azos_devif::{outcome, EnergyPolicy, Out, Power};
use crate::khost::Caller;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

const SLOT: usize = 62;

static NEXT_TID: AtomicU32 = AtomicU32::new(0x7e62_0001);
static ENDPOINT_RECORDS: AtomicU32 = AtomicU32::new(0);

fn recorder(kind_code: u8, _reason: u32) {
    if kind_code == ty::ENDPOINT.denial_code() {
        ENDPOINT_RECORDS.fetch_add(1, Ordering::SeqCst);
    }
}

fn setup() -> u32 {
    crate::handlers::set_cap_deny_typed_recorder(recorder);
    ENDPOINT_RECORDS.store(0, Ordering::SeqCst);
    azos_time::sched_hz_set(100);
    azos_caps::cap::degraded_set(false);
    crate::power::no_key_for_test();
    let tid = NEXT_TID.fetch_add(1, Ordering::SeqCst);
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_caps::cap_store::reset(tid);
    azos_sched::set_current_user_pt(0);
    azos_sched::set_current_task_tid(tid);
    tid
}

fn server(tid: u32, rights: CapPerms) -> crate::power::Server {
    crate::power::Server(Caller { tid, badge: 0, rights, ep: 0 })
}

/// The component manager starts `tid` from the row `image`.
fn started(tid: u32, image: &[u8]) -> u32 {
    super::subtree_policy::topology();
    azos_sched::seed_row::shim_bind_row(tid, crate::seed_row::row_index(image).expect("a row of the test topology"));
    azos_sched::scheduler::shim_set_managed(tid);
    tid
}

fn suspends() -> u32 {
    azos_drv_power::pm::SUSPENDS.load(Ordering::SeqCst)
}

#[test]
fn a_holder_of_write_sets_the_rate_and_suspends() {
    let _g = serial();
    let tid = setup();
    let mut s = server(tid, CapPerms::RW);
    assert_eq!(s.set_sched_hz(250), Out::ok(()));
    assert_eq!(s.sched_hz(), Out::ok(250));
    let before = suspends();
    assert_eq!(s.suspend(), Out::ok(0));
    assert_eq!(suspends(), before + 1);
    assert_eq!(ENDPOINT_RECORDS.load(Ordering::SeqCst), 0, "nothing was refused");
}

/// Canary (run). Make `suspend` answer `Out::err(outcome::REFUSED)`: the reason reads back as 0.
#[test]
fn a_refused_suspend_answers_with_its_reason() {
    use azos_drv_power::pm::REFUSE_WITH;
    let _g = serial();
    let tid = setup();
    let mut s = server(tid, CapPerms::RW);
    let before = suspends();
    REFUSE_WITH.store(8, Ordering::SeqCst);
    let out = s.suspend();
    REFUSE_WITH.store(0, Ordering::SeqCst);
    assert_eq!(out, Out::new(outcome::REFUSED, 8));
    assert_eq!(suspends(), before, "a refused suspend counted as taken");
}

static HELD: AtomicU32 = AtomicU32::new(0);
static ASKED: Mutex<Vec<(PowerOp, u32)>> = Mutex::new(Vec::new());
static WENT_DOWN: AtomicU32 = AtomicU32::new(0);

/// Refuses every power op of the task in `HELD`.
fn ask_gate(ask: Ask) -> bool {
    let Ask::Power { op, tid } = ask else { return true };
    ASKED.lock().unwrap().push((op, tid));
    tid != HELD.load(Ordering::SeqCst)
}

/// Counts the power-offs and reboots that begin, and keeps the power on.
fn power_stays() -> bool {
    WENT_DOWN.fetch_add(1, Ordering::SeqCst);
    false
}

struct Gate;

impl Gate {
    fn install() -> Gate {
        ASKED.lock().unwrap().clear();
        HELD.store(0, Ordering::SeqCst);
        WENT_DOWN.store(0, Ordering::SeqCst);
        crate::handlers::set_orderly_power_hook(power_stays);
        envelope::set_ask_gate(ask_gate);
        Gate
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        envelope::clear_ask_gate_for_test();
    }
}

/// Nothing of a refused op begins, and its caller is told. Without the right the gate is not asked.
/// Mutants `power-off-unasked`, `reboot-unasked`, `suspend-unasked`, `power-caller-lost`.
#[test]
fn power_ops_ask_the_label() {
    let _g = serial();
    let _gate = Gate::install();
    let tid = setup();
    let before = suspends();
    assert_eq!(server(tid, CapPerms::READ).shutdown().code, outcome::DENIED);
    HELD.store(tid, Ordering::SeqCst);
    let mut s = server(tid, CapPerms::RW);
    assert_eq!((s.shutdown().code, s.reboot().code), (outcome::REFUSED, outcome::REFUSED));
    assert_eq!(s.suspend(), Out::new(outcome::REFUSED, SUSPEND_REFUSED_PROVENANCE));
    assert_eq!(*ASKED.lock().unwrap(), [(PowerOp::Off, tid), (PowerOp::Reboot, tid), (PowerOp::Suspend, tid)]);
    assert_eq!((WENT_DOWN.load(Ordering::SeqCst), suspends()), (0, before), "a refused op began");
}

/// What the effect gate decides, on the real labels: an agent's data are held.
fn label_gate(ask: Ask) -> bool {
    let tid = match ask {
        Ask::Power { tid, .. } => tid,
        _ => azos_sched::current_task_tid(),
    };
    azos_ipc::endpoint::label::provenance_of(tid).1 == 0
}

/// A program that read an agent's data starts a tool whose row names nobody. The tool can neither turn the machine off nor
/// go back to the old image; the same tool, started by a program that read nothing, can. Mutant `spawn-tool-washed`.
#[test]
fn started_tool_is_held_as_its_starter() {
    use azos_common::envelope::OtaOp;
    use azos_ipc::endpoint::label;
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    const STARTER: u32 = 0x7e61_0001;
    const AGENT: u8 = 3;
    let _g = serial();
    let _gate = Gate::install();
    envelope::set_ask_gate(label_gate);
    let tool = setup();
    ipc_task_pool::shim_bind(STARTER, SLOT - 1);
    label::__reset_for_tests();
    label::set_envelope(AGENT, 1);
    let rollback = || envelope::asked(Ask::Ota { op: OtaOp::Rollback, slot: 0 });

    label::descend(STARTER, tool);
    let _ = server(tool, CapPerms::RW).shutdown();
    let clean = (WENT_DOWN.load(Ordering::SeqCst), rollback());

    label::absorb(STARTER, azos_abi::ipc_msg::LABEL_AGENT);
    label::descend(STARTER, tool);
    let refused = server(tool, CapPerms::RW).shutdown().code;
    let held = (WENT_DOWN.load(Ordering::SeqCst), rollback());
    label::__reset_for_tests();
    ipc_task_pool::shim_kill(STARTER);
    assert_eq!(clean, (1, true));
    assert_eq!((refused, held), (outcome::REFUSED, (1, false)), "starting a tool washed the agent's data off");
}

/// Nor does a thread made for it wash the data off: the tool a new thread starts is held as the thread that read them would be.
/// Mutant `thread-washed`.
#[test]
fn tool_from_a_new_thread_is_held() {
    use azos_common::envelope::OtaOp;
    use azos_ipc::endpoint::label;
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    const READER: u32 = 0x7e61_0002;
    const THREAD: u32 = 0x7e61_0003;
    let _g = serial();
    let _gate = Gate::install();
    envelope::set_ask_gate(label_gate);
    let tool = setup();
    ipc_task_pool::shim_bind(READER, SLOT - 1);
    ipc_task_pool::shim_bind(THREAD, SLOT - 2);
    label::__reset_for_tests();
    label::set_envelope(3, 1);
    // In a request, which ends before the thread starts the tool.
    label::enter(READER, azos_abi::ipc_msg::LABEL_AGENT);
    label::descend(READER, THREAD);
    label::leave(READER);
    label::descend(THREAD, tool);
    let off = server(tool, CapPerms::RW).shutdown().code;
    let back = envelope::asked(Ask::Ota { op: OtaOp::Rollback, slot: 0 });
    let down = WENT_DOWN.load(Ordering::SeqCst);
    label::__reset_for_tests();
    ipc_task_pool::shim_kill(READER);
    ipc_task_pool::shim_kill(THREAD);
    assert_eq!((off, back, down), (outcome::REFUSED, false, 0), "a new thread washed the agent's data off");
}

/// Mutant `power-ask-inverted`.
#[test]
fn power_ops_let_a_person_through() {
    let _g = serial();
    let _gate = Gate::install();
    let tid = setup();
    let before = suspends();
    let mut s = server(tid, CapPerms::RW);
    let _ = s.shutdown();
    assert_eq!(WENT_DOWN.load(Ordering::SeqCst), 1);
    let _ = s.reboot();
    assert_eq!(WENT_DOWN.load(Ordering::SeqCst), 2);
    assert_eq!((s.suspend(), suspends()), (Out::ok(0), before + 1));
}

/// Canary (run). Let `Caller::allows` answer `true`: the rate moves and no record is made.
#[test]
fn without_the_right_every_operation_is_refused_recorded_and_not_run() {
    let _g = serial();
    let tid = setup();
    let before = suspends();
    let mut s = server(tid, CapPerms::NONE);
    assert_eq!(s.set_sched_hz(300).code, outcome::DENIED);
    assert_eq!(s.suspend().code, outcome::DENIED);
    assert_eq!(s.sched_hz().code, outcome::DENIED);
    assert_eq!(azos_time::sched_hz_get(), 100, "the rate moved");
    assert_eq!(suspends(), before, "a suspend ran");
    assert_eq!(ENDPOINT_RECORDS.load(Ordering::SeqCst), 3, "one record per refusal");
}

#[test]
fn read_only_reads_and_write_only_writes() {
    let _g = serial();
    let tid = setup();
    let mut ro = server(tid, CapPerms::READ);
    assert_eq!(ro.sched_hz(), Out::ok(100));
    assert_eq!(ro.set_sched_hz(300).code, outcome::DENIED);
    assert_eq!(azos_time::sched_hz_get(), 100);
    let mut wo = server(tid, CapPerms::WRITE);
    assert_eq!(wo.sched_hz().code, outcome::DENIED);
    assert_eq!(wo.set_sched_hz(300), Out::ok(()));
    assert_eq!(azos_time::sched_hz_get(), 300);
    assert_eq!(ENDPOINT_RECORDS.load(Ordering::SeqCst), 2);
}

/// Canary. Drop the containment test in `Caller::allows`: the write is served while contained.
#[test]
fn containment_refuses_the_acting_class_only() {
    let _g = serial();
    let tid = setup();
    azos_caps::cap::degraded_set(true);
    let mut s = server(tid, CapPerms::RW);
    let write = s.set_sched_hz(300);
    let read = s.sched_hz();
    azos_caps::cap::degraded_set(false);
    assert_eq!(write.code, outcome::DENIED, "a contained system must not change the rate");
    assert_eq!(read, Out::ok(100), "observation stays live");
    assert_eq!(azos_time::sched_hz_get(), 100);
}

#[test]
fn a_rate_out_of_range_is_a_bad_argument() {
    let _g = serial();
    let tid = setup();
    let mut s = server(tid, CapPerms::RW);
    for hz in [0, POWER_SCHED_HZ_MIN - 1, POWER_SCHED_HZ_MAX + 1] {
        assert_eq!(s.set_sched_hz(hz).code, outcome::BAD_ARGUMENT, "{hz}");
    }
    assert_eq!(azos_time::sched_hz_get(), 100);
    assert_eq!(ENDPOINT_RECORDS.load(Ordering::SeqCst), 0, "a bad argument is not a refusal");
}

/// Canary (run). Let `allows` answer `true`: the no-right and read-only rows fail. This host has no `energy`, so a holder is `UNSUPPORTED`.
#[test]
fn the_policy_operations_check_the_right_first() {
    let _g = serial();
    let tid = setup();
    let mut none = server(tid, CapPerms::NONE);
    assert_eq!(none.set_governor(0).code, outcome::DENIED);
    assert_eq!(none.set_opp_range(0, 0, 1).code, outcome::DENIED);
    assert_eq!(none.set_headroom(50).code, outcome::DENIED);
    assert_eq!(none.set_rate_limit(1000).code, outcome::DENIED);
    assert_eq!(none.set_idle_depth(0).code, outcome::DENIED);
    assert_eq!(none.state(0).code, outcome::DENIED);
    assert_eq!(none.stats(0).code, outcome::DENIED);
    assert_eq!(ENDPOINT_RECORDS.load(Ordering::SeqCst), 7);
    let mut ro = server(tid, CapPerms::READ);
    assert_eq!(ro.set_governor(0).code, outcome::DENIED);
    assert_eq!(ro.set_opp_range(0, 0, 1).code, outcome::DENIED);
    assert_eq!(ro.set_headroom(50).code, outcome::DENIED);
    assert_eq!(ro.set_rate_limit(1000).code, outcome::DENIED);
    assert_eq!(ro.set_idle_depth(0).code, outcome::DENIED);
    assert_eq!(ro.state(0).code, outcome::UNSUPPORTED, "READ reads");
    assert_eq!(ro.stats(0).code, outcome::UNSUPPORTED, "READ reads");
    let mut rw = server(tid, CapPerms::RW);
    assert_eq!(rw.set_governor(0).code, outcome::UNSUPPORTED);
    assert_eq!(rw.set_opp_range(0, 0, 1).code, outcome::UNSUPPORTED);
    assert_eq!(rw.set_headroom(50).code, outcome::UNSUPPORTED);
    assert_eq!(rw.set_rate_limit(1000).code, outcome::UNSUPPORTED);
    assert_eq!(rw.set_idle_depth(0).code, outcome::UNSUPPORTED);
    assert_eq!(rw.set_opp_range(0, 0, 256).code, outcome::BAD_ARGUMENT);
    assert_eq!(rw.set_parked(POWER_CPU_WORDS - 1, 1).code, outcome::UNSUPPORTED);
    assert_eq!(rw.set_parked(POWER_CPU_WORDS, 1).code, outcome::BAD_ARGUMENT, "no such word");
    assert_eq!(rw.set_qos_domains(0, POWER_CPU_WORDS, 1).code, outcome::BAD_ARGUMENT, "no such word");
}

/// Canary (run). Let `allows` answer `true`: the no-right and read-only rows fail. Host has no CPU 1, so a holder is refused or `UNSUPPORTED`.
#[test]
fn cpu_online_checks_the_right_then_the_direction_then_the_build() {
    let _g = serial();
    let tid = setup();
    let mut none = server(tid, CapPerms::NONE);
    assert_eq!(none.cpu_online(1, 0).code, outcome::DENIED);
    assert_eq!(ENDPOINT_RECORDS.load(Ordering::SeqCst), 1);
    let mut ro = server(tid, CapPerms::READ);
    assert_eq!(ro.cpu_online(1, 0).code, outcome::DENIED, "READ reads, it does not stop a CPU");
    let mut rw = server(tid, CapPerms::RW);
    assert_eq!(rw.cpu_online(1, 2).code, outcome::BAD_ARGUMENT);
    let built = if azos_limits::CPU_HOTPLUG { outcome::REFUSED } else { outcome::UNSUPPORTED };
    assert_eq!(rw.cpu_online(1, 0).code, built);
    assert_eq!(rw.cpu_online(1, 1).code, built);
}

/// Canary (run). Make `sync` answer `Out::ok(r.volumes)` whatever the failures: the `FAULT` row fails.
#[test]
fn sync_needs_write_and_answers_what_the_volumes_did() {
    use crate::file_ops::{FileOps, SyncAllOut};
    static CALLS: AtomicU32 = AtomicU32::new(0);
    static ANSWER: std::sync::Mutex<SyncAllOut> =
        std::sync::Mutex::new(SyncAllOut { volumes: 0, failed: 0, timed_out: 0 });
    struct Volumes;
    impl FileOps for Volumes {
        fn open_at(&self, _: &[u8], _: &[u8], _: azos_abi::fs::OpenFlags) -> i64 { -1 }
        fn close(&self, _: i32) -> i64 { -1 }
        fn read(&self, _: i32, _: azos_abi::fs::Place, _: &mut [u8]) -> i64 { -1 }
        fn write(&self, _: i32, _: azos_abi::fs::Place, _: &[u8]) -> i64 { -1 }
        fn dup(&self, _: i32) -> i64 { -1 }
        fn mkdir(&self, _: &[u8], _: &[u8]) -> i64 { -1 }
        fn unlink(&self, _: &[u8], _: &[u8]) -> i64 { -1 }
        fn release_all(&self, _: u32) -> usize { 0 }
        fn read_whole(&self, _: &[u8], _: &mut [u8]) -> usize { 0 }
        fn sync_all(&self) -> SyncAllOut {
            CALLS.fetch_add(1, Ordering::SeqCst);
            *ANSWER.lock().unwrap()
        }
    }
    static VOLUMES: Volumes = Volumes;
    let _g = serial();
    let tid = setup();
    crate::file_ops::set_file_ops(&VOLUMES);
    CALLS.store(0, Ordering::SeqCst);

    assert_eq!(server(tid, CapPerms::NONE).sync().code, outcome::DENIED);
    assert_eq!(server(tid, CapPerms::READ).sync().code, outcome::DENIED, "READ observes, it does not write back");
    assert_eq!(ENDPOINT_RECORDS.load(Ordering::SeqCst), 2);
    assert_eq!(CALLS.load(Ordering::SeqCst), 0, "a refused sync syncs nothing");

    let mut rw = server(tid, CapPerms::RW);
    *ANSWER.lock().unwrap() = SyncAllOut { volumes: 2, failed: 0, timed_out: 0 };
    assert_eq!(rw.sync(), Out::ok(2));
    *ANSWER.lock().unwrap() = SyncAllOut { volumes: 2, failed: 1, timed_out: 1 };
    assert_eq!(rw.sync(), Out::new(outcome::FAULT, 2));
    assert_eq!(CALLS.load(Ordering::SeqCst), 2);
    crate::file_ops::__file_ops_clear_for_tests();
}

/// The view says what is armed, and that nothing is, to a caller that may read. Mutant `watchdog-view-missing`.
#[test]
fn power_view_tells_the_watchdog() {
    use azos_time::watchdog::Armed;
    let _g = serial();
    let tid = setup();
    let word = |perms| server(tid, perms).state(POLICY_STATE_WATCHDOG as u32);
    azos_time::set_watchdog(Armed::None);
    assert_eq!(word(CapPerms::READ), Out::ok(WATCHDOG_NONE));
    azos_time::set_watchdog(Armed::Hardware(1_500));
    assert_eq!(word(CapPerms::READ), Out::ok(1_500 | WATCHDOG_HARDWARE << 32));
    assert_eq!(word(CapPerms::WRITE).code, outcome::DENIED);
    azos_time::set_watchdog(Armed::None);
}

/// A press while the machine sleeps wakes it: reported as a press, the resumed power service would turn it off.
/// Canary `power-key-wake-counted`: it is counted.
#[test]
fn wake_press_is_no_power_off() {
    use azos_sched::scheduler::freezer::shim_set_on;
    let _g = serial();
    let tid = setup();
    let s = server(tid, CapPerms::READ);
    let presses = || s.state(POLICY_STATE_POWER_KEY as u32);
    assert!(!crate::power::power_key_in_use());
    assert_eq!(presses().code, outcome::UNSUPPORTED);
    crate::power::power_key_armed();
    assert!(crate::power::power_key_in_use());
    crate::power::power_key_pressed();
    assert_eq!(presses(), Out::ok(1));
    shim_set_on(true);
    crate::power::power_key_pressed();
    shim_set_on(false);
    assert_eq!(presses(), Out::ok(1), "the wake is no press");
    crate::power::power_key_pressed();
    assert_eq!(presses(), Out::ok(2));
}

/// The caller's data are held, yet the person at the machine pressed the key: the power-off goes on, once, and only the
/// power-off. Without a press, or with one too old, the data decide again. A press that wakes the machine asks for nothing.
/// Mutants `power-key-judged`, `power-key-never-spent`, `power-key-for-ever`, `power-key-wake-asks`.
#[test]
fn power_key_is_the_persons_act() {
    use azos_sched::scheduler::freezer::shim_set_on;
    let _g = serial();
    let _gate = Gate::install();
    let tid = setup();
    HELD.store(tid, Ordering::SeqCst);
    let mut s = server(tid, CapPerms::RW);
    let ms = |n: u64| azos_drv_irqchip::clint::set_time(n * (azos_time::TIMER_FREQ / 1000));
    let down = || WENT_DOWN.load(Ordering::SeqCst);

    crate::power::power_key_armed();
    started(tid, b"POWER.ELF");
    assert_eq!(s.state(POLICY_STATE_POWER_KEY as u32), Out::ok(0));
    ms(5_000);
    crate::power::power_key_pressed();
    assert_eq!(server(tid, CapPerms::READ).shutdown().code, outcome::DENIED, "a press gives no right");
    assert_eq!((s.reboot().code, s.suspend().code), (outcome::REFUSED, outcome::REFUSED), "the key asks for a power-off only");
    ms(8_000);
    let _ = s.shutdown();
    assert_eq!(down(), 1, "the label of the service took the key from the person");
    let _ = s.shutdown();
    assert_eq!(down(), 1, "one press, one power-off");

    crate::power::power_key_pressed();
    ms(8_000 + 61_000);
    let _ = s.shutdown();
    assert_eq!(down(), 1, "a press from long ago still asks");

    shim_set_on(true);
    crate::power::power_key_pressed();
    shim_set_on(false);
    let _ = s.shutdown();
    assert_eq!(down(), 1, "the press that woke the machine turned it off");
}

/// A press is answered by the service the component manager started, once it has read the key. The same tool run from a shell,
/// which may read the key too, is judged by its data and leaves the press.
/// Mutants `power-key-any-tool`, `power-key-tool-reads`.
#[test]
fn only_the_boot_service_answers_the_key() {
    let _g = serial();
    let _gate = Gate::install();
    let (tool, service) = (setup(), setup());
    started(service, b"POWER.ELF");
    let ms = |n: u64| azos_drv_irqchip::clint::set_time(n * (azos_time::TIMER_FREQ / 1000));
    let down = || WENT_DOWN.load(Ordering::SeqCst);
    let read = |tid| server(tid, CapPerms::RW).state(POLICY_STATE_POWER_KEY as u32);
    let off = |tid| {
        HELD.store(tid, Ordering::SeqCst);
        server(tid, CapPerms::RW).shutdown().code
    };
    crate::power::power_key_armed();
    ms(5_000);
    crate::power::power_key_pressed();
    assert_eq!(off(service), outcome::REFUSED, "the service has not read the key");
    assert_eq!(read(service), Out::ok(0), "the press is from before the service's first look");
    assert_eq!((read(service), read(tool)), (Out::ok(1), Out::ok(1)));
    assert_eq!((off(tool), down()), (outcome::REFUSED, 0), "a tool took the person's press");
    let _ = off(service);
    assert_eq!(down(), 1, "the tool spent the press");
}

/// Another service of the component manager may read the policy, the key's count with it. Its row does not let it turn the
/// machine off, so it does not become the one that answers a press, before the power service has read the key or after.
/// Mutant `power-key-any-service`.
#[test]
fn service_without_the_power_right_takes_no_press() {
    let _g = serial();
    let _gate = Gate::install();
    let (other, service) = (setup(), setup());
    started(other, b"BATTD.ELF");
    started(service, b"POWER.ELF");
    let read = |tid| server(tid, CapPerms::RW).state(POLICY_STATE_POWER_KEY as u32).value;
    crate::power::power_key_armed();
    azos_drv_irqchip::clint::set_time(5_000 * (azos_time::TIMER_FREQ / 1000));
    crate::power::power_key_pressed();
    assert_eq!(read(other), 1, "the whole count: a press is not kept for it");
    assert_eq!((read(service), read(service), read(other)), (0, 1, 1));
    HELD.store(service, Ordering::SeqCst);
    let _ = server(service, CapPerms::RW).shutdown();
    assert_eq!(WENT_DOWN.load(Ordering::SeqCst), 1, "the other service took the place of the one that answers");
}

/// The service compares each count with the one before. A press from before its first look is new to it while it still asks,
/// also after a run that ended without an answer; one that was answered, or that is too old, is not.
/// Mutants `power-key-early-press-lost`, `power-key-early-press-for-ever`.
#[test]
fn early_press_is_new_to_the_service_once() {
    let _g = serial();
    let _gate = Gate::install();
    setup();
    let ms = |n: u64| azos_drv_irqchip::clint::set_time(n * (azos_time::TIMER_FREQ / 1000));
    let start = || started(NEXT_TID.fetch_add(1, Ordering::SeqCst), b"POWER.ELF");
    let look = |tid| server(tid, CapPerms::RW).state(POLICY_STATE_POWER_KEY as u32).value;
    crate::power::power_key_armed();
    ms(5_000);
    crate::power::power_key_pressed();
    let ended = start();
    assert_eq!((look(ended), look(ended), look(ended)), (0, 1, 1), "new once");
    ms(20_000);
    let next = start();
    assert_eq!((look(next), look(next)), (0, 1), "nobody answered it yet");
    let _ = server(next, CapPerms::RW).shutdown();
    assert_eq!(WENT_DOWN.load(Ordering::SeqCst), 1);
    let restarted = start();
    assert_eq!((look(restarted), look(restarted)), (1, 1), "answered already");

    crate::power::power_key_pressed();
    ms(20_000 + 61_000);
    let late = start();
    assert_eq!((look(late), look(late)), (2, 2), "too old to ask");
}

/// The tick rate is the pace a stop's reader wakes at: while the drone flies it does not change, whatever the caller's right.
///
/// Mutant `tick-rate-free-in-flight`.
#[test]
fn tick_rate_holds_in_flight() {
    use azos_common::envelope::{clear_setting_hold_for_test, set_setting_hold, StopSetting};
    let _g = serial();
    let tid = setup();
    let before = azos_time::sched_hz_get();
    set_setting_hold(|s| matches!(s, StopSetting::TickRate { hz: 200 }));
    let held = server(tid, CapPerms::RW).set_sched_hz(200);
    let after = azos_time::sched_hz_get();
    clear_setting_hold_for_test();
    assert_eq!((held, after), (Out::err(outcome::REFUSED), before));
    assert_eq!(server(tid, CapPerms::RW).set_sched_hz(before.max(100)), Out::ok(()));
}
