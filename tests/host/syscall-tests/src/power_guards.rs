// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A refusal is one `SAFETY_CAP_DENIED_TYPED` record. Reboot and shutdown do not return.

use super::harness::serial;
use azos_abi::cap::{CapPerms, ty};
use azos_abi::power::*;
use azos_devif::{outcome, EnergyPolicy, Out, Power};
use crate::khost::Caller;
use std::sync::atomic::{AtomicU32, Ordering};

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
