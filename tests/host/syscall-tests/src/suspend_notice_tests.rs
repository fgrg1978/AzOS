// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The round over the real endpoint table and each device's real `DevicePower` server. The transport is `crate::kcall`'s stand-in.
// Canary `notice-no-exec-canary`: every driver answers `DENIED`, so the round is refused.

use super::harness::serial;
use crate::suspend_notice::{down, each_server, up};
use azos_abi::cap::CapPerms;
use azos_abi::error::Status;
use azos_abi::ipc_msg::{MsgDesc, MSG_BADGED};
use azos_devif::power::runtime::{badge_class, classes_of, DeviceClass, PmDevice, PmServer, Quota, RuntimePm};
use azos_devif::power::DevicePowerIdl;
use azos_ipc::endpoint::{endpoint_name_owner, endpoint_named_cap, endpoint_release_all, MAX_ENDPOINTS, UNCLAIMED};
use std::sync::{Mutex, MutexGuard};

const SERVER: u32 = 6601;
const CALLER: u32 = 6602;

struct Working;

impl PmDevice for Working {
    fn suspend(&mut self) -> bool { true }
    fn resume(&mut self) -> bool { true }
}

struct Driver {
    name: &'static str,
    pm: RuntimePm,
    mute: bool,
    deadlines: Vec<u64>,
    class: Option<DeviceClass>,
}

static DRIVERS: Mutex<Vec<Driver>> = Mutex::new(Vec::new());

fn drivers() -> MutexGuard<'static, Vec<Driver>> {
    DRIVERS.lock().unwrap_or_else(|e| e.into_inner())
}

fn serve(name: &[u8], badge: u32, msg: &mut MsgDesc) -> Result<(), i64> {
    let mut all = drivers();
    let d = all.iter_mut().find(|d| d.name.as_bytes() == name).expect("a call to an endpoint no driver of the test serves");
    d.deadlines.push(msg.deadline);
    d.class = badge_class(badge);
    if d.mute {
        return Err(Status::Deadline.to_syscall_ret());
    }
    let mut req = *msg;
    req.flags |= MSG_BADGED;
    req.badge = badge.into();
    let mut srv = PmServer { pm: &mut d.pm, dev: &mut Working, now_ns: 1, classes: classes_of(&req) };
    DevicePowerIdl::dispatch(&mut srv, &req, msg).map_err(|_| Status::Refused.to_syscall_ret())
}

/// Serve `names`. They come back in the order the round asks them, their endpoints' slots.
fn boot(names: &[&'static str]) -> Vec<&'static str> {
    for (tid, slot) in [(SERVER, 43), (CALLER, 44)] {
        ipc_task_pool::shim_bind(tid, slot);
        azos_caps::cap_store::reset(tid);
    }
    azos_sched::set_current_task_tid(CALLER);
    azos_time::clint::set_time(azos_time::TIMER_FREQ);
    *crate::kcall::SERVE.lock().unwrap_or_else(|e| e.into_inner()) = Some(serve);
    let quota = Quota::new(1, 1000);
    *drivers() = names.iter().map(|&name| {
        endpoint_named_cap(SERVER, CapPerms::READ, name.as_bytes()).expect("the driver serves");
        Driver { name, pm: RuntimePm::new(quota, 0), mute: false, deadlines: Vec::new(), class: None }
    }).collect();
    let slots = (0..MAX_ENDPOINTS).filter_map(endpoint_name_owner).filter(|e| e.2 != UNCLAIMED);
    slots.filter_map(|(n, len, _)| names.iter().copied().find(|name| name.as_bytes() == &n[..len])).collect()
}

fn with<R>(name: &str, f: impl FnOnce(&mut Driver) -> R) -> R {
    f(drivers().iter_mut().find(|d| d.name == name).expect("a driver"))
}

/// `(suspends, resumes)` the driver of `name` made.
fn moves(name: &str) -> (u32, u32) {
    with(name, |d| (d.pm.counters.suspends, d.pm.counters.resumes))
}

fn end() {
    endpoint_release_all(SERVER);
    azos_caps::cap_store::reset(SERVER);
    azos_caps::cap_store::reset(CALLER);
    azos_time::clint::set_time(0);
}

/// Every served device goes down and comes back, whatever its class, with no right of the caller's: it holds none. An endpoint
/// that is no device's, or whose driver is gone, is not called.
///
/// Canaries: `notice-no-exec-canary`; drop the `UNCLAIMED` test of `with_device`.
#[test]
fn round_reaches_every_served_device() {
    let _g = serial();
    boot(&["pm-io-a", "pm-monitor-b", "ina"]);
    endpoint_named_cap(CALLER, CapPerms::WRITE, b"pm-io-unserved").expect("a name with no server");
    assert_eq!(down(), Ok(()));
    assert_eq!([moves("pm-io-a"), moves("pm-monitor-b")], [(1, 0); 2]);
    assert_eq!(with("pm-io-a", |d| d.class), Some(DeviceClass::Io));
    assert_eq!(with("pm-monitor-b", |d| d.class), Some(DeviceClass::Monitor));
    let limit = 1_000_000_000 + azos_limits::POWER_DEVICE_ANSWER_MS as u64 * 1_000_000;
    assert_eq!(with("pm-io-a", |d| d.deadlines.clone()), [limit; 2], "both calls to a driver end at one deadline");
    assert_eq!(up(), 0);
    assert_eq!([moves("pm-io-a"), moves("pm-monitor-b")], [(1, 1); 2]);
    assert!(with("ina", |d| d.deadlines.is_empty()), "no device's endpoint");
    end();
}

/// The freeze before the round leaves the servers of the devices running, and no other.
///
/// Mutant `freeze-parks-other-names`.
#[test]
fn only_device_servers_run_on() {
    let _g = serial();
    boot(&["pm-io-a", "pm-monitor-b", "ina"]);
    endpoint_named_cap(CALLER, CapPerms::WRITE, b"pm-io-unserved").expect("a name with no server");
    let mut kept = Vec::new();
    each_server(|tid| kept.push(tid));
    assert_eq!(kept, [SERVER; 2], "one per served device");
    end();
}

/// A device that was suspended before the round stays so after it.
///
/// Canary: drop the `state` test of `Served::suspend`.
#[test]
fn suspended_device_stays_suspended() {
    let _g = serial();
    boot(&["pm-io-a"]);
    with("pm-io-a", |d| d.pm.suspend(&mut Working, 1)).expect("suspends");
    assert_eq!((down(), up()), (Ok(()), 0));
    assert_eq!(moves("pm-io-a"), (1, 0));
    end();
}

/// A wakelock on one device refuses the round, and the device that went down before it is back.
#[test]
fn wakelock_undoes_the_round() {
    let _g = serial();
    let order = boot(&["pm-io-a", "pm-io-b"]);
    with(order[1], |d| d.pm.hold(1, 1000)).expect("a lease");
    assert_eq!(down(), Err(1));
    assert_eq!((moves(order[0]), moves(order[1])), ((1, 1), (0, 0)));
    assert_eq!(up(), 0, "nothing is left to bring back");
    assert_eq!(moves(order[0]), (1, 1));
    end();
}

/// A driver that does not answer refuses the round, and is asked to resume: its suspend may land late.
#[test]
fn silent_driver_refuses_the_round() {
    let _g = serial();
    boot(&["pm-io-a"]);
    with("pm-io-a", |d| d.mute = true);
    assert_eq!(down(), Err(1));
    assert_eq!(with("pm-io-a", |d| d.deadlines.len()), 3, "state, suspend, resume");
    end();
}

/// A driver that ends while the machine sleeps left no suspended device behind.
#[test]
fn dead_driver_is_not_a_loss() {
    let _g = serial();
    boot(&["pm-io-a"]);
    assert_eq!(down(), Ok(()));
    let asked = with("pm-io-a", |d| d.deadlines.len());
    endpoint_release_all(SERVER);
    assert_eq!(up(), 0);
    assert_eq!(with("pm-io-a", |d| d.deadlines.len()), asked);
    end();
}
