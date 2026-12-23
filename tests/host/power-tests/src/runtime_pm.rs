// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Drive the service and INA219 request path through the real runtime PM core and server.
//! This exercises the same suspend, resume, and reply ordering used by the ring-3 driver.

#[expect(dead_code, reason = "The runtime power cases mount the daemon's full device catalog")]
#[path = "../../../../userspace/services/power/src/devices.rs"]
pub mod devices;

#[path = "../../../../userspace/drivers/ina_drv/src/request.rs"]
pub mod request;

use crate::policy::Preset;
use azos_devif::power::runtime::{Event, PmDevice, PmServer, Quota, RuntimePm, CLASS_ALL, RECORDS};
use azos_devif::power::{DevicePower, PM_STAT_RECORDED};
use devices::{idle_ms, Change, Class, DeviceLink, Spec, Tracked, DEVICES};
use std::cell::RefCell;

/// A call reaches the interface of the endpoint its caller holds, whatever header it wrote.
///
/// Mutant: `ina-iface-by-any-endpoint`.
#[test]
fn ina_iface_follows_endpoint() {
    use request::{Endpoints, Iface};
    let eps = Endpoints { powermon: 1 << 32 | 4, power: 1 << 32 | 7 };
    assert_eq!(eps.iface(eps.powermon), Some(Iface::PowerMon));
    assert_eq!(eps.iface(eps.power), Some(Iface::DevicePower));
    for other in [0, 4, 7, 2 << 32 | 4] {
        assert_eq!(eps.iface(other), None, "{other:#x}");
    }
    assert_eq!(Endpoints { power: 0, ..eps }.iface(0), None, "a row with no power endpoint");
}

const fn ms(n: u64) -> u64 {
    n * 1_000_000
}

#[derive(Default)]
struct Chip {
    suspends: u32,
}

impl PmDevice for Chip {
    fn suspend(&mut self) -> bool {
        self.suspends += 1;
        true
    }
    fn resume(&mut self) -> bool {
        true
    }
}

struct Sim {
    pm: RefCell<RuntimePm>,
    chip: RefCell<Chip>,
    now_ns: u64,
    up: bool,
}

impl Sim {
    fn new() -> Sim {
        Sim { pm: RefCell::new(RuntimePm::new(Quota::new(4, 60_000), 0)), chip: RefCell::default(), now_ns: 0, up: true }
    }
    fn advance(&mut self, to_ms: u64) {
        self.now_ns = ms(to_ms);
        let now = self.now_ns;
        self.pm.borrow_mut().tick(&mut *self.chip.borrow_mut(), now);
    }
    fn restart(&mut self) {
        self.pm = RefCell::new(RuntimePm::new(Quota::new(4, 60_000), self.now_ns));
    }
}

impl DeviceLink for Sim {
    fn stats(&self, sel: u32) -> Option<u64> {
        if !self.up {
            return None;
        }
        let mut pm = self.pm.borrow_mut();
        let mut chip = self.chip.borrow_mut();
        let srv = PmServer { pm: &mut pm, dev: &mut *chip, now_ns: self.now_ns, classes: CLASS_ALL };
        let o = srv.stats(sel);
        o.is_ok().then_some(o.value)
    }
    fn set_idle_timeout(&mut self, ms: u32) -> bool {
        if !self.up {
            return false;
        }
        let mut pm = self.pm.borrow_mut();
        let mut chip = self.chip.borrow_mut();
        let mut srv = PmServer { pm: &mut pm, dev: &mut *chip, now_ns: self.now_ns, classes: CLASS_ALL };
        srv.set_idle_timeout(ms).is_ok()
    }
}

fn look(t: &mut Tracked, spec: &Spec, sim: &mut Sim, p: Preset) -> Vec<Change> {
    let mut v = Vec::new();
    t.poll(sim, idle_ms(p, spec.class), &mut |c| v.push(c));
    v
}

fn io() -> Spec {
    *DEVICES.iter().find(|d| d.class == Class::Io).unwrap()
}

fn monitor() -> Spec {
    *DEVICES.iter().find(|d| d.class == Class::Monitor).unwrap()
}

/// Performance disables autosuspend. Balanced and endurance allow it for I/O.
/// Only endurance may autosuspend the battery monitor, whose samples feed the failsafe policy.
/// **Canary.** Give `(Balanced, Monitor)` a timeout: the pin goes red.
#[test]
fn the_idle_timeout_follows_the_preset() {
    for c in [Class::Io, Class::Monitor] {
        assert_eq!(idle_ms(Preset::Performance, c), 0);
    }
    assert_eq!(idle_ms(Preset::Balanced, Class::Io), 5_000);
    assert_eq!(idle_ms(Preset::Balanced, Class::Monitor), 0);
    assert_eq!(idle_ms(Preset::Endurance, Class::Io), 1_000);
    assert_eq!(idle_ms(Preset::Endurance, Class::Monitor), 15_000);
    assert!(idle_ms(Preset::Endurance, Class::Io) <= idle_ms(Preset::Balanced, Class::Io));
    assert_eq!(DEVICES.len(), 2);
}

/// Apply each timeout once, then again on a preset change.
/// Canary: removing the `applied_ms` check emits `Applied` a second time for the same preset.
#[test]
fn the_timeout_is_applied_once_and_follows_the_preset() {
    let mut sim = Sim::new();
    let mut t = Tracked::new();
    assert_eq!(look(&mut t, &io(), &mut sim, Preset::Balanced), vec![Change::Applied(5_000)]);
    assert_eq!(sim.pm.borrow().idle_timeout_ms(), 5_000);
    assert_eq!(look(&mut t, &io(), &mut sim, Preset::Balanced), vec![]);
    assert_eq!(look(&mut t, &io(), &mut sim, Preset::Endurance), vec![Change::Applied(1_000)]);
    assert_eq!(look(&mut t, &io(), &mut sim, Preset::Performance), vec![Change::Applied(0)]);
    assert_eq!(sim.pm.borrow().idle_timeout_ms(), 0);
}

/// The service reads each autosuspend record once.
/// **Canary.** Skip the record read: the `AutoSuspend` assertion goes red.
#[test]
fn the_service_sees_a_device_autosuspend() {
    let mut sim = Sim::new();
    let mut t = Tracked::new();
    look(&mut t, &io(), &mut sim, Preset::Endurance);
    sim.advance(999);
    assert_eq!(look(&mut t, &io(), &mut sim, Preset::Endurance), vec![]);
    sim.advance(1_000);
    assert!(sim.pm.borrow().is_suspended());
    assert_eq!(sim.chip.borrow().suspends, 1);
    let seen = look(&mut t, &io(), &mut sim, Preset::Endurance);
    assert_eq!(seen, vec![Change::Record { t_ms: 1_000, event: Event::AutoSuspend, arg: 0 }]);
    assert_eq!(look(&mut t, &io(), &mut sim, Preset::Endurance), vec![], "each record once");
}

/// Wakelock records remain in event order, including refusals and lapses.
/// **Canary.** Read the records newest first: the order goes red.
#[test]
fn records_come_oldest_first_and_once() {
    let mut sim = Sim::new();
    *sim.pm.borrow_mut() = RuntimePm::new(Quota::new(1, 60_000), 0);
    let mut t = Tracked::new();
    look(&mut t, &io(), &mut sim, Preset::Performance);
    let (a, refused) = {
        let mut pm = sim.pm.borrow_mut();
        let a = pm.hold(ms(10), 100).unwrap();
        let r = pm.hold(ms(20), 5).is_err();
        (a, r)
    };
    assert!(refused);
    sim.advance(200);
    let seen = look(&mut t, &io(), &mut sim, Preset::Performance);
    assert_eq!(
        seen,
        vec![
            Change::Record { t_ms: 10, event: Event::Grant, arg: a },
            Change::Record { t_ms: 20, event: Event::Refuse, arg: 5 },
            Change::Record { t_ms: 110, event: Event::Lapse, arg: a },
        ]
    );
}

/// Overwritten driver records are reported as lost.
/// **Canary.** Drop the `Lost` report: the count assertion goes red.
#[test]
fn overwritten_records_are_counted() {
    let mut sim = Sim::new();
    let mut t = Tracked::new();
    look(&mut t, &io(), &mut sim, Preset::Performance);
    for i in 0..(RECORDS as u32 + 4) {
        let mut pm = sim.pm.borrow_mut();
        let id = pm.hold(ms(i as u64), 10).unwrap();
        let _ = pm.release(ms(i as u64), id);
    }
    let recorded = sim.stats(PM_STAT_RECORDED).unwrap() as usize;
    let seen = look(&mut t, &io(), &mut sim, Preset::Performance);
    assert_eq!(seen[0], Change::Lost((recorded - RECORDS) as u32));
    assert_eq!(seen.len(), 1 + RECORDS);
    assert!(matches!(seen[RECORDS], Change::Record { event: Event::Release, .. }), "the newest last");
}

/// An unresponsive driver is reported once and configured when it returns.
/// **Canary.** Report on every look: the second look goes red.
#[test]
fn an_unreachable_device_is_reported_once() {
    let mut sim = Sim::new();
    sim.up = false;
    let mut t = Tracked::new();
    assert_eq!(look(&mut t, &monitor(), &mut sim, Preset::Endurance), vec![Change::Unreachable]);
    assert_eq!(look(&mut t, &monitor(), &mut sim, Preset::Endurance), vec![]);
    sim.up = true;
    assert_eq!(look(&mut t, &monitor(), &mut sim, Preset::Endurance), vec![Change::Applied(15_000)]);
}

/// A backwards record counter reveals that the driver restarted and its timeout must be applied again.
/// Canary: keeping `applied_ms` across restart leaves the device at 0.
#[test]
fn a_restarted_driver_gets_its_timeout_again() {
    let mut sim = Sim::new();
    let mut t = Tracked::new();
    look(&mut t, &io(), &mut sim, Preset::Balanced);
    sim.pm.borrow_mut().hold(ms(1), 10).unwrap();
    look(&mut t, &io(), &mut sim, Preset::Balanced);
    sim.restart();
    assert_eq!(sim.pm.borrow().idle_timeout_ms(), 0);
    let seen = look(&mut t, &io(), &mut sim, Preset::Balanced);
    assert_eq!(seen, vec![Change::Restarted, Change::Applied(5_000)]);
    assert_eq!(sim.pm.borrow().idle_timeout_ms(), 5_000);
}


mod once_only {
    use azos_devif::{IdlError, MsgDesc, PowerCall, PowerClient, PowerIdl, Transport};
    use azos_idl::{header_op, Delivery, OnFailure};
    use std::cell::Cell;

    /// Shutdown and reboot are the only `once_only` ops, and they must escalate on service failure.
    /// Canary: remove `#[once_only]` from shutdown to fail this check.
    #[test]
    fn shutdown_and_reboot_are_the_once_only_ops() {
        for o in PowerIdl::OPS {
            let irreversible = o.name == "shutdown" || o.name == "reboot";
            assert_eq!(o.once_only(), irreversible, "{}", o.name);
            if irreversible {
                assert_eq!(o.delivery(), Some(Delivery::OnceOnly));
                assert_eq!(o.on_failure, Some(OnFailure::Escalate), "{}", o.name);
            }
        }
        // Suspend returns after resume and is reversible, so it does not use `once_only`.
        assert!(PowerIdl::OPS.iter().find(|o| o.name == "suspend").is_some_and(|o| !o.once_only()));
    }

    /// On a lost reply, use the generated op table to retry up to three sends except for `once_only` operations.
    struct Resending<'a> {
        sent: &'a Cell<u32>,
    }

    impl Transport for Resending<'_> {
        fn call(&self, msg: &mut MsgDesc) -> azos_idl::Result {
            let op = header_op(msg.words[0]) as usize;
            let info = &PowerIdl::OPS[op - 1];
            let attempts = if info.once_only() { 1 } else { 3 };
            for _ in 0..attempts {
                self.sent.set(self.sent.get() + 1);
            }
            Err(IdlError::Transport(-110))
        }
    }

    /// A lost power-off reply must surface without retrying, while a read in the same situation is retried.
    /// Canary: removing `#[once_only]` from `reboot` makes it send three times.
    #[test]
    fn a_lost_shutdown_is_never_sent_twice() {
        let sent = Cell::new(0);
        let mut c = PowerClient::new(Resending { sent: &sent });
        assert!(c.shutdown().is_err());
        assert_eq!(sent.get(), 1, "shutdown");
        assert!(c.reboot().is_err());
        assert_eq!(sent.get(), 2, "reboot");
        sent.set(0);
        assert!(c.state(0).is_err());
        assert_eq!(sent.get(), 3, "an idempotent reader is resent");
    }
}


/// Drive the real RuntimePm against a counter in place of hardware. `sample` stands in for the measurement a read returns.
struct Monitor {
    pm: RuntimePm,
    chip: Switch,
    now_ns: u64,
    sample: u32,
    next: u32,
}

struct Switch {
    on: bool,
    fail_resume: bool,
}

impl PmDevice for Switch {
    fn suspend(&mut self) -> bool {
        self.on = false;
        true
    }
    fn resume(&mut self) -> bool {
        if self.fail_resume {
            return false;
        }
        self.on = true;
        true
    }
}

impl request::Unit for Monitor {
    fn begin(&mut self) -> Option<bool> {
        let was = self.pm.is_suspended();
        self.pm.on_use(&mut self.chip, self.now_ns).ok().map(|()| was)
    }
    fn woke(&mut self) {
        self.sample = self.next;
    }
    fn done(&mut self) {
        self.pm.idle(self.now_ns);
    }
}

fn monitor_at_rest() -> Monitor {
    let mut m = Monitor {
        pm: RuntimePm::new(Quota::new(4, 60_000), 0),
        chip: Switch { on: true, fail_resume: false },
        now_ns: 0,
        sample: 111,
        next: 222,
    };
    m.pm.set_idle_timeout_ms(100).unwrap();
    m.now_ns = ms(500);
    m.pm.tick(&mut m.chip, m.now_ns);
    assert!(m.pm.is_suspended() && !m.chip.on, "the idle timeout powered the chip down");
    m
}

fn read(m: &mut Monitor) -> Option<u32> {
    request::serve_use(m, |m| m.sample)
}

/// Sample after `request::serve_use` calls `woke`, so the read reflects the resumed chip.
/// Canary: read `sample` before `woke` to return stale data.
#[test]
fn a_read_after_a_pause_answers_a_fresh_sample() {
    let mut m = monitor_at_rest();
    assert_eq!(read(&mut m), Some(222), "the sample of after the resume");
    assert!(!m.pm.is_suspended() && m.chip.on);
}

/// Resume failure keeps the chip suspended and must not serve its stale sample.
/// Canary: serving when `begin` returned `None` exposes the stale sample.
#[test]
fn a_chip_that_cannot_resume_answers_a_failure() {
    let mut m = monitor_at_rest();
    m.chip.fail_resume = true;
    assert_eq!(read(&mut m), None, "the sample from before the pause is not served");
    assert!(m.pm.is_suspended(), "it stays suspended");
    assert_eq!(m.pm.counters.callback_fails, 1);
    m.chip.fail_resume = false;
    assert_eq!(read(&mut m), Some(222));
}

/// A read of a running chip reuses its current sample and restarts its idle clock.
#[test]
fn a_running_chip_is_answered_from_its_sample() {
    let mut m = monitor_at_rest();
    m.pm.resume(&mut m.chip, m.now_ns).unwrap();
    m.sample = 333;
    m.now_ns = ms(550);
    assert_eq!(read(&mut m), Some(333));
    m.now_ns = ms(620);
    m.pm.tick(&mut m.chip, m.now_ns);
    assert!(!m.pm.is_suspended(), "the use restarted the idle clock");
}


use azos_devif::power::runtime::{self as rt, CLASS_EXEC, CLASS_READ, CLASS_WRITE};

fn stamped(name: &str, perms: u8) -> u32 {
    rt::grant_badge(&format!("{}{name}", rt::ENDPOINT_PREFIX), perms).unwrap()
}

/// Each device has a distinct key based on its position in the family table.
#[test]
fn every_tracked_device_has_its_own_key() {
    let keys: Vec<_> = DEVICES.iter().map(|d| rt::device_key(d.name).expect("a device of the family")).collect();
    let mut sorted = keys.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), DEVICES.len());
    assert_eq!(DEVICES.len(), rt::DEVICES.len(), "the family and the service track the same devices");
    assert!(keys.iter().all(|k| *k != 0), "0 is no device");
}

/// Resolve by grant key regardless of pool order. Reject unrelated interfaces and keys without a class.
/// Canary: position-based lookup swaps the two device handles.
#[test]
fn the_endpoints_are_found_by_key_whatever_their_pool_order() {
    let gpio = stamped("gpio", CLASS_EXEC);
    let ina = stamped("ina", CLASS_EXEC);
    let pool = |i: u32| match i {
        0 => Some((10, 9)),
        1 => Some((11, ina)),
        2 => Some((12, 0)),
        3 => Some((13, gpio)),
        5 => Some((15, rt::device_key("gpio").unwrap() << rt::KEY_SHIFT)),
        _ => None,
    };
    let found = devices::resolve(pool);
    let at = |name| DEVICES.iter().position(|d| d.name == name).unwrap();
    assert_eq!(found[at("gpio")], Some(13));
    assert_eq!(found[at("ina")], Some(11));
    assert!(found[DEVICES.len()..].iter().all(|h| h.is_none()));
}

/// An ungranted device must not be mistaken for another device.
#[test]
fn a_device_without_a_grant_is_absent() {
    let gpio = stamped("gpio", CLASS_EXEC);
    let found = devices::resolve(|i| (i == 4).then_some((14, gpio)));
    let at = |name| DEVICES.iter().position(|d| d.name == name).unwrap();
    assert_eq!(found[at("gpio")], Some(14));
    assert_eq!(found[at("ina")], None);
    assert_eq!(devices::resolve(|_| None), [None; devices::MAX_DEVICES]);
}

/// The power service observes via `stats` and controls `set_idle_timeout`. A caller wakelock needs act rights.
/// Canary: stamping `CLASS_ALL` regardless of rights wrongly allows `hold`.
#[test]
fn the_stamped_classes_allow_observing_and_controlling_but_not_holding() {
    let badge = stamped("gpio", CLASS_EXEC);
    assert_eq!(badge as u8, CLASS_READ | CLASS_EXEC);
    let mut pm = RuntimePm::new(Quota::new(4, 60_000), 0);
    let mut chip = Chip::default();
    let mut srv = PmServer { pm: &mut pm, dev: &mut chip, now_ns: 0, classes: badge as u8 };
    assert!(srv.stats(PM_STAT_RECORDED).is_ok());
    assert!(srv.set_idle_timeout(1_000).is_ok());
    let held = srv.hold(1_000);
    assert!(!held.is_ok(), "a wakelock is acting for a caller: the class is not carried");
    let w = stamped("gpio", CLASS_EXEC | CLASS_WRITE);
    let mut srv = PmServer { pm: &mut pm, dev: &mut chip, now_ns: 0, classes: w as u8 };
    assert!(srv.hold(1_000).is_ok());
}
