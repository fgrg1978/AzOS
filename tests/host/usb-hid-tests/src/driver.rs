// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The class driver over the xHCI mock.

use azos_decision::{Filter, ProvenanceRecord};
use azos_input_wire::event::*;
use azos_usb::class::{Registry, UsbClass, UsbClassDirect};
use azos_usb::listing::Lister;
use azos_usb::usbcore::pipe::PipeRings;
use azos_usb::MAX_PIPES;
use azos_usb_hid::driver::MAX_BINDS;
use azos_usb_hid::{HidClass, Policy, Sink, State};
use azos_usb_tests::devices::*;
use azos_usb_tests::harness::Rig;

use crate::fixtures::*;

const ADMIT: Policy = Policy { admit_hid: true, max_tier: 5, refuse_composite: true };

#[derive(Default)]
struct TestSink {
    /// The keyboard is still asked for its code.
    pending: bool,
    events: Vec<(u8, u16, u16, u32)>,
    gone: Vec<u8>,
}

impl Sink for TestSink {
    fn event(&mut self, dev: u8, ty: u16, code: u16, value: u32) {
        self.events.push((dev, ty, code, value));
    }
    fn gone(&mut self, dev: u8) {
        self.gone.push(dev);
    }
    fn trusted(&mut self, _dev: u8) -> bool {
        !self.pending
    }
}

struct Bench {
    rig: Rig,
    hid: UsbClassDirect<HidClass<'static>>,
    sink: TestSink,
    now: u64,
}

impl Bench {
    fn new(policy: Policy) -> Bench {
        let rig = Rig::new();
        let hid = UsbClassDirect(HidClass::new(rig.rings, policy));
        Bench { rig, hid, sink: TestSink::default(), now: 1000 }
    }

    /// One millisecond: the core's service, the driver's poll.
    fn tick(&mut self) {
        let mut reg = Registry::new();
        reg.register(0, Lister::rule(), &mut self.rig.lister).unwrap();
        reg.register(1, HidClass::rule(), &mut self.hid).unwrap();
        self.rig.usb.service(&mut reg);
        drop(reg);
        self.hid.0.poll(&mut self.rig.usb, self.now, &mut self.sink);
        use azos_usb::hw::Clock;
        self.rig.hw.clock().delay_us(1_000);
        self.now += 1;
    }

    fn run(&mut self, ms: u64) {
        for _ in 0..ms {
            self.tick();
        }
    }

    /// Long enough for debounce, reset, a few hub levels and the driver's control transfers.
    fn settle(&mut self) {
        self.run(2_400);
    }

    fn events(&self) -> Vec<(u8, u16, u16, u32)> {
        self.sink.events.clone()
    }
}

/// A full speed device with the given interfaces.
fn device(vid: u16, pid: u16, ifaces: &[Iface]) -> DevRef {
    let dd = device_desc(0x0110, 0, 0, 0, 8, vid, pid, 0, 0);
    MockDev::new(1, dd, config_desc(1, ifaces)).into_ref()
}

fn keyboard_with_descriptor(vid: u16, pid: u16) -> DevRef {
    let d = device(vid, pid, &[iface(0, 3, 1, 1, vec![ep(0x81, 3, 8, 10)])]);
    d.borrow_mut().report_descs.push((0, BOOT_KEYBOARD.to_vec()));
    d
}

fn requests(d: &DevRef) -> Vec<[u8; 8]> {
    d.borrow().requests.iter().map(|(s, _)| *s).collect()
}

fn asked_for_report_descriptor(r: &[[u8; 8]]) -> bool {
    r.iter().any(|s| s[0] == 0x81 && s[1] == 6 && s[3] == 0x22)
}

fn set_protocol(r: &[[u8; 8]]) -> Option<[u8; 8]> {
    r.iter().copied().find(|s| s[0] == 0x21 && s[1] == 0x0b)
}

fn set_idle(r: &[[u8; 8]]) -> bool {
    r.iter().any(|s| s[0] == 0x21 && s[1] == 0x0a)
}

/// The HID driver's `usb-authorize` records (reasons 0 to 3) of the device `vid_pid`.
fn records(vid_pid: u32) -> Vec<ProvenanceRecord> {
    all_records(vid_pid).into_iter().filter(|r| r.n[2] < 4).collect()
}

pub(crate) fn all_records(vid_pid: u32) -> Vec<ProvenanceRecord> {
    let mut ids = vec![0u64; 1024];
    let f = Filter { rule: Some(azos_decision::Rule::UsbAuthorize as u8), verdict: None, subject: None, after: 0 };
    let n = azos_decision::query(&f, &mut ids);
    ids[..n].iter().filter_map(|&i| azos_decision::lookup(i)).filter(|r| r.n[0] == vid_pid as u64).collect()
}

#[test]
fn keyboard_descriptor_report_protocol() {
    let mut b = Bench::new(ADMIT);
    let kb = keyboard_with_descriptor(0x1111, 0x0001);
    b.rig.hw.attach_root(1, kb.clone());
    b.settle();
    assert_eq!(b.hid.0.state(0), State::Running);
    assert_eq!(b.hid.0.running(), 1);
    let r = requests(&kb);
    assert!(asked_for_report_descriptor(&r));
    assert!(set_idle(&r));
    assert!(set_protocol(&r).is_none());

    b.rig.hw.inject_in(&kb, 1, &[0x02, 0, 4, 0, 0, 0, 0, 0]);
    b.run(30);
    assert_eq!(b.events(), vec![(0, EV_KEY, KEY_LEFTSHIFT, 1), (0, EV_KEY, KEY_A, 1)]);
    b.rig.hw.inject_in(&kb, 1, &[0; 8]);
    b.run(30);
    assert_eq!(b.events().len(), 4);
    assert_eq!(b.events()[3], (0, EV_KEY, KEY_A, 0));
}

#[test]
fn keyboard_without_descriptor_gets_boot() {
    let mut b = Bench::new(ADMIT);
    // The mock's plain keyboard stalls GET_DESCRIPTOR(Report).
    let kb = keyboard();
    b.rig.hw.attach_root(1, kb.clone());
    b.settle();
    assert_eq!(b.hid.0.state(0), State::Running);
    let r = requests(&kb);
    assert!(asked_for_report_descriptor(&r));
    let p = set_protocol(&r).expect("SET_PROTOCOL");
    // wValue 0 is the boot protocol; wIndex the interface.
    assert_eq!((p[2], p[3], p[4], p[5]), (0, 0, 0, 0));
    assert!(set_idle(&r));

    b.rig.hw.inject_in(&kb, 1, &[0, 0, 0x28, 0, 0, 0, 0, 0]);
    b.run(30);
    assert_eq!(b.events(), vec![(0, EV_KEY, KEY_ENTER, 1)]);
}

#[test]
fn boot_mouse_without_descriptor_works() {
    let mut b = Bench::new(ADMIT);
    let m = device(0x1111, 0x0002, &[iface(0, 3, 1, 2, vec![ep(0x81, 3, 4, 10)])]);
    b.rig.hw.attach_root(1, m.clone());
    b.settle();
    assert_eq!(b.hid.0.state(0), State::Running);
    assert!(set_protocol(&requests(&m)).is_some());
    b.rig.hw.inject_in(&m, 1, &[0x01, 5, 0xfd]);
    b.run(30);
    assert_eq!(b.events(), vec![(0, EV_REL, REL_X, 5), (0, EV_REL, REL_Y, (-3i32) as u32), (0, EV_KEY, BTN_LEFT, 1)]);
}

#[test]
fn non_boot_needs_descriptor() {
    let mut b = Bench::new(ADMIT);
    // Class 3, subclass 0: no boot protocol to fall back to.
    let d = device(0x1111, 0x0003, &[iface(0, 3, 0, 0, vec![ep(0x81, 3, 8, 10)])]);
    b.rig.hw.attach_root(1, d.clone());
    b.settle();
    assert_eq!(b.hid.0.state(0), State::Failed);
    assert_eq!(b.hid.0.running(), 0);
    assert!(set_protocol(&requests(&d)).is_none());
    // It gave back its control pipe: a device that fails holds nothing.
    assert!(no_pipe_in_use(&b));
}

fn no_pipe_in_use(b: &Bench) -> bool {
    (0..azos_usb::MAX_PIPES).all(|i| !b.rig.usb.pipe_in_use(i as u8))
}

#[test]
fn failing_interface_given_up_freed() {
    let mut b = Bench::new(ADMIT);
    let kb = keyboard_with_descriptor(0x1111, 0x0008);
    b.rig.hw.attach_root(1, kb.clone());
    b.settle();
    b.rig.hw.inject_in(&kb, 1, &[0, 0, 4, 0, 0, 0, 0, 0]);
    b.run(30);
    assert!(!no_pipe_in_use(&b), "the interrupt pipe is open while it runs");
    // Every transfer fails (USB transaction error) until the driver stops asking.
    let slot = b.rig.slot_of(&kb) as usize;
    for _ in 0..64 {
        b.rig.hw.inject_error(slot, 3, 4);
    }
    // The mock polls an endpoint when it is kicked; the real one does every interval.
    for _ in 0..2_000 {
        if b.hid.0.state(0) == State::Failed {
            break;
        }
        b.rig.hw.kick_dev(&kb);
        b.tick();
    }
    assert_eq!(b.hid.0.state(0), State::Failed);
    assert_eq!(b.events().last(), Some(&(0, EV_KEY, KEY_A, 0)));
    assert_eq!(b.sink.gone, vec![0]);
    assert!(no_pipe_in_use(&b), "a failed interface holds no pipe");
}

impl Bench {
    /// Up to the turn the driver gives up in. The next one resets the device.
    fn run_to_failure(&mut self, ms: u32) {
        for _ in 0..ms {
            if self.hid.0.state(0) == State::Failed {
                break;
            }
            self.tick();
        }
    }
}

/// Nobody can type "unplug me". It comes back by itself, and as the device it was.
#[test]
fn given_up_keyboard_comes_back() {
    let mut b = Bench::new(ADMIT);
    let kb = keyboard_with_descriptor(0x1111, 0x0009);
    kb.borrow_mut().nak_requests.push((0x81, 6));
    b.rig.hw.attach_root(1, kb.clone());
    b.settle();
    let first = b.rig.claim(b.rig.slot_of(&kb), 0);
    b.run_to_failure(5_100);
    assert_eq!(b.hid.0.state(0), State::Failed);
    kb.borrow_mut().nak_requests.clear();
    b.settle();
    assert_eq!(b.hid.0.state(0), State::Running);
    let now = b.rig.claim(b.rig.slot_of(&kb), 0);
    assert_ne!(first, now);
    let before = b.rig.usb.device(now.slot()).and_then(|d| d.was());
    assert_eq!(before.map(|c| c.same_device(first)), Some(true), "whoever trusted it asks for a code");
}

/// Keyboard whose transfers fail until give-up. Returns the core's count of devices its class driver reported.
fn wear_out_a_keyboard(fault_ban: bool) -> u32 {
    let mut b = Bench::new(ADMIT);
    b.rig.usb.set_fault_ban(fault_ban);
    let kb = keyboard_with_descriptor(0x1111, 0x0008);
    b.rig.hw.attach_root(1, kb.clone());
    b.settle();
    let slot = b.rig.slot_of(&kb) as usize;
    for _ in 0..64 {
        b.rig.hw.inject_error(slot, 3, 4);
    }
    for _ in 0..2_000 {
        if b.hid.0.state(0) == State::Failed {
            break;
        }
        b.rig.hw.kick_dev(&kb);
        b.tick();
    }
    assert_eq!(b.hid.0.state(0), State::Failed);
    b.rig.usb.stats().misbehaved
}

#[test]
fn given_up_charged_to_port() {
    assert_eq!(wear_out_a_keyboard(true), 1);
}

#[test]
fn given_up_uncharged_without_ban() {
    assert_eq!(wear_out_a_keyboard(false), 0);
}

/// **Canary** (`canary-no-stage-charge`): neither give-up notes the strike.
#[test]
fn silent_setup_charged_to_port() {
    let mut b = Bench::new(ADMIT);
    b.rig.usb.set_fault_ban(true);
    let kb = keyboard_with_descriptor(0x1111, 0x0009);
    kb.borrow_mut().nak_requests.push((0x81, 6));
    b.rig.hw.attach_root(1, kb.clone());
    b.settle();
    assert_eq!(b.hid.0.state(0), State::Descriptor);
    assert_eq!(b.rig.usb.stats().misbehaved, 0, "still waiting");
    b.run_to_failure(5_100);
    assert_eq!(b.hid.0.state(0), State::Failed);
    assert_eq!(b.rig.usb.stats().misbehaved, 1);
    b.run(1_000);
    assert_eq!(b.rig.usb.stats().misbehaved, 1, "once");
}

#[test]
fn stalled_descriptor_charged_to_port() {
    let mut b = Bench::new(ADMIT);
    b.rig.usb.set_fault_ban(true);
    let d = device(0x1111, 0x000a, &[iface(0, 3, 0, 0, vec![ep(0x81, 3, 8, 10)])]);
    b.rig.hw.attach_root(1, d.clone());
    b.run_to_failure(2_000);
    assert_eq!(b.hid.0.state(0), State::Failed);
    assert_eq!(b.rig.usb.stats().misbehaved, 1);
}

#[test]
fn unparsed_descriptor_not_charged() {
    let mut b = Bench::new(ADMIT);
    b.rig.usb.set_fault_ban(true);
    let d = device(0x1111, 0x000c, &[iface(0, 3, 0, 0, vec![ep(0x81, 3, 8, 10)])]);
    d.borrow_mut().report_descs.push((0, vec![0x06]));
    b.rig.hw.attach_root(1, d.clone());
    b.settle();
    assert_eq!(b.hid.0.state(0), State::Failed);
    assert_eq!(b.rig.usb.stats().misbehaved, 0, "the parser's gap is not the device's misbehaviour");
}

#[test]
fn silent_setup_uncharged_without_ban() {
    let mut b = Bench::new(ADMIT);
    b.rig.usb.set_fault_ban(false);
    let kb = keyboard_with_descriptor(0x1111, 0x000b);
    kb.borrow_mut().nak_requests.push((0x81, 6));
    b.rig.hw.attach_root(1, kb.clone());
    b.settle();
    b.run_to_failure(5_100);
    assert_eq!(b.hid.0.state(0), State::Failed);
    assert_eq!(b.rig.usb.stats().misbehaved, 0);
}

#[test]
fn receiver_binds_keyboard_and_mouse() {
    let mut b = Bench::new(ADMIT);
    let r = device(
        0x046d,
        0xc52b,
        &[
            iface(0, 3, 1, 1, vec![ep(0x81, 3, 8, 8)]),
            iface(1, 3, 1, 2, vec![ep(0x82, 3, 8, 2)]),
            iface(2, 3, 0, 0, vec![ep(0x83, 3, 32, 2)]),
        ],
    );
    r.borrow_mut().report_descs = vec![(0, BOOT_KEYBOARD.to_vec()), (1, LOGITECH_MOUSE.to_vec()), (2, LOGITECH_HIDPP.to_vec())];
    b.rig.hw.attach_root(1, r.clone());
    b.settle();
    let states: Vec<State> = (0..3).map(|i| b.hid.0.state(i)).collect();
    assert_eq!(states, vec![State::Running, State::Running, State::Ignored]);
    assert_eq!(b.hid.0.running(), 2);

    // The mouse interface speaks report ID 2.
    b.rig.hw.inject_in(&r, 2, &[2, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00]);
    b.rig.hw.inject_in(&r, 1, &[0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00]);
    b.run(30);
    let mut ev = b.events();
    ev.sort();
    assert_eq!(ev, vec![(0, EV_KEY, KEY_A, 1), (1, EV_KEY, BTN_LEFT, 1), (1, EV_REL, REL_X, 3)]);
}

#[test]
fn unplug_releases_keys_frees_interface() {
    let mut b = Bench::new(ADMIT);
    let kb = keyboard_with_descriptor(0x1111, 0x0004);
    b.rig.hw.attach_root(1, kb.clone());
    b.settle();
    b.rig.hw.inject_in(&kb, 1, &[0x02, 0, 4, 0, 0, 0, 0, 0]);
    b.run(30);
    assert_eq!(b.events().len(), 2);

    b.rig.hw.detach_root(1);
    b.run(200);
    assert_eq!(b.events()[2..].to_vec(), vec![(0, EV_KEY, KEY_LEFTSHIFT, 0), (0, EV_KEY, KEY_A, 0)]);
    assert_eq!(b.sink.gone, vec![0]);
    assert_eq!(b.hid.0.state(0), State::Free);

    let kb2 = keyboard_with_descriptor(0x1111, 0x0005);
    b.rig.hw.attach_root(1, kb2.clone());
    b.settle();
    assert_eq!(b.hid.0.state(0), State::Running);
    b.rig.hw.inject_in(&kb2, 1, &[0, 0, 5, 0, 0, 0, 0, 0]);
    b.run(30);
    assert_eq!(b.events().last(), Some(&(0, EV_KEY, 48, 1)));
}

#[test]
fn held_key_repeats_until_released() {
    let mut b = Bench::new(ADMIT);
    let kb = keyboard_with_descriptor(0x1111, 0x0006);
    b.rig.hw.attach_root(1, kb.clone());
    b.settle();
    b.rig.hw.inject_in(&kb, 1, &[0, 0, 4, 0, 0, 0, 0, 0]);
    let delay = azos_limits::USB_HID_REPEAT_DELAY_MS;
    let period = azos_limits::USB_HID_REPEAT_PERIOD_MS;
    b.run(delay - 60);
    assert_eq!(b.events(), vec![(0, EV_KEY, KEY_A, 1)]);
    b.run(120);
    let repeats = |b: &Bench| b.events().iter().filter(|e| e.1 == EV_KEY && e.3 == 2).count();
    assert!(repeats(&b) >= 1, "no repeat after the delay");
    b.run(period * 10);
    let held = repeats(&b);
    assert!(held >= 5 && held <= 14, "{held} repeats");
    assert!(b.events().iter().filter(|e| e.3 == 2).all(|e| e.2 == KEY_A));
    b.rig.hw.inject_in(&kb, 1, &[0; 8]);
    b.run(30);
    let stopped = repeats(&b);
    b.run(period * 6);
    assert_eq!(repeats(&b), stopped);
}

#[test]
fn held_key_is_no_rest() {
    let mut b = Bench::new(ADMIT);
    assert!(b.hid.0.at_rest());
    let kb = keyboard_with_descriptor(0x1111, 0x0007);
    b.rig.hw.attach_root(1, kb.clone());
    let mut busy = 0;
    for _ in 0..2_400 {
        b.tick();
        busy += !b.hid.0.at_rest() as u32;
    }
    assert!(busy != 0, "an interface being set up may time out");
    assert!(b.hid.0.at_rest());
    b.rig.hw.inject_in(&kb, 1, &[0, 0, 4, 0, 0, 0, 0, 0]);
    b.run(5);
    assert!(!b.hid.0.at_rest(), "the key repeats without a report");
    b.rig.hw.inject_in(&kb, 1, &[0; 8]);
    b.run(5);
    assert!(b.hid.0.at_rest());
}

#[test]
fn transfer_error_keeps_keyboard() {
    let mut b = Bench::new(ADMIT);
    let kb = keyboard_with_descriptor(0x1111, 0x0007);
    b.rig.hw.attach_root(1, kb.clone());
    b.settle();
    let slot = b.rig.slot_of(&kb);
    // The next interrupt transfer fails with a USB transaction error (code 4).
    b.rig.hw.inject_error(slot as usize, 3, 4);
    b.rig.hw.inject_in(&kb, 1, &[0, 0, 4, 0, 0, 0, 0, 0]);
    b.run(100);
    b.rig.hw.inject_in(&kb, 1, &[0, 0, 5, 0, 0, 0, 0, 0]);
    b.run(100);
    assert_eq!(b.hid.0.state(0), State::Running);
    assert!(b.events().iter().any(|e| e.2 == 48 && e.3 == 1), "{:?}", b.events());
}

#[test]
fn mass_storage_not_claimed() {
    let mut b = Bench::new(ADMIT);
    let s = stick();
    b.rig.hw.attach_root(1, s);
    b.settle();
    assert_eq!(b.hid.0.state(0), State::Free);
    assert!(b.events().is_empty());
}

#[test]
fn table_full_when_all_claimed() {
    let rings: &'static [PipeRings; MAX_PIPES] = Box::leak(Box::new(std::array::from_fn(|_| PipeRings::new())));
    let mut c = HidClass::new(rings, ADMIT);
    let claim = |i: u32| azos_usb::Claim::new(i as u8 + 1, 0, 1).0;
    for i in 0..MAX_BINDS as u32 {
        assert_eq!(c.attach(claim(i), 1, 3 << 16, i + 1).code, azos_devif::outcome::OK);
    }
    assert_eq!(c.attach(claim(99), 1, 3 << 16, 99).code, azos_devif::outcome::NO_RESOURCE);
    // A device-scope claim is not an interface's.
    let dev = azos_usb::Claim::new(1, azos_usb::class::WHOLE_DEVICE, 1).0;
    assert_eq!(c.attach(dev, 1, 3 << 16, 0).code, azos_devif::outcome::UNSUPPORTED);
    // A claim that was never made is let go quietly; a real one frees its slot at the next poll.
    assert_eq!(c.detach(claim(98)).code, azos_devif::outcome::OK);
    assert_eq!(c.detach(claim(0)).code, azos_devif::outcome::OK);
    assert_eq!(c.state(0), State::Gone);
}

/// The last places go to root ports that have none: one each, whichever controller they are of, and a port whose
/// device left has none.
#[test]
fn one_kept_place_per_port() {
    use azos_devif::outcome::{NO_RESOURCE, OK};
    let rings: &'static [PipeRings; MAX_PIPES] = Box::leak(Box::new(std::array::from_fn(|_| PipeRings::new())));
    let mut c = HidClass::new(rings, ADMIT);
    let kept = azos_limits::USB_HID_KEPT_PLACES as u32;
    let claim = |slot: u32, controller: u8| azos_usb::Claim::new(slot as u8, 0, 1).on(controller, 1).0;
    let attach = |c: &mut HidClass<'static>, claim: u64, speed: u32, port: u32| c.attach(claim, 1, 3 << 16, speed << 8 | port).code;
    let most = MAX_BINDS as u32 - kept;
    for i in 0..most {
        assert_eq!(attach(&mut c, claim(1 + i, 0), 3, 1), OK);
    }
    assert_eq!(attach(&mut c, claim(50, 0), 3, 1), NO_RESOURCE);
    assert_eq!(attach(&mut c, claim(50, 0), 1, 1), NO_RESOURCE, "the speed is no part of the port");
    assert_eq!(attach(&mut c, claim(50, 1), 3, 1), OK, "the same number on another controller is another port");
    assert_eq!(attach(&mut c, claim(51, 1), 3, 1), NO_RESOURCE);
    for port in 2..=kept {
        assert_eq!(attach(&mut c, claim(60 + port, 0), 3, port), OK);
        assert_eq!(attach(&mut c, claim(80 + port, 0), 3, port), NO_RESOURCE);
    }
    assert_eq!(attach(&mut c, claim(99, 0), 3, 99), NO_RESOURCE, "every place is taken");
}

#[test]
fn left_device_keeps_no_place() {
    use azos_devif::outcome::OK;
    let rings: &'static [PipeRings; MAX_PIPES] = Box::leak(Box::new(std::array::from_fn(|_| PipeRings::new())));
    let mut c = HidClass::new(rings, ADMIT);
    let claim = |slot: u32| azos_usb::Claim::new(slot as u8, 0, 1).0;
    assert_eq!(c.attach(claim(1), 1, 3 << 16, 2).code, OK);
    for i in 1..MAX_BINDS as u32 - azos_limits::USB_HID_KEPT_PLACES as u32 {
        assert_eq!(c.attach(claim(1 + i), 1, 3 << 16, 1).code, OK);
    }
    let _ = c.detach(claim(1));
    assert_eq!(c.state(0), State::Gone);
    assert_eq!(c.attach(claim(90), 1, 3 << 16, 2).code, OK, "the device that left still counts");
}

/// Polled with one controller, the driver leaves the interfaces of the others as they are.
#[test]
fn poll_serves_one_controller() {
    let mut b = Bench::new(ADMIT);
    let elsewhere = azos_usb::Claim::new(1, 0, 1).on(1, 1).0;
    assert_eq!(b.hid.0.attach(elsewhere, 0x046d_c31c, 3 << 16 | 1 << 8 | 1, 0).code, azos_devif::outcome::OK);
    b.settle();
    assert_eq!(b.hid.0.state(0), State::New);
}

#[test]
fn unadmitted_keyboard_refused_recorded() {
    let mut b = Bench::new(ADMIT);
    let mut rows = azos_usb::admit::Admission::with_default(true);
    rows.push(azos_usb::admit::Row { port: None, vid: Some(0x046d), pid: None, class: Some(8), allow: true, on: azos_usb::admit::On::Any, bulk_only: false });
    b.rig.usb.set_admission(rows);
    let kb = keyboard_with_descriptor(0x4444, 0x0001);
    b.rig.hw.attach_root(2, kb.clone());
    b.settle();
    assert_eq!(b.hid.0.state(0), State::Free, "never offered");
    assert!(requests(&kb).iter().all(|r| !asked_for_report_descriptor(std::slice::from_ref(r))));
    b.rig.hw.inject_in(&kb, 1, &[0, 0, 4, 0, 0, 0, 0, 0]);
    b.run(50);
    assert!(b.events().is_empty());
    let mut ids = vec![0u64; 1024];
    let f = Filter { rule: Some(azos_decision::Rule::UsbAuthorize as u8), verdict: Some(1), subject: Some(2), after: 0 };
    let n = azos_decision::query(&f, &mut ids);
    let rec: Vec<_> = ids[..n]
        .iter()
        .filter_map(|&i| azos_decision::lookup(i))
        .filter(|r| r.n[0] == 0x4444_0001)
        .collect();
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].n[2], azos_usb::admit::Reason::NoRow as u64);
}

#[test]
fn no_hid_build_refuses_keyboard() {
    let mut b = Bench::new(Policy { admit_hid: false, ..ADMIT });
    let kb = keyboard_with_descriptor(0x2222, 0x0001);
    b.rig.hw.attach_root(2, kb.clone());
    b.settle();
    assert_eq!(b.hid.0.state(0), State::Refused);
    let r = requests(&kb);
    assert!(!asked_for_report_descriptor(&r) && !set_idle(&r) && set_protocol(&r).is_none());
    b.rig.hw.inject_in(&kb, 1, &[0, 0, 4, 0, 0, 0, 0, 0]);
    b.run(50);
    assert!(b.events().is_empty());
    let rec = records(0x2222_0001);
    assert_eq!(rec.len(), 1);
    assert_eq!((rec[0].verdict, rec[0].subject, rec[0].n[2]), (1, 2, 1));
}

#[test]
fn too_many_hubs_refused() {
    for (max_tier, running) in [(0u8, false), (1, true)] {
        let mut b = Bench::new(Policy { max_tier, ..ADMIT });
        let h = hub_device(false, 4, 3, false);
        let kb = keyboard_with_descriptor(0x3333, 0x0100 + max_tier as u16);
        b.rig.hw.attach_root(1, h.clone());
        b.settle();
        b.rig.hw.hub_attach(&h, 1, kb.clone());
        b.settle();
        assert_eq!(b.hid.0.state(0), if running { State::Running } else { State::Refused }, "max tier {max_tier}");
        let rec = records(0x3333_0100 + max_tier as u32);
        assert_eq!(rec.len(), 1);
        assert_eq!(rec[0].n[2], if running { 0 } else { 2 });
    }
}

#[test]
fn keyboard_with_storage_refused() {
    let composite = || {
        let d = device(
            0x4444,
            0x0001,
            &[iface(0, 3, 1, 1, vec![ep(0x81, 3, 8, 10)]), iface(1, 8, 6, 0x50, vec![ep(0x82, 2, 64, 0), ep(0x03, 2, 64, 0)])],
        );
        d.borrow_mut().report_descs.push((0, BOOT_KEYBOARD.to_vec()));
        d
    };
    let mut b = Bench::new(ADMIT);
    b.rig.hw.attach_root(1, composite());
    b.settle();
    assert_eq!(b.hid.0.state(0), State::Refused);
    assert_eq!(records(0x4444_0001)[0].n[2], 3);

    let mut b = Bench::new(Policy { refuse_composite: false, ..ADMIT });
    b.rig.hw.attach_root(1, composite());
    b.settle();
    assert_eq!(b.hid.0.state(0), State::Running);
}

#[test]
fn vendor_interface_not_composite() {
    let mut b = Bench::new(ADMIT);
    let d = device(
        0x4545,
        0x0001,
        &[iface(0, 3, 1, 1, vec![ep(0x81, 3, 8, 10)]), iface(1, 0xff, 1, 1, vec![ep(0x82, 3, 16, 4)])],
    );
    d.borrow_mut().report_descs.push((0, BOOT_KEYBOARD.to_vec()));
    b.rig.hw.attach_root(1, d);
    b.settle();
    assert_eq!(b.hid.0.state(0), State::Running);
}

#[test]
fn every_authorization_is_recorded() {
    let mut b = Bench::new(ADMIT);
    let kb = keyboard_with_descriptor(0x5555, 0x0001);
    b.rig.hw.attach_root(3, kb);
    b.settle();
    let rec = records(0x5555_0001);
    assert_eq!(rec.len(), 1, "one record per interface");
    let r = &rec[0];
    // Admit, the root port, the vendor and product, the interface's class triple, reason 0.
    assert_eq!((r.verdict, r.subject), (0, 3));
    assert_eq!(r.n, [0x5555_0001, 3 << 16 | 1 << 8 | 1, 0]);
}

#[test]
fn late_descriptor_writes_nothing_freed() {
    let mut b = Bench::new(ADMIT);
    let kb = keyboard_with_descriptor(0x1111, 0x0007);
    kb.borrow_mut().nak_requests.push((0x81, 6));
    b.rig.hw.attach_root(1, kb.clone());
    b.settle();
    assert_eq!(b.hid.0.state(0), State::Descriptor);
    b.run_to_failure(5_100);
    assert_eq!(b.hid.0.state(0), State::Failed);
    kb.borrow_mut().nak_requests.clear();
    b.rig.hw.kick_dev(&kb);
    b.run(10);
    assert!(b.rig.hw.fault().is_none(), "{:?}", b.rig.hw.fault());
}

/// It sleeps once no key is held and it is trusted, and the key that wakes it is not lost.
#[test]
fn keyboard_sleeps_between_keys() {
    let mut b = Bench::new(ADMIT);
    b.rig.usb.set_autosuspend_us(500_000);
    b.hid.0.set_autosuspend(true);
    b.sink.pending = true;
    let kb = keyboard_with_descriptor(0x046d, 0xc31c);
    kb.borrow_mut().config[7] |= 0x20;
    b.rig.hw.attach_root(1, kb.clone());
    b.settle();
    assert_eq!((b.hid.0.running(), b.rig.hw.link(1)), (1, 0), "it still owes its code");
    b.sink.pending = false;
    b.rig.hw.inject_in(&kb, 1, &[0, 0, 4, 0, 0, 0, 0, 0]);
    b.run(2_000);
    assert_eq!(b.rig.hw.link(1), 0, "a key is held");
    b.rig.hw.inject_in(&kb, 1, &[0; 8]);
    b.run(600);
    assert_eq!(b.rig.hw.link(1), 3);
    let before = b.events().len();
    b.rig.hw.inject_in(&kb, 1, &[0, 0, 5, 0, 0, 0, 0, 0]);
    b.rig.hw.remote_wake(1);
    b.run(60);
    assert_eq!(b.events()[before..], [(0, EV_KEY, 48, 1)]);
    assert_eq!(b.rig.hw.fault(), None);
}
