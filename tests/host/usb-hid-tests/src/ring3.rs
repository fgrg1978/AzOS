// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The same HID scenarios in the kernel and in ring 3. Both must see the same events and states.
//! Between the driver and the sink stands the kernel's [`Guard`], as in both placements. The gate is off unless a scenario asks for it ([`Place::gated`]).

use std::cell::RefCell;
use std::rc::Rc;

use azos_input_wire::event::*;
use azos_usb::class::{Registry, UsbClass, UsbClassDirect};
use azos_usb::hw::Clock;
use azos_usb::listing::Lister;
use azos_rings::region::SharedMap;
use azos_usb::ring3::{Bridge, Event, Layout, Port, Sys, View, Window, WindowMemory};
use azos_usb::usbcore::pipe::PipeRings;
use azos_usb::MAX_PIPES;
use azos_usb::confirm::{Code, Gate, Prompt, RootPort};
use azos_usb_hid::driver::MAX_BINDS;
use azos_usb_hid::guard::Guard;
use azos_usb_hid::ring3::{Proxy, RingSink, POLICY, UPPER_BYTES};
use azos_usb_hid::{HidClass, Policy, Sink, State};
use azos_usb_tests::devices::*;
use azos_usb_tests::harness::{Rig, TestUsb};
use azos_usb_tests::mock::{Config, Hw};
use azos_usb_tests::ring3_rig::WINDOW;

use crate::fixtures::*;
use crate::vouch::Vouch;

pub(crate) const ADMIT: Policy = Policy { admit_hid: true, max_tier: 5, refuse_composite: true };

pub(crate) type Events = Vec<(u8, u16, u16, u32)>;

#[derive(Default)]
struct Collect {
    events: Events,
    gone: Vec<u8>,
    keys: Vouch,
}

impl Sink for Collect {
    fn event(&mut self, dev: u8, ty: u16, code: u16, value: u32) {
        if self.keys.key(ty, code, value) {
            return;
        }
        self.events.push((dev, ty, code, value));
    }
    fn gone(&mut self, dev: u8) {
        self.gone.push(dev);
    }
}

/// The trusted screen. The code changes each time.
#[derive(Default)]
pub(crate) struct Screen {
    pub works: bool,
    /// Only the serial line shows the code.
    pub serial: bool,
    pub shown: Option<[u8; 6]>,
    /// The port named with the last code.
    pub at: Option<RootPort>,
    /// The time told with it, ms.
    pub left_ms: u64,
    /// The port the screen says is locked, and for how long, ms.
    pub locked: Option<(RootPort, u64)>,
    pub contained: bool,
    pub challenges: u64,
}

impl Prompt for Screen {
    fn challenge(&mut self, at: RootPort, left_ms: u64) -> Option<Code> {
        if !self.works {
            return None;
        }
        self.challenges += 1;
        let code = Code::from_random(self.challenges * 7_919);
        self.shown = Some(*code.ascii());
        self.at = Some(at);
        (self.left_ms, self.locked) = (left_ms, None);
        Some(code)
    }
    fn locked(&mut self, at: RootPort, left_ms: u64) {
        (self.shown, self.locked) = (None, Some((at, left_ms)));
    }
    fn contained(&self) -> bool {
        self.contained
    }
    fn on_screen(&self) -> bool {
        self.works && !self.serial
    }
    fn withdraw(&mut self) {
        (self.shown, self.locked) = (None, None);
    }
}

/// The kernel's side of a turn, after the core's.
pub(crate) struct Desk {
    pub gate: Gate,
    guard: Guard,
    pub screen: Screen,
    sink: Collect,
}

impl Desk {
    /// What the kernel tells the core before its turn.
    fn tell(&mut self, usb: &mut TestUsb) {
        if let Some(claim) = self.gate.take_unanswered() {
            usb.code_unanswered(claim);
        }
        usb.set_keyboard(self.gate.has_keyboard(), self.screen.works);
    }
    fn new() -> Desk {
        Desk { gate: Gate::new(false), guard: Guard::new(), screen: Screen::default(), sink: Collect::default() }
    }
    fn turn<T>(&mut self, now_us: u64, driver: impl FnOnce(&mut dyn Sink) -> T) -> T {
        let r = driver(&mut self.guard.over(&mut self.gate, &mut self.sink, now_us / 1000));
        for (digit, on_purpose) in self.sink.keys.take() {
            self.gate.heard(digit, on_purpose);
        }
        self.gate.tend(now_us / 1000, &mut self.screen);
        self.sink.keys.watch(self.gate.asking());
        r
    }
}

pub(crate) trait Place: Sized {
    fn new(policy: Policy) -> Self;
    fn with_desk<T>(&mut self, f: impl FnOnce(&mut Desk) -> T) -> T;
    fn with_usb<T>(&mut self, f: impl FnOnce(&mut TestUsb) -> T) -> T;

    /// With the gate on, and a trusted screen that works.
    fn gated() -> Self {
        let mut p = Self::new(ADMIT);
        p.with_desk(|d| {
            d.gate = Gate::new(true);
            d.screen.works = true;
        });
        p
    }
    fn hw(&self) -> Rc<Hw>;
    fn tick(&mut self);
    fn events(&self) -> Events;
    fn gone(&self) -> Vec<u8>;
    fn state(&self, ix: usize) -> State;
    fn running(&self) -> usize;
    fn pipes_in_use(&self) -> usize;

    fn run(&mut self, ms: u64) {
        for _ in 0..ms {
            self.tick();
        }
    }
    fn settle(&mut self) {
        self.run(2_400);
    }
}

pub(crate) struct Direct {
    rig: Rig,
    hid: UsbClassDirect<HidClass<'static>>,
    desk: Desk,
    now: u64,
}

impl Place for Direct {
    fn new(policy: Policy) -> Direct {
        let rig = Rig::new();
        let hid = UsbClassDirect(HidClass::new(rig.rings, policy));
        Direct { rig, hid, desk: Desk::new(), now: 1000 }
    }
    fn with_desk<T>(&mut self, f: impl FnOnce(&mut Desk) -> T) -> T {
        f(&mut self.desk)
    }
    fn with_usb<T>(&mut self, f: impl FnOnce(&mut TestUsb) -> T) -> T {
        f(&mut self.rig.usb)
    }
    fn hw(&self) -> Rc<Hw> {
        self.rig.hw.clone()
    }
    fn tick(&mut self) {
        let mut reg = Registry::new();
        reg.register(0, Lister::rule(), &mut self.rig.lister).unwrap();
        reg.register(1, HidClass::rule(), &mut self.hid).unwrap();
        self.desk.tell(&mut self.rig.usb);
        self.rig.usb.service(&mut reg);
        drop(reg);
        let Direct { rig, hid, desk, now } = self;
        desk.turn(rig.hw.clock().now_us(), |sink| hid.0.poll(&mut rig.usb, *now, sink));
        self.rig.hw.clock().delay_us(1_000);
        self.now += 1;
    }
    fn events(&self) -> Events {
        self.desk.sink.events.clone()
    }
    fn gone(&self) -> Vec<u8> {
        self.desk.sink.gone.clone()
    }
    fn state(&self, ix: usize) -> State {
        self.hid.0.state(ix)
    }
    fn running(&self) -> usize {
        self.hid.0.running()
    }
    fn pipes_in_use(&self) -> usize {
        (0..MAX_PIPES).filter(|&i| self.rig.usb.pipe_in_use(i as u8)).count()
    }
}

struct Kernel {
    rig: Rig,
    proxy: UsbClassDirect<Proxy<'static>>,
    desk: Desk,
}

impl Kernel {
    fn turn(&mut self) {
        let mut reg = Registry::new();
        reg.register(0, Lister::rule(), &mut self.rig.lister).unwrap();
        reg.register(1, Proxy::rule(), &mut self.proxy).unwrap();
        self.desk.tell(&mut self.rig.usb);
        self.rig.usb.service(&mut reg);
        drop(reg);
        let Kernel { rig, proxy, desk } = self;
        desk.turn(rig.hw.clock().now_us(), |sink| proxy.0.poll(&mut rig.usb, sink));
        self.rig.hw.clock().delay_us(1_000);
    }
}

struct KSys(Rc<RefCell<Kernel>>);

impl Sys for KSys {
    fn wake(&mut self, _addr: usize) {}
    fn park(&mut self, _view: &View, _seen: u32) -> bool {
        self.0.borrow_mut().turn();
        true
    }
    fn now_us(&mut self) -> u64 {
        self.0.borrow().rig.hw.clock().now_us()
    }
}

pub(crate) struct Ring3 {
    kernel: Rc<RefCell<Kernel>>,
    port: Port<'static, KSys>,
    hid: UsbClassDirect<HidClass<'static>>,
    ring: RingSink,
    view: View,
    now: u64,
}

impl Place for Ring3 {
    fn new(policy: Policy) -> Ring3 {
        let rig = Rig::with(Config::default());
        let layout = Layout::new(UPPER_BYTES, WINDOW);
        let region = rig.buffer(layout.total);
        // SAFETY: the mock's region is zeroed, page aligned and ours.
        let view = unsafe { SharedMap::from_mapping(region.cpu() as usize, layout.total) }.and_then(|mem| View::create(mem, layout)).unwrap();
        let window = Window { cpu: region.cpu().wrapping_add(layout.window), bus: region.bus() + layout.window as u64, len: layout.slice_len() };
        let mut proxy = Proxy::new(Bridge::new(rig.rings, window), policy);
        proxy.place(view);
        let proxy = UsbClassDirect(proxy);
        let kernel = Rc::new(RefCell::new(Kernel { rig, proxy, desk: Desk::new() }));
        let local: &'static [PipeRings; MAX_PIPES] = Box::leak(Box::new(std::array::from_fn(|_| PipeRings::new())));
        // SAFETY: the window of the region the mock allocated, used by nothing else here.
        let mem = unsafe { WindowMemory::slices(&view) }.unwrap();
        let mut port = Port::new(view, KSys(kernel.clone()), mem, local);
        assert!(port.hello());
        let hid = UsbClassDirect(HidClass::new(local, POLICY));
        Ring3 { kernel, port, hid, ring: view.upper().and_then(RingSink::new).unwrap(), view, now: 1000 }
    }
    fn with_desk<T>(&mut self, f: impl FnOnce(&mut Desk) -> T) -> T {
        f(&mut self.kernel.borrow_mut().desk)
    }
    fn with_usb<T>(&mut self, f: impl FnOnce(&mut TestUsb) -> T) -> T {
        f(&mut self.kernel.borrow_mut().rig.usb)
    }
    fn hw(&self) -> Rc<Hw> {
        self.kernel.borrow().rig.hw.clone()
    }
    fn tick(&mut self) {
        self.kernel.borrow_mut().turn();
        while let Some(e) = self.port.next_event() {
            match e {
                Event::Attach { claim, vid_pid, triple, speed_port } => {
                    let _ = self.hid.0.attach(claim.0, vid_pid, triple, speed_port);
                }
                Event::Detach { claim } => {
                    let _ = self.hid.0.detach(claim.0);
                }
            }
        }
        self.port.pump();
        self.hid.0.poll(&mut self.port, self.now, &mut self.ring);
        self.port.pump();
        self.now += 1;
    }
    fn events(&self) -> Events {
        self.kernel.borrow().desk.sink.events.clone()
    }
    fn gone(&self) -> Vec<u8> {
        self.kernel.borrow().desk.sink.gone.clone()
    }
    fn state(&self, ix: usize) -> State {
        self.hid.0.state(ix)
    }
    fn running(&self) -> usize {
        self.hid.0.running()
    }
    fn pipes_in_use(&self) -> usize {
        let k = self.kernel.borrow();
        (0..MAX_PIPES).filter(|&i| k.rig.usb.pipe_in_use(i as u8)).count()
    }
}

pub(crate) fn device(vid: u16, pid: u16, ifaces: &[Iface]) -> DevRef {
    let dd = device_desc(0x0110, 0, 0, 0, 8, vid, pid, 0, 0);
    MockDev::new(1, dd, config_desc(1, ifaces)).into_ref()
}

pub(crate) fn keyboard_with_descriptor(vid: u16, pid: u16) -> DevRef {
    let d = device(vid, pid, &[iface(0, 3, 1, 1, vec![ep(0x81, 3, 8, 10)])]);
    d.borrow_mut().report_descs.push((0, BOOT_KEYBOARD.to_vec()));
    d
}

fn report_descriptor_then_reports<P: Place>() {
    let mut b = P::new(ADMIT);
    let kb = keyboard_with_descriptor(0x1111, 0x0001);
    b.hw().attach_root(1, kb.clone());
    b.settle();
    assert_eq!(b.state(0), State::Running);
    assert_eq!(b.running(), 1);
    b.hw().inject_in(&kb, 1, &[0x02, 0, 4, 0, 0, 0, 0, 0]);
    b.run(30);
    assert_eq!(b.events(), vec![(0, EV_KEY, KEY_LEFTSHIFT, 1), (0, EV_KEY, KEY_A, 1)]);
    b.hw().inject_in(&kb, 1, &[0; 8]);
    b.run(30);
    assert_eq!(b.events().len(), 4);
    assert_eq!(b.events()[3], (0, EV_KEY, KEY_A, 0));
}

fn boot_protocol_when_no_descriptor<P: Place>() {
    let mut b = P::new(ADMIT);
    let kb = keyboard();
    b.hw().attach_root(1, kb.clone());
    b.settle();
    assert_eq!(b.state(0), State::Running);
    b.hw().inject_in(&kb, 1, &[0, 0, 0x28, 0, 0, 0, 0, 0]);
    b.run(30);
    assert_eq!(b.events(), vec![(0, EV_KEY, KEY_ENTER, 1)]);
}

fn unplug_releases_keys<P: Place>() {
    let mut b = P::new(ADMIT);
    let kb = keyboard_with_descriptor(0x1111, 0x0004);
    b.hw().attach_root(1, kb.clone());
    b.settle();
    b.hw().inject_in(&kb, 1, &[0x02, 0, 4, 0, 0, 0, 0, 0]);
    b.run(30);
    b.hw().detach_root(1);
    b.run(200);
    assert_eq!(b.events()[2..].to_vec(), vec![(0, EV_KEY, KEY_LEFTSHIFT, 0), (0, EV_KEY, KEY_A, 0)]);
    assert_eq!(b.gone(), vec![0]);
    assert_eq!(b.state(0), State::Free);
    assert_eq!(b.pipes_in_use(), 0);
}

fn the_key_held_repeats<P: Place>() {
    let mut b = P::new(ADMIT);
    let kb = keyboard_with_descriptor(0x1111, 0x0006);
    b.hw().attach_root(1, kb.clone());
    b.settle();
    b.hw().inject_in(&kb, 1, &[0, 0, 4, 0, 0, 0, 0, 0]);
    b.run(azos_limits::USB_HID_REPEAT_DELAY_MS + 200);
    let repeats = b.events().iter().filter(|e| e.1 == EV_KEY && e.3 == 2).count();
    assert!(repeats >= 1, "no repeat after the delay");
}

fn a_device_without_a_row_is_not_bound<P: Place>() {
    let mut b = P::new(Policy { admit_hid: false, ..ADMIT });
    let kb = keyboard_with_descriptor(0x1111, 0x0002);
    b.hw().attach_root(1, kb.clone());
    b.settle();
    b.hw().inject_in(&kb, 1, &[0, 0, 4, 0, 0, 0, 0, 0]);
    b.run(60);
    assert!(b.events().is_empty());
    assert_eq!(b.running(), 0);
    assert_eq!(b.pipes_in_use(), 0, "a refused device is not even looked at");
}

fn a_failing_device_is_given_up<P: Place>() {
    let mut b = P::new(ADMIT);
    let d = device(0x1111, 0x0003, &[iface(0, 3, 0, 0, vec![ep(0x81, 3, 8, 10)])]);
    b.hw().attach_root(1, d);
    b.settle();
    assert_eq!(b.state(0), State::Failed);
    assert_eq!(b.pipes_in_use(), 0);
}

/// A device with an interface for every place, then a keyboard on each of the ports the kept places are for.
fn a_crowded_port_leaves_places<P: Place>() {
    let kept = azos_limits::USB_HID_KEPT_PLACES as usize;
    let mut b = P::new(ADMIT);
    let ifaces: Vec<Iface> = (0..8).map(|i| iface(i, 3, 1, 1, vec![ep(0x81 + i, 3, 8, 10)])).collect();
    let crowd = device(0x1111, 0x0010, &ifaces);
    crowd.borrow_mut().report_descs = (0..8).map(|i| (i, BOOT_KEYBOARD.to_vec())).collect();
    b.hw().attach_root(1, crowd);
    b.settle();
    assert_eq!(b.running(), MAX_BINDS - kept);
    for n in 0..kept {
        let kb = keyboard_with_descriptor(0x1111, 0x0011 + n as u16);
        b.hw().attach_root(2 + n, kb.clone());
        b.settle();
        assert_eq!(b.running(), MAX_BINDS - kept + n + 1);
        b.hw().inject_in(&kb, 1, &[0, 0, 4, 0, 0, 0, 0, 0]);
        b.run(30);
        assert!(b.events().iter().any(|e| (e.0 as usize, e.2, e.3) == (MAX_BINDS - kept + n, KEY_A, 1)), "the keyboard on port {} types nothing", 2 + n);
        b.hw().inject_in(&kb, 1, &[0; 8]);
        b.run(30);
    }
}

macro_rules! both {
    ($($name:ident: $scenario:ident),* $(,)?) => {
        mod direct { use super::*; $(#[test] fn $name() { $scenario::<Direct>(); })* }
        mod ring3 { use super::*; $(#[test] fn $name() { $scenario::<Ring3>(); })* }
    };
}

both! {
    descriptor_then_reports: report_descriptor_then_reports,
    boot_without_descriptor: boot_protocol_when_no_descriptor,
    unplug_releases: unplug_releases_keys,
    held_key_repeats: the_key_held_repeats,
    unadmitted_not_bound: a_device_without_a_row_is_not_bound,
    failing_device_given_up: a_failing_device_is_given_up,
}

#[test]
fn crowded_port_leaves_places() {
    a_crowded_port_leaves_places::<Direct>();
}

#[test]
fn crowded_ring3_port_leaves_places() {
    a_crowded_port_leaves_places::<Ring3>();
}

#[test]
fn forged_events_cut_the_driver_off() {
    let mut b = Ring3::new(ADMIT);
    let kb = keyboard_with_descriptor(0x1111, 0x0001);
    b.hw().attach_root(1, kb.clone());
    b.settle();
    assert_eq!(b.running(), 1);
    let ring = azos_rings::region::SpscRing::new(b.view.upper().unwrap(), azos_usb_hid::ring3::EVENT_CAP).unwrap();
    for _ in 0..8 {
        ring.try_push(0xff);
    }
    b.tick();
    assert_eq!(b.pipes_in_use(), 0, "the cut-off driver's pipes are closed");
    b.hw().inject_in(&kb, 1, &[0, 0, 4, 0, 0, 0, 0, 0]);
    b.run(60);
    assert!(b.events().is_empty());
}

#[test]
fn restart_gets_its_interface_again() {
    let mut b = Ring3::new(ADMIT);
    let kb = keyboard_with_descriptor(0x1111, 0x0001);
    b.hw().attach_root(1, kb.clone());
    b.settle();
    assert_eq!(b.running(), 1);
    let rings: &'static [PipeRings; MAX_PIPES] = Box::leak(Box::new(std::array::from_fn(|_| PipeRings::new())));
    let mem = unsafe { WindowMemory::slices(&b.view) }.unwrap();
    let mut port = Port::new(b.view, KSys(b.kernel.clone()), mem, rings);
    assert!(port.hello());
    b.port = port;
    b.hid = UsbClassDirect(HidClass::new(rings, POLICY));
    b.ring = b.view.upper().and_then(RingSink::new).unwrap();
    b.settle();
    assert_eq!(b.running(), 1);
    b.hw().inject_in(&kb, 1, &[0, 0, 5, 0, 0, 0, 0, 0]);
    b.run(30);
    assert!(b.events().iter().any(|e| e.2 == 48 && e.3 == 1));
}
