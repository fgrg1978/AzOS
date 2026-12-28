// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Two controllers: a claim, a pipe number and a buffer belong to one of them.

use azos_devif::outcome::{BAD_ARGUMENT, GONE, NO_RESOURCE, OK};
use azos_usb::class::{Match, UsbDevice};
use azos_usb::hw::{Clock, DmaBuf, Memory};
use azos_usb::usbcore::OpenError;
use azos_usb::{Claim, MAX_PIPES};

use crate::devices::*;
use crate::harness::Rig;
use crate::mock::MockMem;

/// A keyboard on controller `index`, the `generation`th there, and the claim its driver got.
fn keyboard_on(index: u8, generation: u8) -> (Rig, Claim) {
    let mut rig = Rig::new();
    rig.usb.place(index, generation);
    let d = rig.add_driver(Match::interface_class(3), true);
    rig.hw.attach_root(1, keyboard());
    rig.settle();
    let claim = Claim(rig.driver(d).attached[0].0);
    (rig, claim)
}

#[test]
fn claim_names_its_controller() {
    let (mut first, on_first) = keyboard_on(0, 1);
    let (mut second, on_second) = keyboard_on(1, 1);
    assert_eq!((on_first.controller(), on_second.controller()), (0, 1));
    // The same slot, interface and generation on both.
    assert_eq!(on_first.on(1, 1), on_second);
    assert!(!on_first.same_device(on_second));
    for (rig, theirs) in [(&mut first, on_second), (&mut second, on_first)] {
        assert_eq!(rig.usb.session(theirs).info(0).code, GONE);
        assert_eq!(rig.usb.open_pipe(theirs, 0x81), Err(OpenError::NoDevice));
        assert!(!rig.usb.start_over(theirs));
    }
    assert_eq!(first.usb.session(on_first).info(0).code, OK);
}

/// Another controller took the place of the one the claim was on. Everything else about the claim still fits.
#[test]
fn replaced_controller_ends_claims() {
    let (_, old) = keyboard_on(1, 1);
    let (mut rig, new) = keyboard_on(1, 2);
    assert_eq!(old.on(1, 2), new);
    assert_eq!(rig.usb.open_pipe(old, 0x81), Err(OpenError::NoDevice));
    assert!(rig.usb.open_pipe(new, 0x81).is_ok());
}

#[test]
fn pipe_numbers_do_not_meet() {
    let (mut rig, claim) = keyboard_on(1, 1);
    let id = rig.usb.open_pipe(claim, 0x81).unwrap();
    assert!((MAX_PIPES..2 * MAX_PIPES).contains(&(id as usize)));
    assert!(rig.usb.pipe_in_use(id));
    assert!(!rig.usb.pipe_in_use(id - MAX_PIPES as u8));
    let mut s = rig.usb.session(claim);
    assert_eq!(s.pipe_close(id as u32 - MAX_PIPES as u32).code, NO_RESOURCE);
    assert_eq!(s.pipe_close(256 + id as u32).code, BAD_ARGUMENT);
    assert_eq!(s.pipe_close(id as u32).code, OK);
}

/// Its drivers hear of it at once, and what it could still write is never given to anyone else.
#[test]
fn pulled_card_takes_its_devices() {
    let (mut rig, claim) = keyboard_on(0, 1);
    let id = rig.usb.open_pipe(claim, 0x81).unwrap();
    let buf = rig.buffer(4096);
    rig.hw.pull_card();
    let before = rig.hw.clock().now_us();
    rig.service();
    assert!(rig.hw.clock().now_us() - before < 1_000, "nobody waits for a card that is not there");
    assert!(rig.usb.controller().is_dead());
    assert_eq!((rig.usb.devices().count(), rig.driver(0).detached.clone()), (0, vec![claim.0]));
    assert!(!rig.usb.pipe_in_use(id));
    let mut s = rig.usb.session(claim);
    assert_eq!([s.info(0).code, s.pipe_open(0x81).code, s.pipe_close(id as u32).code, s.misbehaved().code], [GONE; 4]);
    rig.usb.controller().mem().free_region(buf);
    assert_eq!(rig.hw.leaked(), 1);
    rig.run(100);
    assert_eq!(rig.usb.next_deadline_us(), None);
}

#[test]
fn row_names_its_controller() {
    use azos_usb::admit::{Admission, On, Reason, Row};
    let row = |on, port, class| Row { port, vid: None, pid: None, class: Some(class), allow: true, on, bulk_only: false };
    let read = |rows: &[Row]| rows.iter().fold(Admission::with_default(true), |mut a, r| { a.push(*r); a }).beyond_first();
    // The third controller, named by a row, and its port 1.
    let a = read(&[row(On::This, Some(1), 3)]);
    assert_eq!((a.decide(1, 1, 1, 3), a.decide(2, 1, 1, 3)), (Reason::Row, Reason::NoRow));
    // Rows for another controller only: refused, not the default of a machine without rows.
    let a = read(&[row(On::Other, None, 3)]);
    assert_eq!((a.decide(1, 1, 1, 3), a.names(1, 1, 1, 3)), (Reason::NoRow, false));
}

#[test]
fn seat_generations_never_come_back() {
    use azos_usb::seats::Seats;
    use azos_usb::HC_MAX;
    let mut s = Seats::new();
    for i in 0..HC_MAX as u8 {
        assert_eq!(s.take(), Some((i, 1)));
    }
    assert_eq!(s.take(), None, "one more than are driven at once");
    // Index 0 changes hands until its generation has no next.
    for g in 2..=255 {
        s.leave(0);
        assert_eq!(s.take(), Some((0, g)));
    }
    s.leave(0);
    assert_eq!(s.take(), None, "an old claim would fit again");
}

#[test]
fn port_rows_fit_first_controller() {
    use azos_usb::admit::{Admission, Reason, Row};
    let row = |port, class, allow| Row { port, vid: None, pid: None, class: Some(class), allow, on: azos_usb::admit::On::Any, bulk_only: false };
    let rows = [row(Some(2), 8, false), row(Some(1), 3, true), row(None, 8, true)];
    let first = rows.iter().fold(Admission::with_default(true), |mut a, r| { a.push(*r); a });
    let other = first.clone().beyond_first();
    // Allowed by a port that is not theirs: refused, and never by the build's default for no rows.
    assert_eq!((first.decide(1, 1, 1, 3), other.decide(1, 1, 1, 3)), (Reason::Row, Reason::NoRow));
    // Denied at a port, and allowed for a class whatever the port.
    assert_eq!((first.decide(2, 1, 1, 8), other.decide(2, 1, 1, 8)), (Reason::RowRefuses, Reason::RowRefuses));
    assert_eq!((first.decide(3, 1, 1, 8), other.decide(3, 1, 1, 8)), (Reason::Row, Reason::Row));
}

#[test]
fn listing_keeps_controllers_apart() {
    use azos_usb::class::UsbClass;
    use azos_usb::listing::Lister;
    let whole = Claim::new(1, azos_usb::class::WHOLE_DEVICE, 1);
    let mut l = Lister::new();
    host_needs!(azos_usb::HC_MAX >= 2, "CONFIG_USB_HC_MAX=4");
    l.attach(whole.0, 0x1111_0001, 0, 0);
    l.attach(whole.on(1, 1).0, 0x2222_0002, 0, 0);
    assert_eq!(l.present(), 2);
    assert_eq!((l.rows()[0].vendor, l.rows()[azos_usb::MAX_DEVICES].vendor), (0x1111, 0x2222));
    l.detach(whole.0);
    assert!(!l.rows()[0].present && l.rows()[azos_usb::MAX_DEVICES].present);
}

struct Two<'a>([&'a mut crate::harness::TestUsb; 2]);

impl azos_usb::class::Controllers for Two<'_> {
    fn with(&mut self, claim: Claim, f: &mut dyn FnMut(&mut dyn UsbDevice)) -> bool {
        self.0.iter_mut().any(|u| azos_usb::class::Controllers::with(&mut **u, claim, f))
    }
    fn start_over(&mut self, claim: Claim) -> bool {
        self.0.iter_mut().any(|u| u.start_over(claim))
    }
    fn facts(&self, _claim: Claim, _conflicting: fn(u8) -> bool) -> Option<azos_usb::class::DeviceFacts> {
        None
    }
    fn mem(&self, claim: Claim) -> Option<&dyn Memory> {
        self.0.iter().find_map(|u| azos_usb::class::Controllers::mem(&**u, claim))
    }
}

/// One ring-3 driver, a keyboard on each controller, the same offset in both transfers. Each report lands in the slice of its own
/// controller.
#[test]
fn each_controller_has_its_slice() {
    use azos_rings::region::SharedMap;
    use azos_usb::ring3::wire::{decode_open, encode_sub, Event};
    use azos_usb::ring3::{Bridge, Layout, Op, Reply, Request, View, Window};
    use azos_usb::usbcore::pipe::{Dir, PipeRings, Transfer};
    host_needs!(azos_usb::HC_MAX >= 2, "CONFIG_USB_HC_MAX=4");
    let rings: &'static [PipeRings] = Box::leak((0..2 * MAX_PIPES).map(|_| PipeRings::new()).collect());
    let mut rigs = [Rig::over((&rings[..MAX_PIPES]).try_into().unwrap()), Rig::over((&rings[MAX_PIPES..]).try_into().unwrap())];
    rigs[1].usb.place(1, 1);
    let layout = Layout::new(64, 65536);
    let region = rigs[0].buffer(layout.total);
    // SAFETY: the mock's memory, page aligned and ours.
    let view = unsafe { SharedMap::from_mapping(region.cpu() as usize, layout.total) }.and_then(|mem| View::create(mem, layout)).unwrap();
    let mut bridge = Bridge::unarmed(rings);
    let mut claims = vec![];
    let mut keyboards = vec![];
    for (k, rig) in rigs.iter_mut().enumerate() {
        let d = rig.add_driver(Match::interface_class(3), true);
        let kb = keyboard();
        rig.hw.attach_root(1, kb.clone());
        rig.settle();
        keyboards.push(kb);
        let claim = Claim(rig.driver(d).attached[0].0);
        assert!(!bridge.offer(claim, 0, 0, 0), "a device whose controller reaches no slice");
        let cpu = view.slice(k) as *mut u8;
        let bus = rig.hw.map(cpu, layout.slice_len());
        bridge.arm(k as u8, Window { cpu, bus, len: layout.slice_len() });
        assert!(bridge.offer(claim, 0, 0, 0));
        claims.push(claim);
    }
    let [a, b] = &mut rigs;
    bridge.pump(&mut Two([&mut a.usb, &mut b.usb]), &view);
    let mut w = [0u64; 4];
    while !matches!(view.evt().try_pop(&mut w), azos_rings::region::RingStep::Blocked) {
        assert!(matches!(Event::decode(w), Some(Event::Attach { claim, .. }) if claims.contains(&claim)));
    }
    let mut pipes = vec![];
    for (seq, claim) in claims.iter().enumerate() {
        let r = Request { seq: seq as u32, op: Op::PipeOpen, arg: 0x81, claim: *claim };
        let _ = view.req().try_push(&r.encode());
        bridge.pump(&mut Two([&mut a.usb, &mut b.usb]), &view);
        let mut w = [0u64; 2];
        let _ = view.rep().try_pop(&mut w);
        let r = Reply::decode(w);
        assert_eq!((r.seq, r.code), (seq as u32, OK));
        pipes.push(decode_open(r.value));
    }
    assert_ne!(pipes[0].0, pipes[1].0);
    const AT: u64 = 0x200;
    for &(p, open) in &pipes {
        let t = Transfer { tag: p as u32, dir: Dir::In, setup: [0; 8], buf: AT, len: 8 };
        let _ = view.sub(p as usize).try_push(&encode_sub(p, open, &t));
        // Past the end of its slice, where the next one begins.
        let _ = view.sub(p as usize).try_push(&encode_sub(p, open, &Transfer { buf: layout.slice_len() as u64 + AT, ..t }));
    }
    bridge.pump(&mut Two([&mut a.usb, &mut b.usb]), &view);
    assert_eq!(bridge.strikes(), 2);
    for (k, rig) in [&mut *a, &mut *b].into_iter().enumerate() {
        rig.service();
        rig.hw.inject_in(&keyboards[k], 1, &[k as u8 + 1; 8]);
        rig.service();
        assert!(rig.hw.fault().is_none(), "{:?}", rig.hw.fault());
    }
    bridge.pump(&mut Two([&mut a.usb, &mut b.usb]), &view);
    for k in 0..2 {
        let mut got = [0u8; 8];
        region.read_bytes(layout.window + k * layout.slice_len() + AT as usize, &mut got);
        assert_eq!(got, [k as u8 + 1; 8], "controller {k}");
        assert_eq!(view.comp(pipes[k].0 as usize).len(), 1);
    }
}

/// One class driver's memory over two controllers, as the kernel's is.
pub(crate) struct Both {
    pub mems: [MockMem; 2],
    pub at: Option<usize>,
}

impl Both {
    fn now(&self) -> &MockMem {
        &self.mems[self.at.expect("used before it was turned to a controller")]
    }
}

impl Memory for Both {
    fn aim(&mut self, index: u8) -> Option<u64> {
        self.at = Some(index as usize).filter(|&i| i < 2);
        self.at.map(|_| u64::MAX)
    }
    fn alloc_region(&self, len: usize, align: usize, mask: u64) -> Option<DmaBuf> {
        self.now().alloc_region(len, align, mask)
    }
    fn free_region(&self, b: DmaBuf) {
        self.now().free_region(b)
    }
    fn quarantine(&self) {
        self.now().quarantine()
    }
    fn enable(&self) -> bool {
        self.now().enable()
    }
    fn to_device(&self, cpu: *const u8, len: usize) {
        self.now().to_device(cpu, len)
    }
    fn from_device(&self, cpu: *const u8, len: usize) {
        self.now().from_device(cpu, len)
    }
}
