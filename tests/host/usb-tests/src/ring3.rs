// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ring-3 boundary of a class driver (`azos_usb::ring3`): the kernel's
//! `Bridge` and the driver's `Port` over one shared region, against the xHCI
//! mock. The class here is a vendor interface with a bulk pair, so what is
//! under test is the boundary and not a class: what crosses, what is refused,
//! and what the kernel does for a driver it no longer trusts.

use azos_devif::outcome::{DENIED, OK};
use azos_usb::class::{Claim, Host, Match, UsbDevice};
use azos_usb::hw::Memory;
use azos_usb::ring3::Event;
use azos_usb::usbcore::pipe::{Completion, Dir, PipeEnd, Status, Transfer};

use crate::devices::*;
use crate::mock::Config;
use crate::ring3_rig::{Kernel, Placed, WINDOW};

const VENDOR: u8 = 0xff;

pub fn vendor_device() -> DevRef {
    let dd = device_desc(0x0110, 0, 0, 0, 8, 0x1234, 0x0001, 0, 0);
    let cfg = config_desc(1, &[iface(0, VENDOR, 0, 0, vec![ep(0x81, 2, 64, 0), ep(0x02, 2, 64, 0)])]);
    MockDev::new(1, dd, cfg).into_ref()
}


pub struct Fixture {
    pub p: Placed,
    pub dev: DevRef,
}

impl std::ops::Deref for Fixture {
    type Target = Placed;
    fn deref(&self) -> &Placed {
        &self.p
    }
}

impl std::ops::DerefMut for Fixture {
    fn deref_mut(&mut self) -> &mut Placed {
        &mut self.p
    }
}

impl Fixture {
    pub fn new(cfg: Config) -> Fixture {
        let p = Placed::new(cfg, Match::interface_class(VENDOR), 0);
        let dev = vendor_device();
        p.kernel.borrow().rig.hw.attach_root(1, dev.clone());
        Fixture { p, dev }
    }

    /// Run until the driver is offered the device's interface.
    pub fn attach_event(&mut self) -> Event {
        for _ in 0..4_000 {
            self.turns(1);
            if let Some(e @ Event::Attach { .. }) = self.port.next_event() {
                return e;
            }
        }
        panic!("the driver was never offered the interface");
    }

    pub fn attach(&mut self) -> Claim {
        match self.attach_event() {
            Event::Attach { claim, .. } => claim,
            Event::Detach { .. } => unreachable!(),
        }
    }

    pub fn open(&mut self, claim: Claim, ep: u32) -> (PipeEnd<'static>, u8) {
        let o = self.port.session(claim).pipe_open(ep);
        assert_eq!(o.code, OK, "pipe_open {ep:#x}");
        let id = o.value as u8;
        (PipeEnd::take(&self.local[id as usize], id).unwrap(), id)
    }

    pub fn reap(&mut self, end: &mut PipeEnd<'static>) -> Completion {
        for _ in 0..200 {
            self.round();
            if let Some(c) = end.cq.pop() {
                return c;
            }
        }
        panic!("no completion");
    }
}

#[test]
fn claim_offered_and_readable() {
    let mut f = Fixture::new(Config::default());
    let claim = f.attach();
    assert_eq!(claim.iface(), 0);
    let s = f.port.session(claim);
    assert_eq!(s.info(0).value, 0x1234_0001);
    assert_eq!(s.info(4).value, 2);
    let e = s.endpoint(0);
    assert_eq!(e.code, OK);
    assert_eq!(e.value as u8, 0x81);
}

#[test]
fn bulk_in_lands_in_window() {
    let mut f = Fixture::new(Config::default());
    let claim = f.attach();
    let (mut end, _) = f.open(claim, 0x81);
    let buf = f.port.mem().alloc_region(4096, 4096, u64::MAX).unwrap();
    end.sq.push(Transfer { tag: 7, dir: Dir::In, setup: [0; 8], buf: buf.bus_at(0), len: 8 });
    f.round();
    f.kernel.borrow().rig.hw.inject_in(&f.dev, 1, b"ringthre");
    let c = f.reap(&mut end);
    assert_eq!((c.tag, c.status, c.actual), (7, Status::Ok, 8));
    let mut got = [0u8; 8];
    buf.read_bytes(0, &mut got);
    assert_eq!(&got, b"ringthre");
}

#[test]
fn bulk_out_reaches_device() {
    let mut f = Fixture::new(Config::default());
    let claim = f.attach();
    let (mut end, _) = f.open(claim, 0x02);
    let buf = f.port.mem().alloc_region(4096, 4096, u64::MAX).unwrap();
    buf.write_bytes(0, b"to the stick");
    end.sq.push(Transfer { tag: 1, dir: Dir::Out, setup: [0; 8], buf: buf.bus_at(0), len: 12 });
    let c = f.reap(&mut end);
    assert_eq!(c.status, Status::Ok);
    assert_eq!(f.dev.borrow().out_log.last().map(|(_, d)| d.clone()), Some(b"to the stick".to_vec()));
}

#[test]
fn noncoherent_sync_by_bridge() {
    let mut f = Fixture::new(Config { noncoherent: true, ..Config::default() });
    let claim = f.attach();
    let (mut out, _) = f.open(claim, 0x02);
    let (mut inn, _) = f.open(claim, 0x81);
    let buf = f.port.mem().alloc_region(4096, 4096, u64::MAX).unwrap();
    buf.write_bytes(0, b"dirty line");
    out.sq.push(Transfer { tag: 1, dir: Dir::Out, setup: [0; 8], buf: buf.bus_at(0), len: 10 });
    assert_eq!(f.reap(&mut out).status, Status::Ok);
    assert_eq!(f.dev.borrow().out_log.last().map(|(_, d)| d.clone()), Some(b"dirty line".to_vec()));
    inn.sq.push(Transfer { tag: 2, dir: Dir::In, setup: [0; 8], buf: buf.bus_at(512), len: 6 });
    f.round();
    f.kernel.borrow().rig.hw.inject_in(&f.dev, 1, b"fresh!");
    assert_eq!(f.reap(&mut inn).status, Status::Ok);
    let mut got = [0u8; 6];
    buf.read_bytes(512, &mut got);
    assert_eq!(&got, b"fresh!");
}

#[test]
fn transfer_outside_window_refused() {
    let mut f = Fixture::new(Config::default());
    let claim = f.attach();
    let (mut end, id) = f.open(claim, 0x81);
    let before = f.kernel.borrow().bridge.strikes();
    for (off, len) in [(WINDOW as u64 + 4096, 8u32), (WINDOW as u64 - 4, 8), (u64::MAX - 3, 8), (0, u32::MAX)] {
        end.sq.push(Transfer { tag: 9, dir: Dir::In, setup: [0; 8], buf: off, len });
        f.round();
        f.round();
    }
    assert_eq!(f.kernel.borrow().bridge.strikes(), before + 4);
    assert!(end.cq.pop().is_none(), "a completion for a transfer that was never submitted");
    assert!(f.kernel.borrow().rig.usb.pipe_in_use(id));
}

#[test]
fn unoffered_claim_is_denied() {
    let mut f = Fixture::new(Config::default());
    let claim = f.attach();
    let slot = claim.slot();
    let forged = Claim::new(slot, 1, claim.generation());
    let o = f.port.session(forged).pipe_open(0x81);
    assert_eq!(o.code, DENIED);
    let stale = Claim::new(slot, 0, claim.generation().wrapping_add(1));
    assert_eq!(f.port.session(stale).info(0).code, DENIED);
    assert!(!f.kernel.borrow().rig.usb.pipe_in_use(0));
}

#[test]
fn foreign_pipe_close_denied() {
    let mut f = Fixture::new(Config::default());
    let claim = f.attach();
    let (_end, id) = f.open(claim, 0x81);
    let other = Claim::new(claim.slot(), 1, claim.generation());
    assert_eq!(f.port.session(other).pipe_close(id as u32).code, DENIED);
    assert!(f.kernel.borrow().rig.usb.pipe_in_use(id));
    assert_eq!(f.port.session(claim).pipe_close(id as u32).code, OK);
    assert!(!f.kernel.borrow().rig.usb.pipe_in_use(id));
}

#[test]
fn garbage_faults_driver() {
    let mut f = Fixture::new(Config::default());
    let claim = f.attach();
    let (_end, id) = f.open(claim, 0x81);
    let view = f.kernel.borrow().view;
    for _ in 0..8 {
        view.sub(id as usize).try_push(&[0xff00, 0, 0, 0]);
        f.turns(1);
    }
    assert!(f.kernel.borrow().bridge.faulted());
}

#[test]
fn reset_reoffers_claims() {
    let mut f = Fixture::new(Config::default());
    let ev = f.attach_event();
    let Event::Attach { claim, .. } = ev else { unreachable!() };
    let (_end, id) = f.open(claim, 0x81);
    {
        let mut k = f.kernel.borrow_mut();
        let Kernel { rig, bridge, view, .. } = &mut *k;
        bridge.reset(&mut rig.usb, view);
        assert!(!rig.usb.pipe_in_use(id));
    }
    f.turns(1);
    assert_eq!(f.port.next_event(), Some(ev));
}

#[test]
fn unplug_detaches_claim() {
    let mut f = Fixture::new(Config::default());
    let claim = f.attach();
    let (_end, id) = f.open(claim, 0x81);
    f.kernel.borrow().rig.hw.detach_root(1);
    for _ in 0..200 {
        f.turns(1);
        if let Some(Event::Detach { claim: c }) = f.port.next_event() {
            assert_eq!(c, claim);
            assert!(!f.kernel.borrow().rig.usb.pipe_in_use(id));
            return;
        }
    }
    panic!("no detach event");
}

#[test]
fn wire_rejects_bad_slots() {
    use azos_usb::ring3::Request;
    assert!(Request::decode([0x00, 0]).is_none(), "op 0");
    assert!(Request::decode([0x7f, 0]).is_none(), "an op that does not exist");
    let ok = Request::decode([0x03 | 5 << 8 | 0x81 << 32, 9]).unwrap();
    assert_eq!((ok.seq, ok.arg), (5, 0x81));
}

#[test]
fn restart_resets_and_reoffers() {
    let mut f = Fixture::new(Config::default());
    let ev = f.attach_event();
    let Event::Attach { claim, .. } = ev else { unreachable!() };
    let (_end, id) = f.open(claim, 0x81);
    assert!(f.restart());
    assert!(!f.kernel.borrow().rig.usb.pipe_in_use(id), "the dead instance's pipe stays open");
    assert_eq!(f.port.next_event(), Some(ev));
    let (_again, id2) = f.open(claim, 0x81);
    assert_eq!(id, id2);
}
