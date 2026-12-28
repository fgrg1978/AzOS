// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 boundary (`azos_usb::ring3`) against the xHCI mock, through a vendor bulk interface so the boundary itself is under test.

use azos_devif::outcome::{BAD_ARGUMENT, DENIED, FAULT, OK};
use azos_usb::class::{Claim, Host, Match, UsbDevice};
use azos_usb::hw::{Clock, Memory};
use azos_usb::ring3::{Bridge, Event};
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
    let buf = f.port.mem(claim).alloc_region(4096, 4096, u64::MAX).unwrap();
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
    let buf = f.port.mem(claim).alloc_region(4096, 4096, u64::MAX).unwrap();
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
    let buf = f.port.mem(claim).alloc_region(4096, 4096, u64::MAX).unwrap();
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

/// Unplugged with one transfer at the controller and one the driver queues after: both complete as disconnected before the
/// `Detach`, the claim is refused from then on, and the device plugged in again is a new claim whose pipe runs nothing stale.
#[test]
fn unplug_fails_queued_transfers() {
    let mut f = Fixture::new(Config::default());
    let claim = f.attach();
    let (mut end, id) = f.open(claim, 0x81);
    let buf = f.port.mem(claim).alloc_region(4096, 4096, u64::MAX).unwrap();
    end.sq.push(Transfer { tag: 5, dir: Dir::In, setup: [0; 8], buf: buf.bus_at(0), len: 8 });
    f.round();
    f.kernel.borrow().rig.hw.detach_root(1);
    end.sq.push(Transfer { tag: 6, dir: Dir::In, setup: [0; 8], buf: buf.bus_at(64), len: 8 });
    f.port.pump();
    let mut detached = false;
    for _ in 0..200 {
        f.turns(1);
        if let Some(Event::Detach { claim: c }) = f.port.next_event() {
            assert_eq!(c, claim);
            detached = true;
            break;
        }
    }
    assert!(detached, "no detach event");
    let mut done: Vec<(u32, Status)> = std::iter::from_fn(|| end.cq.pop()).map(|c| (c.tag, c.status)).collect();
    done.sort_by_key(|d| d.0);
    assert_eq!(done, [(5, Status::Disconnected), (6, Status::Disconnected)]);
    assert_eq!(f.port.session(claim).info(0).code, DENIED, "a removed device's claim still answers");
    drop(end);

    f.kernel.borrow().rig.hw.attach_root(1, vendor_device());
    let again = f.attach();
    assert_ne!(again, claim);
    let (mut end, id2) = f.open(again, 0x81);
    assert_eq!(id, id2);
    f.round();
    f.round();
    assert!(end.cq.pop().is_none(), "the new pipe answered a transfer of the removed device");
}

/// A driver that reads no completion after an unplug, with its completion ring full and more queued: the gone pipe and the claim's
/// slot are freed after a bounded number of pumps, the answers it never made room for are counted, it takes one strike, and the
/// device plugged in again is offered and gets the same pipe.
#[test]
fn stuck_driver_frees_gone_pipe() {
    let mut f = Fixture::new(Config::default());
    let claim = f.attach();
    let (mut end, id) = f.open(claim, 0x81);
    let buf = f.port.mem(claim).alloc_region(4096, 4096, u64::MAX).unwrap();
    let depth = azos_usb::PIPE_DEPTH as u32;
    for tag in 0..2 * depth {
        assert!(matches!(end.sq.push(Transfer { tag, dir: Dir::In, setup: [0; 8], buf: buf.bus_at(0), len: 8 }), azos_rings::Push::Pushed));
        if tag + 1 == depth {
            f.port.pump();
            f.turns(1);
        }
    }
    f.port.pump();
    let before = f.kernel.borrow().bridge.strikes();
    f.kernel.borrow().rig.hw.detach_root(1);
    let view = f.kernel.borrow().view;
    let mut pumps = 0;
    while view.evt().len() == 0 {
        assert!(pumps < 400, "the Detach waits for ever on a driver that reads nothing");
        f.turns(1);
        pumps += 1;
    }
    let lost = f.kernel.borrow().bridge.lost();
    assert!(lost > 0, "nothing was owed: the scene did not stall");
    assert_eq!(f.kernel.borrow().bridge.strikes(), before + 1);
    assert_eq!(f.port.next_event(), Some(Event::Detach { claim }));
    let answered = std::iter::from_fn(|| end.cq.pop()).inspect(|c| assert_eq!(c.status, Status::Disconnected)).count() as u32;
    assert_eq!(answered + lost, 2 * depth, "an owed answer was neither given nor counted");
    drop(end);

    f.kernel.borrow().rig.hw.attach_root(1, vendor_device());
    let again = f.attach();
    let (_end, id2) = f.open(again, 0x81);
    assert_eq!(id, id2);
}

/// A driver opens a pipe of another device before it has read the `Detach`, and the kernel gives that open the freed id. The new pipe
/// has rings of its own and works at once; the old one gets the ends of its own transfers and nothing else.
#[test]
fn reopened_pipe_works_before_detach() {
    let mut f = Fixture::new(Config::default());
    let first = f.attach();
    let other = vendor_device();
    f.kernel.borrow().rig.hw.attach_root(2, other.clone());
    let second = f.attach();
    let (mut old, id) = f.open(first, 0x81);
    let buf = f.port.mem(first).alloc_region(4096, 4096, u64::MAX).unwrap();
    let read = |tag, at| Transfer { tag, dir: Dir::In, setup: [0; 8], buf: buf.bus_at(at), len: 8 };
    old.sq.push(read(5, 0));
    f.round();
    let view = f.kernel.borrow().view;
    f.kernel.borrow().rig.hw.detach_root(1);
    for _ in 0..200 {
        f.turns(1);
        if view.evt().len() != 0 {
            break;
        }
    }
    assert_eq!(view.evt().len(), 1, "no detach event");

    let (mut new, _) = f.open(second, 0x81);
    new.sq.push(read(7, 64));
    f.port.pump();
    assert_eq!(view.sub(id as usize).len(), 1, "the kernel did not reuse the id: the scene is not the one under test");
    f.turns(1);
    f.kernel.borrow().rig.hw.inject_in(&other, 1, b"next one");
    let c = f.reap(&mut new);
    assert_eq!((c.tag, c.status, c.actual), (7, Status::Ok, 8));
    assert_eq!(f.port.session(second).stream_cancel(new.id as u32, 1).code, BAD_ARGUMENT, "it has no streams, and is the claim's");

    old.sq.push(read(6, 128));
    f.round();
    assert_eq!(f.port.session(first).pipe_close(old.id as u32).code, DENIED, "the removed device's pipe closed the new one");
    assert_eq!(f.port.next_event(), Some(Event::Detach { claim: first }));
    let done: Vec<(u32, Status)> = std::iter::from_fn(|| old.cq.pop()).map(|c| (c.tag, c.status)).collect();
    assert_eq!(done, [(5, Status::Disconnected), (6, Status::Disconnected)]);
    assert_eq!(f.port.session(second).pipe_close(new.id as u32).code, OK);
}

/// A pipe closed with an answer unread in the region and a transfer never sent: the next open of the same id sees neither.
#[test]
fn closed_pipe_leaves_nothing_behind() {
    let mut f = Fixture::new(Config::default());
    let claim = f.attach();
    let (mut end, id) = f.open(claim, 0x81);
    let buf = f.port.mem(claim).alloc_region(4096, 4096, u64::MAX).unwrap();
    let read = |tag| Transfer { tag, dir: Dir::In, setup: [0; 8], buf: buf.bus_at(0), len: 8 };
    end.sq.push(read(1));
    f.round();
    f.kernel.borrow().rig.hw.inject_in(&f.dev, 1, b"too late");
    let view = f.kernel.borrow().view;
    for _ in 0..200 {
        if view.comp(id as usize).len() != 0 {
            break;
        }
        f.turns(1);
    }
    assert_eq!(view.comp(id as usize).len(), 1, "nothing was answered");
    end.sq.push(read(2));
    assert_eq!(f.port.session(claim).pipe_close(id as u32).code, OK);
    drop(end);

    let (mut end, again) = f.open(claim, 0x81);
    assert_eq!(id, again);
    f.port.pump();
    assert!(end.cq.pop().is_none(), "the new pipe answered a transfer of the closed one");
    assert_eq!(view.sub(id as usize).len(), 0, "the new pipe sent a transfer of the closed one");
}

/// A driver that has not read the `Detach` yet queues an OUT for the removed device, then opens a pipe of another device and the kernel
/// gives it the same id: that device receives nothing. A transfer queued for the open it has now does reach it.
#[test]
fn stale_transfer_skips_reused_pipe() {
    use azos_usb::ring3::wire::{encode_sub, decode_sub};
    let mut f = Fixture::new(Config::default());
    let first = f.attach();
    let other = vendor_device();
    f.kernel.borrow().rig.hw.attach_root(2, other.clone());
    let second = f.attach();
    assert_ne!(first.slot(), second.slot());
    let (mut end, id) = f.open(first, 0x02);
    let buf = f.port.mem(first).alloc_region(4096, 4096, u64::MAX).unwrap();
    buf.write_bytes(0, b"for the first");
    let view = f.kernel.borrow().view;
    f.kernel.borrow().rig.hw.detach_root(1);
    for _ in 0..200 {
        f.turns(1);
        if view.evt().len() != 0 {
            break;
        }
    }
    assert_eq!(view.evt().len(), 1, "no detach event");

    let t = Transfer { tag: 9, dir: Dir::Out, setup: [0; 8], buf: buf.bus_at(0), len: 13 };
    assert!(matches!(end.sq.push(t), azos_rings::Push::Pushed));
    f.port.pump();
    assert_eq!(view.sub(id as usize).len(), 1, "the late transfer is not in the ring");
    let strikes = f.kernel.borrow().bridge.strikes();
    let o = f.port.session(second).pipe_open(0x02);
    assert_eq!(o.code, OK);
    assert_ne!(o.value, id as u32, "the driver still holds that ring");
    f.turns(8);
    assert!(other.borrow().out_log.is_empty(), "the second device received data meant for the first");
    assert_eq!(view.sub(id as usize).len(), 0);
    assert_eq!(f.kernel.borrow().bridge.strikes(), strikes, "a late transfer is no breach of the contract");

    // The removed device had the first open of the id, this one the second: the kernel reused it.
    let now = encode_sub(id, 2, &t);
    assert_eq!(decode_sub(now), Some((id, 2, t)));
    view.sub(id as usize).try_push(&now);
    f.turns(8);
    assert_eq!(other.borrow().out_log.len(), 1);
    assert_eq!(f.port.next_event(), Some(Event::Detach { claim: first }));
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

/// The kernel's `FAULT` reaches the ring-3 driver, whose window pages stay taken.
#[test]
fn unstopped_pipe_keeps_window() {
    let mut f = Fixture::new(Config::default());
    let claim = f.attach();
    let (mut end, id) = f.open(claim, 0x81);
    let buf = f.port.mem(claim).alloc_region(4096, 4096, u64::MAX).unwrap();
    end.sq.push(Transfer { tag: 1, dir: Dir::In, setup: [0; 8], buf: buf.bus_at(0), len: 8 });
    f.round();
    f.kernel.borrow().rig.hw.stop_answering();
    assert_eq!(f.port.session(claim).pipe_close(id as u32).code, FAULT);
    f.port.mem(claim).free_region(buf);
    assert!(f.port.mem(claim).alloc_region(4096, 4096, u64::MAX).is_none(), "the window handed out pages the controller may write");
}

/// The kernel takes a second to answer: the close waits, and the pages come back.
#[test]
fn slow_close_is_waited_for() {
    let mut f = Fixture::new(Config::default());
    let claim = f.attach();
    let (_end, id) = f.open(claim, 0x81);
    f.kernel.borrow_mut().deaf_parks = 100;
    assert_eq!(f.port.session(claim).pipe_close(id as u32).code, OK);
    assert!(f.port.mem(claim).alloc_region(4096, 4096, u64::MAX).is_some());
}

/// No controller has a slice of the window: the kernel says so, and the driver's hello ends at once instead of waiting
/// for an ack. An armed bridge says nothing.
#[test]
fn unarmed_hello_is_told_nothing_to_serve() {
    let mut f = Fixture::new(Config::default());
    {
        let mut k = f.kernel.borrow_mut();
        let view = k.view;
        assert!(!k.bridge.close_if_unarmed(&view), "an armed bridge was taken for one with no window");
        assert!(!view.nothing_to_serve());
        let rings = k.rig.rings;
        k.bridge = Bridge::unarmed(rings);
        assert!(k.bridge.close_if_unarmed(&view));
        k.deaf_parks = 16;
    }
    let before = f.kernel.borrow().rig.hw.clock().now_us();
    assert!(!f.restart(), "a hello no window serves was acked");
    assert!(f.port.view().nothing_to_serve(), "the driver was not told there is nothing to serve");
    assert_eq!(f.kernel.borrow().rig.hw.clock().now_us(), before, "the driver waited for an ack the kernel never gives");
}

/// The kernel keeps ringing the driver's door and never acks the hello: the driver gives up after the kernel's worst busy time,
/// not after a number of timed-out parks, which never come. Mutant `usb-ring3-hello-unbounded`.
#[test]
fn rung_but_unanswered_hello_ends() {
    let mut f = Fixture::new(Config::default());
    f.kernel.borrow_mut().rung_parks = 100_000;
    let before = f.kernel.borrow().rig.hw.clock().now_us();
    assert!(!f.restart(), "a hello the kernel never acked was taken as acked");
    let k = f.kernel.borrow();
    assert!(k.rung_parks > 0, "the hello waited through every ring: it is not bounded by time");
    let waited = k.rig.hw.clock().now_us() - before;
    assert!(waited >= azos_usb::xhci::STOP_WORST_US, "gave up after {waited} us, before the kernel's worst busy time");
}

/// The kernel never answers the close: it may still be stopping the pipe.
#[test]
fn silent_close_keeps_window() {
    let mut f = Fixture::new(Config::default());
    let claim = f.attach();
    let (mut end, id) = f.open(claim, 0x81);
    let buf = f.port.mem(claim).alloc_region(4096, 4096, u64::MAX).unwrap();
    end.sq.push(Transfer { tag: 1, dir: Dir::In, setup: [0; 8], buf: buf.bus_at(0), len: 8 });
    f.round();
    f.kernel.borrow_mut().deaf_parks = u32::MAX;
    assert_eq!(f.port.session(claim).pipe_close(id as u32).code, FAULT);
    assert!(f.kernel.borrow().rig.usb.pipe_in_use(id));
    f.port.mem(claim).free_region(buf);
    assert!(f.port.mem(claim).alloc_region(4096, 4096, u64::MAX).is_none(), "the window handed out pages the controller may write");
}
