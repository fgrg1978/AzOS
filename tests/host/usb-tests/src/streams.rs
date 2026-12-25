// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Bulk streams: a ring for each, completions in any order, one ended without the others.

use azos_devif::outcome::{BAD_ARGUMENT, NO_RESOURCE, OK, UNSUPPORTED};
use azos_rings::Push;
use azos_usb::class::{Match, UsbDevice};
use azos_usb::hw::{DmaBuf, Memory as _};
use azos_usb::usbcore::pipe::{Completion, Dir, PipeEnd, Status, Transfer};
use azos_usb::usbcore::OpenError;
use azos_usb::Claim;

use crate::devices::*;
use crate::harness::Rig;
use crate::mock::Config;

const DATA_IN: u8 = 0x81;
const DCI_IN: usize = 3;
const STOPPED: Status = Status::Other(26);

struct Bench {
    rig: Rig,
    dev: DevRef,
    claim: Claim,
    id: u8,
    end: PipeEnd<'static>,
    buf: DmaBuf,
}

/// A drive with four streams, its data-in pipe open with all of them.
fn bench(cfg: Config) -> Bench {
    let mut rig = Rig::with(cfg);
    rig.add_driver(Match::interface_class(8), true);
    let dev = uas_drive(true, 2);
    rig.hw.attach_root(1, dev.clone());
    rig.settle();
    let claim = rig.claim(rig.slot_of(&dev), 0);
    let id = rig.usb.open_pipe_streams(claim, DATA_IN, 1, 4).expect("four streams");
    let end = rig.pipe_end(id);
    let buf = rig.buffer(256 * 1024);
    Bench { rig, dev, claim, id, end, buf }
}

impl Bench {
    /// 64 bytes asked of `stream`, into a place of its own.
    fn ask(&mut self, stream: u16) {
        let t = Transfer { tag: stream as u32, dir: Dir::In, setup: [0; 8], buf: self.buf.bus_at(4096 * stream as usize), len: 64 };
        assert!(matches!(self.end.sq.push(t.on_stream(stream)), Push::Pushed));
    }

    fn answer(&mut self, stream: u16) {
        self.rig.hw.inject_stream(&self.dev, 1, stream, &[stream as u8; 64]);
        self.rig.service();
    }

    fn done(&mut self, stream: u16) {
        assert_eq!(self.end.cq.pop(), Some(Completion { tag: stream as u32, status: Status::Ok, actual: 64 }));
        let (at, mut got) = (4096 * stream as usize, [0u8; 64]);
        self.rig.hw.mem().from_device(self.buf.cpu().wrapping_add(at), got.len());
        self.buf.read_bytes(at, &mut got);
        assert_eq!(got, [stream as u8; 64], "stream {stream} answered into another's buffer");
        assert_eq!(self.end.cq.pop(), None);
        assert_eq!(self.rig.hw.fault(), None);
    }
}

fn completes_out_of_order(cfg: Config) {
    let mut b = bench(cfg);
    for s in 1..=4 {
        b.ask(s);
    }
    b.rig.service();
    for s in [3, 1, 4, 2] {
        b.answer(s);
        b.done(s);
    }
}

#[test]
fn streams_complete_out_of_order() {
    completes_out_of_order(Config::default());
    completes_out_of_order(Config { noncoherent: true, ..Config::default() });
    completes_out_of_order(Config { csz64: true, max_psa: 2, ..Config::default() });
}

/// Each transfer is cut in two TRBs at a 64 KiB boundary, so the Link TRB of a stream's ring falls inside one of them.
#[test]
fn stream_ring_goes_round() {
    let mut b = bench(Config::default());
    let at = ((b.buf.bus() + 0xffff) & !0xffff) + 0x1_0000 - 512;
    for turn in 0..70u32 {
        let t = Transfer { tag: turn, dir: Dir::In, setup: [0; 8], buf: at, len: 1024 };
        assert!(matches!(b.end.sq.push(t.on_stream(2)), Push::Pushed));
        b.rig.service();
        b.rig.hw.inject_stream(&b.dev, 1, 2, &[turn as u8; 1024]);
        b.rig.service();
        assert_eq!(b.end.cq.pop(), Some(Completion { tag: turn, status: Status::Ok, actual: 1024 }), "fault: {:?}", b.rig.hw.fault());
    }
}

#[test]
fn cancelled_stream_leaves_the_others() {
    let mut b = bench(Config::default());
    for s in 1..=3 {
        b.ask(s);
    }
    b.rig.service();
    let (claim, id) = (b.claim, b.id);
    assert_eq!(b.rig.usb.session(claim).stream_cancel(id as u32, 2).code, OK);
    assert_eq!(b.end.cq.pop(), Some(Completion { tag: 2, status: STOPPED, actual: 0 }));
    assert_eq!(b.end.cq.pop(), None, "the stop ended a stream nobody cancelled");
    for s in [1, 3] {
        b.answer(s);
        b.done(s);
    }
    // Nothing of the ended one is left on its ring.
    b.ask(2);
    b.rig.service();
    b.answer(2);
    b.done(2);
    let mut s = b.rig.usb.session(claim);
    assert_eq!(s.stream_cancel(id as u32, 2).code, OK, "nothing to end");
    assert_eq!([s.stream_cancel(id as u32, 0).code, s.stream_cancel(id as u32, 5).code], [BAD_ARGUMENT; 2]);
    assert_eq!(s.stream_cancel(id as u32 + 1, 1).code, NO_RESOURCE);
}

#[test]
fn halt_ends_every_stream() {
    let mut b = bench(Config::default());
    for s in 1..=3 {
        b.ask(s);
    }
    b.rig.service();
    let slot = b.rig.slot_of(&b.dev) as usize;
    b.rig.hw.inject_error(slot, DCI_IN, 6);
    b.rig.hw.kick_dev(&b.dev);
    b.rig.service();
    let mut ended: Vec<_> = std::iter::from_fn(|| b.end.cq.pop()).map(|c| (c.tag, c.status)).collect();
    ended.sort_by_key(|c| c.0);
    assert_eq!(ended, [(1, Status::Stall), (2, STOPPED), (3, STOPPED)]);
    for s in [2, 1] {
        b.ask(s);
        b.rig.service();
        b.answer(s);
        b.done(s);
    }
}

#[test]
fn stream_numbers_are_bounded() {
    let mut b = bench(Config::default());
    for s in [0, 5, 0xffff] {
        b.ask(s);
        b.rig.service();
        assert_eq!(b.end.cq.pop(), Some(Completion { tag: s as u32, status: Status::Invalid, actual: 0 }));
    }
    let claim = b.claim;
    assert_eq!(b.rig.usb.open_pipe_streams(claim, 0x02, 1, 5), Err(OpenError::Unsupported), "the device has four");
    assert_eq!(b.rig.usb.open_pipe_streams(claim, 0x04, 1, 1), Err(OpenError::Unsupported), "the command pipe has none");
    let mut s = b.rig.usb.session(claim);
    assert_eq!(s.pipe_open(1 << 16).code, UNSUPPORTED, "nor has the control pipe");
    assert_eq!(s.pipe_open(0x02 | 1 << 8 | 4 << 16).code, OK);
}

#[test]
fn controller_without_streams_refuses_them() {
    let mut rig = Rig::with(Config { max_psa: 0, ..Config::default() });
    rig.add_driver(Match::interface_class(8), true);
    let dev = uas_drive(true, 2);
    rig.hw.attach_root(1, dev.clone());
    rig.settle();
    let claim = rig.claim(rig.slot_of(&dev), 0);
    assert_eq!(rig.usb.open_pipe_streams(claim, DATA_IN, 1, 1), Err(OpenError::Unsupported));
    assert!(rig.usb.open_pipe_alt(claim, DATA_IN, 1).is_ok());
}

#[test]
fn setting_names_each_pipe() {
    let mut b = bench(Config::default());
    let claim = b.claim;
    let s = b.rig.usb.session(claim);
    let of = |alt: u32, n: u32| {
        let e = s.endpoint(alt << 8 | n);
        (e.code == OK).then_some((e.value as u8, (e.value >> 48) as u8, (e.value >> 56) as u8))
    };
    assert_eq!([of(0, 0), of(0, 1), of(0, 2)], [Some((0x81, 0, 0)), Some((0x02, 0, 0)), None]);
    assert_eq!([of(1, 0), of(1, 1), of(1, 2), of(1, 3), of(1, 4)], [Some((0x04, 0, 1)), Some((0x83, 2, 2)), Some((0x81, 2, 3)), Some((0x02, 2, 4)), None]);
    assert_eq!([of(2, 0), of(0x100, 0)], [None; 2]);
}

/// Without this an old TRB of the ring would be made valid again, with the old buffer in it.
#[test]
fn transfer_of_nothing_is_refused() {
    let mut rig = Rig::new();
    rig.add_driver(Match::interface_class(8), true);
    let st = stick();
    rig.hw.attach_root(1, st.clone());
    rig.settle();
    let claim = rig.claim(rig.slot_of(&st), 0);
    let id = rig.usb.open_pipe(claim, DATA_IN).unwrap();
    let mut end = rig.pipe_end(id);
    let buf = rig.buffer(64);
    assert!(matches!(end.sq.push(Transfer { tag: 1, dir: Dir::In, setup: [0; 8], buf: buf.bus(), len: 0 }), Push::Pushed));
    rig.service();
    assert_eq!(end.cq.pop(), Some(Completion { tag: 1, status: Status::Invalid, actual: 0 }));
}
