// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! HID interfaces to evdev events. `attach` only records the claim: the core is borrowed, so pipes open in [`HidClass::poll`].
//! `SET_IDLE(0)` asks for a report on change, not on a timer. A keyboard repeats nothing in hardware.

use azos_devif::outcome::{NO_RESOURCE, OK, UNSUPPORTED};
use azos_devif::Out;
use azos_input_wire::event::EV_KEY;
use azos_rings::Push;
use azos_usb::class::{Claim, Host, Match, UsbClass, UsbDevice};
use azos_usb::confirm::{RootPort, Subject};
use azos_usb::hw::{DmaBuf, Memory, PAGE};
use azos_usb::usbcore::desc::{Setup, RT_RECIP_INTERFACE, RT_TYPE_CLASS};
use azos_usb::usbcore::pipe::{Dir, PipeEnd, PipeRings, Status, Transfer};
use azos_usb::PIPE_DEPTH;

use crate::authorize::{conflicting_class, decide, record, Facts, Policy, Reason};
use crate::boot;
use crate::decode::{Decoder, Repeat};
use crate::report::Layout;

/// Interfaces the driver serves at once (Kconfig `USB_HID_MAX_IFACES`).
pub const MAX_BINDS: usize = azos_limits::USB_HID_MAX_IFACES as usize;
/// Places the interfaces of a root port that has one already leave to the other ports (Kconfig `USB_HID_KEPT_PLACES`).
const KEPT: usize = {
    let kept = azos_limits::USB_HID_KEPT_PLACES as usize;
    if kept < MAX_BINDS { kept } else { MAX_BINDS - 1 }
};
/// Interrupt transfers left queued on one interface.
pub const IN_DEPTH: usize = if PIPE_DEPTH < 4 { PIPE_DEPTH } else { 4 };
/// Bytes of the DMA page control transfers may use. A longer report descriptor is not read.
pub const DESC_MAX: usize = 2048;
/// One interrupt buffer, and the largest packet accepted.
pub const SLICE: usize = 256;
/// How long one control transfer may take (USB 2.0, 9.2.6.4: 5 s for the data stage).
const STAGE_TIMEOUT_MS: u64 = 5_000;
/// Interrupt failures in a row before the interface is dropped.
const MAX_ERRORS: u8 = 16;

const _: () = assert!(DESC_MAX + IN_DEPTH * SLICE <= PAGE);
const _: () = assert!(MAX_BINDS >= 1 && IN_DEPTH >= 1);

/// HID class requests (HID 1.11, 7.2).
const REQ_SET_IDLE: u8 = 0x0a;
const REQ_SET_PROTOCOL: u8 = 0x0b;
const DT_REPORT: u16 = 0x22;
/// `GET_DESCRIPTOR` to an interface.
const RT_GET_INTERFACE: u8 = 0x81;

/// Whether a table with `free` places takes one more interface of a root port, which `holds` a place already or not.
/// A device can have many interfaces, or pose as a hub of many devices, and reaches only the root ports of its own connector.
pub(crate) const fn has_place(free: usize, holds: bool) -> bool {
    free > if holds { KEPT } else { 0 }
}

/// `dev` is the interface's index in the driver's table, stable from `attach` to `gone`.
pub trait Sink {
    fn event(&mut self, dev: u8, ty: u16, code: u16, value: u32);
    /// State kept for `dev` is stale. Keys and buttons still down were released before this call.
    fn gone(&mut self, dev: u8);
    /// A device the policy admitted, before anything is read from it.
    fn seen(&mut self, _who: &Subject) {}
    /// `dev` is `claim` from here on, and its reports start. `keys`: it has keys.
    fn bound(&mut self, _dev: u8, _claim: Claim, _keys: bool) {}
    /// The keys of `dev` are taken for what they are, and not for a code it is asked for.
    fn trusted(&mut self, _dev: u8) -> bool {
        true
    }
    /// The device behind `claim` left.
    fn left(&mut self, _claim: Claim) {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Free,
    /// Claimed, not looked at yet.
    New,
    /// The report descriptor was asked for.
    Descriptor,
    /// `SET_PROTOCOL(boot)` was sent.
    Protocol,
    /// `SET_IDLE` was sent.
    Idle,
    Running,
    /// Policy refused it. Poll leaves it alone.
    Refused,
    /// Nothing a keyboard or a mouse reports (a vendor collection, a gamepad): left alone.
    Ignored,
    /// The device did not answer as a HID device must, or a transfer failed for good.
    Failed,
    /// The core let the claim go; the buffer and the keys are owed.
    Gone,
}

struct Bind<'q> {
    state: State,
    claim: Claim,
    port: RootPort,
    vid_pid: u32,
    triple: u32,
    layout: Layout,
    dec: Decoder,
    rep: Repeat,
    buf: Option<DmaBuf>,
    ctl: Option<PipeEnd<'q>>,
    intr: Option<PipeEnd<'q>>,
    in_len: u16,
    errors: u8,
    since_ms: u64,
    /// The pipe died with the device. Send no more transfers.
    dead: bool,
    /// What the core was told last ([`UsbDevice::idle`]).
    idle: bool,
}

impl<'q> Bind<'q> {
    const fn free() -> Bind<'q> {
        Bind {
            state: State::Free,
            claim: Claim(0),
            port: RootPort { controller: 0, port: 0 },
            vid_pid: 0,
            triple: 0,
            layout: Layout::EMPTY,
            dec: Decoder::new(),
            rep: Repeat::new(),
            buf: None,
            ctl: None,
            intr: None,
            in_len: 0,
            errors: 0,
            since_ms: 0,
            dead: false,
            idle: false,
        }
    }

    fn new(claim: Claim, port: RootPort, vid_pid: u32, triple: u32) -> Bind<'q> {
        Bind { state: State::New, claim, port, vid_pid, triple, ..Bind::free() }
    }

    fn subclass(&self) -> u8 {
        (self.triple >> 8) as u8
    }
    fn protocol(&self) -> u8 {
        self.triple as u8
    }
}

/// Empty the completion ring before another pipe can take it.
fn drop_end(end: &mut Option<PipeEnd<'_>>) {
    if let Some(e) = end.as_mut() {
        while e.cq.pop().is_some() {}
    }
    *end = None;
}

/// Class driver for the HID interfaces the policy admits.
pub struct HidClass<'q> {
    rings: &'q [PipeRings],
    policy: Policy,
    binds: [Bind<'q>; MAX_BINDS],
    /// The descriptor being parsed. Only one parse runs at a time.
    scratch: [u8; DESC_MAX],
    /// Reports decoded so far, for the owner to show.
    pub reports: u64,
    /// `USB_AUTOSUSPEND_MS` is not 0.
    autosuspend: bool,
}

impl<'q> HidClass<'q> {
    /// `const`: the kernel keeps the driver in a static (it is about 15 KiB, too much to build on a stack).
    pub const fn new(rings: &'q [PipeRings], policy: Policy) -> HidClass<'q> {
        HidClass { rings, policy, binds: [const { Bind::free() }; MAX_BINDS], scratch: [0; DESC_MAX], reports: 0, autosuspend: azos_limits::USB_AUTOSUSPEND_MS != 0 }
    }

    /// Match every interface of class 3.
    pub const fn rule() -> Match {
        Match::interface_class(CLASS_HID)
    }

    /// Override Kconfig `USB_AUTOSUSPEND_MS` (the host tests run both).
    pub fn set_autosuspend(&mut self, on: bool) {
        self.autosuspend = on;
    }

    pub fn state(&self, ix: usize) -> State {
        self.binds[ix].state
    }

    /// Some interface is being set up, is delivering reports, or still owes a clean-up.
    pub fn active(&self) -> bool {
        self.binds.iter().any(|b| !matches!(b.state, State::Free | State::Refused | State::Ignored))
    }

    pub fn running(&self) -> usize {
        self.binds.iter().filter(|b| b.state == State::Running).count()
    }

    /// One turn after `usb.service`. `now_ms` is a monotonic clock.
    pub fn poll<H: Host<'q>>(&mut self, usb: &mut H, now_ms: u64, sink: &mut dyn Sink) {
        for ix in 0..MAX_BINDS {
            if usb.drives(self.binds[ix].claim) {
                self.step(ix, usb, now_ms, sink);
            }
        }
    }

    /// Every interface is set up or left alone, and no key is held: only a report gives the next [`HidClass::poll`] something to do.
    pub fn at_rest(&self) -> bool {
        self.binds.iter().all(|b| match b.state {
            State::Free | State::Refused | State::Ignored | State::Failed => true,
            State::Running => !b.rep.holds(),
            State::New | State::Descriptor | State::Protocol | State::Idle | State::Gone => false,
        })
    }

    fn step<H: Host<'q>>(&mut self, ix: usize, usb: &mut H, now_ms: u64, sink: &mut dyn Sink) {
        let HidClass { rings, policy, binds, scratch, reports, autosuspend } = self;
        let b = &mut binds[ix];
        let dev = ix as u8;
        match b.state {
            State::Free | State::Refused | State::Ignored => {}
            // A helper left the pipes or the page open (the ring refused a submission).
            State::Failed => {
                if b.ctl.is_some() || b.intr.is_some() || b.buf.is_some() {
                    abandon(usb, b, State::Failed);
                }
            }
            State::New => {
                let Some(d) = usb.facts(b.claim, conflicting_class) else {
                    b.state = State::Gone;
                    return;
                };
                let facts = Facts {
                    root_port: d.root_port,
                    vid_pid: b.vid_pid,
                    triple: b.triple,
                    tier: d.tier,
                    composite_conflict: d.composite_conflict,
                };
                let reason = decide(policy, &facts);
                record(b.claim.controller(), &facts, reason);
                if reason != Reason::Authorized {
                    b.state = State::Refused;
                    return;
                }
                sink.seen(&Subject {
                    claim: b.claim,
                    root_port: d.root_port,
                    vid_pid: b.vid_pid,
                    triple: b.triple,
                    before: d.before,
                    named: d.named,
                    unlisted: d.unlisted,
                    approved: d.approved,
                    contained: d.contained,
                });
                let Some(buf) = usb.mem(b.claim).alloc_region(PAGE, PAGE, usb.dma_mask()) else {
                    b.state = State::Failed;
                    return;
                };
                // The zeroes the CPU wrote must not be written back over what the device stores.
                usb.mem(b.claim).to_device(buf.cpu(), PAGE);
                b.buf = Some(buf);
                let Some(end) = open_pipe(usb, rings, b.claim, 0) else {
                    b.state = State::Failed;
                    return;
                };
                b.ctl = Some(end);
                let setup = Setup {
                    request_type: RT_GET_INTERFACE,
                    request: azos_usb::usbcore::desc::REQ_GET_DESCRIPTOR,
                    value: DT_REPORT << 8,
                    index: b.claim.iface() as u16,
                    length: DESC_MAX as u16,
                };
                submit_control(b, setup);
                b.state = State::Descriptor;
                b.since_ms = now_ms;
            }
            State::Descriptor => {
                let Some(c) = b.ctl.as_mut().and_then(|e| e.cq.pop()) else {
                    timeout(usb, b, now_ms);
                    return;
                };
                let answered = c.status == Status::Ok;
                let parsed = match (c.status, b.buf) {
                    (Status::Ok, Some(buf)) => {
                        let n = (c.actual as usize).min(DESC_MAX);
                        usb.mem(b.claim).from_device(buf.cpu(), n);
                        buf.read_bytes(0, &mut scratch[..n]);
                        Layout::parse(&scratch[..n]).ok()
                    }
                    _ => None,
                };
                match parsed {
                    Some(l) if l.is_useful() => {
                        b.layout = l;
                        send_idle(b, now_ms);
                    }
                    Some(_) => ignore(usb, b),
                    None if b.subclass() == boot::SUBCLASS_BOOT => match boot::layout(b.protocol()) {
                        Some(l) => {
                            b.layout = l;
                            let setup = hid_request(REQ_SET_PROTOCOL, 0, b.claim.iface());
                            submit_control(b, setup);
                            b.state = State::Protocol;
                            b.since_ms = now_ms;
                        }
                        None => ignore(usb, b),
                    },
                    None => {
                        // A stall or a failed transfer is the device's. A descriptor the parser rejects may be the parser's gap.
                        if !answered {
                            charge(usb, b);
                        }
                        fail(usb, b);
                    }
                }
            }
            State::Protocol => {
                let Some(_) = b.ctl.as_mut().and_then(|e| e.cq.pop()) else {
                    timeout(usb, b, now_ms);
                    return;
                };
                // A device that stalls SET_PROTOCOL still sends its boot report.
                send_idle(b, now_ms);
            }
            State::Idle => {
                let Some(_) = b.ctl.as_mut().and_then(|e| e.cq.pop()) else {
                    timeout(usb, b, now_ms);
                    return;
                };
                // SET_IDLE is optional (a device may stall it).
                start_reports(usb, rings, b, now_ms);
                if b.state == State::Running {
                    sink.bound(dev, b.claim, b.layout.keys);
                }
            }
            State::Running => {
                let Some(buf) = b.buf else { return };
                let Bind { intr, layout, dec, rep, errors, dead, in_len, state, .. } = b;
                let Some(end) = intr.as_mut() else { return };
                let mut data = [0u8; SLICE];
                while let Some(c) = end.cq.pop() {
                    match c.status {
                        Status::Ok => {
                            *errors = 0;
                            let n = (c.actual as usize).min(SLICE);
                            let off = DESC_MAX + (c.tag as usize % IN_DEPTH) * SLICE;
                            usb.mem(b.claim).from_device(buf.cpu().wrapping_add(off), n);
                            buf.read_bytes(off, &mut data[..n]);
                            *reports = reports.saturating_add(1);
                            dec.report(layout, &data[..n], |ty, code, value| {
                                rep.observe(ty, code, value, now_ms, azos_limits::USB_HID_REPEAT_DELAY_MS as u64);
                                sink.event(dev, ty, code, value);
                            });
                        }
                        Status::Disconnected => *dead = true,
                        _ => *errors = errors.saturating_add(1),
                    }
                    if *dead {
                        continue;
                    }
                    if *errors >= MAX_ERRORS {
                        *state = State::Failed;
                        break;
                    }
                    let t = Transfer {
                        tag: c.tag,
                        dir: Dir::In,
                        setup: [0; 8],
                        buf: buf.bus_at(DESC_MAX + (c.tag as usize % IN_DEPTH) * SLICE),
                        len: *in_len as u32,
                    };
                    if !matches!(end.sq.push(t), Push::Pushed) {
                        *errors = errors.saturating_add(1);
                    }
                }
                if b.state == State::Failed {
                    release(b, dev, sink);
                    if b.errors >= MAX_ERRORS {
                        let _ = usb.session(b.claim).misbehaved();
                    }
                    abandon(usb, b, State::Failed);
                    return;
                }
                if let Some(code) = b.rep.due(now_ms, azos_limits::USB_HID_REPEAT_PERIOD_MS as u64) {
                    sink.event(dev, EV_KEY, code, 2);
                }
                // Not a pointer: most wake at a button and lose the movement before it. Not one that is still asked for its code.
                let idle = *autosuspend && b.layout.keys && !b.layout.pointer && !b.rep.holds() && sink.trusted(dev);
                if idle != b.idle {
                    b.idle = idle;
                    let _ = usb.session(b.claim).idle(idle as u32);
                }
            }
            State::Gone => {
                release(b, dev, sink);
                sink.left(b.claim);
                if let Some(buf) = b.buf.take() {
                    usb.mem(b.claim).free_region(buf);
                }
                *b = Bind::free();
            }
        }
    }
}

/// USB interface class code for HID.
pub const CLASS_HID: u8 = 3;

fn release(b: &mut Bind<'_>, dev: u8, sink: &mut dyn Sink) {
    let Bind { dec, rep, .. } = b;
    dec.release_all(|ty, code, value| sink.event(dev, ty, code, value));
    rep.clear();
    sink.gone(dev);
}

fn timeout<'q, H: Host<'q>>(usb: &mut H, b: &mut Bind<'_>, now_ms: u64) {
    if now_ms.saturating_sub(b.since_ms) > STAGE_TIMEOUT_MS {
        charge(usb, b);
        abandon(usb, b, State::Failed);
    }
}

fn hid_request(request: u8, value: u16, iface: u8) -> Setup {
    Setup { request_type: RT_TYPE_CLASS | RT_RECIP_INTERFACE, request, value, index: iface as u16, length: 0 }
}

fn submit_control(b: &mut Bind<'_>, setup: Setup) {
    let (Some(end), Some(buf)) = (b.ctl.as_mut(), b.buf) else { return };
    let t = Transfer {
        tag: 0,
        dir: if setup.is_in() { Dir::In } else { Dir::Out },
        setup: setup.to_bytes(),
        buf: buf.bus_at(0),
        len: setup.length as u32,
    };
    if !matches!(end.sq.push(t), Push::Pushed) {
        b.state = State::Failed;
    }
}

fn send_idle(b: &mut Bind<'_>, now_ms: u64) {
    let setup = hid_request(REQ_SET_IDLE, 0, b.claim.iface());
    submit_control(b, setup);
    b.state = if b.state == State::Failed { State::Failed } else { State::Idle };
    b.since_ms = now_ms;
}

fn open_pipe<'q, H: Host<'q>>(
    usb: &mut H,
    rings: &'q [PipeRings],
    claim: Claim,
    ep: u8,
) -> Option<PipeEnd<'q>> {
    let out = usb.session(claim).pipe_open(ep as u32);
    if out.code != OK {
        return None;
    }
    let id = out.value as u8;
    match PipeEnd::take(rings.get(id as usize)?, id) {
        Some(e) => Some(e),
        None => {
            let _ = usb.session(claim).pipe_close(id as u32);
            None
        }
    }
}

fn close_pipe<'q, H: Host<'q>>(usb: &mut H, claim: Claim, end: &mut Option<PipeEnd<'_>>) {
    if let Some(e) = end.as_ref() {
        let _ = usb.session(claim).pipe_close(e.id as u32);
    }
    drop_end(end);
}

fn abandon<'q, H: Host<'q>>(usb: &mut H, b: &mut Bind<'_>, state: State) {
    close_pipe(usb, b.claim, &mut b.ctl);
    close_pipe(usb, b.claim, &mut b.intr);
    if let Some(buf) = b.buf.take() {
        usb.mem(b.claim).free_region(buf);
    }
    b.state = state;
}

fn ignore<'q, H: Host<'q>>(usb: &mut H, b: &mut Bind<'_>) {
    abandon(usb, b, State::Ignored);
}

/// Give the device up: it stalled or garbled a setup stage.
fn charge<'q, H: Host<'q>>(usb: &mut H, b: &Bind<'_>) {
    let _ = usb.session(b.claim).misbehaved();
}

fn fail<'q, H: Host<'q>>(usb: &mut H, b: &mut Bind<'_>) {
    abandon(usb, b, State::Failed);
}

fn start_reports<'q, H: Host<'q>>(
    usb: &mut H,
    rings: &'q [PipeRings],
    b: &mut Bind<'q>,
    _now_ms: u64,
) {
    close_pipe(usb, b.claim, &mut b.ctl);
    let Some(buf) = b.buf else { return fail(usb, b) };
    let Some((addr, mps)) = interrupt_in(&mut usb.session(b.claim)) else { return fail(usb, b) };
    // Bits 11 and 12 of a high speed endpoint's max packet size count extra
    // transactions per microframe; an interrupt endpoint of a keyboard has none.
    let packet = (mps & 0x7ff) as usize;
    if packet == 0 || packet > SLICE {
        return fail(usb, b);
    }
    let Some(mut end) = open_pipe(usb, rings, b.claim, addr) else { return fail(usb, b) };
    b.in_len = packet as u16;
    for k in 0..IN_DEPTH {
        let t = Transfer { tag: k as u32, dir: Dir::In, setup: [0; 8], buf: buf.bus_at(DESC_MAX + k * SLICE), len: packet as u32 };
        if !matches!(end.sq.push(t), Push::Pushed) {
            break;
        }
    }
    b.intr = Some(end);
    b.state = State::Running;
}

fn interrupt_in(s: &mut impl UsbDevice) -> Option<(u8, u16)> {
    let n = s.info(4);
    if n.code != OK {
        return None;
    }
    for i in 0..n.value as u32 {
        let e = s.endpoint(i);
        if e.code != OK {
            continue;
        }
        let (addr, attrs, mps) = (e.value as u8, (e.value >> 8) as u8, (e.value >> 16) as u16);
        if attrs & 3 == 3 && addr & 0x80 != 0 {
            return Some((addr, mps));
        }
    }
    None
}

impl UsbClass for HidClass<'_> {
    fn attach(&mut self, claim: u64, vid_pid: u32, triple: u32, speed_port: u32) -> Out<u32> {
        let c = Claim(claim);
        if c.is_device_scope() {
            return Out::new(UNSUPPORTED, 0);
        }
        let port = RootPort { controller: c.controller(), port: speed_port as u8 };
        let free = self.binds.iter().filter(|b| b.state == State::Free).count();
        let holds = self.binds.iter().any(|b| !matches!(b.state, State::Free | State::Gone) && b.port == port);
        let Some(b) = self.binds.iter_mut().find(|b| b.state == State::Free && has_place(free, holds)) else {
            return Out::new(NO_RESOURCE, 0);
        };
        *b = Bind::new(c, port, vid_pid, triple);
        Out::new(OK, 0)
    }

    fn detach(&mut self, claim: u64) -> Out<u32> {
        let c = Claim(claim);
        if let Some(b) = self.binds.iter_mut().find(|b| b.state != State::Free && b.state != State::Gone && b.claim == c) {
            // The core already freed the pipes. The ring ends go back so a later pipe can take them.
            drop_end(&mut b.ctl);
            drop_end(&mut b.intr);
            b.state = State::Gone;
        }
        Out::new(OK, 0)
    }
}
