// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Enumeration as a state machine: a step that has to wait returns, and the pass goes on with every other pipe.
//! It covers root ports and hub ports alike. One device at a time: after its reset a device answers at address 0, so a second one could not be told apart, and the descriptor reads that follow take milliseconds.

use super::budget;
use super::desc::{self, HubDesc, Setup, DT_BOS, DT_CONFIG, DT_DEVICE, DT_STRING};
use super::hub::{HubAsk, PortAsk};
use super::power::Power;
use super::{Device, Standing, Text, Usb, UsbError, CONTROL_TIMEOUT_US, MAX_TIERS};
use crate::class::Registry;
use crate::event::EventKind;
use crate::hw::{Clock, Memory, Regs, PAGE};
use crate::xhci::context::SlotParams;
use crate::xhci::regs::{self as hwregs, Speed};
use crate::xhci::trb::cc;
use crate::xhci::{Done, Owner, TdKind, TdSpec, Xhci};

/// A connection must hold this long before the port is reset (USB 2.0, 7.1.7.3: TATTDB).
pub(crate) const DEBOUNCE_US: u64 = 100_000;
const RESET_TIMEOUT_US: u64 = 500_000;
/// A USB 3 port gets this long after a reset to train its link.
const LINK_TIMEOUT_US: u64 = 200_000;
/// Recovery after a reset before the device is addressed (TRSTRCY).
pub(crate) const RESET_RECOVERY_US: u64 = 10_000;
/// Settle after Address Device before the first control request (USB 2.0 TSETADDR is 50 ms; hosts use 10).
const SET_ADDRESS_RECOVERY_US: u64 = 10_000;
const CONFIG_MAX: usize = 1024;
const _: () = assert!(CONFIG_MAX <= PAGE);

/// The control transfer a job waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    /// The first 8 bytes, which hold endpoint 0's packet size.
    DeviceHead,
    Device,
    BosHead,
    Bos,
    /// A configuration, by its index.
    ConfigHead(u8),
    Config(u8),
    Manufacturer,
    Product,
    Serial,
    Configure,
    Hub(HubAsk),
    Port(PortAsk),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// A hub port to be asked what changed.
    Look,
    /// The connection to a hub port has to hold.
    PortDebounce,
    /// A hub port is in reset.
    PortReset,
    /// The connection has to hold.
    Debounce,
    /// The port is in reset.
    Reset,
    /// The port enables once its link trains (USB 3) or with the reset (USB 2).
    Link,
    /// The device recovers from the reset.
    Recover,
    /// The controller gives the device its address.
    Address,
    /// The device settles on it.
    Settle,
    Read(Ask),
    /// A hub powered its ports.
    PowerGood,
}

/// What an answer leads to.
pub(crate) enum Next {
    Ask(Ask, Setup),
    /// A step, and when it is over.
    Go(Step, u64),
    /// The device is configured.
    Done,
    /// Nothing to enumerate on that port.
    Nothing,
}

pub(crate) struct Job {
    /// Hub slot and port, `None` on a root port.
    pub(crate) parent: Option<(u8, u8)>,
    pub(crate) root_port: u8,
    /// Route string of the port, and of its hub, for the failure budget.
    pub(crate) route: u32,
    hub_route: u32,
    pub(crate) speed: Speed,
    step: Step,
    /// Slot the request on the wire is for.
    target: u8,
    /// When the step is over, or has failed.
    until_us: u64,
    tag: u32,
    len: u16,
    done: Option<Done>,
    /// Filled in as it answers. Its slot is enabled.
    pub(crate) dev: Option<Device>,
    pub(crate) hub_desc: HubDesc,
    /// A connection the failure budget held back.
    pub(crate) forced: bool,
    /// wPortStatus and wPortChange of the hub port.
    pub(crate) status: (u16, u16),
    pub(crate) reset_until_us: u64,
    /// The hub did not say what its port is.
    pub(crate) silent: bool,
    /// Its device is in the table already and is read again ([`super::approval`]). What it is after that.
    pub(crate) then: Option<Standing>,
}

impl Job {
    fn on_root(port: u8, now_us: u64) -> Job {
        Job {
            parent: None,
            root_port: port,
            route: 0,
            hub_route: 0,
            speed: Speed::Full,
            step: Step::Debounce,
            target: 0,
            until_us: now_us + DEBOUNCE_US,
            tag: 0,
            len: 0,
            done: None,
            dev: None,
            hub_desc: HubDesc { ports: 0, characteristics: 0, power_good_ms: 0, superspeed: false },
            forced: false,
            status: (0, 0),
            reset_until_us: 0,
            silent: false,
            then: None,
        }
    }

    /// Read `d`, which has its address, again from the start.
    pub(super) fn again(d: &Device, then: Standing, now_us: u64) -> Job {
        let mut j = Job::on_root(d.root_port, now_us);
        j.parent = (d.parent != 0).then_some((d.parent, d.port));
        j.route = d.route;
        j.speed = d.speed;
        j.target = d.slot;
        j.then = Some(then);
        j.go(Step::Settle, now_us);
        let blank = Device { desc: desc::DeviceDesc::default(), config: desc::ConfigDesc::default(), bos: None, product: Text::EMPTY, manufacturer: Text::EMPTY, serial: Text::EMPTY, ..*d };
        j.dev = Some(blank);
        j
    }

    pub(super) fn target(&self) -> u8 {
        self.target
    }

    /// Port `port` of the hub in slot `hub`.
    pub(crate) fn on_hub(hub: u8, port: u8, forced: bool, root_port: u8, route: u32, hub_route: u32, now_us: u64) -> Job {
        Job { parent: Some((hub, port)), route, hub_route, step: Step::Look, target: hub, until_us: now_us, forced, ..Job::on_root(root_port, now_us) }
    }

    fn go(&mut self, step: Step, until_us: u64) {
        self.step = step;
        self.until_us = until_us;
    }

    /// Takes `d` when it is the completion this job waits for.
    pub(crate) fn takes(&mut self, d: &Done) -> bool {
        let mine = matches!(self.step, Step::Read(_)) && d.tag == self.tag;
        if mine {
            self.done = Some(*d);
        }
        mine
    }
}

enum Turn {
    Wait,
    /// The device is configured, or never will be.
    End(Result<(), UsbError>),
    Nothing,
}

impl<'q, R: Regs, M: Memory, C: Clock> Usb<'q, R, M, C> {
    pub(crate) fn job_on_root(&self, port: u8) -> bool {
        self.job.as_ref().is_some_and(|j| j.parent.is_none() && j.then.is_none() && j.root_port == port)
    }

    /// Give up the job without a word against its port.
    pub(crate) fn drop_job(&mut self) {
        let Some(j) = self.job.take() else { return };
        if matches!(j.step, Step::Read(_)) {
            self.hc.abort_ep(Xhci::<R, M, C>::ep0_index(j.target));
            self.drain();
        }
        if j.step == Step::Address {
            self.hc.address_cancel();
        }
        if let Some(d) = j.dev.filter(|_| j.then.is_none()) {
            self.give_back(d.slot);
        }
    }

    /// The hub in `slot` is leaving, and the job may be for one of its ports.
    pub(crate) fn drop_job_below(&mut self, slot: u8) {
        if self.job.as_ref().is_some_and(|j| j.parent.is_some_and(|(hub, _)| hub == slot)) {
            self.drop_job();
        }
    }

    /// The device in `slot` is leaving while it is read again.
    pub(crate) fn drop_job_of(&mut self, slot: u8) {
        if self.job.as_ref().is_some_and(|j| j.then.is_some() && j.target == slot) {
            self.drop_job();
        }
    }

    /// Return a slot that never became a device. A transfer still queued ends first: its buffer is the next job's.
    fn give_back(&mut self, slot: u8) {
        self.kill_pipes(slot);
        self.hc.abort_ep(Xhci::<R, M, C>::ep0_index(slot));
        let _ = self.hc.disable_slot(slot);
        self.drain();
        self.reap_pipes(slot);
    }

    /// When the next turn has something to do for an enumeration (monotonic microseconds). `None`: nothing is under way.
    pub fn next_deadline_us(&self) -> Option<u64> {
        // The steps of a reset are polled.
        if self.hc.resetting() || self.stays_until_us.is_some() {
            return Some(self.hc.clock().now_us());
        }
        let j = self.job.as_ref()?;
        // Completions and port changes are polled.
        let polled = matches!(j.step, Step::Look | Step::Reset | Step::Link | Step::Address | Step::Read(_));
        Some(if polled { self.hc.clock().now_us() } else { j.until_us })
    }

    /// One turn of the enumeration: go on with the job, or take the next port that waits. Root ports and hub ports take turns.
    pub(crate) fn run_job(&mut self, reg: &mut Registry<'_>) {
        if self.job.is_none() {
            self.job = self.next_answer_job();
        }
        if self.job.is_none() {
            self.hubs_first = !self.hubs_first;
            self.job = if self.hubs_first {
                match self.next_hub_job() {
                    None => self.next_root_job(),
                    job => job,
                }
            } else {
                match self.next_root_job() {
                    None => self.next_hub_job(),
                    job => job,
                }
            };
        }
        let Some(mut j) = self.job.take() else { return };
        match self.advance(reg, &mut j) {
            Turn::Wait => self.job = Some(j),
            Turn::End(r) if j.then.is_some() => self.finish_answer(reg, j, r),
            Turn::End(r) if j.parent.is_none() => self.finish_root(reg, j, r),
            Turn::End(r) => self.finish_on_hub(reg, j, r),
            Turn::Nothing => {}
        }
    }

    /// Round robin, so a port that connects and leaves without end does not keep the others waiting.
    fn next_root_job(&mut self) -> Option<Job> {
        if self.root_connect == [0; 4] {
            return None;
        }
        let ports = self.hc.ports();
        let now = self.hc.clock().now_us();
        for k in 0..ports {
            let port = ((self.next_port as u16 + k as u16) % ports as u16) as u8 + 1;
            if self.waits_connect(port) && self.budget.allowed(budget::key(port, 0), now) {
                self.mark_connect(port, false);
                self.next_port = port % ports;
                return Some(Job::on_root(port, now));
            }
        }
        None
    }

    fn finish_root(&mut self, reg: &mut Registry<'_>, j: Job, r: Result<(), UsbError>) {
        let port = j.root_port;
        let debouncing = j.step == Step::Debounce;
        match self.close(reg, j, r) {
            Ok(slot) => {
                self.root_dev[port as usize - 1] = slot;
                self.budget.succeeded(budget::key(port, 0));
            }
            // The connection did not hold: nothing was tried yet.
            Err(_) if debouncing => {}
            Err(_) => {
                // Tried again after the back-off, until the budget is spent.
                if self.port_failed(port, 0) == budget::Failed::Retry {
                    self.mark_connect(port, true);
                }
            }
        }
        // Changes the job did not read are still latched, and hide later ones.
        self.mark_root(port);
    }

    fn finish_on_hub(&mut self, reg: &mut Registry<'_>, j: Job, r: Result<(), UsbError>) {
        let Some((hub, port)) = j.parent else { return };
        let (root_port, route, hub_route, silent) = (j.root_port, j.route, j.hub_route, j.silent);
        match self.close(reg, j, r) {
            Ok(slot) => {
                self.budget.succeeded(budget::key(root_port, route));
                if let Some(h) = self.devices[hub as usize - 1].as_mut().and_then(|d| d.hub.as_mut()) {
                    h.children[port as usize - 1] = slot;
                }
            }
            Err(_) => {
                let r = self.port_failed(root_port, route);
                if r == budget::Failed::Retry && !silent {
                    self.retry_below(hub, port);
                }
                // No answer counts against the hub too. Once its own budget is spent, the hub is dropped.
                if silent
                    && !cfg!(feature = "canary-hub-status-no-budget")
                    && self.port_failed(root_port, hub_route) == budget::Failed::Ignored
                {
                    self.remove_device(reg, hub);
                }
            }
        }
    }

    /// Steps that need no wait run one after another.
    fn advance(&mut self, reg: &mut Registry<'_>, j: &mut Job) -> Turn {
        loop {
            match self.step(reg, j) {
                Ok(Some(turn)) => return turn,
                Ok(None) => {}
                Err(e) => return Turn::End(Err(e)),
            }
        }
    }

    /// `None`: the next step can be looked at now.
    fn step(&mut self, reg: &mut Registry<'_>, j: &mut Job) -> Result<Option<Turn>, UsbError> {
        if self.hc.is_dead() {
            return Err(UsbError::Hc(crate::xhci::Error::Dead));
        }
        let port = j.root_port;
        let now = self.hc.clock().now_us();
        let over = now >= j.until_us;
        if j.parent.is_none() && j.step != Step::Reset {
            let st = self.hc.port_status(port);
            if !st.connected() || st.changes() & hwregs::PORTSC_CSC != 0 {
                return Err(UsbError::Port);
            }
        }
        let port_below = j.parent.map_or(0, |p| p.1);
        let next = match j.step {
            Step::Debounce if over => {
                self.hc.port_reset(port);
                Next::Go(Step::Reset, now + RESET_TIMEOUT_US)
            }
            Step::Reset => {
                let st = self.hc.port_status(port);
                if st.0 & (hwregs::PORTSC_PRC | hwregs::PORTSC_WRC) == 0 {
                    return if over { Err(UsbError::Port) } else { Ok(Some(Turn::Wait)) };
                }
                // Taken now, so events already queued find nothing left to do.
                self.ack_root(port, st.changes());
                if !st.connected() {
                    return Err(UsbError::Port);
                }
                Next::Go(Step::Link, now + LINK_TIMEOUT_US)
            }
            Step::Link => {
                let st = self.hc.port_status(port);
                if !st.enabled() {
                    return if over { Err(UsbError::Port) } else { Ok(Some(Turn::Wait)) };
                }
                j.speed = st.speed().ok_or(UsbError::Port)?;
                Next::Go(Step::Recover, now + RESET_RECOVERY_US)
            }
            Step::Recover if over => {
                self.open_slot(j)?;
                Next::Go(Step::Address, now)
            }
            Step::Address => match self.hc.address_poll() {
                None => return Ok(Some(Turn::Wait)),
                Some(r) => {
                    r?;
                    Next::Go(Step::Settle, now + SET_ADDRESS_RECOVERY_US)
                }
            },
            Step::Settle if over => Next::Ask(Ask::DeviceHead, Setup::get_descriptor(DT_DEVICE, 0, 0, 8)),
            Step::Look => Self::look_at_port(port_below),
            Step::PortDebounce if over => Self::port_still_held(port_below),
            Step::PortReset if over => Self::port_reset_over(port_below),
            Step::PowerGood if over => Next::Done,
            Step::Read(ask) => {
                let mut buf = [0u8; CONFIG_MAX];
                let got = match j.done.take() {
                    Some(d) => self.finished(j, &d, &mut buf),
                    // The controller reset on the error it reported, so this transfer is gone.
                    None if self.hc.reset_pending() => return Err(UsbError::Hc(crate::xhci::Error::Reset)),
                    None if over => {
                        // The buffer is reused for the next request. A late answer must not land there.
                        if !cfg!(feature = "canary-core-control-no-abort") {
                            self.hc.abort_ep(Xhci::<R, M, C>::ep0_index(j.target));
                            self.drain();
                        }
                        Err(UsbError::Timeout)
                    }
                    None => return Ok(Some(Turn::Wait)),
                };
                self.answered(reg, j, ask, got.map(|n| &buf[..n]))?
            }
            Step::Debounce | Step::Recover | Step::Settle | Step::PortDebounce | Step::PortReset | Step::PowerGood => return Ok(Some(Turn::Wait)),
        };
        match next {
            Next::Ask(ask, setup) => self.ask(j, ask, setup)?,
            Next::Go(step, until) => j.go(step, until),
            Next::Done => return Ok(Some(Turn::End(Ok(())))),
            Next::Nothing => return Ok(Some(Turn::Nothing)),
        }
        Ok(None)
    }

    fn open_slot(&mut self, j: &mut Job) -> Result<(), UsbError> {
        let mut route = 0u32;
        let mut tier = 0u8;
        let (mut tt_slot, mut tt_port) = (0u8, 0u8);
        if let Some((hub, port)) = j.parent {
            let h = self.device(hub).ok_or(UsbError::NoDevice)?;
            tier = h.tier + 1;
            if tier as usize > MAX_TIERS {
                return Err(UsbError::TooDeep);
            }
            #[cfg(not(feature = "canary-route"))]
            {
                route = h.route | (port.min(15) as u32) << (4 * h.tier as u32);
            }
            // Low or full speed behind a high-speed hub uses that hub's translator. Behind a full-speed hub, inherit the hub's.
            if j.speed <= Speed::Full {
                if h.speed == Speed::High {
                    (tt_slot, tt_port) = (h.slot, port);
                } else {
                    (tt_slot, tt_port) = (h.tt_slot, h.tt_port);
                }
            }
        }
        let slot = self.hc.enable_slot()?;
        let params = SlotParams { route, speed_psiv: j.speed.psiv(), root_port: j.root_port, tt_slot, tt_port, ..SlotParams::default() };
        j.target = slot;
        j.dev = Some(Device {
            slot,
            generation: self.next_generation(slot),
            speed: j.speed,
            root_port: j.root_port,
            parent: j.parent.map_or(0, |p| p.0),
            port: j.parent.map_or(j.root_port, |p| p.1),
            tier,
            route,
            tt_slot,
            tt_port,
            desc: desc::DeviceDesc::default(),
            config: desc::ConfigDesc::default(),
            bos: None,
            product: Text::EMPTY,
            manufacturer: Text::EMPTY,
            serial: Text::EMPTY,
            hub: None,
            owner: [0; desc::MAX_IFACES],
            undriven: 0,
            watchers: [0; 4],
            before: None,
            standing: Standing::ByRow,
            unanswered: false,
            contained: false,
            stayed: false,
            renew: false,
            idle: 0,
            power: Power::On { since_us: self.hc.clock().now_us() },
        });
        self.hc.address_begin(slot, params, j.speed.default_ep0_mps()).map_err(UsbError::from)
    }

    fn ask(&mut self, j: &mut Job, ask: Ask, setup: Setup) -> Result<(), UsbError> {
        self.seq = self.seq.wrapping_add(1);
        j.tag = self.seq;
        j.len = setup.length;
        j.done = None;
        self.hc.queue_td(
            Xhci::<R, M, C>::ep0_index(j.target),
            TdSpec {
                owner: Owner::Core,
                tag: j.tag,
                kind: TdKind::Control { setup: setup.to_bytes(), buf: self.ctl.bus(), len: j.len, dir_in: setup.is_in() },
            },
        )?;
        j.go(Step::Read(ask), self.hc.clock().now_us() + CONTROL_TIMEOUT_US);
        Ok(())
    }

    /// The bytes of a finished read, in `out`.
    fn finished(&mut self, j: &Job, d: &Done, out: &mut [u8]) -> Result<usize, UsbError> {
        match d.code {
            cc::SUCCESS | cc::SHORT_PACKET => {
                let n = (d.actual as usize).min(j.len as usize).min(out.len());
                let buf = self.ctl;
                self.hc.mem().from_device(buf.cpu(), n);
                buf.read_bytes(0, &mut out[..n]);
                Ok(n)
            }
            cc::STALL => {
                self.recover();
                Err(UsbError::Stall)
            }
            c => {
                self.recover();
                Err(UsbError::Transfer(c))
            }
        }
    }

    /// Read `got`, the answer to `ask`, and say what follows.
    fn answered(&mut self, reg: &mut Registry<'_>, j: &mut Job, ask: Ask, got: Result<&[u8], UsbError>) -> Result<Next, UsbError> {
        match ask {
            Ask::Port(ask) => return self.port_answered(reg, j, ask, got),
            Ask::Hub(ask) => return self.hub_answered(j, ask, got),
            _ => {}
        }
        let d = j.dev.as_mut().ok_or(UsbError::NoDevice)?;
        let (ask, setup) = match ask {
            Ask::DeviceHead => {
                let b = got?;
                if b.len() < 8 || b[1] != DT_DEVICE {
                    return Err(desc::DescError::Truncated.into());
                }
                // Full speed may differ from the guess.
                let mps0 = desc::ep0_mps_of(u16::from_le_bytes([b[2], b[3]]), b[7]);
                if mps0 != 0 && mps0 != d.speed.default_ep0_mps() && d.speed <= Speed::Full {
                    self.hc.set_ep0_mps(d.slot, mps0)?;
                }
                (Ask::Device, Setup::get_descriptor(DT_DEVICE, 0, 0, 18))
            }
            Ask::Device => {
                d.desc = desc::parse_device(got?)?;
                // BOS exists from USB 2.01 on. The device may stall the request anyway.
                if d.desc.bcd_usb >= 0x0201 { (Ask::BosHead, Setup::get_descriptor(DT_BOS, 0, 0, 5)) } else { config_head(d)? }
            }
            Ask::BosHead => match got.ok().and_then(|b| desc::bos_total_len(b).ok()) {
                Some(total) => (Ask::Bos, Setup::get_descriptor(DT_BOS, 0, 0, total.min(256))),
                None => config_head(d)?,
            },
            Ask::Bos => {
                d.bos = got.ok().and_then(|b| desc::parse_bos(b).ok());
                config_head(d)?
            }
            Ask::ConfigHead(index) => match got.and_then(|b| Ok(desc::config_total_len(b)?)) {
                Ok(total) => (Ask::Config(index), Setup::get_descriptor(DT_CONFIG, index, 0, total.min(CONFIG_MAX as u16))),
                // The first configuration serves when the second cannot be read.
                Err(_) if index > 0 => manufacturer(d),
                Err(e) => return Err(e),
            },
            Ask::Config(index) => {
                match got.map(desc::parse_config_lenient) {
                    Ok((Some(c), _)) if c.num_interfaces > 0 => d.config = desc::ConfigDesc { index, ..c },
                    _ if index > 0 => {}
                    Ok(_) => return Err(UsbError::NoConfig),
                    Err(e) => return Err(e),
                }
                // An adapter with both puts RNDIS first and CDC Ethernet, which has a class here, second.
                if index == 0 && d.config.starts_with_rndis() && d.desc.num_configs > 1 { read_config(1) } else { manufacturer(d) }
            }
            Ask::Manufacturer => {
                d.manufacturer = text(got);
                product(d)
            }
            Ask::Product => {
                d.product = text(got);
                serial(d)
            }
            Ask::Serial => {
                d.serial = got.map_or(Text::EMPTY, |b| {
                    let mut all = [0u8; SERIAL_MAX];
                    let n = desc::string_ascii(b, &mut all);
                    Text::from_ascii(&all[n.saturating_sub(SERIAL_KEPT)..n])
                });
                configure(d)
            }
            Ask::Configure => {
                got?;
                return Ok(if d.desc.class == desc::CLASS_HUB { Self::hub_first_ask(d.speed.is_super()) } else { Next::Done });
            }
            Ask::Hub(_) | Ask::Port(_) => return Ok(Next::Nothing),
        };
        if ask == Ask::Configure {
            if let Some(next) = self.before_configuring(j)? {
                return Ok(next);
            }
        }
        Ok(Next::Ask(ask, setup))
    }

    /// The end of a job: the device joins the table and its interfaces are offered, or its slot is given back.
    fn close(&mut self, reg: &mut Registry<'_>, j: Job, r: Result<(), UsbError>) -> Result<u8, UsbError> {
        let Some(mut dev) = j.dev else { return Err(r.err().unwrap_or(UsbError::NoDevice)) };
        let slot = dev.slot;
        if j.step == Step::Address {
            self.hc.address_cancel();
        }
        let r = r.and_then(|()| {
            if j.parent.is_none() {
                let stay = self.take_stay(j.root_port, &dev);
                dev.before = stay.map(|s| s.claim);
                dev.stayed = stay.is_some_and(|s| s.worked);
            }
            self.devices[slot as usize - 1] = Some(dev);
            if dev.is_hub() { self.hub_arm(slot) } else { Ok(()) }
        });
        if let Err(e) = r {
            self.devices[slot as usize - 1] = None;
            self.give_back(slot);
            return Err(e);
        }
        self.stats.enumerated = self.stats.enumerated.saturating_add(1);
        if let Some(d) = self.device(slot).copied() {
            self.emit(EventKind::Attached, &d);
        }
        self.bind_classes(reg, slot);
        Ok(slot)
    }
}

fn config_head(d: &Device) -> Result<(Ask, Setup), UsbError> {
    if d.desc.num_configs == 0 {
        return Err(UsbError::NoConfig);
    }
    Ok(read_config(0))
}

fn read_config(index: u8) -> (Ask, Setup) {
    (Ask::ConfigHead(index), Setup::get_descriptor(DT_CONFIG, index, 0, 9))
}

/// Strings are read in English (0x0409), truncated to what fits.
fn string(ask: Ask, index: u8) -> (Ask, Setup) {
    (ask, Setup::get_descriptor(DT_STRING, index, 0x0409, 64))
}

fn manufacturer(d: &Device) -> (Ask, Setup) {
    if d.desc.i_manufacturer == 0 { product(d) } else { string(Ask::Manufacturer, d.desc.i_manufacturer) }
}

fn product(d: &Device) -> (Ask, Setup) {
    if d.desc.i_product == 0 { serial(d) } else { string(Ask::Product, d.desc.i_product) }
}

/// Characters a string descriptor can hold, and how many of a serial number a disk's name has room for.
const SERIAL_MAX: usize = 126;
const SERIAL_KEPT: usize = 20;

fn serial(d: &Device) -> (Ask, Setup) {
    let disk = d.config.interfaces().iter().any(|i| i.class == desc::CLASS_MASS_STORAGE);
    if d.desc.i_serial == 0 || !disk { return configure(d) }
    (Ask::Serial, Setup::get_descriptor(DT_STRING, d.desc.i_serial, 0x0409, 255))
}

fn configure(d: &Device) -> (Ask, Setup) {
    (Ask::Configure, Setup::set_configuration(d.config.value))
}

fn text(got: Result<&[u8], UsbError>) -> Text {
    let Ok(b) = got else { return Text::EMPTY };
    let mut out = [0u8; 24];
    let k = desc::string_ascii(b, &mut out);
    Text::from_ascii(&out[..k])
}
