// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Hub class (USB 3.2 chapter 10): the requests a [`Job`] sends to bring a hub up and to reset one of its ports.
//! A class driver's claim cannot send hub or port class requests.

use super::budget;
use super::desc::{
    self, Setup, DT_HUB, DT_SS_HUB, REQ_CLEAR_FEATURE, REQ_GET_DESCRIPTOR, REQ_GET_STATUS, REQ_SET_FEATURE,
    REQ_SET_HUB_DEPTH, RT_RECIP_DEVICE, RT_RECIP_OTHER, RT_TYPE_CLASS, XFER_INTERRUPT,
};
use super::job::{Ask, Job, Next, Step, DEBOUNCE_US, RESET_RECOVERY_US};
use super::{Hub, Usb, UsbError, MAX_HUB_PORTS};
use crate::class::Registry;
use crate::hw::{Clock, Memory, Regs};
use crate::xhci::context::{self, SlotParams};
use crate::xhci::regs::Speed;
use crate::xhci::{Done, EpSpec, Owner, TdKind, TdSpec, Xhci};
use crate::MAX_DEVICES;

// Port features (USB 3.2 table 10-7 and USB 2.0 table 11-17).
const PORT_RESET: u16 = 4;
const PORT_POWER: u16 = 8;
const C_PORT_CONNECTION: u16 = 16;
const C_PORT_RESET: u16 = 20;
const C_PORT_LINK_STATE: u16 = 25;
const C_PORT_CONFIG_ERROR: u16 = 26;
const C_BH_PORT_RESET: u16 = 29;

// wPortStatus / wPortChange bits both hub flavours share.
const ST_CONNECTION: u16 = 1 << 0;
const ST_ENABLE: u16 = 1 << 1;
const CH_CONNECTION: u16 = 1 << 0;
const CH_RESET: u16 = 1 << 4;
const ST2_LOW_SPEED: u16 = 1 << 9;
const ST2_HIGH_SPEED: u16 = 1 << 10;

const RESET_TIMEOUT_US: u64 = 800_000;
/// How often a hub is asked whether its port's reset is over.
const RESET_POLL_US: u64 = 10_000;

/// A request to one port of a hub.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PortAsk {
    Status,
    /// One change acknowledged. The change bits still to do.
    Ack(u16),
    /// Still connected after the debounce?
    Held,
    Reset,
    ResetStatus,
    ResetAck,
}

/// A request to a hub that is coming up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HubAsk {
    Desc,
    Depth,
    Power(u8),
}

fn port_request(dir_in: bool, request: u8, feature: u16, port: u8) -> Setup {
    Setup::hub_class(dir_in, request, feature, port as u16, if dir_in { 4 } else { 0 }, RT_RECIP_OTHER)
}

fn get_status(ask: PortAsk, port: u8) -> Next {
    Next::Ask(Ask::Port(ask), port_request(true, REQ_GET_STATUS, 0, port))
}

fn clear_feature(ask: PortAsk, feature: u16, port: u8) -> Next {
    Next::Ask(Ask::Port(ask), port_request(false, REQ_CLEAR_FEATURE, feature, port))
}

/// Power port `port`, one request each. After the last one the ports need time.
fn power(port: u8, hd: &desc::HubDesc, now_us: u64) -> Next {
    if port > hd.ports.min(MAX_HUB_PORTS as u8) {
        return Next::Go(Step::PowerGood, now_us + 1_000 * (hd.power_good_ms as u64).max(20));
    }
    Next::Ask(Ask::Hub(HubAsk::Power(port)), port_request(false, REQ_SET_FEATURE, PORT_POWER, port))
}

/// wPortStatus and wPortChange.
fn port_status(b: &[u8]) -> Result<(u16, u16), UsbError> {
    match b {
        [a, b, c, d, ..] => Ok((u16::from_le_bytes([*a, *b]), u16::from_le_bytes([*c, *d]))),
        _ => Err(desc::DescError::Truncated.into()),
    }
}

/// The first change in `changes` that has a feature to clear, and the changes after it.
fn next_ack(ss: bool, changes: u16) -> Option<(u16, u16)> {
    // Bits 0..=4 match on both hub speeds. Features above that differ.
    let table: &[(u16, u16)] = if ss {
        &[(0, C_PORT_CONNECTION), (3, 19), (4, C_PORT_RESET), (5, C_BH_PORT_RESET), (6, C_PORT_LINK_STATE), (7, C_PORT_CONFIG_ERROR)]
    } else {
        &[(0, C_PORT_CONNECTION), (1, 17), (2, 18), (3, 19), (4, C_PORT_RESET)]
    };
    let &(bit, feature) = table.iter().find(|(bit, _)| changes & 1 << bit != 0)?;
    Some((feature, changes & !(1 << bit)))
}

impl<'q, R: Regs, M: Memory, C: Clock> Usb<'q, R, M, C> {
    fn hub_mut(&mut self, slot: u8) -> Option<&mut Hub> {
        self.devices.get_mut((slot as usize).wrapping_sub(1))?.as_mut()?.hub.as_mut()
    }

    /// Enumerate what is on port `port` of `hub` once its failure budget lets it.
    pub(crate) fn retry_below(&mut self, hub: u8, port: u8) {
        if let Some(h) = self.hub_mut(hub) {
            h.retry |= 1 << port;
        }
    }

    /// Listen on every hub whose status pipe is idle.
    pub(crate) fn arm_hubs(&mut self) {
        for slot in 1..=MAX_DEVICES as u8 {
            let Some(h) = self.device(slot).and_then(|d| d.hub) else { continue };
            if !h.armed && !self.hc.ep_halted(Xhci::<R, M, C>::ep_for_pipe(h.pipe)) {
                let _ = self.hub_arm(slot);
            }
        }
    }

    /// The next hub port to look at: one that changed, or one whose failure budget held it back until now. Hubs take turns.
    pub(crate) fn next_hub_job(&mut self) -> Option<Job> {
        let now = self.hc.clock().now_us();
        for k in 0..MAX_DEVICES {
            let ix = (self.next_hub as usize + k) % MAX_DEVICES;
            let slot = ix as u8 + 1;
            let Some((h, root_port, route, tier)) = self.device(slot).and_then(|d| Some((d.hub?, d.root_port, d.route, d.tier))) else { continue };
            let below = |port: u8| route | (port.min(15) as u32) << (4 * tier as u32);
            // Bit 0 is the hub itself: local power and over-current. No port work.
            let changed = h.changed & !1;
            let forced = changed == 0;
            let port = if forced {
                (1..=h.ports).find(|&p| h.retry & 1 << p != 0 && self.budget.allowed(budget::key(root_port, below(p)), now))
            } else {
                Some(changed.trailing_zeros() as u8)
            };
            let hub = self.hub_mut(slot)?;
            hub.changed &= !1;
            let Some(port) = port else { continue };
            if forced {
                hub.retry &= !(1 << port);
            } else {
                hub.changed &= !(1 << port);
            }
            self.next_hub = slot % MAX_DEVICES as u8;
            return Some(Job::on_hub(slot, port, forced, root_port, below(port), route, now));
        }
        None
    }

    pub(crate) fn look_at_port(port: u8) -> Next {
        get_status(PortAsk::Status, port)
    }

    pub(crate) fn port_still_held(port: u8) -> Next {
        get_status(PortAsk::Held, port)
    }

    pub(crate) fn port_reset_over(port: u8) -> Next {
        get_status(PortAsk::ResetStatus, port)
    }

    pub(crate) fn port_answered(&mut self, reg: &mut Registry<'_>, j: &mut Job, ask: PortAsk, got: Result<&[u8], UsbError>) -> Result<Next, UsbError> {
        let (hub, port) = j.parent.ok_or(UsbError::NoDevice)?;
        let now = self.hc.clock().now_us();
        Ok(match ask {
            PortAsk::Status => {
                j.status = got.and_then(port_status).inspect_err(|_| j.silent = true)?;
                self.ack_or_look(reg, j, hub, port, j.status.1)?
            }
            PortAsk::Ack(rest) => self.ack_or_look(reg, j, hub, port, rest)?,
            PortAsk::Held => {
                if port_status(got?)?.0 & ST_CONNECTION == 0 {
                    return Ok(Next::Nothing);
                }
                Next::Ask(Ask::Port(PortAsk::Reset), port_request(false, REQ_SET_FEATURE, PORT_RESET, port))
            }
            PortAsk::Reset => {
                got?;
                j.reset_until_us = now + RESET_TIMEOUT_US;
                Next::Go(Step::PortReset, now + RESET_POLL_US)
            }
            PortAsk::ResetStatus => {
                j.status = port_status(got?)?;
                if j.status.1 & CH_RESET != 0 {
                    clear_feature(PortAsk::ResetAck, C_PORT_RESET, port)
                } else if now >= j.reset_until_us {
                    return Err(UsbError::Port);
                } else {
                    Next::Go(Step::PortReset, now + RESET_POLL_US)
                }
            }
            PortAsk::ResetAck => {
                let status = j.status.0;
                if status & (ST_CONNECTION | ST_ENABLE) != (ST_CONNECTION | ST_ENABLE) {
                    return Err(UsbError::Port);
                }
                j.speed = if self.device(hub).ok_or(UsbError::NoDevice)?.speed.is_super() {
                    Speed::Super
                } else if status & ST2_HIGH_SPEED != 0 {
                    Speed::High
                } else if status & ST2_LOW_SPEED != 0 {
                    Speed::Low
                } else {
                    Speed::Full
                };
                Next::Go(Step::Recover, now + RESET_RECOVERY_US)
            }
        })
    }

    /// Acknowledge the next change. With none left, act on what the port said.
    fn ack_or_look(&mut self, reg: &mut Registry<'_>, j: &Job, hub: u8, port: u8, changes: u16) -> Result<Next, UsbError> {
        let hd = self.device(hub).copied().ok_or(UsbError::NoDevice)?;
        if let Some((feature, rest)) = next_ack(hd.speed.is_super(), changes) {
            return Ok(clear_feature(PortAsk::Ack(rest), feature, port));
        }
        let (status, change) = j.status;
        let child = hd.hub.map_or(0, |h| h.children.get(port as usize - 1).copied().unwrap_or(0));
        let connected = status & ST_CONNECTION != 0;
        if !j.forced && change & CH_CONNECTION == 0 && (connected || child == 0) {
            return Ok(Next::Nothing);
        }
        if child != 0 {
            if j.forced {
                // A retry leaves an existing child alone.
                return Ok(Next::Nothing);
            }
            self.remove_device(reg, child);
        }
        if !connected {
            return Ok(Next::Nothing);
        }
        let now = self.hc.clock().now_us();
        if !self.budget.allowed(budget::key(j.root_port, j.route), now) {
            // Still in backoff: put the port back on the list and leave it alone.
            self.retry_below(hub, port);
            return Ok(Next::Nothing);
        }
        Ok(Next::Go(Step::PortDebounce, now + DEBOUNCE_US))
    }

    /// The first request to a device that is a hub, once it is configured.
    pub(crate) fn hub_first_ask(ss: bool) -> Next {
        let (dt, len) = if ss { (DT_SS_HUB, 12) } else { (DT_HUB, 16) };
        Next::Ask(Ask::Hub(HubAsk::Desc), Setup::hub_class(true, REQ_GET_DESCRIPTOR, (dt as u16) << 8, 0, len, RT_RECIP_DEVICE))
    }

    pub(crate) fn hub_answered(&mut self, j: &mut Job, ask: HubAsk, got: Result<&[u8], UsbError>) -> Result<Next, UsbError> {
        let b = got?;
        let now = self.hc.clock().now_us();
        match ask {
            HubAsk::Desc => {
                j.hub_desc = desc::parse_hub(b)?;
                let d = j.dev.as_ref().ok_or(UsbError::NoDevice)?;
                if d.speed.is_super() {
                    // Depth selects the route-string nibble this hub forwards on.
                    let depth = Setup { request_type: RT_TYPE_CLASS, request: REQ_SET_HUB_DEPTH, value: d.tier as u16, index: 0, length: 0 };
                    return Ok(Next::Ask(Ask::Hub(HubAsk::Depth), depth));
                }
                self.hub_configure(j)?;
                Ok(power(1, &j.hub_desc, now))
            }
            HubAsk::Depth => {
                self.hub_configure(j)?;
                Ok(power(1, &j.hub_desc, now))
            }
            HubAsk::Power(p) => Ok(power(p + 1, &j.hub_desc, now)),
        }
    }

    /// Tell the controller the device is a hub, and open its status pipe.
    fn hub_configure(&mut self, j: &mut Job) -> Result<(), UsbError> {
        let hd = j.hub_desc;
        let d = j.dev.as_mut().ok_or(UsbError::NoDevice)?;
        let ports = hd.ports.min(MAX_HUB_PORTS as u8);
        // Protocol 2 means a transaction translator on every port.
        self.hc.update_slot(
            d.slot,
            SlotParams {
                route: d.route,
                speed_psiv: d.speed.psiv(),
                hub: true,
                mtt: d.desc.protocol == 2,
                entries: 0,
                root_port: d.root_port,
                num_ports: ports,
                tt_slot: d.tt_slot,
                tt_port: d.tt_port,
                ttt: hd.tt_think_time(),
            },
        )?;
        let iface = d.config.interfaces().first().ok_or(UsbError::NoConfig)?;
        let ep = iface
            .endpoints()
            .iter()
            .find(|e| e.is_in() && e.transfer_type() == XFER_INTERRUPT)
            .copied()
            .ok_or(UsbError::NoConfig)?;
        let pid = self.alloc_pipe_slot().ok_or(UsbError::NoConfig)?;
        let dci = context::dci(ep.address);
        self.hc.configure_endpoints(
            d.slot,
            &[EpSpec {
                dci,
                ep_type: context::EP_TYPE_INT_IN,
                mps: ep.mps,
                burst: ep.burst,
                mult: 0,
                interval: context::interval_field(d.speed, ep.interval),
                max_esit: ep.mps as u32,
                ep: Xhci::<R, M, C>::ep_for_pipe(pid),
                streams: 0,
            }],
        )?;
        self.set_hub_pipe(pid, d.slot, dci);
        // Devices already attached changed before the status pipe was listening.
        let changed = ((1u32 << ports) - 1) << 1;
        d.hub = Some(Hub { ports, desc: hd, pipe: pid, children: [0; MAX_HUB_PORTS], changed, mps: ep.mps, armed: false, retry: 0 });
        Ok(())
    }

    pub(crate) fn hub_arm(&mut self, slot: u8) -> Result<(), UsbError> {
        let Some(h) = self.device(slot).and_then(|d| d.hub) else { return Err(UsbError::NoDevice) };
        let mps = if cfg!(feature = "canary-hub-mps") {
            self.device(slot).map_or(1, |d| {
                d.config.interfaces().first().and_then(|i| i.endpoints().first()).map_or(1, |e| e.mps)
            })
        } else {
            h.mps
        };
        let len = ((h.ports as usize + 1).div_ceil(8) as u32).min(mps as u32).max(1);
        let buf = self.hub_buf().bus_at(16 * (slot as usize - 1));
        self.hc.queue_td(
            Xhci::<R, M, C>::ep_for_pipe(h.pipe),
            TdSpec { owner: Owner::Hub(slot), tag: 0, kind: TdKind::Data { buf, len, dir_in: true } },
        )?;
        if let Some(h) = self.devices[slot as usize - 1].as_mut().and_then(|d| d.hub.as_mut()) {
            h.armed = true;
        }
        Ok(())
    }

    pub(crate) fn hub_status_done(&mut self, slot: u8, done: Done) {
        let Some(h) = self.device(slot).and_then(|d| d.hub) else { return };
        let mut bits = 0u32;
        if done.ok() {
            let hb = self.hub_buf().sub(16 * (slot as usize - 1), 16);
            self.hc.mem().from_device(hb.cpu(), 4);
            let mut b = [0u8; 4];
            hb.read_bytes(0, &mut b);
            let n = (done.actual as usize).min(4);
            for (i, byte) in b[..n].iter().enumerate() {
                bits |= (*byte as u32) << (8 * i);
            }
            // Hub bit plus this hub's ports. Higher bits are not ours.
            bits &= (1u32 << (h.ports + 1)) - 1;
        }
        if let Some(h) = self.devices[slot as usize - 1].as_mut().and_then(|d| d.hub.as_mut()) {
            h.changed |= bits;
            h.armed = false;
        }
    }
}
