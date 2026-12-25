// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Selective suspend (Kconfig `USB_AUTOSUSPEND_MS`): a device on a root port whose drivers all said they wait for nothing but its next word stops the traffic on its port, and wakes it with that word (USB 2.0, 7.1.7.6 and 7.1.7.7; xHCI 1.2, 4.15).
//! Only one that can wake its port. What its drivers have queued stays where it is and goes on afterwards, so they notice nothing.

use super::desc::{self, Setup, REQ_SET_FEATURE};
use super::{Device, Usb};
use crate::hw::{Clock, Memory, Regs};
use crate::xhci::regs::{PLS_RESUME, PLS_U0, PLS_U3};
use crate::xhci::{Done, Owner, TdKind, TdSpec, Xhci};
use crate::MAX_DEVICES;

/// How long the port signals a resume (TDRSMDN), and the device recovers from it (TRSMRCY).
const SIGNAL_US: u64 = 20_000;
const RECOVERY_US: u64 = 10_000;
/// How long the link may take to come up, and the device to answer.
const RISE_US: u64 = 100_000;
const ANSWER_US: u64 = 1_000_000;
/// bmAttributes of a configuration that can wake its port.
const WAKES: u8 = 1 << 5;
const FEATURE_REMOTE_WAKEUP: u16 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Power {
    /// Something moved on its pipes last at `since_us`.
    On { since_us: u64 },
    /// It is asked to wake the port when it has something to say. `yes`: it will.
    Asked { tag: u32, until_us: u64, yes: bool },
    /// Its endpoints are stopped and its port sleeps.
    Suspended,
    /// The port signals the resume.
    Signal { until_us: u64 },
    /// The link comes up.
    Rising { until_us: u64 },
    /// The device recovers.
    Settling { until_us: u64 },
    /// It does not do this.
    Refused,
}

impl Power {
    /// Nothing may be queued for it.
    pub(crate) fn is_down(self) -> bool {
        matches!(self, Power::Suspended | Power::Signal { .. } | Power::Rising { .. } | Power::Settling { .. })
    }
}

/// Every interface a driver holds was said to be idle.
fn all_idle(d: &Device) -> bool {
    let held = d.owner.iter().enumerate().filter(|(_, o)| **o != 0).fold(0u8, |m, (i, _)| m | 1 << i);
    held != 0 && d.idle & held == held
}

const _: () = assert!(desc::MAX_IFACES <= 8, "one bit of `Device::idle` for each");

impl<'q, R: Regs, M: Memory, C: Clock> Usb<'q, R, M, C> {
    /// Override Kconfig `USB_AUTOSUSPEND_MS` (the host tests run both). 0: never.
    pub fn set_autosuspend_us(&mut self, us: u64) {
        self.autosuspend_us = us;
    }

    fn may_suspend(&self, d: &Device) -> bool {
        self.autosuspend_us != 0
            && d.parent == 0
            && !d.is_hub()
            && !d.renew
            && d.config.attrs & WAKES != 0
            && self.hc.as_xhci().is_some()
            && all_idle(d)
    }

    fn set_power(&mut self, slot: u8, p: Power) {
        if let Some(Some(d)) = self.devices.get_mut(slot as usize - 1) {
            d.power = p;
        }
    }

    /// A transfer of the device in `slot` was queued or ended.
    pub(crate) fn moved(&mut self, slot: u8) {
        let since_us = self.hc.clock().now_us();
        if let Some(Some(d)) = self.devices.get_mut((slot as usize).wrapping_sub(1)) {
            if matches!(d.power, Power::On { .. } | Power::Asked { .. }) {
                d.power = Power::On { since_us };
            }
        }
    }

    pub(crate) fn is_down(&self, slot: u8) -> bool {
        self.device(slot).is_some_and(|d| d.power.is_down())
    }

    /// When [`Usb::service`] has the next thing to do for this, `None` for never.
    pub fn power_due_us(&self) -> Option<u64> {
        let of = |d: &Device| match d.power {
            Power::On { since_us } => self.may_suspend(d).then_some(since_us.saturating_add(self.autosuspend_us)),
            Power::Signal { until_us } | Power::Settling { until_us } => Some(until_us),
            Power::Asked { .. } | Power::Rising { .. } => Some(self.hc.clock().now_us()),
            Power::Suspended | Power::Refused => None,
        };
        self.devices().filter_map(of).min()
    }

    /// The answer to the request [`Power::Asked`] is for.
    pub(crate) fn takes_power(&mut self, done: &Done) -> bool {
        let Some(Some(d)) = self.devices.get_mut((done.slot as usize).wrapping_sub(1)) else { return false };
        match d.power {
            Power::Asked { tag, until_us, yes: false } if tag == done.tag => {
                d.power = if done.ok() { Power::Asked { tag, until_us, yes: true } } else { Power::Refused };
                true
            }
            _ => false,
        }
    }

    pub(crate) fn power_turn(&mut self) {
        for slot in 1..=MAX_DEVICES as u8 {
            let Some(d) = self.device(slot).copied() else { continue };
            let now = self.hc.clock().now_us();
            match d.power {
                Power::On { since_us } => {
                    if self.may_suspend(&d) && now.saturating_sub(since_us) >= self.autosuspend_us {
                        self.ask_to_wake(slot, now);
                    }
                }
                Power::Asked { yes: true, .. } => self.suspend(&d),
                Power::Asked { until_us, .. } if now >= until_us => {
                    self.hc.abort_ep(Xhci::<R, M, C>::ep0_index(slot));
                    self.set_power(slot, Power::Refused);
                    self.drain();
                }
                Power::Suspended => match self.hc.port_status(d.root_port).link_state() {
                    // It has something to say.
                    PLS_RESUME => self.set_power(slot, Power::Signal { until_us: now + SIGNAL_US }),
                    PLS_U0 => self.set_power(slot, Power::Rising { until_us: now + RISE_US }),
                    _ if self.may_suspend(&d) && !self.asks_below(slot) => {}
                    _ if d.speed.is_super() => self.rise(&d, now),
                    _ => {
                        self.hc.port_link(d.root_port, PLS_RESUME);
                        self.set_power(slot, Power::Signal { until_us: now + SIGNAL_US });
                    }
                },
                Power::Signal { until_us } if now >= until_us => self.rise(&d, now),
                Power::Rising { until_us } => {
                    if self.hc.port_status(d.root_port).link_state() == PLS_U0 {
                        self.set_power(slot, Power::Settling { until_us: now + RECOVERY_US });
                    } else if now >= until_us {
                        // It does not come back by itself. A reset brings it, and it is not tried again.
                        if let Some(Some(d)) = self.devices.get_mut(slot as usize - 1) {
                            (d.power, d.renew) = (Power::Refused, true);
                        }
                    }
                }
                Power::Settling { until_us } if now >= until_us => {
                    self.hc.resume_slot(slot);
                    self.set_power(slot, Power::On { since_us: now });
                    self.stats.resumed = self.stats.resumed.saturating_add(1);
                }
                _ => {}
            }
        }
    }

    fn rise(&mut self, d: &Device, now: u64) {
        self.hc.port_link(d.root_port, PLS_U0);
        self.set_power(d.slot, Power::Rising { until_us: now + RISE_US });
    }

    fn ask_to_wake(&mut self, slot: u8, now: u64) {
        self.seq = self.seq.wrapping_add(1);
        let tag = self.seq;
        let setup = Setup { request_type: 0, request: REQ_SET_FEATURE, value: FEATURE_REMOTE_WAKEUP, index: 0, length: 0 };
        let kind = TdKind::Control { setup: setup.to_bytes(), buf: 0, len: 0, dir_in: false };
        let asked = self.hc.queue_td(Xhci::<R, M, C>::ep0_index(slot), TdSpec { owner: Owner::Core, tag, kind });
        self.set_power(slot, if asked.is_ok() { Power::Asked { tag, until_us: now + ANSWER_US, yes: false } } else { Power::On { since_us: now } });
    }

    fn suspend(&mut self, d: &Device) {
        if !self.may_suspend(d) || self.asks_below(d.slot) {
            return self.moved(d.slot);
        }
        self.hc.pause_slot(d.slot);
        // What it said while its endpoints stopped counts: `moved` then put it back on.
        self.drain();
        if self.device(d.slot).is_none_or(|n| n.power != d.power) {
            return self.hc.resume_slot(d.slot);
        }
        self.hc.port_link(d.root_port, PLS_U3);
        self.set_power(d.slot, Power::Suspended);
        self.stats.suspended = self.stats.suspended.saturating_add(1);
    }
}
