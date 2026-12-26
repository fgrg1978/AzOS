// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::desc;
use super::{Device, Refusal, Standing, Usb};
use crate::admit;
use crate::class::{Registry, Scope, CLASS_VIDEO, WHOLE_DEVICE};
use crate::event::EventKind;
use crate::hw::{Clock, Memory, Regs};
use crate::MAX_DEVICES;
use crate::xhci::regs as hwregs;
use azos_devif::outcome::OK;

impl<'q, R: Regs, M: Memory, C: Clock> Usb<'q, R, M, C> {
    /// Look at a root port: what was there may have left, and what is there now waits for [`Usb::run_job`].
    pub(crate) fn root_port_event(&mut self, reg: &mut Registry<'_>, port: u8) {
        // The changes of a port under enumeration are the job's to read. It looks at the port again when it ends.
        if self.job_on_root(port) {
            return;
        }
        let st = self.hc.port_status(port);
        let ch = st.changes();
        if ch != 0 {
            self.ack_root(port, ch);
        }
        let child = self.root_dev[port as usize - 1];
        let connect_change = ch & hwregs::PORTSC_CSC != 0;
        if child != 0 && (!st.connected() || connect_change) {
            self.remove_device(reg, child);
        }
        // Enumerate only a connect still marked waiting. Change bits from our own reset are not a new connect.
        if connect_change {
            self.mark_connect(port, true);
        }
        if !st.connected() {
            self.mark_connect(port, false);
        }
    }

    /// Devices to reset leave, and their ports connect again. Enumeration begins with a port reset.
    pub(crate) fn renew_devices(&mut self, reg: &mut Registry<'_>) {
        for slot in 1..=MAX_DEVICES as u8 {
            let Some(d) = self.device(slot).filter(|d| d.renew) else { continue };
            let (root_port, hub, port) = (d.root_port, d.parent, d.port);
            let stay = d.stay(self.claim_on(slot, WHOLE_DEVICE, d.generation));
            self.remove_device(reg, slot);
            if hub == 0 {
                // What was trusted before the reset is the same device after it, if its port saw no other come.
                if self.hc.port_status(root_port).changes() & hwregs::PORTSC_CSC == 0 {
                    self.remember(stay);
                }
                self.mark_connect(root_port, true);
            } else {
                self.retry_below(hub, port);
            }
        }
    }

    /// The device in `slot` is new: tell the watchers, and offer its interfaces unless it waits for an answer.
    pub(crate) fn bind_classes(&mut self, reg: &mut Registry<'_>, slot: u8) {
        self.tell_watchers(reg, slot);
        if self.device(slot).is_some_and(|d| d.standing == Standing::Waiting) {
            self.record_each(slot, admit::Reason::AwaitingApproval, 0);
        } else {
            self.offer_interfaces(reg, slot);
        }
    }

    fn tell_watchers(&mut self, reg: &mut Registry<'_>, slot: u8) {
        let Some(d) = self.device(slot).copied() else { return };
        let speed_port = d.speed.psiv() << 8 | d.root_port as u32;
        let mut watchers = [0u8; 4];
        let mut nw = 0;
        for e in reg.iter_mut() {
            if nw == watchers.len() {
                break;
            }
            if e.rule.matches(Scope::Device, d.vid_pid(), d.desc.class, d.desc.subclass, d.desc.protocol) {
                let claim = self.claim_on(slot, WHOLE_DEVICE, d.generation);
                if matches!(e.driver.attach(claim.0, d.vid_pid(), d.triple(), speed_port), Ok(o) if o.code == OK) {
                    watchers[nw] = e.id + 1;
                    nw += 1;
                }
            }
        }
        if let Some(dev) = self.devices[slot as usize - 1].as_mut() {
            dev.watchers = watchers;
        }
    }

    pub(crate) fn offer_interfaces(&mut self, reg: &mut Registry<'_>, slot: u8) {
        let Some(d) = self.device(slot).copied() else { return };
        let contained = self.contained && !d.stayed;
        let speed_port = d.speed.psiv() << 8 | d.root_port as u32;
        let mut owner = [0u8; desc::MAX_IFACES];
        let mut undriven = 0u8;
        if !d.is_hub() {
            for (ix, i) in d.config.interfaces().iter().enumerate() {
                let triple = i.triple();
                let rows = self.admission.decide(d.root_port, (d.vid_pid() >> 16) as u16, d.vid_pid() as u16, i.class);
                let mut reason = Self::with_answer(&d, i, rows);
                if contained && reason.admitted() && !super::approval::is_keyboard(i) {
                    reason = admit::Reason::Contained;
                }
                // The answer left its record when it was given.
                let receipt = if reason == admit::Reason::Approved { 0 } else { admit::record(self.index, d.root_port, d.vid_pid(), triple, reason) };
                if !reason.admitted() {
                    self.stats.refused = self.stats.refused.saturating_add(1);
                    self.stats.last_refusal = Some(Refusal { root_port: d.root_port, vid_pid: d.vid_pid(), triple, reason, receipt });
                    continue;
                }
                for e in reg.iter_mut() {
                    if e.rule.matches(Scope::Interface, d.vid_pid(), i.class, i.subclass, i.protocol) {
                        let claim = self.claim_on(slot, i.number, d.generation);
                        if matches!(e.driver.attach(claim.0, d.vid_pid(), triple, speed_port), Ok(o) if o.code == OK) {
                            owner[ix] = e.id + 1;
                            break;
                        }
                    }
                }
                if owner[ix] == 0 {
                    undriven |= 1 << ix;
                }
            }
            // The camera driver takes the streams, and drives the control interface through them.
            let ifaces = || d.config.interfaces().iter().enumerate();
            if ifaces().any(|(ix, i)| i.class == CLASS_VIDEO && owner[ix] != 0) {
                undriven &= !ifaces().filter(|(_, i)| i.class == CLASS_VIDEO).fold(0u8, |m, (ix, _)| m | 1 << ix);
            }
        }
        if let Some(dev) = self.devices[slot as usize - 1].as_mut() {
            dev.owner = owner;
            dev.contained = contained;
            dev.undriven = undriven;
        }
    }

    /// Its watchers and drivers lose `d`. No transfer of it may still reach their memory.
    pub(super) fn tell_gone(&self, reg: &mut Registry<'_>, d: &Device) {
        for w in d.watchers.iter().filter(|w| **w != 0) {
            if let Some(e) = reg.by_id(w - 1) {
                let _ = e.driver.detach(self.claim_on(d.slot, WHOLE_DEVICE, d.generation).0);
            }
        }
        for (i, o) in d.owner.iter().enumerate().filter(|(_, o)| **o != 0) {
            if let (Some(e), Some(iface)) = (reg.by_id(o - 1), d.config.interfaces().get(i)) {
                let _ = e.driver.detach(self.claim_on(d.slot, iface.number, d.generation).0);
            }
        }
    }

    /// Remove the device, children first. Pipes finish as disconnected, drivers are told, then the slot is released.
    pub(crate) fn remove_device(&mut self, reg: &mut Registry<'_>, slot: u8) {
        let ix = slot as usize - 1;
        #[cfg(not(feature = "canary-unplug"))]
        let Some(d) = self.devices[ix].take() else { return };
        #[cfg(feature = "canary-unplug")]
        let Some(d) = self.devices[ix] else { return };
        self.drop_job_of(slot);
        self.approval_ended(&d);
        if let Some(h) = d.hub {
            self.drop_job_below(slot);
            self.budget.clear_below(d.root_port, d.route, d.tier);
            for c in h.children {
                if c != 0 {
                    self.remove_device(reg, c);
                }
            }
        }
        self.kill_pipes(slot);
        let _ = self.hc.disable_slot(slot);
        self.drain();
        self.tell_gone(reg, &d);
        self.reap_pipes(slot);
        if d.parent == 0 {
            if self.root_dev[d.root_port as usize - 1] == slot {
                self.root_dev[d.root_port as usize - 1] = 0;
            }
        } else if let Some(Some(p)) = self.devices.get_mut(d.parent as usize - 1) {
            if let Some(h) = p.hub.as_mut() {
                if let Some(c) = h.children.get_mut(d.port as usize - 1) {
                    if *c == slot {
                        *c = 0;
                    }
                }
            }
        }
        self.stats.detached = self.stats.detached.saturating_add(1);
        self.emit(EventKind::Detached, &d);
    }
}
