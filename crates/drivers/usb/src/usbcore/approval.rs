// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A device no signed row admits, on a build that asks about it (Kconfig `USB_APPROVE`). It is read as far as its name (device, BOS and configuration descriptors, maker and product, a disk's serial number) and then waits with its address and no configuration, so none of its functions works and no driver has it. A keyboard that was asked for a code first keeps its configuration and waits with no endpoint open ([`Usb::code_unanswered`]).
//! A yes is for what was read: the device is read again before it is configured, on the same address, which another device on that port does not have.

use super::desc::{InterfaceDesc, CLASS_HUB};
use super::job::{Job, Next};
use super::{Device, PipeKind, Usb, UsbError};
use crate::admit::{self, Reason};
use crate::class::{Claim, Registry, WHOLE_DEVICE};
use crate::hw::{Clock, Memory, Regs};
use crate::xhci::Xhci;
use crate::MAX_DEVICES;
use azos_devif::outcome::{GONE, NO_RESOURCE};

/// Class, subclass and protocol of a keyboard that works without its report descriptor.
const BOOT_KEYBOARD: (u8, u8, u8) = (3, 1, 1);

pub(super) fn is_keyboard(i: &InterfaceDesc) -> bool {
    (i.class, i.subclass, i.protocol) == BOOT_KEYBOARD
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Standing {
    /// The signed rows decide.
    #[default]
    ByRow,
    /// Nobody has answered.
    Waiting,
    /// Somebody said yes, and it is read again. `by` is the account's `[login.NAME]` row from 1, or 0 for the user the device made.
    Checking { by: u32 },
    /// Until it leaves its port or is reset.
    Approved { by: u32 },
    Refused,
    /// The machine has no other keyboard, or is contained, and can show a code: its keyboard goes to the gate that asks for it ([`crate::confirm`]).
    OnlyKeyboard,
}

impl Standing {
    /// `standing` in the inspect tree.
    pub fn code(self) -> u8 {
        match self {
            Standing::ByRow => 0,
            Standing::Waiting => 1,
            Standing::Checking { .. } => 2,
            Standing::Approved { .. } => 3,
            Standing::Refused => 4,
            Standing::OnlyKeyboard => 5,
        }
    }

    /// It is let in, and not by a signed row.
    pub(super) fn unlisted(self) -> bool {
        matches!(self, Standing::Approved { .. } | Standing::OnlyKeyboard)
    }
}

impl Device {
    /// It leaves its driver on the next pass and waits.
    pub(super) fn goes_back(&self) -> bool {
        self.unanswered && self.standing == Standing::OnlyKeyboard
    }
}

fn same(a: &Device, b: &Device) -> bool {
    a.desc == b.desc && a.config == b.config && a.bos == b.bos && a.manufacturer == b.manufacturer && a.product == b.product && a.serial == b.serial
}

impl<'q, R: Regs, M: Memory, C: Clock> Usb<'q, R, M, C> {
    /// Ask about a device no row admits instead of refusing it.
    pub fn set_approval(&mut self, on: bool) {
        self.approval = on;
    }

    /// Whether the machine has a keyboard that is let in, and whether it can show a code to one that is not. Said before each [`Usb::service`].
    pub fn set_keyboard(&mut self, has: bool, can_ask: bool) {
        self.keyboard = has;
        self.can_ask = can_ask;
    }

    /// Whether the machine is contained. Said before each [`Usb::service`]. No administrator can answer then, so a keyboard that waits is asked for the code, also beside another keyboard.
    pub fn set_contained(&mut self, contained: bool) {
        self.contained = contained;
    }

    /// The name of `d` in [`Usb::answer`].
    pub fn claim_of(&self, d: &Device) -> Claim {
        self.claim_on(d.slot, WHOLE_DEVICE, d.generation)
    }

    /// An administrator's word for the waiting device `claim` names, and no other: one like it, or the same one plugged in again, has another claim. The caller checked who it is.
    pub fn answer(&mut self, claim: Claim, by: u32, yes: bool) -> Result<(), u32> {
        let slot = self.claim_device(claim).filter(|_| claim.is_device_scope()).ok_or(GONE)?.slot;
        let d = self.devices[slot as usize - 1].as_mut().ok_or(GONE)?;
        if d.standing != Standing::Waiting {
            return Err(NO_RESOURCE);
        }
        d.standing = if yes { Standing::Checking { by } } else { Standing::Refused };
        // Recorded now: the device may leave before anything comes of it.
        self.record_each(slot, if yes { Reason::Approved } else { Reason::ApprovalRefused }, by);
        Ok(())
    }

    /// The gate refused the machine's only keyboard, `claim`, because nobody typed a code that no trusted screen showed: it waits for an administrator until it leaves its port.
    pub fn code_unanswered(&mut self, claim: Claim) {
        let Some(slot) = self.claim_device(claim).map(|d| d.slot) else { return };
        if let Some(d) = self.devices[slot as usize - 1].as_mut() {
            d.unanswered = d.standing == Standing::OnlyKeyboard;
        }
    }

    /// Such a keyboard loses its driver and its endpoints, so nothing more is read from it. It keeps its slot, and has a new claim: the drivers were told that the old one left.
    pub(super) fn put_back(&mut self, reg: &mut Registry<'_>) {
        for slot in 1..=MAX_DEVICES as u8 {
            let Some(d) = self.device(slot).filter(|d| d.goes_back()).copied() else { continue };
            self.kill_pipes(slot);
            let open = self.pipes.iter().filter(|p| p.kind == PipeKind::Class && p.slot == slot).fold(0u32, |m, p| m | 1 << p.dci);
            if open & 1 << 1 != 0 {
                self.hc.abort_ep(Xhci::<R, M, C>::ep0_index(slot));
            }
            if open & !0b11 != 0 {
                let _ = self.hc.drop_endpoints(slot, open);
            }
            self.drain();
            self.tell_gone(reg, &d);
            self.reap_pipes(slot);
            let generation = self.next_generation(slot);
            self.devices[slot as usize - 1] = Some(Device { generation, standing: Standing::Waiting, owner: Default::default(), watchers: Default::default(), undriven: 0, before: None, stayed: false, idle: 0, ..d });
            self.bind_classes(reg, slot);
        }
    }

    fn asks_about(&self, d: &Device, i: &InterfaceDesc) -> bool {
        self.admission.asks(d.root_port, d.desc.vendor, d.desc.product, i.class)
    }

    /// Whether `d` is the keyboard of a machine that has none, or is contained, and can ask it for a code. Where it cannot, or did in vain, `d` waits like any other device.
    fn only_keyboard(&self, d: &Device) -> bool {
        (!self.keyboard || self.contained) && self.can_ask && !d.unanswered && d.config.interfaces().iter().any(|i| is_keyboard(i) && self.asks_about(d, i))
    }

    fn must_wait(&self, d: &Device) -> bool {
        let admitted = |i: &InterfaceDesc| self.admission.decide(d.root_port, d.desc.vendor, d.desc.product, i.class).admitted();
        let all = d.config.interfaces();
        self.approval && d.desc.class != CLASS_HUB && !all.iter().any(admitted) && all.iter().any(|i| self.asks_about(d, i))
    }

    /// Everything that names the device was read, and its configuration is next. `Some`: not now.
    pub(super) fn before_configuring(&self, j: &mut Job) -> Result<Option<Next>, UsbError> {
        let Some(d) = j.dev.as_mut() else { return Err(UsbError::NoDevice) };
        if j.then.is_some() {
            return if self.device(d.slot).is_some_and(|was| same(was, d)) { Ok(None) } else { Err(UsbError::Changed) };
        }
        if !self.must_wait(d) {
            return Ok(None);
        }
        if self.only_keyboard(d) {
            d.standing = Standing::OnlyKeyboard;
            return Ok(None);
        }
        d.standing = Standing::Waiting;
        Ok(Some(Next::Done))
    }

    /// The waiting device to configure next, and what it is then.
    fn answered_device(&self) -> Option<(&Device, Standing)> {
        self.devices().find_map(|d| match d.standing {
            Standing::Checking { by } => Some((d, Standing::Approved { by })),
            Standing::Waiting if self.only_keyboard(d) => Some((d, Standing::OnlyKeyboard)),
            _ => None,
        })
    }

    pub(super) fn answer_due(&self) -> bool {
        self.answered_device().is_some()
    }

    pub(super) fn next_answer_job(&self) -> Option<Job> {
        let (d, then) = self.answered_device()?;
        Some(Job::again(d, then, self.hc.clock().now_us()))
    }

    pub(super) fn finish_answer(&mut self, reg: &mut Registry<'_>, j: Job, r: Result<(), UsbError>) {
        let (slot, then) = (j.target(), j.then.unwrap_or_default());
        let Some(d) = self.devices[slot as usize - 1].as_mut() else { return };
        d.standing = if r.is_ok() { then } else { Standing::Refused };
        match r {
            Ok(()) => self.offer_interfaces(reg, slot),
            Err(_) => self.record_each(slot, Reason::Changed, if let Standing::Approved { by } = then { by } else { 0 }),
        }
    }

    /// What the answer makes of the rows' word for interface `i`.
    pub(super) fn with_answer(d: &Device, i: &InterfaceDesc, rows: Reason) -> Reason {
        match d.standing {
            _ if !matches!(rows, Reason::NoRow | Reason::NoRows) => rows,
            Standing::Approved { .. } => Reason::Approved,
            Standing::OnlyKeyboard if is_keyboard(i) => Reason::OnlyKeyboard,
            _ => rows,
        }
    }

    /// One record for each function of the device. A yes says nothing of a function a row refuses.
    pub(super) fn record_each(&self, slot: u8, reason: Reason, by: u32) {
        let Some(d) = self.device(slot) else { return };
        for i in d.config.interfaces().iter().filter(|i| reason != Reason::Approved || self.asks_about(d, i)) {
            admit::record_by(self.index, d.root_port, d.vid_pid(), i.triple(), reason, by);
        }
    }

    pub(super) fn approval_ended(&self, d: &Device) {
        if let Standing::Checking { by } | Standing::Approved { by } = d.standing {
            admit::record_by(self.index, d.root_port, d.vid_pid(), d.triple(), Reason::ApprovalEnded, by);
        }
    }
}
