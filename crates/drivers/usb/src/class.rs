// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Class-driver interface: [`UsbClass`] (the driver) and [`UsbDevice`] (one
//! claim), the same IDL in the kernel or in ring 3. The driver holds only the
//! interface it claimed.
//!
//! A claim is `slot << 40 | interface << 32 | generation`. Generation counts
//! enumerations of the slot, so a claim kept past unplug names nothing.
//! Interface `0xff` ([`WHOLE_DEVICE`]) may only read descriptors. Data moves
//! on the pipe rings ([`crate::usbcore::pipe`]), not through these calls.

use azos_devif::Out;
use azos_idl::azos_interface;

use crate::hw::Memory;
use crate::MAX_CLASS_DRIVERS;

pub mod cdc;
pub mod msc;
pub mod net;
pub mod smsc95xx;
#[cfg(feature = "uvc")]
pub mod uvc;

/// The interface id of [`UsbClass`] (ASCII "USBC").
pub const USB_CLASS_ID: u32 = 0x5553_4243;
/// The interface id of [`UsbDevice`] (ASCII "USBD").
pub const USB_DEVICE_ID: u32 = 0x5553_4244;

/// The interface number of a device-scope claim.
pub const WHOLE_DEVICE: u8 = 0xff;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Claim(pub u64);

impl Claim {
    pub const fn new(slot: u8, iface: u8, generation: u32) -> Claim {
        let generation = if cfg!(feature = "canary-gen-u16") { generation as u16 as u32 } else { generation };
        Claim((slot as u64) << 40 | (iface as u64) << 32 | generation as u64)
    }
    pub const fn slot(self) -> u8 {
        (self.0 >> 40) as u8
    }
    pub const fn iface(self) -> u8 {
        (self.0 >> 32) as u8
    }
    pub const fn generation(self) -> u32 {
        self.0 as u32
    }
    pub const fn is_device_scope(self) -> bool {
        self.iface() == WHOLE_DEVICE
    }
}

/// What a class driver serves. `attach` returning anything but `OK` declines, and the next matching driver is asked.
#[azos_interface(id = 0x5553_4243, level = 1)]
pub trait UsbClass {
    /// A matching device or interface appeared. `vid_pid` is `vendor << 16 | product`,
    /// `triple` is `c << 16 | s << 8 | p` (interface, or the device descriptor at
    /// device scope), `speed_port` is `speed << 8 | root port` (slot-context speeds:
    /// 1 full, 2 low, 3 high, 4 super, 5 super plus). `OK` takes the claim.
    fn attach(&mut self, claim: u64, vid_pid: u32, triple: u32, speed_port: u32) -> Out<u32>;
    /// The device is gone or its configuration changed. Outstanding transfers completed as disconnected; close the pipes and drop the claim.
    fn detach(&mut self, claim: u64) -> Out<u32>;
}

/// What the core serves for one claim. `READ` observes; `EXEC` opens and closes pipes.
#[azos_interface(id = 0x5553_4244, level = 1)]
pub trait UsbDevice {
    /// 0 `vendor << 16 | product`, 1 `class << 16 | subclass << 8 | protocol`
    /// (device descriptor at device scope), 2 speed, 3 `bcdUSB << 16 | bcdDevice`,
    /// 4 endpoint count, 5 interface number, 6 the alternate setting the endpoints
    /// belong to (0, or the first setting that has endpoints when 0 has none;
    /// select it with SET_INTERFACE before a pipe).
    #[idempotent]
    fn info(&self, what: u32) -> Out<u64>;
    /// Endpoint `index` of the claimed interface: `address | attributes << 8 |
    /// max packet << 16 | interval << 32 | burst << 40`.
    #[idempotent]
    fn endpoint(&self, index: u32) -> Out<u64>;
    /// Open a pipe on endpoint `ep` (address, bit 7 = IN; 0 is control). Bits 15:8
    /// are the alternate setting (0: the interface table, [`info`](UsbDevice::info) 6).
    /// Returns the pipe number; the driver then takes that pipe's ring ends.
    fn pipe_open(&mut self, ep: u32) -> Out<u32>;
    /// Close one of the claim's pipes. Transfers still queued are dropped.
    fn pipe_close(&mut self, pipe: u32) -> Out<u32>;
    /// Strike the device's physical port. Strikes survive replug and, repeated, ignore the port.
    /// 1 if the port is now ignored, 0 if not (or `USB_FAULT_BAN` is off). A device-scope claim is refused.
    fn misbehaved(&mut self) -> Out<u32>;
}

/// Facts an admission rule reads before a driver binds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceFacts {
    pub root_port: u8,
    /// Hubs between the device and the root port.
    pub tier: u8,
    /// Another interface of the device has a class the caller listed as
    /// conflicting.
    pub composite_conflict: bool,
}

/// Session, DMA memory and admission facts besides the pipes. `Usb` hosts a kernel driver, `ring3::Port` a ring-3 one.
pub trait Host<'q> {
    type Mem: Memory;
    type Session<'a>: UsbDevice
    where
        Self: 'a;
    fn session(&mut self, claim: Claim) -> Self::Session<'_>;
    fn mem(&self) -> &Self::Mem;
    /// The highest bus address the controller reaches.
    fn dma_mask(&self) -> u64;
    /// The device behind `claim`, if it is still the one the claim names.
    fn facts(&self, claim: Claim, conflicting: fn(u8) -> bool) -> Option<DeviceFacts>;
}

/// A strike owed on [`UsbDevice::misbehaved`]. Noted where the driver drops the device (often with no session); paid on the next turn that has one.
#[derive(Clone, Copy, Debug, Default)]
pub struct Owed(Option<Claim>);

impl Owed {
    pub const fn none() -> Self {
        Owed(None)
    }
    /// The device behind `claim` broke the driver's contract.
    pub fn note(&mut self, claim: Option<Claim>) {
        if !cfg!(feature = "canary-give-up-uncharged") {
            self.0 = claim;
        }
    }
    /// The claim to charge, once.
    pub fn take(&mut self) -> Option<Claim> {
        self.0.take()
    }
    /// Charge the port of `dev`'s claim, if a strike is owed.
    pub fn pay(&mut self, dev: &mut dyn UsbDevice) {
        if self.0.take().is_some() {
            let _ = dev.misbehaved();
        }
    }
}

/// Whole devices (a watcher; many may attach) or one interface (one driver owns it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Device,
    Interface,
}

/// The ids a driver answers to. `None` matches anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Match {
    pub scope: Scope,
    pub vid_pid: Option<u32>,
    pub class: Option<u8>,
    pub subclass: Option<u8>,
    pub protocol: Option<u8>,
}

impl Match {
    /// Every device (a watcher).
    pub const fn every_device() -> Match {
        Match { scope: Scope::Device, vid_pid: None, class: None, subclass: None, protocol: None }
    }
    /// Interfaces of class `class`.
    pub const fn interface_class(class: u8) -> Match {
        Match { scope: Scope::Interface, vid_pid: None, class: Some(class), subclass: None, protocol: None }
    }
    pub fn matches(&self, scope: Scope, vid_pid: u32, class: u8, subclass: u8, protocol: u8) -> bool {
        self.scope == scope
            && self.vid_pid.is_none_or(|v| v == vid_pid)
            && self.class.is_none_or(|c| c == class)
            && self.subclass.is_none_or(|s| s == subclass)
            && self.protocol.is_none_or(|p| p == protocol)
    }
}

/// Registered class drivers, in registration order. Lent to [`crate::usbcore::Usb::service`] for the call.
pub struct Registry<'d> {
    entries: [Option<Entry<'d>>; MAX_CLASS_DRIVERS],
}

pub(crate) struct Entry<'d> {
    pub id: u8,
    pub rule: Match,
    pub driver: &'d mut dyn UsbClassCall,
}

/// No room for another class driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryFull;

impl<'d> Registry<'d> {
    pub fn new() -> Registry<'d> {
        Registry { entries: [const { None }; MAX_CLASS_DRIVERS] }
    }

    /// Register `driver` under `id`, unique in this registry. The core remembers an interface's driver by it.
    pub fn register(&mut self, id: u8, rule: Match, driver: &'d mut dyn UsbClassCall) -> Result<(), RegistryFull> {
        let slot = self.entries.iter_mut().find(|e| e.is_none()).ok_or(RegistryFull)?;
        *slot = Some(Entry { id, rule, driver });
        Ok(())
    }

    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = &mut Entry<'d>> {
        self.entries.iter_mut().flatten()
    }

    pub(crate) fn by_id(&mut self, id: u8) -> Option<&mut Entry<'d>> {
        self.entries.iter_mut().flatten().find(|e| e.id == id)
    }
}

impl Default for Registry<'_> {
    fn default() -> Self {
        Registry::new()
    }
}
