// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Class-driver IDL, kernel or ring 3. The driver holds only the interface it claimed.
//! A claim is `controller generation << 56 | controller << 48 | slot << 40 | interface << 32 | device generation`. A stale generation names nothing.
//! [`WHOLE_DEVICE`] (`0xff`) may only read descriptors. Data moves on the pipe rings, not these calls.

use azos_devif::Out;
use azos_idl::azos_interface;

use crate::hw::Memory;
use crate::usbcore::Text;
use crate::MAX_CLASS_DRIVERS;

pub mod cdc;
pub mod msc;
pub mod net;
pub mod smsc95xx;
#[cfg(feature = "uvc")]
pub mod uvc;

/// The interface class of a camera (USB Video Class).
pub const CLASS_VIDEO: u8 = 0x0e;

/// [`UsbClass`] id, ASCII "USBC".
pub const USB_CLASS_ID: u32 = 0x5553_4243;
/// [`UsbDevice`] id, ASCII "USBD".
pub const USB_DEVICE_ID: u32 = 0x5553_4244;

pub const WHOLE_DEVICE: u8 = 0xff;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Claim(pub u64);

impl Claim {
    /// On the first controller, as it first came up. See [`Claim::on`].
    pub const fn new(slot: u8, iface: u8, generation: u32) -> Claim {
        let generation = if cfg!(feature = "canary-gen-u16") { generation as u16 as u32 } else { generation };
        Claim((slot as u64) << 40 | (iface as u64) << 32 | generation as u64).on(0, 1)
    }
    /// The same claim on controller `index`, which is the `generation`th there (never 0).
    pub const fn on(self, index: u8, generation: u8) -> Claim {
        Claim(self.0 & 0x0000_ffff_ffff_ffff | (index as u64) << 48 | (generation as u64) << 56)
    }
    pub const fn controller(self) -> u8 {
        (self.0 >> 48) as u8
    }
    /// Both are claims on one device.
    pub const fn same_device(self, other: Claim) -> bool {
        const IFACE: u64 = 0xff << 32;
        self.0 & !IFACE == other.0 & !IFACE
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

/// `attach` other than `OK` declines, and the next matching driver is asked.
#[azos_interface(id = 0x5553_4243, level = 1)]
pub trait UsbClass {
    /// `vid_pid` is `vendor << 16 | product`. `triple` is `c << 16 | s << 8 | p` (interface, or the device descriptor at device scope).
    /// `speed_port` is `speed << 8 | root port` (slot-context speeds: 1 full, 2 low, 3 high, 4 super, 5 super plus). `OK` takes the claim.
    fn attach(&mut self, claim: u64, vid_pid: u32, triple: u32, speed_port: u32) -> Out<u32>;
    /// The device is gone, or its configuration changed. Outstanding transfers completed as disconnected. Close the pipes and drop the claim.
    fn detach(&mut self, claim: u64) -> Out<u32>;
}

/// One claim, served by the core. `READ` observes. `EXEC` opens and closes pipes.
#[azos_interface(id = 0x5553_4244, level = 2)]
pub trait UsbDevice {
    /// 0 `vendor << 16 | product`, 1 `class << 16 | subclass << 8 | protocol` (device descriptor at device scope), 2 speed, 3 `bcdUSB << 16 | bcdDevice`.
    /// 8 where it is plugged in: `root port | route << 8`, the route as in [`DeviceFacts::route`].
    /// 10 what the signed row that admitted the interface asks of its driver: bit 0, drive a disk as Bulk-Only.
    /// 4 endpoint count, 5 interface number, 6 the alternate setting the endpoints belong to (0, or the first with endpoints when 0 has none; SET_INTERFACE before a pipe).
    #[idempotent]
    fn info(&self, what: u32) -> Out<u64>;
    /// Endpoint `index` (bits 15:8 the alternate, 0 the interface table): `address | attributes << 8 | max packet << 16 | interval << 32 | burst << 40 | streams << 48 | usage << 56`.
    /// The device has `2^streams` streams there (0: none). `usage`: [`crate::usbcore::desc::EndpointDesc::usage`].
    #[idempotent]
    fn endpoint(&self, index: u32) -> Out<u64>;
    /// Open endpoint `ep` (address, bit 7 = IN; 0 is control). Bits 15:8 are the alternate (0: the interface table, [`info`](UsbDevice::info) 6). Bits 31:16: how many streams the pipe carries (a bulk endpoint of USB 3; 0: none), `UNSUPPORTED` when the device or the controller has fewer. Returns the pipe number; the driver then takes that pipe's ring ends.
    fn pipe_open(&mut self, ep: u32) -> Out<u32>;
    /// Close one pipe of this claim. Transfers still queued are dropped.
    /// `FAULT`: the controller did not confirm the stop. The pipe is closed, but its buffers may still be written: neither free them nor use them again.
    fn pipe_close(&mut self, pipe: u32) -> Out<u32>;
    /// The driver gives up on the device: a strike against its physical port, and a reset of the device in the next pass, a few times at most ([`crate::usbcore::Usb::start_over`]). Strikes survive replug. Enough of them ignore the port.
    /// 1 when the port is now ignored, otherwise 0. Also 0 when `USB_FAULT_BAN` is off. A device-scope claim is refused.
    fn misbehaved(&mut self) -> Out<u32>;
    /// End the transfer on `stream` of a pipe with streams. It completes, as stopped unless it had finished. The other streams go on.
    fn stream_cancel(&mut self, pipe: u32, stream: u32) -> Out<u32>;
    /// `on` 1: the driver waits for nothing but the device's next word on this interface, so the device may be suspended (`USB_AUTOSUSPEND_MS`) with what is queued left as it is. 0, as an interface begins: it may not.
    fn idle(&mut self, on: u32) -> Out<u32>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceFacts {
    pub root_port: u8,
    /// Hubs between the device and the root port.
    pub tier: u8,
    /// Another interface has a class the caller listed as conflicting.
    pub composite_conflict: bool,
    /// What the device was before a reset, its own or the controller's, when it never left its root port and has the same functions. Behind a hub nobody can tell, so never there.
    pub before: Option<Claim>,
    /// The hub ports between the root port and the device, four bits each, the first lowest.
    pub route: u32,
    /// [`crate::usbcore::Device::serial`].
    pub serial: Text,
    /// A signed row names its vendor, its product and this interface's class.
    pub named: bool,
    /// No signed row admits it: an administrator approved it, or it is a keyboard on a machine that has no other.
    pub unlisted: bool,
    /// An administrator approved it.
    pub approved: bool,
    /// It came while the machine was contained.
    pub contained: bool,
}

/// Session, DMA memory, and admission, aside from the pipes. `Usb` hosts a kernel driver. `ring3::Port` hosts a ring-3 one.
pub trait Host<'q> {
    type Mem: Memory;
    type Session<'a>: UsbDevice
    where
        Self: 'a;
    fn session(&mut self, claim: Claim) -> Self::Session<'_>;
    /// Memory the controller of `claim` reaches.
    fn mem(&self, claim: Claim) -> &Self::Mem;
    /// Highest bus address the controller can reach.
    fn dma_mask(&self) -> u64;
    /// The device behind `claim`, when that claim still names it.
    fn facts(&self, claim: Claim, conflicting: fn(u8) -> bool) -> Option<DeviceFacts>;
    /// `claim` is on this host's controller.
    fn drives(&self, claim: Claim) -> bool;
}

/// The controllers under a class driver that takes devices of any. Each call goes to the one `claim` is on.
pub trait Controllers {
    /// Run `f` on the device behind `claim`. `false`: its controller is gone.
    fn with(&mut self, claim: Claim, f: &mut dyn FnMut(&mut dyn UsbDevice)) -> bool;
    /// [`crate::usbcore::Usb::start_over`].
    fn start_over(&mut self, claim: Claim) -> bool;
    /// [`Host::facts`].
    fn facts(&self, claim: Claim, conflicting: fn(u8) -> bool) -> Option<DeviceFacts>;
    /// The memory its DMA reaches.
    fn mem(&self, claim: Claim) -> Option<&dyn Memory>;
}

/// A strike owed to [`UsbDevice::misbehaved`]. Noted where the driver drops the device, often with no session. Paid on the next turn that has one.
#[derive(Clone, Copy, Debug, Default)]
pub struct Owed(Option<Claim>);

impl Owed {
    pub const fn none() -> Self {
        Owed(None)
    }
    pub fn note(&mut self, claim: Option<Claim>) {
        if !cfg!(feature = "canary-give-up-uncharged") {
            self.0 = claim;
        }
    }
    pub fn take(&mut self) -> Option<Claim> {
        self.0.take()
    }
    pub fn pay(&mut self, dev: &mut dyn UsbDevice) {
        if self.0.take().is_some() {
            let _ = dev.misbehaved();
        }
    }
}

/// Device scope is a watcher: many may attach. Interface scope has one owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Device,
    Interface,
}

/// Ids a driver answers to. `None` matches any value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Match {
    pub scope: Scope,
    pub vid_pid: Option<u32>,
    pub class: Option<u8>,
    pub subclass: Option<u8>,
    pub protocol: Option<u8>,
}

impl Match {
    pub const fn every_device() -> Match {
        Match { scope: Scope::Device, vid_pid: None, class: None, subclass: None, protocol: None }
    }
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

/// Class drivers in registration order. Lent to [`crate::usbcore::Usb::service`] for the call.
pub struct Registry<'d> {
    entries: [Option<Entry<'d>>; MAX_CLASS_DRIVERS],
}

pub(crate) struct Entry<'d> {
    pub id: u8,
    pub rule: Match,
    pub driver: &'d mut dyn UsbClassCall,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryFull;

impl<'d> Registry<'d> {
    pub fn new() -> Registry<'d> {
        Registry { entries: [const { None }; MAX_CLASS_DRIVERS] }
    }

    /// `id` is unique in this registry. The core remembers an interface's driver by it.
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
