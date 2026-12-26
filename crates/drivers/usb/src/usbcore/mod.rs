// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A device is a slot plus a generation ([`Claim`]), never a pointer. Removing a hub removes its children first. A reset drops every device as an unplug and enumerates again, so it returns with a new generation.
//! A claim opens only its interface's endpoints and may send only the requests [`Usb::control_allowed`] names. SET_CONFIGURATION and SET_ADDRESS stay with the core.

mod approval;
pub mod desc;
pub mod budget;
mod enumerate;
pub mod hc;
mod hub;
mod job;
pub mod pipe;
mod power;

use azos_devif::outcome::{BAD_ARGUMENT, BUSY, DENIED, FAULT, GONE, NO_RESOURCE, OK, UNSUPPORTED};
use azos_devif::Out;
use azos_rings::Producer;

use crate::admit::{self, Admission};
use crate::class::{Controllers, Claim, DeviceFacts, Host, Registry, UsbDevice, WHOLE_DEVICE};
use crate::event::{EventKind, UsbEvent, EVENT_DEPTH};
use crate::hw::{Clock, DmaBuf, Memory, Regs};
use crate::xhci::regs as hwregs;
use crate::xhci::trb::cc;
use crate::xhci::{self, Done, EpSpec, HcEvent, Owner, Speed, TdKind, TdSpec, Xhci};
pub use approval::Standing;
use hc::Hc;
use crate::{MAX_DEVICES, MAX_PIPES, PIPE_DEPTH};
use desc::{
    Bos, ConfigDesc, DescError, DeviceDesc, HubDesc, Setup, MAX_IFACES, RT_RECIP_ENDPOINT, RT_RECIP_INTERFACE,
    XFER_BULK, XFER_INTERRUPT, XFER_ISOCH,
};
use pipe::{Completion, CoreEnd, Dir, PipeRings, Status, Transfer};

/// Hub tiers below the root: the route string holds five nibbles.
pub const MAX_TIERS: usize = 5;
/// Ports of a hub the core drives (a route string nibble is 4 bits).
pub const MAX_HUB_PORTS: usize = 15;

const CONTROL_TIMEOUT_US: u64 = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsbError {
    Hc(xhci::Error),
    /// Controller completion code from the control transfer.
    Transfer(u8),
    Stall,
    Desc(DescError),
    /// No such device, or it is gone.
    NoDevice,
    /// A hub is more than [`MAX_TIERS`] below the root.
    TooDeep,
    /// The device has no configuration, or none the core can use.
    NoConfig,
    /// The port did not reset or did not stay connected.
    Port,
    Timeout,
    /// An approved device is not what it was when it was asked about.
    Changed,
}

impl From<xhci::Error> for UsbError {
    fn from(e: xhci::Error) -> UsbError {
        UsbError::Hc(e)
    }
}

impl From<DescError> for UsbError {
    fn from(e: DescError) -> UsbError {
        UsbError::Desc(e)
    }
}

/// ASCII taken from a string descriptor. Fixed capacity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Text {
    bytes: [u8; Text::ROOM],
    len: u8,
}

impl Text {
    pub const ROOM: usize = 24;
    pub const EMPTY: Text = Text { bytes: [0; Text::ROOM], len: 0 };
    pub(crate) fn from_ascii(b: &[u8]) -> Text {
        let mut t = Text::EMPTY;
        let n = b.len().min(t.bytes.len());
        t.bytes[..n].copy_from_slice(&b[..n]);
        t.len = n as u8;
        t
    }
    pub fn as_str(&self) -> &str {
        // `desc::string_ascii` stores only printable ASCII.
        core::str::from_utf8(&self.bytes[..self.len as usize]).unwrap_or("")
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Hub {
    pub ports: u8,
    pub desc: HubDesc,
    /// Pipe-table slot of the status-change endpoint.
    pub pipe: u8,
    /// Slot of the device on each port (0: none).
    pub children: [u8; MAX_HUB_PORTS],
    /// Status-change bits not yet handled (bit 0: the hub, bit n: port n).
    pub changed: u32,
    /// Packet size of the status-change endpoint.
    pub mps: u16,
    /// A transfer is already queued on the status-change endpoint.
    pub armed: bool,
    /// Ports the failure budget held back, looked at again next turn (bit n: port n).
    pub retry: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct Device {
    pub slot: u8,
    pub generation: u32,
    pub speed: Speed,
    pub root_port: u8,
    /// Hub above this device, or 0 on a root port. `port` is the port number there.
    pub parent: u8,
    pub port: u8,
    /// Hubs between the device and the root (0: on a root port).
    pub tier: u8,
    pub route: u32,
    pub tt_slot: u8,
    pub tt_port: u8,
    pub desc: DeviceDesc,
    pub config: ConfigDesc,
    pub bos: Option<Bos>,
    pub product: Text,
    pub manufacturer: Text,
    /// The end of a disk's serial number, where two of one make differ. Asked of nothing but disks.
    pub serial: Text,
    pub hub: Option<Hub>,
    /// Registry id + 1 of the driver that holds interface `i`; 0: none.
    pub(crate) owner: [u8; MAX_IFACES],
    /// Interfaces the rows admit and no driver took, by index, until [`Usb::take_undriven`] gives them out.
    pub(crate) undriven: u8,
    /// Registry ids + 1 of the watchers attached to the device.
    pub(crate) watchers: [u8; 4],
    /// [`DeviceFacts::before`].
    pub(crate) before: Option<Claim>,
    pub(crate) standing: Standing,
    /// Nobody typed the code of this keyboard, and no trusted screen showed it: an administrator is asked ([`Usb::code_unanswered`]).
    pub(crate) unanswered: bool,
    /// [`DeviceFacts::contained`].
    pub(crate) contained: bool,
    /// It worked before a reset that it stayed plugged in over, with the functions it has now, and had not come under containment.
    pub(crate) stayed: bool,
    /// Its driver gave up on it, and the next pass resets it.
    pub(crate) renew: bool,
    /// Interfaces whose driver said it waits for nothing but the device's next word, by index.
    pub(crate) idle: u8,
    pub(crate) power: power::Power,
}

impl Device {
    /// Vendor in the high 16 bits, product in the low 16.
    pub fn vid_pid(&self) -> u32 {
        (self.desc.vendor as u32) << 16 | self.desc.product as u32
    }
    /// Class, subclass, then protocol, one byte each from the top.
    pub fn triple(&self) -> u32 {
        (self.desc.class as u32) << 16 | (self.desc.subclass as u32) << 8 | self.desc.protocol as u32
    }
    pub fn is_hub(&self) -> bool {
        self.hub.is_some()
    }
    /// Class, subclass and protocol of each interface.
    fn functions(&self) -> [u32; MAX_IFACES] {
        let mut all = [0; MAX_IFACES];
        all.iter_mut().zip(self.config.interfaces()).for_each(|(f, i)| *f = i.triple());
        all
    }
    /// What is remembered of it over a reset. `claim` names all of it.
    fn stay(&self, claim: Claim) -> Stay {
        let worked = !self.contained && self.owner != [0; MAX_IFACES];
        Stay { port: self.root_port, claim, vid_pid: self.vid_pid(), functions: self.functions(), worked, back: false }
    }
    /// [`DeviceFacts::before`].
    pub fn was(&self) -> Option<Claim> {
        self.before
    }
    pub fn standing(&self) -> Standing {
        self.standing
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PipeKind {
    Free,
    /// Hub status-change pipe. The core owns it.
    Hub,
    Class,
}

struct Pipe<'q> {
    kind: PipeKind,
    slot: u8,
    dci: u8,
    ep_addr: u8,
    claim: Claim,
    end: Option<CoreEnd<'q>>,
    /// Taken off the ring, waiting because the controller had no room.
    held: Option<Transfer>,
    inflight: u8,
    dead: bool,
    /// An isochronous IN endpoint: each transfer is one service interval.
    isoch: bool,
    /// Each transfer names its stream.
    streams: bool,
}

impl Pipe<'_> {
    /// Its driver queued a transfer the core can take now.
    fn asks(&self) -> bool {
        let Some(end) = self.end.as_ref().filter(|_| self.kind == PipeKind::Class && !self.dead && self.held.is_none()) else { return false };
        !end.rings.sq.is_empty() && end.rings.cq.len() + (self.inflight as usize) < PIPE_DEPTH
    }
}

impl<'q> Pipe<'q> {
    const FREE: Pipe<'q> = Pipe {
        kind: PipeKind::Free,
        slot: 0,
        dci: 0,
        ep_addr: 0,
        claim: Claim(0),
        end: None,
        held: None,
        inflight: 0,
        dead: false,
        isoch: false,
        streams: false,
    };
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub enumerated: u32,
    pub failed: u32,
    pub detached: u32,
    /// Hot-plug events dropped because the queue was not drained.
    pub events_lost: u32,
    /// Completions that did not fit a pipe's ring (the driver exceeded the depth).
    pub completions_lost: u32,
    /// Interfaces the admission rows refused to every class driver.
    pub refused: u32,
    /// Devices a class driver reported for breaking its contract.
    pub misbehaved: u32,
    pub last_refusal: Option<Refusal>,
    /// Devices put to sleep, and woken, by selective suspend.
    pub suspended: u32,
    pub resumed: u32,
}

/// The newest interface that was not let in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub root_port: u8,
    pub vid_pid: u32,
    pub triple: u32,
    pub reason: admit::Reason,
    /// Id of the admission record, or 0 if nothing stored it.
    pub receipt: u64,
}

/// An interface the rows admit and no class driver took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Undriven {
    pub root_port: u8,
    pub vid_pid: u32,
    pub triple: u32,
}

const NO_EVENT: Option<UsbEvent> = None;

/// A device on a root port when the controller, or the device alone, was reset. The port tells whether it ever left.
#[derive(Clone, Copy)]
pub(crate) struct Stay {
    port: u8,
    claim: Claim,
    vid_pid: u32,
    /// [`Device::functions`]. One that comes back with others is another device.
    functions: [u32; MAX_IFACES],
    /// A driver had one of them, and it had not come under containment.
    worked: bool,
    /// Its port was connected again after the reset.
    back: bool,
}

/// Longest a device may be out of sight in a reset of the controller. Nobody swaps one that fast.
const STAY_US: u64 = 500_000;

pub struct Usb<'q, R: Regs, M: Memory, C: Clock> {
    pub(crate) hc: Hc<R, M, C>,
    /// This controller in a [`Claim`], and in the pipe numbers: its first is `index * MAX_PIPES`.
    pub(crate) index: u8,
    hc_generation: u8,
    pub(crate) devices: [Option<Device>; MAX_DEVICES],
    generations: [u32; MAX_DEVICES],
    pipes: [Pipe<'q>; MAX_PIPES],
    rings: &'q [PipeRings; MAX_PIPES],
    events: Producer<'q, UsbEvent, EVENT_DEPTH>,
    held_events: [Option<UsbEvent>; 8],
    /// Root ports with a change still to handle (bit n-1 is port n).
    root_pending: [u64; 4],
    /// Root ports with a connection not yet enumerated. A reset's own change events must not start another.
    root_connect: [u64; 4],
    /// The enumeration under way, and where the search for the next one starts.
    job: Option<job::Job>,
    next_port: u8,
    next_hub: u8,
    hubs_first: bool,
    /// Slot of the device on each root port.
    root_dev: [u8; 255],
    stays: [Option<Stay>; MAX_DEVICES],
    /// After a reset: until when the ports in `stays` may come back. No port is looked at before.
    stays_until_us: Option<u64>,
    found: bool,
    /// [`Hc::events_read`] as the last [`Usb::service`] began.
    read_before: u32,
    ctl: DmaBuf,
    hubbuf: DmaBuf,
    seq: u32,
    pub(crate) stats: Stats,
    admission: Admission,
    /// [`Usb::set_approval`]. Off, a device no row admits is refused.
    approval: bool,
    /// [`Usb::set_keyboard`].
    keyboard: bool,
    can_ask: bool,
    /// [`Usb::set_contained`].
    contained: bool,
    budget: budget::PortBudget,
    /// `USB_AUTOSUSPEND_MS`. 0: never.
    autosuspend_us: u64,
}

impl<'q, R: Regs, M: Memory, C: Clock> Usb<'q, R, M, C> {
    /// A core over a controller that is already running. Connected ports are scanned on the first [`Usb::service`].
    pub fn new(
        hc: Xhci<R, M, C>,
        rings: &'q [PipeRings; MAX_PIPES],
        events: Producer<'q, UsbEvent, EVENT_DEPTH>,
    ) -> Result<Self, UsbError> {
        let mut slot = core::mem::MaybeUninit::<Self>::uninit();
        Self::init(&mut slot, hc, rings, events)?;
        // SAFETY: `init` returned `Ok`, so it wrote every field.
        Ok(unsafe { slot.assume_init() })
    }

    /// [`Usb::new`] in place. About 37 KB at the default limits, and it grows with `USB_MAX_DEVICES`, so it must not be built on the caller's stack.
    pub fn init<'a>(
        slot: &'a mut core::mem::MaybeUninit<Self>,
        hc: Xhci<R, M, C>,
        rings: &'q [PipeRings; MAX_PIPES],
        events: Producer<'q, UsbEvent, EVENT_DEPTH>,
    ) -> Result<&'a mut Self, UsbError> {
        // SAFETY: a valid, aligned slot for the one field.
        unsafe { core::ptr::addr_of_mut!((*slot.as_mut_ptr()).hc).write(Hc::from_xhci(hc)) };
        Self::init_rest(slot, rings, events)
    }

    /// [`Usb::init`] with the controller also started in place ([`Xhci::init`]), so neither object lands on the caller's stack.
    #[expect(clippy::too_many_arguments, reason = "in-place startup takes the controller resources and its destination slot")]
    pub fn init_controller<'a>(
        slot: &'a mut core::mem::MaybeUninit<Self>,
        regs: R,
        window: usize,
        mem: M,
        clock: C,
        dma_mask: u64,
        irq: bool,
        rings: &'q [PipeRings; MAX_PIPES],
        events: Producer<'q, UsbEvent, EVENT_DEPTH>,
    ) -> Result<&'a mut Self, UsbError> {
        Hc::init_xhci(Self::hc_slot(slot), regs, window, mem, clock, dma_mask, irq)?;
        Self::init_rest(slot, rings, events)
    }

    #[cfg(feature = "dwc2")]
    pub fn init_dwc2<'a>(
        slot: &'a mut core::mem::MaybeUninit<Self>,
        regs: R,
        mem: M,
        clock: C,
        dma_mask: u64,
        rings: &'q [PipeRings; MAX_PIPES],
        events: Producer<'q, UsbEvent, EVENT_DEPTH>,
    ) -> Result<&'a mut Self, UsbError> {
        Hc::init_dwc2(Self::hc_slot(slot), regs, mem, clock, dma_mask)?;
        Self::init_rest(slot, rings, events)
    }

    fn hc_slot(slot: &mut core::mem::MaybeUninit<Self>) -> &mut core::mem::MaybeUninit<Hc<R, M, C>> {
        // SAFETY: `hc` is the first thing `init_rest` assumes written; this is its place, as a `MaybeUninit`.
        unsafe { &mut *core::ptr::addr_of_mut!((*slot.as_mut_ptr()).hc).cast::<core::mem::MaybeUninit<Hc<R, M, C>>>() }
    }

    fn init_rest<'a>(
        slot: &'a mut core::mem::MaybeUninit<Self>,
        rings: &'q [PipeRings; MAX_PIPES],
        events: Producer<'q, UsbEvent, EVENT_DEPTH>,
    ) -> Result<&'a mut Self, UsbError> {
        let p = slot.as_mut_ptr();
        // SAFETY: `hc` is initialized (the callers' contract) and `p` is valid and aligned. Every other field is written once through `addr_of_mut!` before `&mut *p`. Tables are filled element by element so no table-sized temporary is made.
        let u = unsafe {
            let ctl = (*core::ptr::addr_of_mut!((*p).hc)).take_page().ok_or(xhci::Error::NoMemory)?;
            let hubbuf = (*core::ptr::addr_of_mut!((*p).hc)).take_page().ok_or(xhci::Error::NoMemory)?;
            let devices = core::ptr::addr_of_mut!((*p).devices).cast::<Option<Device>>();
            for i in 0..MAX_DEVICES {
                devices.add(i).write(None);
            }
            core::ptr::addr_of_mut!((*p).index).write(0);
            core::ptr::addr_of_mut!((*p).hc_generation).write(1);
            core::ptr::addr_of_mut!((*p).generations).write([0; MAX_DEVICES]);
            let pipes = core::ptr::addr_of_mut!((*p).pipes).cast::<Pipe<'q>>();
            for i in 0..MAX_PIPES {
                pipes.add(i).write(Pipe::FREE);
            }
            core::ptr::addr_of_mut!((*p).rings).write(rings);
            core::ptr::addr_of_mut!((*p).events).write(events);
            core::ptr::addr_of_mut!((*p).held_events).write([NO_EVENT; 8]);
            core::ptr::addr_of_mut!((*p).root_pending).write([0; 4]);
            core::ptr::addr_of_mut!((*p).root_connect).write([0; 4]);
            core::ptr::addr_of_mut!((*p).job).write(None);
            core::ptr::addr_of_mut!((*p).next_port).write(0);
            core::ptr::addr_of_mut!((*p).next_hub).write(0);
            core::ptr::addr_of_mut!((*p).hubs_first).write(false);
            core::ptr::addr_of_mut!((*p).root_dev).write([0; 255]);
            core::ptr::addr_of_mut!((*p).stays).write([None; MAX_DEVICES]);
            core::ptr::addr_of_mut!((*p).stays_until_us).write(None);
            core::ptr::addr_of_mut!((*p).found).write(false);
            core::ptr::addr_of_mut!((*p).read_before).write(0);
            core::ptr::addr_of_mut!((*p).ctl).write(ctl);
            core::ptr::addr_of_mut!((*p).hubbuf).write(hubbuf);
            core::ptr::addr_of_mut!((*p).seq).write(0);
            core::ptr::addr_of_mut!((*p).stats).write(Stats::default());
            core::ptr::addr_of_mut!((*p).admission).write(Admission::build());
            core::ptr::addr_of_mut!((*p).approval).write(false);
            core::ptr::addr_of_mut!((*p).keyboard).write(false);
            core::ptr::addr_of_mut!((*p).can_ask).write(false);
            core::ptr::addr_of_mut!((*p).contained).write(false);
            core::ptr::addr_of_mut!((*p).budget).write(budget::PortBudget::new());
            core::ptr::addr_of_mut!((*p).autosuspend_us).write(azos_limits::USB_AUTOSUSPEND_MS as u64 * 1000);
            &mut *p
        };
        u.look_at_connected_ports();
        // A port the controller just powered needs time for its device to come up before the first look.
        if u.hc.port_power_switched() {
            u.hc.clock().delay_us(100_000);
        }
        Ok(u)
    }

    /// This is controller `index`, and the `generation`th one there. Before the first [`Usb::service`]. Without it: the first controller, as it first came up.
    pub fn place(&mut self, index: u8, generation: u8) {
        (self.index, self.hc_generation) = (index, generation);
    }

    /// `claim` names this controller. Its device may have left.
    pub fn drives(&self, claim: Claim) -> bool {
        claim.on(self.index, self.hc_generation) == claim
    }

    pub(crate) fn claim_on(&self, slot: u8, iface: u8, generation: u32) -> Claim {
        Claim::new(slot, iface, generation).on(self.index, self.hc_generation)
    }

    fn first_pipe(&self) -> usize {
        self.index as usize * MAX_PIPES
    }

    /// The port failed to come up. Back off, and once the budget is spent ignore it and record that.
    pub(crate) fn port_failed(&mut self, root_port: u8, route: u32) -> budget::Failed {
        self.stats.failed = self.stats.failed.saturating_add(1);
        let now = self.hc.clock().now_us();
        let r = self.budget.failed(budget::key(root_port, route), now);
        if r == budget::Failed::Ignored {
            admit::record(self.index, root_port, 0, route, admit::Reason::PortIgnored);
        }
        r
    }

    /// When set, a misbehaving device counts against its port (`USB_FAULT_BAN`).
    pub fn set_fault_ban(&mut self, on: bool) {
        self.budget.fault_ban = on;
    }

    pub fn last_refusal(&self) -> Option<Refusal> {
        self.stats.last_refusal
    }

    /// Strike the physical port behind `claim`. Strikes survive replug. Enough of them within [`budget::STRIKE_MEMORY_US`] ignore the port for [`budget::BAN_US`].
    /// `Some` is whether the port is now ignored. `None`: no device, or a device-scope claim.
    pub(crate) fn device_misbehaved(&mut self, claim: Claim) -> Option<bool> {
        if claim.is_device_scope() {
            return None;
        }
        let (root_port, route) = {
            let d = self.claim_device(claim)?;
            (d.root_port, d.route)
        };
        if !self.budget.fault_ban {
            return Some(false);
        }
        self.stats.misbehaved = self.stats.misbehaved.saturating_add(1);
        let now = self.hc.clock().now_us();
        let banned = self.budget.strike(budget::key(root_port, route), now) == budget::Failed::Ignored;
        if banned {
            admit::record(self.index, root_port, 0, route, admit::Reason::PortIgnored);
        }
        Some(banned)
    }

    /// The class driver of `claim` gave up on its device. That is a strike against the port. The next pass resets the device and enumerates it again, as a new one: every interface loses its driver.
    /// `false`: the device stays as it is. It is a hub, the port is ignored now, or it had its resets ([`budget::PortBudget::may_renew`]).
    pub fn start_over(&mut self, claim: Claim) -> bool {
        self.device_misbehaved(claim) == Some(false) && self.renew(claim)
    }

    /// Reset the device of `claim` in the next pass, unless it had its resets.
    fn renew(&mut self, claim: Claim) -> bool {
        let Some((slot, key)) = self.claim_device(claim).filter(|d| !d.is_hub()).map(|d| (d.slot, budget::key(d.root_port, d.route))) else {
            return false;
        };
        let now = self.hc.clock().now_us();
        let again = self.budget.may_renew(key, now);
        if let Some(Some(d)) = self.devices.get_mut(slot as usize - 1) {
            d.renew = again;
        }
        again
    }

    /// Rows that decide which interfaces may bind. Until these are set, [`Admission::build`] applies.
    pub fn set_admission(&mut self, admission: Admission) {
        self.admission = admission;
    }

    fn look_at_connected_ports(&mut self) {
        for p in 1..=self.hc.ports() {
            if self.hc.port_status(p).connected() {
                self.mark_root(p);
                self.mark_connect(p, true);
            }
        }
    }

    /// The last [`Usb::service`] found events when it first looked.
    pub fn found_events(&self) -> bool {
        self.found
    }
    /// A class driver queued a transfer the core can take now.
    pub fn submissions_wait(&self) -> bool {
        !self.hc.is_dead() && !self.hc.resetting() && self.pipes.iter().any(|p| p.asks())
    }
    /// The same for the device in `slot` alone.
    pub(crate) fn asks_below(&self, slot: u8) -> bool {
        self.pipes.iter().any(|p| p.slot == slot && (p.asks() || p.held.is_some()))
    }
    /// The last turn found nothing, and the next has nothing to do until the controller says something or a driver queues a transfer.
    pub fn at_rest(&self) -> bool {
        if self.hc.is_dead() {
            return true;
        }
        let ports = self.root_connect == [0; 4] && self.root_pending == [0; 4];
        let quiet = self.hc.events_read() == self.read_before && self.next_deadline_us().is_none();
        let devices = self.devices().all(|d| !d.renew && !d.goes_back() && d.hub.is_none_or(|h| h.armed && h.changed & !1 == 0 && h.retry == 0));
        let power = self.power_due_us().is_none_or(|t| t > self.hc.clock().now_us());
        ports && quiet && devices && power && !self.submissions_wait() && !self.answer_due()
    }
    /// [`crate::xhci::Xhci::irq_off`].
    pub fn irq_off(&mut self) {
        self.hc.irq_off();
    }
    pub fn controller(&self) -> &Hc<R, M, C> {
        &self.hc
    }
    pub fn stats(&self) -> Stats {
        self.stats
    }
    pub fn device(&self, slot: u8) -> Option<&Device> {
        self.devices.get((slot as usize).wrapping_sub(1))?.as_ref()
    }
    /// Devices that are present, in slot order.
    pub fn devices(&self) -> impl Iterator<Item = &Device> {
        self.devices.iter().flatten()
    }

    /// The next interface no driver took. Each is given once for each time its device is enumerated or approved.
    pub fn take_undriven(&mut self) -> Option<Undriven> {
        let d = self.devices.iter_mut().flatten().find(|d| d.undriven != 0)?;
        let ix = d.undriven.trailing_zeros() as usize;
        d.undriven &= d.undriven - 1;
        let triple = d.config.interfaces().get(ix)?.triple();
        Some(Undriven { root_port: d.root_port, vid_pid: d.vid_pid(), triple })
    }

    pub(crate) fn mark_root(&mut self, port: u8) {
        if port >= 1 {
            let i = port as usize - 1;
            self.root_pending[i / 64] |= 1 << (i % 64);
        }
    }

    pub(crate) fn waits_connect(&self, port: u8) -> bool {
        let i = port as usize - 1;
        self.root_connect[i / 64] & 1 << (i % 64) != 0
    }

    /// Set or clear "enumerate this connect".
    pub(crate) fn mark_connect(&mut self, port: u8, on: bool) {
        let i = port as usize - 1;
        if on {
            self.root_connect[i / 64] |= 1 << (i % 64);
        } else {
            self.root_connect[i / 64] &= !(1 << (i % 64));
        }
    }

    pub(crate) fn emit(&mut self, kind: EventKind, d: &Device) {
        let ev = UsbEvent { kind, slot: d.slot, root_port: d.root_port, vid_pid: d.vid_pid(), class: d.triple() };
        // Older events first.
        self.flush_events();
        if self.held_events.iter().any(|e| e.is_some()) || !matches!(self.events.push(ev), azos_rings::Push::Pushed) {
            match self.held_events.iter_mut().find(|e| e.is_none()) {
                Some(h) => *h = Some(ev),
                None => self.stats.events_lost = self.stats.events_lost.saturating_add(1),
            }
        }
    }

    fn flush_events(&mut self) {
        for i in 0..self.held_events.len() {
            if let Some(ev) = self.held_events[i] {
                if matches!(self.events.push(ev), azos_rings::Push::Pushed) {
                    self.held_events[i] = None;
                } else {
                    return;
                }
            }
        }
    }

    pub fn service(&mut self, reg: &mut Registry<'_>) {
        self.read_before = self.hc.events_read();
        self.hc.poll();
        self.found = self.hc.events_read() != self.read_before;
        if self.hc.resetting() {
            // The answer to the first command after a quick reset is there already.
            self.hc.poll();
        }
        self.drain();
        // A card pulled out, or a controller past its resets. Its devices went with it, and their drivers must not wait for them.
        if self.hc.is_dead() {
            self.drop_job();
            self.remove_all(reg);
            return self.flush_events();
        }
        self.after_reset(reg);
        // Nothing else to do while the controller resets, or before the ports are back: it has no device.
        if !self.hc.resetting() && self.stays_are_back() {
            self.root_ports(reg);
            self.renew_devices(reg);
            self.put_back(reg);
            self.arm_hubs();
            self.run_job(reg);
            self.power_turn();
        }
        // Catch a reset that enumeration's own commands caused, before anything is queued.
        self.after_reset(reg);
        if self.hc.resetting() {
            return self.flush_events();
        }
        self.pump();
        // Completions that landed while the submissions were going in.
        self.hc.poll();
        self.drain();
        if self.hc.recover_halted() > 0 {
            self.drain();
        }
        self.flush_events();
    }

    /// After a controller reset, drop every device and scan connected ports again. Commands are refused until [`Xhci::ack_reset`], so a forgotten slot gets none.
    fn after_reset(&mut self, reg: &mut Registry<'_>) {
        if !self.hc.reset_pending() {
            return;
        }
        self.note_stays();
        // Its slot is forgotten with the others, and its port is looked at again below.
        self.drop_job();
        // Canary builds skip this and keep the devices the controller forgot.
        if !cfg!(feature = "canary-xhci-reset-keeps-devices") {
            self.remove_all(reg);
        }
        self.hc.ack_reset();
        self.root_pending = [0; 4];
        self.root_connect = [0; 4];
        self.stays_until_us = Some(self.hc.reset_began_us().saturating_add(STAY_US));
    }

    fn remove_all(&mut self, reg: &mut Registry<'_>) {
        for slot in 1..=MAX_DEVICES as u8 {
            if self.devices[slot as usize - 1].is_some_and(|d| d.parent == 0) {
                self.remove_device(reg, slot);
            }
        }
        // A child whose hub is no longer in the table.
        for slot in 1..=MAX_DEVICES as u8 {
            if self.devices[slot as usize - 1].is_some() {
                self.remove_device(reg, slot);
            }
        }
    }

    /// Remember the devices whose root port saw no change up to the reset.
    fn note_stays(&mut self) {
        let mut stays = [None; MAX_DEVICES];
        let present = self.devices.iter().flatten().filter(|d| d.parent == 0 && !d.is_hub());
        let present = present.map(|d| d.stay(self.claim_on(d.slot, WHOLE_DEVICE, d.generation)));
        // One that a reset caught before it was enumerated again is still in the old list.
        let all = present.chain(self.stays.into_iter().flatten()).filter(|s| self.hc.steady_before_reset(s.port));
        for (slot, s) in stays.iter_mut().zip(all) {
            *slot = Some(Stay { back: false, ..s });
        }
        self.stays = stays;
    }

    /// After a reset, wait for the devices that stayed, then look at every port. `false`: not yet.
    /// The reset raises a connect change on every port. It is taken here, so a later one is a real one.
    fn stays_are_back(&mut self) -> bool {
        let Some(until) = self.stays_until_us else { return true };
        let late = self.hc.clock().now_us() >= until;
        let mut missing = false;
        for i in 0..self.stays.len() {
            let Some(s) = self.stays[i].filter(|s| !s.back) else { continue };
            let st = self.hc.port_status(s.port);
            if late {
                self.stays[i] = None;
            } else if st.connected() {
                self.hc.port_ack(s.port, st.changes());
                self.stays[i] = Some(Stay { back: true, ..s });
            } else {
                missing = true;
            }
        }
        if missing {
            return false;
        }
        self.stays_until_us = None;
        self.look_at_connected_ports();
        true
    }

    /// Acknowledge port changes. A connect change means whatever was there left.
    pub(crate) fn ack_root(&mut self, port: u8, changes: u32) {
        if changes & hwregs::PORTSC_CSC != 0 {
            for s in self.stays.iter_mut().filter(|s| s.is_some_and(|s| s.port == port)) {
                *s = None;
            }
        }
        self.hc.port_ack(port, changes);
    }

    /// The device of `stay` is about to be reset.
    pub(crate) fn remember(&mut self, stay: Stay) {
        let at = self.stays.iter().position(|s| s.is_none_or(|s| s.port == stay.port));
        if let Some(i) = at {
            self.stays[i] = Some(Stay { back: true, ..stay });
        }
    }

    /// What the device just enumerated on root port `port` was before the reset.
    fn take_stay(&mut self, port: u8, dev: &Device) -> Option<Stay> {
        let s = self.stays.iter_mut().find(|s| s.is_some_and(|s| s.port == port))?.take()?;
        (s.vid_pid == dev.vid_pid() && s.functions == dev.functions()).then_some(s)
    }


    fn drain(&mut self) {
        while let Some(ev) = self.hc.next_event() {
            let _ = self.handle(ev);
        }
    }

    /// One controller event. A completion of the core's own control transfer goes back to its waiter.
    pub(crate) fn handle(&mut self, ev: HcEvent) -> Option<Done> {
        match ev {
            HcEvent::PortChange(p) => {
                self.mark_root(p);
                None
            }
            HcEvent::Done(d) => match d.owner {
                Owner::Core => {
                    let taken = self.job.as_mut().is_some_and(|j| j.takes(&d)) || self.takes_power(&d);
                    (!taken).then_some(d)
                }
                Owner::Pipe(id) => {
                    self.pipe_done(id, d);
                    None
                }
                Owner::Hub(slot) => {
                    self.hub_status_done(slot, d);
                    None
                }
            },
            HcEvent::HostError(_) => None,
        }
    }

    fn root_ports(&mut self, reg: &mut Registry<'_>) {
        for w in 0..4 {
            while self.root_pending[w] != 0 {
                let b = self.root_pending[w].trailing_zeros() as usize;
                self.root_pending[w] &= !(1 << b);
                let port = (w * 64 + b + 1) as u8;
                if port <= self.hc.ports() {
                    self.root_port_event(reg, port);
                }
            }
        }
    }

    /// Clear halted endpoints and deliver the completions that come back.
    pub(crate) fn recover(&mut self) {
        self.hc.recover_halted();
        self.drain();
    }

    fn claim_device(&self, claim: Claim) -> Option<&Device> {
        // Slots and generations of two controllers coincide: the controller first.
        if !self.drives(claim) {
            return None;
        }
        let d = self.device(claim.slot())?;
        (d.generation == claim.generation()).then_some(d)
    }

    /// The control endpoint is not claimed this way.
    fn claim_has_endpoint(d: &Device, claim: Claim, ep: u8) -> Option<desc::EndpointDesc> {
        if claim.is_device_scope() {
            return None;
        }
        let iface = d.config.interfaces().iter().find(|i| i.number == claim.iface())?;
        iface.endpoints().iter().find(|e| e.address == ep).copied()
    }

    /// Descriptor and status reads are allowed. Anything else must target the claimed interface or its endpoints, except a vendor request when this claim holds a non-hub's only interface.
    pub fn control_allowed(&self, claim: Claim, setup: &Setup) -> bool {
        let Some(d) = self.claim_device(claim) else { return false };
        let recip = setup.recipient();
        if setup.kind() == 0 {
            // Standard requests: the reads any driver may make, and whatever belongs to the claimed interface.
            return match recip {
                0 => setup.is_in() && matches!(setup.request, desc::REQ_GET_DESCRIPTOR | desc::REQ_GET_STATUS),
                RT_RECIP_INTERFACE => !claim.is_device_scope() && (setup.index & 0xff) as u8 == claim.iface(),
                RT_RECIP_ENDPOINT => Self::claim_has_endpoint(d, claim, (setup.index & 0xff) as u8).is_some(),
                _ => false,
            };
        }
        // Class and vendor requests stay on the claimed interface and its endpoints. A request to the device or a hub port is the core's, except a vendor request to a non-hub whose only interface this claim holds.
        match recip {
            RT_RECIP_INTERFACE => !claim.is_device_scope() && (setup.index & 0xff) as u8 == claim.iface(),
            RT_RECIP_ENDPOINT => Self::claim_has_endpoint(d, claim, (setup.index & 0xff) as u8).is_some(),
            0 => {
                setup.kind() == desc::RT_TYPE_VENDOR
                    && !claim.is_device_scope()
                    && d.config.interfaces().len() == 1
                    && d.config.interfaces()[0].number == claim.iface()
                    && !d.is_hub()
            }
            _ => false,
        }
    }

    /// Open a pipe on endpoint `ep` (0: control) from the interface's own table. The driver then takes the ring ends of the number this returns, in a table of every controller's rings.
    pub fn open_pipe(&mut self, claim: Claim, ep: u8) -> Result<u8, OpenError> {
        self.open_pipe_alt(claim, ep, 0)
    }

    /// [`Usb::open_pipe`] for alternate setting `alt` (0: the interface's own table), using that setting's endpoint parameters. Isochronous opens IN only; one transfer is one service interval.
    pub fn open_pipe_alt(&mut self, claim: Claim, ep: u8, alt: u8) -> Result<u8, OpenError> {
        self.open_pipe_streams(claim, ep, alt, 0)
    }

    /// [`Usb::open_pipe_alt`] with `streams` streams, numbered from 1 ([`Transfer::on_stream`]). 0: a pipe without them.
    pub fn open_pipe_streams(&mut self, claim: Claim, ep: u8, alt: u8, streams: u16) -> Result<u8, OpenError> {
        let Some(d) = self.claim_device(claim).copied() else { return Err(OpenError::NoDevice) };
        if claim.is_device_scope() {
            return Err(OpenError::Denied);
        }
        if !self.owns(&d, claim) {
            return Err(OpenError::Denied);
        }
        // A dead controller may still write what the last holder queued: nothing is lent to it again.
        if self.hc.is_dead() {
            return Err(OpenError::Fault);
        }
        // A free slot whose rings the previous holder left empty.
        let id = (0..MAX_PIPES)
            .find(|&i| {
                self.pipes[i].kind == PipeKind::Free && self.rings[i].sq.is_empty() && self.rings[i].cq.is_empty()
            })
            .ok_or(OpenError::Busy)? as u8;
        let number = u8::try_from(self.first_pipe() + id as usize).map_err(|_| OpenError::Busy)?;
        let mut isoch = false;
        let dci = if ep == 0 {
            if streams != 0 {
                return Err(OpenError::Unsupported);
            }
            1u8
        } else {
            let Some(e) = d.config.endpoint(claim.iface(), alt, ep) else { return Err(OpenError::Denied) };
            isoch = e.transfer_type() == XFER_ISOCH;
            if !matches!(e.transfer_type(), XFER_BULK | XFER_INTERRUPT | XFER_ISOCH) || (isoch && !e.is_in()) {
                return Err(OpenError::Unsupported);
            }
            let served = match e.stream_exponent() {
                n if n > 0 && d.speed.is_super() => (1u32 << n).min(self.hc.max_streams() as u32),
                _ => 0,
            };
            if streams as u32 > served {
                return Err(OpenError::Unsupported);
            }
            if self.pipes.iter().any(|p| p.kind != PipeKind::Free && p.slot == claim.slot() && p.ep_addr == ep) {
                return Err(OpenError::Busy);
            }
            let dci = xhci::context::dci(ep);
            let spec = EpSpec { streams: streams as u8, ..Self::ep_spec(d.speed, &e, dci, id) };
            self.hc.configure_endpoints(claim.slot(), &[spec]).map_err(|_| OpenError::Fault)?;
            dci
        };
        let Some(end) = CoreEnd::take(&self.rings[id as usize]) else {
            if ep != 0 {
                let _ = self.hc.drop_endpoints(claim.slot(), 1 << dci);
            }
            return Err(OpenError::Busy);
        };
        self.pipes[id as usize] = Pipe {
            kind: PipeKind::Class,
            slot: claim.slot(),
            dci,
            ep_addr: ep,
            claim,
            end: Some(end),
            held: None,
            inflight: 0,
            dead: false,
            isoch,
            streams: streams != 0,
        };
        Ok(number)
    }

    fn ep_spec(speed: Speed, e: &desc::EndpointDesc, dci: u8, id: u8) -> EpSpec {
        use xhci::context as cx;
        let ty = e.transfer_type();
        // Bytes per service interval (xHCI 1.2 §6.2.3.8): the SuperSpeed companion's count, otherwise packet size times transactions per microframe.
        let bpi = if e.has_companion && e.bytes_per_interval != 0 {
            e.bytes_per_interval as u32
        } else {
            e.mps as u32 * (e.mult as u32 + 1)
        };
        let (ep_type, burst, mult, interval, max_esit) = match (ty, e.is_in()) {
            (XFER_BULK, true) => (cx::EP_TYPE_BULK_IN, e.burst, 0, 0, 0),
            (XFER_BULK, false) => (cx::EP_TYPE_BULK_OUT, e.burst, 0, 0, 0),
            (XFER_ISOCH, _) => (
                cx::EP_TYPE_ISOCH_IN,
                // On a high-bandwidth endpoint the extra transactions are bursts.
                if e.has_companion { e.burst } else { e.mult },
                if e.has_companion { e.ss_attrs & 3 } else { 0 },
                cx::interval_field_isoch(speed, e.interval),
                bpi,
            ),
            (_, true) => (cx::EP_TYPE_INT_IN, e.burst, 0, cx::interval_field(speed, e.interval), bpi),
            (_, false) => (cx::EP_TYPE_INT_OUT, e.burst, 0, cx::interval_field(speed, e.interval), bpi),
        };
        EpSpec { dci, ep_type, mps: e.mps, burst, mult, interval, max_esit, ep: Xhci::<R, M, C>::ep_for_pipe(id), streams: 0 }
    }

    fn owns(&self, d: &Device, claim: Claim) -> bool {
        d.config
            .interfaces()
            .iter()
            .position(|i| i.number == claim.iface())
            .is_some_and(|ix| d.owner[ix] != 0)
    }

    /// Close a pipe `claim` opened. Queued transfers are dropped and in-flight ones stopped. On `Ok` the buffers are the caller's again.
    /// On [`OpenError::NotStopped`] the pipe is closed and its buffers stay the controller's.
    pub fn close_pipe(&mut self, claim: Claim, id: u8) -> Result<(), OpenError> {
        let ix = (id as usize).wrapping_sub(self.first_pipe());
        if ix >= MAX_PIPES || self.pipes[ix].kind != PipeKind::Class || self.pipes[ix].claim != claim {
            return Err(OpenError::NoDevice);
        }
        if self.release_pipe(ix) { Ok(()) } else { Err(OpenError::NotStopped) }
    }

    /// End the transfer on `stream` of a pipe `claim` opened with streams. Its completion is in the pipe's ring on return, unless the controller went down.
    pub fn cancel_stream(&mut self, claim: Claim, id: u8, stream: u16) -> Result<(), OpenError> {
        let ix = (id as usize).wrapping_sub(self.first_pipe());
        if ix >= MAX_PIPES || self.pipes[ix].kind != PipeKind::Class || self.pipes[ix].claim != claim {
            return Err(OpenError::NoDevice);
        }
        if !self.pipes[ix].streams {
            return Err(OpenError::Unsupported);
        }
        // One still in the pipe's own ring would start after this.
        self.pump();
        if self.pipes[ix].held.is_some_and(|t| t.stream() == stream) {
            return Err(OpenError::Busy);
        }
        self.hc.cancel_stream(Xhci::<R, M, C>::ep_for_pipe(ix as u8), stream).map_err(|_| OpenError::Denied)?;
        self.drain();
        Ok(())
    }

    /// `false`: the controller did not confirm that it stopped. A refused or unanswered stop resets it, and that is a stop too unless it left the controller dead.
    fn release_pipe(&mut self, ix: usize) -> bool {
        let (slot, dci, dead, is_ctl, inflight) = {
            let p = &self.pipes[ix];
            (p.slot, p.dci, p.dead, p.dci == 1, p.inflight)
        };
        if let Some(end) = self.pipes[ix].end.as_mut() {
            while end.sq.pop().is_some() {}
        }
        if !dead && self.device(slot).is_some() {
            if !is_ctl {
                let _ = self.hc.drop_endpoints(slot, 1 << dci);
            } else if inflight > 0 && !cfg!(feature = "canary-ep0-close-no-abort") {
                self.hc.abort_ep(Xhci::<R, M, C>::ep0_index(slot));
            }
            // Drain while the pipe is still open. Completions must hit its ring, not the next holder's.
            self.drain();
        }
        self.pipes[ix] = Pipe::FREE;
        !self.hc.is_dead()
    }

    fn pipe_done(&mut self, id: u8, d: Done) {
        let Some(p) = self.pipes.get_mut(id as usize) else { return };
        if p.kind != PipeKind::Class {
            return;
        }
        p.inflight = p.inflight.saturating_sub(1);
        let slot = p.slot;
        let status = match d.code {
            cc::SUCCESS | cc::SHORT_PACKET => Status::Ok,
            _ if p.dead => Status::Disconnected,
            cc::STALL => Status::Stall,
            cc::BABBLE => Status::Babble,
            cc::USB_TRANSACTION_ERROR => Status::Transaction,
            c => Status::Other(c),
        };
        if let Some(end) = p.end.as_mut() {
            let c = Completion { tag: d.tag, status, actual: d.actual };
            if !matches!(end.cq.push(c), azos_rings::Push::Pushed) {
                self.stats.completions_lost = self.stats.completions_lost.saturating_add(1);
            }
        }
        self.moved(slot);
    }


    fn pump(&mut self) {
        for ix in 0..MAX_PIPES {
            if self.pipes[ix].kind != PipeKind::Class || self.pipes[ix].dead || self.pipes[ix].end.is_none() || self.is_down(self.pipes[ix].slot) {
                continue;
            }
            loop {
                if self.pipes[ix].held.is_none() {
                    let p = &mut self.pipes[ix];
                    let end = p.end.as_mut().expect("checked");
                    // Keep a completion slot free for this transfer and for what is already in flight.
                    if end.rings.cq.len() + p.inflight as usize + 1 > PIPE_DEPTH {
                        break;
                    }
                    match end.sq.pop() {
                        Some(t) => p.held = Some(t),
                        None => break,
                    }
                }
                let t = self.pipes[ix].held.expect("just taken");
                match self.submit(ix, t) {
                    Ok(()) => {
                        self.pipes[ix].held = None;
                        self.pipes[ix].inflight += 1;
                        self.moved(self.pipes[ix].slot);
                    }
                    Err(SubmitError::Busy) => break,
                    Err(SubmitError::Refused(status)) => {
                        self.pipes[ix].held = None;
                        if let Some(end) = self.pipes[ix].end.as_mut() {
                            let c = Completion { tag: t.tag, status, actual: 0 };
                            if !matches!(end.cq.push(c), azos_rings::Push::Pushed) {
                                self.stats.completions_lost = self.stats.completions_lost.saturating_add(1);
                            }
                        }
                    }
                }
            }
        }
    }

    fn submit(&mut self, ix: usize, t: Transfer) -> Result<(), SubmitError> {
        let (slot, claim, ep_addr) = {
            let p = &self.pipes[ix];
            (p.slot, p.claim, p.ep_addr)
        };
        let kind = if ep_addr == 0 {
            let mut setup = Setup::from_bytes(t.setup);
            if !self.control_allowed(claim, &setup) {
                return Err(SubmitError::Refused(Status::Denied));
            }
            if t.len < setup.length as u32 {
                return Err(SubmitError::Refused(Status::Invalid));
            }
            // Configuration 0 of a claim is the one its device is in, wherever the device lists it.
            if setup.kind() == 0 && setup.request == desc::REQ_GET_DESCRIPTOR && setup.value == (desc::DT_CONFIG as u16) << 8 {
                setup.value |= self.device(slot).map_or(0, |d| d.config.index as u16);
            }
            TdKind::Control { setup: setup.to_bytes(), buf: t.buf, len: setup.length, dir_in: setup.is_in() }
        } else {
            let want_in = ep_addr & 0x80 != 0;
            if (t.dir == Dir::In) != want_in {
                return Err(SubmitError::Refused(Status::Invalid));
            }
            if self.pipes[ix].isoch {
                TdKind::Isoch { buf: t.buf, len: t.len }
            } else if self.pipes[ix].streams {
                TdKind::Stream { stream: t.stream(), buf: t.buf, len: t.len, dir_in: want_in }
            } else {
                TdKind::Data { buf: t.buf, len: t.len, dir_in: want_in }
            }
        };
        let epi = if ep_addr == 0 { Xhci::<R, M, C>::ep0_index(slot) } else { Xhci::<R, M, C>::ep_for_pipe(ix as u8) };
        match self.hc.queue_td(epi, TdSpec { owner: Owner::Pipe(ix as u8), tag: t.tag, kind }) {
            Ok(()) => Ok(()),
            Err(xhci::Error::Busy) => Err(SubmitError::Busy),
            Err(xhci::Error::Bounce) => Err(SubmitError::Refused(Status::Bounce)),
            // The controller was reset. The device is about to be removed.
            Err(xhci::Error::Reset) => Err(SubmitError::Refused(Status::Disconnected)),
            Err(_) => Err(SubmitError::Refused(Status::Invalid)),
        }
    }

    /// The device is going away. Mark every pipe of `slot` dead.
    pub(crate) fn kill_pipes(&mut self, slot: u8) {
        for p in self.pipes.iter_mut() {
            if p.kind != PipeKind::Free && p.slot == slot {
                p.dead = true;
            }
        }
    }


    pub(crate) fn reap_pipes(&mut self, slot: u8) {
        for ix in 0..MAX_PIPES {
            if self.pipes[ix].kind != PipeKind::Free && self.pipes[ix].slot == slot {
                // The class driver frees its buffers itself; a dead controller's are kept ([`Memory::quarantine`]).
                let _ = self.release_pipe(ix);
            }
        }
    }

    pub(crate) fn alloc_pipe_slot(&mut self) -> Option<u8> {
        (0..MAX_PIPES).find(|&i| self.pipes[i].kind == PipeKind::Free).map(|i| i as u8)
    }

    pub(crate) fn set_hub_pipe(&mut self, ix: u8, slot: u8, dci: u8) {
        self.pipes[ix as usize] = Pipe { kind: PipeKind::Hub, slot, dci, ..Pipe::FREE };
    }

    pub fn pipe_in_use(&self, id: u8) -> bool {
        self.pipes.get((id as usize).wrapping_sub(self.first_pipe())).is_some_and(|p| p.kind == PipeKind::Class)
    }

    pub fn session(&mut self, claim: Claim) -> Session<'_, 'q, R, M, C> {
        Session { usb: self, claim }
    }

    pub(crate) fn hub_buf(&self) -> DmaBuf {
        self.hubbuf
    }
    pub(crate) fn next_generation(&mut self, slot: u8) -> u32 {
        let g = &mut self.generations[slot as usize - 1];
        *g = g.wrapping_add(1);
        *g
    }
}

impl<R: Regs, M: Memory, C: Clock> Controllers for Usb<'_, R, M, C> {
    fn with(&mut self, claim: Claim, f: &mut dyn FnMut(&mut dyn UsbDevice)) -> bool {
        let ours = self.drives(claim);
        if ours {
            f(&mut Usb::session(self, claim));
        }
        ours
    }

    fn start_over(&mut self, claim: Claim) -> bool {
        Usb::start_over(self, claim)
    }

    fn facts(&self, claim: Claim, conflicting: fn(u8) -> bool) -> Option<DeviceFacts> {
        Host::facts(self, claim, conflicting)
    }

    fn mem(&self, claim: Claim) -> Option<&dyn Memory> {
        self.drives(claim).then(|| self.hc.mem() as &dyn Memory)
    }
}

impl<'q, R: Regs, M: Memory, C: Clock> Host<'q> for Usb<'q, R, M, C> {
    type Mem = M;
    type Session<'a>
        = Session<'a, 'q, R, M, C>
    where
        Self: 'a;

    fn session(&mut self, claim: Claim) -> Session<'_, 'q, R, M, C> {
        Usb::session(self, claim)
    }

    fn mem(&self, _claim: Claim) -> &M {
        self.hc.mem()
    }

    fn dma_mask(&self) -> u64 {
        self.hc.dma_mask()
    }

    fn drives(&self, claim: Claim) -> bool {
        Usb::drives(self, claim)
    }

    fn facts(&self, claim: Claim, conflicting: fn(u8) -> bool) -> Option<DeviceFacts> {
        let d = self.claim_device(claim)?;
        Some(DeviceFacts {
            root_port: d.root_port,
            tier: d.tier,
            composite_conflict: d.config.interfaces().iter().any(|i| conflicting(i.class)),
            before: d.before,
            unlisted: d.standing.unlisted(),
            approved: matches!(d.standing, Standing::Approved { .. }),
            contained: d.contained,
            route: d.route,
            serial: d.serial,
            named: d.config.interfaces().iter().any(|i| {
                i.number == claim.iface() && self.admission.names(d.root_port, d.desc.vendor, d.desc.product, i.class)
            }),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The claim names no live device, or the pipe belongs to someone else.
    NoDevice,
    /// The endpoint is not the claimed interface's, the claim is device-scope, or no driver holds the interface.
    Denied,
    /// The endpoint is already open, or no pipe is free.
    Busy,
    /// Isochronous OUT, or a transfer type other than bulk, interrupt or isochronous.
    Unsupported,
    /// The controller refused the endpoint, or is dead.
    Fault,
    /// The controller did not confirm that the pipe stopped.
    NotStopped,
}

enum SubmitError {
    Busy,
    Refused(Status),
}

/// One claim's view of the core.
pub struct Session<'a, 'q, R: Regs, M: Memory, C: Clock> {
    usb: &'a mut Usb<'q, R, M, C>,
    claim: Claim,
}

impl<R: Regs, M: Memory, C: Clock> UsbDevice for Session<'_, '_, R, M, C> {
    fn info(&self, what: u32) -> Out<u64> {
        let Some(d) = self.usb.claim_device(self.claim) else { return Out::new(GONE, 0) };
        let iface = d.config.interfaces().iter().find(|i| i.number == self.claim.iface());
        let v = match what {
            0 => d.vid_pid() as u64,
            1 => match iface {
                Some(i) => (i.class as u64) << 16 | (i.subclass as u64) << 8 | i.protocol as u64,
                None => d.triple() as u64,
            },
            2 => d.speed.psiv() as u64,
            3 => (d.desc.bcd_usb as u64) << 16 | d.desc.bcd_device as u64,
            4 => match iface {
                Some(i) => i.num_endpoints as u64,
                None => return Out::new(DENIED, 0),
            },
            5 => match iface {
                Some(i) => i.number as u64,
                None => WHOLE_DEVICE as u64,
            },
            6 => match iface {
                Some(i) => i.alt_setting as u64,
                None => return Out::new(DENIED, 0),
            },
            8 => d.root_port as u64 | (d.route as u64) << 8,
            10 => match iface {
                Some(i) => self.usb.admission.bulk_only(d.root_port, d.desc.vendor, d.desc.product, i.class) as u64,
                None => return Out::new(DENIED, 0),
            },
            _ => return Out::new(BAD_ARGUMENT, 0),
        };
        Out::ok(v)
    }

    fn endpoint(&self, index: u32) -> Out<u64> {
        let Some(d) = self.usb.claim_device(self.claim) else { return Out::new(GONE, 0) };
        let Some(i) = d.config.interfaces().iter().find(|i| i.number == self.claim.iface()) else {
            return Out::new(DENIED, 0);
        };
        let (n, alt) = ((index & 0xff) as usize, index >> 8);
        let e = match alt {
            0 => i.endpoints().get(n).copied(),
            _ => d.config.alt_endpoints().iter().filter(|a| a.iface == i.number && a.alt as u32 == alt).nth(n).map(|a| a.ep),
        };
        match e {
            Some(e) => Out::ok(
                e.address as u64
                    | (e.attrs as u64) << 8
                    | (e.mps as u64) << 16
                    | (e.interval as u64) << 32
                    | (e.burst as u64) << 40
                    | (e.stream_exponent() as u64) << 48
                    | (e.usage as u64) << 56,
            ),
            None => Out::new(BAD_ARGUMENT, 0),
        }
    }

    fn pipe_open(&mut self, ep: u32) -> Out<u32> {
        match self.usb.open_pipe_streams(self.claim, ep as u8, (ep >> 8) as u8, (ep >> 16) as u16) {
            Ok(id) => Out::ok(id as u32),
            Err(OpenError::NoDevice) => Out::new(GONE, 0),
            Err(OpenError::Denied) => Out::new(DENIED, 0),
            Err(OpenError::Busy) => Out::new(BUSY, 0),
            Err(OpenError::Unsupported) => Out::new(UNSUPPORTED, 0),
            Err(OpenError::Fault | OpenError::NotStopped) => Out::new(FAULT, 0),
        }
    }

    fn misbehaved(&mut self) -> Out<u32> {
        match self.usb.device_misbehaved(self.claim) {
            Some(banned) => {
                if !banned {
                    self.usb.renew(self.claim);
                }
                Out::ok(banned as u32)
            }
            None if self.claim.is_device_scope() => Out::new(DENIED, 0),
            None => Out::new(GONE, 0),
        }
    }

    fn pipe_close(&mut self, pipe: u32) -> Out<u32> {
        let Ok(pipe) = u8::try_from(pipe) else { return Out::new(BAD_ARGUMENT, 0) };
        match self.usb.close_pipe(self.claim, pipe) {
            Ok(()) => Out::new(OK, 0),
            Err(OpenError::NotStopped) => Out::new(FAULT, 0),
            Err(_) if self.usb.claim_device(self.claim).is_none() => Out::new(GONE, 0),
            Err(_) => Out::new(NO_RESOURCE, 0),
        }
    }

    fn idle(&mut self, on: u32) -> Out<u32> {
        let Some(d) = self.usb.claim_device(self.claim) else { return Out::new(GONE, 0) };
        let slot = d.slot as usize;
        let Some(i) = d.config.interfaces().iter().position(|i| i.number == self.claim.iface()) else { return Out::new(DENIED, 0) };
        if let Some(d) = self.usb.devices[slot - 1].as_mut() {
            d.idle = d.idle & !(1 << i) | (on.min(1) as u8) << i;
        }
        Out::new(OK, 0)
    }

    fn stream_cancel(&mut self, pipe: u32, stream: u32) -> Out<u32> {
        let (Ok(pipe), Ok(stream)) = (u8::try_from(pipe), u16::try_from(stream)) else { return Out::new(BAD_ARGUMENT, 0) };
        match self.usb.cancel_stream(self.claim, pipe, stream) {
            Ok(()) => Out::new(OK, 0),
            Err(OpenError::NoDevice) if self.usb.claim_device(self.claim).is_none() => Out::new(GONE, 0),
            Err(OpenError::NoDevice) => Out::new(NO_RESOURCE, 0),
            Err(OpenError::Busy) => Out::new(BUSY, 0),
            Err(_) => Out::new(BAD_ARGUMENT, 0),
        }
    }
}

const _: () = assert!(MAX_TIERS * 4 <= 20);
