// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! xHCI or DWC2 (`USB_DWC2`): same slots, transfer-descriptor queues, completion codes and PORTSC-shaped port status.
//! Each is tens of KB, built in place ([`Hc::init_xhci`], [`Hc::init_dwc2`]).

use core::mem::{ManuallyDrop, MaybeUninit};
use core::ptr::addr_of_mut;

#[cfg(feature = "dwc2")]
use crate::dwc2::Dwc2;
use crate::hw::{Clock, DmaBuf, Memory, Regs};
use crate::xhci::context::SlotParams;
use crate::xhci::{EpSpec, Error, HcEvent, PortStatus, TdSpec, Xhci};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Xhci,
    #[cfg(feature = "dwc2")]
    Dwc2,
}

#[repr(C)]
union Store<R: Regs, M: Memory, C: Clock> {
    xhci: ManuallyDrop<MaybeUninit<Xhci<R, M, C>>>,
    #[cfg(feature = "dwc2")]
    dwc2: ManuallyDrop<MaybeUninit<Dwc2<R, M, C>>>,
}

pub struct Hc<R: Regs, M: Memory, C: Clock> {
    kind: Kind,
    store: Store<R, M, C>,
}

/// Run `$call` on the controller `$hc` holds. `each!` borrows it shared, `each_mut!` exclusively.
macro_rules! each {
    ($hc:expr, $c:ident => $call:expr) => {
        match $hc.kind {
            Kind::Xhci => {
                let $c = $hc.xhci_ref();
                $call
            }
            #[cfg(feature = "dwc2")]
            Kind::Dwc2 => {
                let $c = $hc.dwc2_ref();
                $call
            }
        }
    };
}

macro_rules! each_mut {
    ($hc:expr, $c:ident => $call:expr) => {
        match $hc.kind {
            Kind::Xhci => {
                let $c = $hc.xhci_mut();
                $call
            }
            #[cfg(feature = "dwc2")]
            Kind::Dwc2 => {
                let $c = $hc.dwc2_mut();
                $call
            }
        }
    };
}

impl<R: Regs, M: Memory, C: Clock> Hc<R, M, C> {
    pub fn from_xhci(x: Xhci<R, M, C>) -> Self {
        Hc { kind: Kind::Xhci, store: Store { xhci: ManuallyDrop::new(MaybeUninit::new(x)) } }
    }

    /// Start an xHCI in `slot` ([`Xhci::init`], in place).
    pub fn init_xhci<'a>(
        slot: &'a mut MaybeUninit<Self>,
        regs: R,
        window: usize,
        mem: M,
        clock: C,
        dma_mask: u64,
        irq: bool,
    ) -> Result<&'a mut Self, Error> {
        let p = slot.as_mut_ptr();
        // SAFETY: `p` is valid and aligned; the tag is written, and the
        // controller is built in the union's storage, which starts at offset
        // 0 of every field (`repr(C)`), so the cast is the field's place.
        unsafe {
            addr_of_mut!((*p).kind).write(Kind::Xhci);
            let x = &mut *addr_of_mut!((*p).store).cast::<MaybeUninit<Xhci<R, M, C>>>();
            Xhci::init(x, regs, window, mem, clock, dma_mask, irq)?;
            Ok(&mut *p)
        }
    }

    /// Start a DWC2 in `slot` ([`Dwc2::init`], in place).
    #[cfg(feature = "dwc2")]
    pub fn init_dwc2<'a>(slot: &'a mut MaybeUninit<Self>, regs: R, mem: M, clock: C, dma_mask: u64) -> Result<&'a mut Self, Error> {
        let p = slot.as_mut_ptr();
        // SAFETY: as in `init_xhci`.
        unsafe {
            addr_of_mut!((*p).kind).write(Kind::Dwc2);
            let d = &mut *addr_of_mut!((*p).store).cast::<MaybeUninit<Dwc2<R, M, C>>>();
            Dwc2::init(d, regs, mem, clock, dma_mask)?;
            Ok(&mut *p)
        }
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    // SAFETY (the four accessors): each is called only under the tag that
    // names its controller (`each!`, `each_mut!`, `as_*`), and only the
    // constructor of that controller writes that tag, after the controller
    // was built in the store, at offset 0 of the `repr(C)` union.
    fn xhci_ref(&self) -> &Xhci<R, M, C> {
        debug_assert!(self.kind == Kind::Xhci);
        // SAFETY: see above.
        unsafe { &*(core::ptr::addr_of!(self.store) as *const Xhci<R, M, C>) }
    }
    fn xhci_mut(&mut self) -> &mut Xhci<R, M, C> {
        debug_assert!(self.kind == Kind::Xhci);
        // SAFETY: see above.
        unsafe { &mut *(addr_of_mut!(self.store) as *mut Xhci<R, M, C>) }
    }
    #[cfg(feature = "dwc2")]
    fn dwc2_ref(&self) -> &Dwc2<R, M, C> {
        debug_assert!(self.kind == Kind::Dwc2);
        // SAFETY: see above.
        unsafe { &*(core::ptr::addr_of!(self.store) as *const Dwc2<R, M, C>) }
    }
    #[cfg(feature = "dwc2")]
    fn dwc2_mut(&mut self) -> &mut Dwc2<R, M, C> {
        debug_assert!(self.kind == Kind::Dwc2);
        // SAFETY: see above.
        unsafe { &mut *(addr_of_mut!(self.store) as *mut Dwc2<R, M, C>) }
    }

    pub fn as_xhci(&self) -> Option<&Xhci<R, M, C>> {
        match self.kind {
            Kind::Xhci => Some(self.xhci_ref()),
            #[cfg(feature = "dwc2")]
            Kind::Dwc2 => None,
        }
    }

    #[cfg(feature = "dwc2")]
    pub fn as_dwc2(&self) -> Option<&Dwc2<R, M, C>> {
        match self.kind {
            Kind::Dwc2 => Some(self.dwc2_ref()),
            Kind::Xhci => None,
        }
    }

    /// [`Xhci::irq_off`]. A DWC2 is polled.
    pub fn irq_off(&mut self) {
        match self.kind {
            Kind::Xhci => self.xhci_mut().irq_off(),
            #[cfg(feature = "dwc2")]
            Kind::Dwc2 => {}
        }
    }
    /// [`Xhci::events_read`]. A DWC2 has no event ring.
    pub fn events_read(&self) -> u32 {
        match self.kind {
            Kind::Xhci => self.xhci_ref().events_read(),
            #[cfg(feature = "dwc2")]
            Kind::Dwc2 => 0,
        }
    }

    pub fn ports(&self) -> u8 {
        each!(self, c => c.ports())
    }
    /// True when the controller switches port power, so the core waits for it to settle.
    pub fn port_power_switched(&self) -> bool {
        match self.kind {
            Kind::Xhci => self.xhci_ref().caps().ppc,
            // Its one port was powered at start. The core still waits for the device.
            #[cfg(feature = "dwc2")]
            Kind::Dwc2 => true,
        }
    }
    /// The controller reset while the core still had devices ([`Xhci::reset_pending`]). A DWC2 never reports that.
    pub fn reset_pending(&self) -> bool {
        match self.kind {
            Kind::Xhci => self.xhci_ref().reset_pending(),
            #[cfg(feature = "dwc2")]
            Kind::Dwc2 => false,
        }
    }
    /// A reset is under way ([`Xhci::resetting`]).
    pub fn resetting(&self) -> bool {
        self.as_xhci().is_some_and(|x| x.resetting())
    }
    /// Devices of the reset controller have been removed ([`Xhci::ack_reset`]).
    pub fn ack_reset(&mut self) {
        match self.kind {
            Kind::Xhci => self.xhci_mut().ack_reset(),
            #[cfg(feature = "dwc2")]
            Kind::Dwc2 => {}
        }
    }
    /// Port `port` held a device and had seen no change when the last reset began ([`Xhci::steady_before_reset`]).
    pub fn steady_before_reset(&self, port: u8) -> bool {
        self.as_xhci().is_some_and(|x| x.steady_before_reset(port))
    }
    pub fn reset_began_us(&self) -> u64 {
        self.as_xhci().map_or(0, |x| x.reset_began_us())
    }
    pub fn dma_mask(&self) -> u64 {
        each!(self, c => c.dma_mask())
    }
    pub fn is_dead(&self) -> bool {
        each!(self, c => c.is_dead())
    }
    pub fn lost_events(&self) -> u32 {
        each!(self, c => c.lost_events())
    }
    pub fn clock(&self) -> &C {
        each!(self, c => c.clock())
    }
    pub fn mem(&self) -> &M {
        each!(self, c => c.mem())
    }
    pub fn take_page(&mut self) -> Option<DmaBuf> {
        each_mut!(self, c => c.take_page())
    }
    pub fn poll(&mut self) {
        each_mut!(self, c => c.poll())
    }
    pub fn next_event(&mut self) -> Option<HcEvent> {
        each_mut!(self, c => c.next_event())
    }
    pub fn port_status(&mut self, port: u8) -> PortStatus {
        each_mut!(self, c => c.port_status(port))
    }
    pub fn port_ack(&mut self, port: u8, changes: u32) {
        each_mut!(self, c => c.port_ack(port, changes))
    }
    pub fn port_reset(&mut self, port: u8) {
        each_mut!(self, c => c.port_reset(port))
    }
    pub fn enable_slot(&mut self) -> Result<u8, Error> {
        each_mut!(self, c => c.enable_slot())
    }
    /// Give the device its address. [`Hc::address_poll`] has the answer.
    pub fn address_begin(&mut self, slot: u8, params: SlotParams, ep0_mps: u16) -> Result<(), Error> {
        match self.kind {
            Kind::Xhci => self.xhci_mut().address_begin(slot, params, ep0_mps),
            // Its SET_ADDRESS is a transfer the driver waits out.
            #[cfg(feature = "dwc2")]
            Kind::Dwc2 => self.dwc2_mut().address_device(slot, params, ep0_mps),
        }
    }
    pub fn address_poll(&mut self) -> Option<Result<(), Error>> {
        match self.kind {
            Kind::Xhci => self.xhci_mut().address_poll(),
            #[cfg(feature = "dwc2")]
            Kind::Dwc2 => Some(Ok(())),
        }
    }
    pub fn address_cancel(&mut self) {
        match self.kind {
            Kind::Xhci => self.xhci_mut().address_cancel(),
            #[cfg(feature = "dwc2")]
            Kind::Dwc2 => {}
        }
    }
    pub fn update_slot(&mut self, slot: u8, params: SlotParams) -> Result<(), Error> {
        each_mut!(self, c => c.update_slot(slot, params))
    }
    pub fn set_ep0_mps(&mut self, slot: u8, mps: u16) -> Result<(), Error> {
        each_mut!(self, c => c.set_ep0_mps(slot, mps))
    }
    pub fn configure_endpoints(&mut self, slot: u8, specs: &[EpSpec]) -> Result<(), Error> {
        each_mut!(self, c => c.configure_endpoints(slot, specs))
    }
    /// The controller let go of the endpoints' buffers unless it is dead afterwards ([`Hc::is_dead`]), also on `Err`.
    pub fn drop_endpoints(&mut self, slot: u8, dcis: u32) -> Result<(), Error> {
        each_mut!(self, c => c.drop_endpoints(slot, dcis))
    }
    /// As [`Hc::drop_endpoints`], for every endpoint of the slot.
    pub fn disable_slot(&mut self, slot: u8) -> Result<(), Error> {
        each_mut!(self, c => c.disable_slot(slot))
    }
    pub fn ep_halted(&self, ep: u16) -> bool {
        each!(self, c => c.ep_halted(ep))
    }
    pub fn queue_td(&mut self, ep: u16, spec: TdSpec) -> Result<(), Error> {
        each_mut!(self, c => c.queue_td(ep, spec))
    }
    /// [`Xhci::port_link`], [`Xhci::pause_slot`] and [`Xhci::resume_slot`]. A DWC2 suspends nothing.
    pub fn port_link(&mut self, port: u8, pls: u32) {
        if self.kind == Kind::Xhci {
            self.xhci_mut().port_link(port, pls);
        }
    }
    pub fn pause_slot(&mut self, slot: u8) {
        if self.kind == Kind::Xhci {
            self.xhci_mut().pause_slot(slot);
        }
    }
    pub fn resume_slot(&mut self, slot: u8) {
        if self.kind == Kind::Xhci {
            self.xhci_mut().resume_slot(slot);
        }
    }
    /// [`Xhci::max_streams`]. A DWC2 is USB 2 and has none.
    pub fn max_streams(&self) -> u8 {
        self.as_xhci().map_or(0, |x| x.max_streams())
    }
    /// [`Xhci::cancel_stream`].
    pub fn cancel_stream(&mut self, ep: u16, stream: u16) -> Result<(), Error> {
        match self.kind {
            Kind::Xhci => self.xhci_mut().cancel_stream(ep, stream),
            #[cfg(feature = "dwc2")]
            Kind::Dwc2 => Err(Error::Invalid),
        }
    }
    pub fn recover_halted(&mut self) -> usize {
        each_mut!(self, c => c.recover_halted())
    }
    /// Stop endpoint `ep`. On return the controller no longer touches its buffers, or it is dead and its memory is quarantined.
    pub fn abort_ep(&mut self, ep: u16) {
        each_mut!(self, c => c.abort_ep(ep))
    }
}
