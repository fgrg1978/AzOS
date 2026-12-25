// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! xHCI 1.2 host: command ring, interrupter 0, slots, endpoints, ports.
//! With HCCPARAMS1.AC64 clear, the DMA mask drops to 32 bits ([`Error::Bounce`] above that).
//! A failed transfer halts the endpoint. [`Xhci::recover_halted`] resets it and points dequeue at enqueue. CLEAR_FEATURE(ENDPOINT_HALT) stays with the class driver.
//! Command timeouts, and USBSTS.HSE / HCE (§4.10.2.6, §4.24.1), go through `azos_drv_api::recovery`.
//! Address Device waits for the device, so it is posted and looked at later ([`Xhci::address_begin`]). One that does not answer is taken off the command ring; the controller goes on.
//! A reset halts the controller before anything else happens, so its DMA is over. The rest ([`Restart`]) goes on in [`Xhci::poll`]. It programs the same memory again. Until [`Xhci::ack_reset`], every command is [`Error::Reset`]. The next fault latches the controller dead, and [`Memory::quarantine`] leaks later frees.
//! A buffer comes back only once the controller can no longer touch it. A refused stop is a timeout.

use super::context::{self, EpParams, Layout, SlotParams};
use super::regs::{self, Caps, Speed};
use super::ring::{EventRing, ProducerRing, RING_TRBS};
use super::stream::{self, Streams};
use super::trb::{self, cc, ty, Trb, TRB_BYTES};
use crate::hw::{Arena, Clock, DmaBuf, Memory, Regs, PAGE};
use crate::{MAX_DEVICES, MAX_PIPES};
use azos_drv_api::recovery::{Class, Recovery, Verdict};

/// Endpoint table. One control endpoint per device slot, then one per open pipe.
pub const MAX_EPS: usize = MAX_DEVICES + MAX_PIPES;
pub const MAX_TDS: usize = if crate::PIPE_DEPTH > 8 { crate::PIPE_DEPTH } else { 8 };
const EVENT_QUEUE: usize = 128;

const CMD_TIMEOUT_US: u64 = 1_000_000;
/// A device completes SET_ADDRESS within 50 ms (USB 2.0, 9.2.6.3). The rest is for the controller's retries.
const ADDRESS_TIMEOUT_US: u64 = 500_000;
/// The same while another command waits behind it.
const ADDRESS_GRACE_US: u64 = 100_000;
/// How long the controller may take to stop its command ring (xHCI 1.2, 4.6.1.2).
const ABORT_TIMEOUT_US: u64 = 500_000;
const RESET_TIMEOUT_US: u64 = 1_000_000;
const HALT_TIMEOUT_US: u64 = 200_000;
const HANDOFF_TIMEOUT_US: u64 = 1_000_000;
/// Longest a stop takes to be confirmed or given up on. A command already on the ring, then up to three (Stop or Reset Endpoint, tried in turn,
/// then Set TR Dequeue); the last may time out, and the reset it asks for confirms the halt or gives up. The rest of the reset touches no buffer.
pub const STOP_WORST_US: u64 = ADDRESS_GRACE_US + ABORT_TIMEOUT_US + 3 * CMD_TIMEOUT_US + HALT_TIMEOUT_US;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Timeout,
    NoMemory,
    BadCaps,
    /// A capability offset puts a register past the mapped window.
    RegistersOutsideWindow,
    Dead,
    Command(u8),
    Invalid,
    /// The ring or the descriptor FIFO is full. Try again after a completion.
    Busy,
    /// The buffer sits above the addresses this controller can reach.
    Bounce,
    Dma,
    /// A timeout already reset the controller. Nothing is accepted until [`Xhci::ack_reset`].
    Reset,
}

/// Cause byte, stored in the high byte of a `usb-host-fault` record ([`Fault::detail`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Fault {
    Timeout = 1,
    /// USBSTS.HSE. The controller reported a host system error (its DMA failed).
    HostSystemError = 2,
    /// USBSTS.HCE. The controller found an internal error.
    HostControllerError = 3,
    /// A command that should have released an endpoint was refused. It may still write those buffers.
    Refused = 4,
}

impl Fault {
    /// High byte is the cause. Low byte is the unanswered command type, or 0 when the controller reported the error itself.
    pub const fn detail(self, trb_type: u8) -> u64 {
        (self as u64) << 8 | trb_type as u64
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    Core,
    Pipe(u8),
    /// Status-change endpoint of the hub in slot `n`.
    Hub(u8),
}

#[derive(Clone, Copy, Debug)]
pub enum TdKind {
    /// Setup, optional data, status. `buf` is a bus address. `len` is the data stage, 0 when there is none.
    Control { setup: [u8; 8], buf: u64, len: u16, dir_in: bool },
    Data { buf: u64, len: u32, dir_in: bool },
    /// One service interval on an isochronous IN endpoint, no larger than its bytes per interval.
    Isoch { buf: u64, len: u32 },
    /// A transfer on one stream of a bulk endpoint configured with streams. One at a time on each.
    Stream { stream: u16, buf: u64, len: u32, dir_in: bool },
}

#[derive(Clone, Copy, Debug)]
pub struct TdSpec {
    pub owner: Owner,
    pub tag: u32,
    pub kind: TdKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Done {
    pub owner: Owner,
    pub tag: u32,
    /// Completion code from the event that finished the transfer (`cc::*`).
    pub code: u8,
    pub actual: u32,
    pub slot: u8,
    pub dci: u8,
}

impl Done {
    pub fn ok(&self) -> bool {
        self.code == cc::SUCCESS || self.code == cc::SHORT_PACKET
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HcEvent {
    /// Port `n` (1-based) changed.
    PortChange(u8),
    Done(Done),
    HostError(u8),
}

#[derive(Clone, Copy, Debug)]
struct Td {
    owner: Owner,
    tag: u32,
    first_idx: u16,
    /// Ring entries from the first TRB through the last, Link TRBs included.
    span: u16,
    last_bus: u64,
    len: u32,
    control: bool,
    /// Bytes a short control data stage moved. Held here until the status stage reports.
    short: Option<u32>,
}

impl Td {
    /// The TRB at `idx` of a ring of `trbs` is this descriptor's.
    fn holds(&self, idx: usize, trbs: usize) -> bool {
        (idx + trbs - self.first_idx as usize) % trbs < self.span as usize
    }

    /// Its TRBs were written to `ring`, `at` the first and the last.
    fn placed(&mut self, ring: &ProducerRing, at: (u64, u64)) {
        let first = ring.index_of(at.0).unwrap_or(0);
        let last = ring.index_of(at.1).unwrap_or(0);
        self.first_idx = first as u16;
        self.span = ((last + ring.trbs() - first) % ring.trbs() + 1) as u16;
        self.last_bus = at.1;
    }
}

const TD_NONE: Td = Td {
    owner: Owner::Core,
    tag: 0,
    first_idx: 0,
    span: 0,
    last_bus: 0,
    len: 0,
    control: false,
    short: None,
};

pub struct Ep {
    ring: Option<ProducerRing>,
    /// In place of `ring`. `tds[n - 1]` is then stream `n`'s descriptor, none while its span is 0.
    streams: Option<Streams>,
    slot: u8,
    dci: u8,
    mps: u16,
    /// Endpoint-context max burst: packets per burst, minus one.
    burst: u8,
    /// Isochronous. A failed descriptor does not halt the endpoint.
    isoch: bool,
    tds: [Td; MAX_TDS],
    head: u8,
    count: u8,
    /// Ring entries held by descriptors still in flight.
    inflight: u16,
    halted: bool,
    /// Stopped by [`Xhci::pause_slot`]. What is queued goes on later.
    paused: bool,
}

impl Ep {
    const fn new() -> Ep {
        Ep { ring: None, streams: None, slot: 0, dci: 0, mps: 0, burst: 0, isoch: false, tds: [TD_NONE; MAX_TDS], head: 0, count: 0, inflight: 0, halted: false, paused: false }
    }
    fn td(&self, k: usize) -> &Td {
        &self.tds[(self.head as usize + k) % MAX_TDS]
    }
    fn pop(&mut self) -> Td {
        let t = self.tds[self.head as usize];
        self.head = ((self.head as usize + 1) % MAX_TDS) as u8;
        self.count -= 1;
        self.inflight = self.inflight.saturating_sub(t.span);
        t
    }

    /// The descriptor at index `at` of `tds`. Without streams that is the oldest.
    fn take_at(&mut self, at: usize) -> Td {
        if self.streams.is_none() {
            return self.pop();
        }
        self.count -= 1;
        core::mem::replace(&mut self.tds[at], TD_NONE)
    }

    /// Any descriptor in flight, the oldest first when they run in order.
    fn take(&mut self) -> Option<Td> {
        let at = match self.streams {
            Some(_) => self.tds.iter().position(|t| t.span != 0)?,
            None if self.count == 0 => return None,
            None => self.head as usize,
        };
        Some(self.take_at(at))
    }

    /// Bytes the descriptor at `at` moved up to and including the TRB at `ptr`, which left `residue`.
    fn moved(&self, at: usize, ptr: u64, residue: u32) -> u32 {
        let td = &self.tds[at];
        let up_to = |ring: &ProducerRing| {
            let idx = ring.index_of(ptr).unwrap_or(td.first_idx as usize);
            let mut sum = 0u32;
            let mut i = td.first_idx as usize;
            loop {
                let o = i * TRB_BYTES;
                let t = Trb { param: 0, status: ring.buf().r32(o + 8), control: ring.buf().r32(o + 12) };
                if matches!(t.trb_type(), ty::NORMAL | ty::DATA | ty::ISOCH) {
                    let l = t.status & 0x1_ffff;
                    if i == idx {
                        return sum + l.saturating_sub(residue);
                    }
                    sum += l;
                }
                if i == idx {
                    return sum;
                }
                i = (i + 1) % ring.trbs();
                if i == td.first_idx as usize {
                    return sum;
                }
            }
        };
        match &self.streams {
            Some(s) => up_to(&s.ring(at as u16 + 1)),
            None => self.ring.as_ref().map_or(0, up_to),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortStatus(pub u32);

impl PortStatus {
    pub fn connected(&self) -> bool {
        self.0 & regs::PORTSC_CCS != 0
    }
    pub fn enabled(&self) -> bool {
        self.0 & regs::PORTSC_PED != 0
    }
    pub fn resetting(&self) -> bool {
        self.0 & regs::PORTSC_PR != 0
    }
    pub fn powered(&self) -> bool {
        self.0 & regs::PORTSC_PP != 0
    }
    pub fn changes(&self) -> u32 {
        self.0 & regs::PORTSC_CHANGES
    }
    pub fn link_state(&self) -> u32 {
        (self.0 & regs::PORTSC_PLS_MASK) >> regs::PORTSC_PLS_SHIFT
    }
    pub fn speed(&self) -> Option<Speed> {
        Speed::from_psiv((self.0 & regs::PORTSC_SPEED_MASK) >> regs::PORTSC_SPEED_SHIFT)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct EpSpec {
    pub dci: u8,
    pub ep_type: u8,
    pub mps: u16,
    pub burst: u8,
    pub mult: u8,
    pub interval: u8,
    pub max_esit: u32,
    /// Slot in the endpoint table (see [`Xhci::ep_for_pipe`]).
    pub ep: u16,
    /// Streams of a bulk endpoint, up to [`Xhci::max_streams`]. 0: none.
    pub streams: u8,
}

/// A command on the ring, and what became of it.
struct Posted {
    at: u64,
    ty: u8,
    /// When it is taken off the ring. Once `aborting`: when the controller must have stopped the ring.
    until_us: u64,
    aborting: bool,
    done: Option<u8>,
}

/// What a reset waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    /// USBCMD.HCRST clears.
    Reset,
    /// USBSTS.CNR clears.
    Ready,
    /// USBSTS.HCHalted clears.
    Run,
    /// The first command is answered.
    Noop,
}

/// A reset under way. The controller was halted before it began.
struct Restart {
    step: Wait,
    until_us: u64,
    /// For the record.
    detail: u64,
    waited_ms: u64,
}

pub struct Xhci<R: Regs, M: Memory, C: Clock> {
    regs: R,
    mem: M,
    clock: C,
    caps: Caps,
    op: usize,
    rt: usize,
    db: usize,
    layout: Layout,
    mask: u64,
    irq: bool,
    arena: Arena,
    dcbaa: DmaBuf,
    /// Event ring segment table, one segment. A reset programs it again.
    erst: DmaBuf,
    scratch_array: Option<DmaBuf>,
    scratch_bufs: Option<DmaBuf>,
    cmd: ProducerRing,
    evt: EventRing,
    input: DmaBuf,
    slots_en: u8,
    dev_ctx: [DmaBuf; MAX_DEVICES],
    slot_params: [SlotParams; MAX_DEVICES],
    /// DCIs configured on a slot. Bit n is DCI n.
    configured: [u32; MAX_DEVICES],
    /// Endpoint-table index for `(slot, dci)`. `NO_EP` when there is none.
    route: [[u16; 32]; MAX_DEVICES],
    eps: [Ep; MAX_EPS],
    cmd_done: Option<Trb>,
    events: [Option<HcEvent>; EVENT_QUEUE],
    ev_head: usize,
    ev_count: usize,
    lost_events: u32,
    events_read: u32,
    /// Transfer events that named no queued descriptor.
    stray_events: u32,
    /// Live, mid-reset, or latched dead. The device timeout policy owns this.
    recovery: Recovery,
    /// A command nobody waits for in place.
    posted: Option<Posted>,
    /// Input context of [`Xhci::address_begin`]. The command reads it for as long as it lasts.
    address_input: DmaBuf,
    restart: Option<Restart>,
    /// Reset finished. The core has not yet dropped the devices the controller forgot.
    reset_pending: bool,
    /// [`Xhci::steady_before_reset`], bit n-1 for port n.
    steady: [u64; 4],
    reset_began_us: u64,
}

const NO_EP: u16 = u16::MAX;

impl<R: Regs, M: Memory, C: Clock> Xhci<R, M, C> {
    /// Reset and start the controller at `regs`, a window of `window` bytes. `dma_mask` is the DMA ceiling. `irq` arms interrupter 0.
    pub fn new(regs: R, window: usize, mem: M, clock: C, dma_mask: u64, irq: bool) -> Result<Self, Error> {
        let mut slot = core::mem::MaybeUninit::<Self>::uninit();
        Self::init(&mut slot, regs, window, mem, clock, dma_mask, irq)?;
        // SAFETY: `init` returned `Ok`, so it wrote every field.
        Ok(unsafe { slot.assume_init() })
    }

    /// [`Xhci::new`] in place, so the controller never sits on the caller's stack.
    /// On `Err` the slot stays uninitialized. A failed `start` frees its DMA by hand. Nothing here implements `Drop`.
    pub fn init<'a>(
        slot: &'a mut core::mem::MaybeUninit<Self>,
        regs: R,
        window: usize,
        mem: M,
        clock: C,
        dma_mask: u64,
        irq: bool,
    ) -> Result<&'a mut Self, Error> {
        let caps = read_caps(&regs, window)?;
        let op = caps.op_base();

        // Take a firmware-owned controller (BIOS keyboard on SMI) before touching anything else.
        match bios_handoff(&regs, &clock, &caps, window) {
            // Firmware that never lets go is overridden: the reset below takes the controller.
            Ok(_) | Err(Error::Timeout) => {}
            Err(e) => return Err(e),
        }

        // Halt first. Resetting a controller that is still running is undefined.
        halt(&regs, &clock, op)?;
        wait_reg(&regs, &clock, op + regs::USBSTS, regs::STS_CNR, 0, RESET_TIMEOUT_US)?;
        regs.write32(op + regs::USBCMD, regs::CMD_HCRST);
        wait_reg(&regs, &clock, op + regs::USBCMD, regs::CMD_HCRST, 0, RESET_TIMEOUT_US)?;
        wait_reg(&regs, &clock, op + regs::USBSTS, regs::STS_CNR, 0, RESET_TIMEOUT_US)?;

        // 64-bit DMA only when the controller says it can.
        #[cfg(feature = "canary-ac64")]
        let mask = dma_mask;
        #[cfg(not(feature = "canary-ac64"))]
        let mask = if caps.ac64 { dma_mask } else { dma_mask.min(0xffff_ffff) };

        // PAGESIZE bit n is a page of 2^(n + 12) bytes.
        let ps = regs.read32(op + regs::PAGESIZE) & 0xffff;
        if ps == 0 {
            return Err(Error::BadCaps);
        }
        let hc_page = 1usize << (12 + ps.trailing_zeros());

        let region = mem.alloc_region(crate::hw::ARENA_PAGES * PAGE, PAGE, mask).ok_or(Error::NoMemory)?;
        let Some(mut arena) = Arena::new(region) else {
            mem.free_region(region);
            return Err(Error::NoMemory);
        };
        let (Some(dcbaa), Some(cmd_page), Some(evt_page), Some(erst), Some(input), Some(address_input)) =
            (arena.page(&mem), arena.page(&mem), arena.page(&mem), arena.page(&mem), arena.page(&mem), arena.page(&mem))
        else {
            mem.free_region(region);
            return Err(Error::NoMemory);
        };
        let cmd_ring = ProducerRing::new(cmd_page);
        let evt = EventRing::new(evt_page);
        let layout = Layout { size: caps.ctx_size() };
        let p = slot.as_mut_ptr();
        // SAFETY: `p` is valid and aligned; each field is written once via `addr_of_mut!`
        // before `&mut *p`. Tables are filled element by element (no table-sized temporary).
        let x = unsafe {
            use core::ptr::addr_of_mut;
            addr_of_mut!((*p).regs).write(regs);
            addr_of_mut!((*p).mem).write(mem);
            addr_of_mut!((*p).clock).write(clock);
            addr_of_mut!((*p).caps).write(caps);
            addr_of_mut!((*p).op).write(op);
            addr_of_mut!((*p).rt).write(caps.rtsoff);
            addr_of_mut!((*p).db).write(caps.dboff);
            addr_of_mut!((*p).layout).write(layout);
            addr_of_mut!((*p).mask).write(mask);
            addr_of_mut!((*p).irq).write(irq);
            addr_of_mut!((*p).arena).write(arena);
            addr_of_mut!((*p).dcbaa).write(dcbaa);
            addr_of_mut!((*p).erst).write(erst);
            addr_of_mut!((*p).scratch_array).write(None);
            addr_of_mut!((*p).scratch_bufs).write(None);
            addr_of_mut!((*p).cmd).write(cmd_ring);
            addr_of_mut!((*p).evt).write(evt);
            addr_of_mut!((*p).input).write(input);
            addr_of_mut!((*p).slots_en).write(caps.max_slots.min(MAX_DEVICES as u32) as u8);
            let dev_ctx = addr_of_mut!((*p).dev_ctx).cast::<DmaBuf>();
            let slot_params = addr_of_mut!((*p).slot_params).cast::<SlotParams>();
            let configured = addr_of_mut!((*p).configured).cast::<u32>();
            let route = addr_of_mut!((*p).route).cast::<[u16; 32]>();
            for i in 0..MAX_DEVICES {
                dev_ctx.add(i).write(DmaBuf::EMPTY);
                slot_params.add(i).write(SlotParams::default());
                configured.add(i).write(0);
                route.add(i).write([NO_EP; 32]);
            }
            let eps = addr_of_mut!((*p).eps).cast::<Ep>();
            for i in 0..MAX_EPS {
                eps.add(i).write(const { Ep::new() });
            }
            addr_of_mut!((*p).cmd_done).write(None);
            addr_of_mut!((*p).posted).write(None);
            addr_of_mut!((*p).address_input).write(address_input);
            addr_of_mut!((*p).restart).write(None);
            let events = addr_of_mut!((*p).events).cast::<Option<HcEvent>>();
            for i in 0..EVENT_QUEUE {
                events.add(i).write(None);
            }
            addr_of_mut!((*p).ev_head).write(0);
            addr_of_mut!((*p).ev_count).write(0);
            addr_of_mut!((*p).lost_events).write(0);
            addr_of_mut!((*p).events_read).write(0);
            addr_of_mut!((*p).stray_events).write(0);
            addr_of_mut!((*p).recovery)
                .write(Recovery::new(Class::Usb, "xhci", azos_limits::DEVICE_TIMEOUT_RESETS as u8, azos_limits::DEVICE_TIMEOUT_WINDOW_S as u32));
            addr_of_mut!((*p).reset_pending).write(false);
            addr_of_mut!((*p).steady).write([0; 4]);
            addr_of_mut!((*p).reset_began_us).write(0);
            &mut *p
        };
        match x.start(hc_page) {
            Ok(()) => Ok(x),
            Err(e) => {
                x.free_dma();
                Err(e)
            }
        }
    }

    fn start(&mut self, hc_page: usize) -> Result<(), Error> {
        let caps = self.caps;
        // Scratchpad pages stay with the controller. A later reset hands it those same pages.
        if caps.scratchpads > 0 {
            let n = caps.scratchpads as usize;
            let arr_len = (n * 8).next_multiple_of(PAGE);
            let arr = self.mem.alloc_region(arr_len, 64, self.mask).ok_or(Error::NoMemory)?;
            self.scratch_array = Some(arr);
            let bufs = self.mem.alloc_region(n * hc_page, hc_page, self.mask).ok_or(Error::NoMemory)?;
            self.scratch_bufs = Some(bufs);
            for i in 0..n {
                arr.w64(i * 8, bufs.bus_at(i * hc_page));
            }
            self.mem.to_device(arr.cpu(), arr_len);
            self.dcbaa.w64(0, arr.bus());
        }
        if !self.mem.enable() {
            return Err(Error::Dma);
        }
        self.program()
    }

    /// Bring the halted controller up, waited out here.
    fn program(&mut self) -> Result<(), Error> {
        self.run();
        wait_reg(&self.regs, &self.clock, self.op + regs::USBSTS, regs::STS_HCH, 0, HALT_TIMEOUT_US)?;
        // One command round trip before anything else trusts the rings.
        self.command(Trb::noop_cmd())?;
        self.power_ports();
        Ok(())
    }

    /// Program a halted controller (DCBAA, command ring, interrupter 0) and set Run. Bring-up and reset both come through here.
    fn run(&mut self) {
        let (op, rt) = (self.op, self.rt);
        self.mem.to_device(self.dcbaa.cpu(), PAGE);
        self.erst.w64(0, self.evt.base());
        self.erst.w32(8, RING_TRBS as u32);
        self.mem.to_device(self.erst.cpu(), 16);

        // The tables above have to be visible before the registers below point at them.
        azos_dma::order::io_wmb();
        let r = &self.regs;
        r.write32(op + regs::CONFIG, self.slots_en as u32);
        r.write64_lo_hi(op + regs::DCBAAP, self.dcbaa.bus());
        r.write64_lo_hi(op + regs::CRCR, self.cmd.base() | regs::CRCR_RCS);
        // Interrupter 0: size, then dequeue, then base. Writing the base is what arms the ring.
        let ir0 = rt + regs::ir(0);
        r.write32(ir0 + regs::ERSTSZ, 1);
        r.write64_lo_hi(ir0 + regs::ERDP, self.evt.base());
        r.write64_lo_hi(ir0 + regs::ERSTBA, self.erst.bus());
        r.write32(ir0 + regs::IMOD, regs::imod(azos_limits::USB_XHCI_IMOD_NS as u32));
        r.write32(ir0 + regs::IMAN, regs::IMAN_IP | if self.irq { regs::IMAN_IE } else { 0 });
        r.write32(op + regs::USBCMD, regs::CMD_RS | regs::CMD_HSEE | if self.irq { regs::CMD_INTE } else { 0 });
    }

    /// Turn on ports the controller left unpowered. The core waits out the power-good time.
    fn power_ports(&self) {
        if self.caps.ppc {
            for p in 1..=self.ports() {
                if self.port_status(p).0 & regs::PORTSC_PP == 0 {
                    self.port_write(p, regs::PORTSC_PP);
                }
            }
        }
    }

    /// The buffers go back once the controller is halted. One that never halts may still write them, so they stay out of use until reboot.
    fn free_dma(&mut self) {
        self.regs.write32(self.op + regs::USBCMD, 0);
        let halted = wait_reg(&self.regs, &self.clock, self.op + regs::USBSTS, regs::STS_HCH, regs::STS_HCH, HALT_TIMEOUT_US);
        if halted.is_err() {
            self.mem.quarantine();
        }
        if let Some(b) = self.scratch_bufs.take() {
            self.mem.free_region(b);
        }
        if let Some(a) = self.scratch_array.take() {
            self.mem.free_region(a);
        }
        self.mem.free_region(self.arena.region());
    }

    pub fn caps(&self) -> &Caps {
        &self.caps
    }
    pub fn ports(&self) -> u8 {
        self.caps.max_ports.min(255) as u8
    }
    pub fn max_slots(&self) -> u8 {
        self.slots_en
    }
    pub fn dma_mask(&self) -> u64 {
        self.mask
    }
    /// Streams one bulk endpoint may have here. 0: the controller has none.
    pub fn max_streams(&self) -> u8 {
        stream::served(self.caps.max_psa)
    }
    pub fn irq_mode(&self) -> bool {
        self.irq
    }
    /// Offset of interrupter 0's IMAN. Its handler writes [`regs::IMAN_IP`] there to turn it off.
    pub fn iman_at(&self) -> usize {
        self.rt + regs::ir(0) + regs::IMAN
    }
    /// Polled from now on, over a reset too.
    pub fn irq_off(&mut self) {
        self.irq = false;
        self.regs.write32(self.iman_at(), regs::IMAN_IP);
        let cmd = self.regs.read32(self.op + regs::USBCMD);
        self.regs.write32(self.op + regs::USBCMD, cmd & !regs::CMD_INTE);
    }
    /// Events read so far, wrapping.
    pub fn events_read(&self) -> u32 {
        self.events_read
    }
    /// Latched dead until reboot: the reset budget is spent, a reset failed, or the controller reported an error.
    pub fn is_dead(&self) -> bool {
        self.recovery.dead()
    }
    /// A reset finished and the core has not dropped the controller's devices. Commands stay [`Error::Reset`] until [`Xhci::ack_reset`].
    pub fn reset_pending(&self) -> bool {
        self.reset_pending
    }
    /// A reset is under way: the registers are not to be touched. [`Xhci::poll`] goes on with it.
    pub fn resetting(&self) -> bool {
        self.restart.is_some()
    }
    /// Nothing is accepted: a reset is under way, or the core has not caught up with one.
    fn down(&self) -> bool {
        self.reset_pending || self.resetting()
    }
    pub fn ack_reset(&mut self) {
        self.reset_pending = false;
    }
    /// Root port `port` was connected, with no connect change latched, when the last reset began.
    pub fn steady_before_reset(&self, port: u8) -> bool {
        let i = port.wrapping_sub(1) as usize;
        self.steady[i / 64] & 1 << (i % 64) != 0
    }
    pub fn reset_began_us(&self) -> u64 {
        self.reset_began_us
    }
    pub fn lost_events(&self) -> u32 {
        self.lost_events
    }
    pub fn stray_events(&self) -> u32 {
        self.stray_events
    }
    pub fn clock(&self) -> &C {
        &self.clock
    }
    pub fn mem(&self) -> &M {
        &self.mem
    }
    pub fn free_pages(&self) -> usize {
        self.arena.free_pages()
    }
    pub fn take_page(&mut self) -> Option<DmaBuf> {
        self.arena.page(&self.mem)
    }

    /// Ring doorbell `target`. `io_wmb` makes the new TRBs visible before the controller can read them.
    fn doorbell(&self, target: usize, value: u32) {
        azos_dma::order::io_wmb();
        self.regs.write32(self.db + 4 * target, value);
    }

    fn push_event(&mut self, e: HcEvent) {
        if self.ev_count == EVENT_QUEUE {
            self.lost_events += 1;
            return;
        }
        let at = (self.ev_head + self.ev_count) % EVENT_QUEUE;
        self.events[at] = Some(e);
        self.ev_count += 1;
    }

    pub fn next_event(&mut self) -> Option<HcEvent> {
        if self.ev_count == 0 {
            return None;
        }
        let e = self.events[self.ev_head].take();
        self.ev_head = (self.ev_head + 1) % EVENT_QUEUE;
        self.ev_count -= 1;
        e
    }

    /// Drain the event ring, one lap at most. Stop while the core's queue is nearly full.
    pub fn poll(&mut self) {
        self.go_on_restarting();
        // No event ring to read before the controller runs again.
        if self.restart.as_ref().is_some_and(|r| r.step != Wait::Noop) {
            return;
        }
        let mut any = false;
        for _ in 0..RING_TRBS {
            if self.ev_count + 8 >= EVENT_QUEUE {
                break;
            }
            let Some(t) = self.evt.pop(&self.mem) else { break };
            any = true;
            self.events_read = self.events_read.wrapping_add(1);
            self.handle_event(t);
        }
        // Ack the interrupt: the pending flags, then ERDP (a 1 in EHB clears it). An event that came since the last read interrupts again at that write, so its flags must not be cleared after it.
        let ir0 = self.rt + regs::ir(0);
        if any || self.regs.read32(self.op + regs::USBSTS) & regs::STS_EINT != 0 {
            self.regs.write32(self.op + regs::USBSTS, regs::STS_EINT);
            self.regs.write32(ir0 + regs::IMAN, regs::IMAN_IP | if self.irq { regs::IMAN_IE } else { 0 });
            self.regs.write64_lo_hi(ir0 + regs::ERDP, self.evt.erdp());
        }
        // HSE and HCE take the same fault path as a command timeout.
        let sts = self.regs.read32(self.op + regs::USBSTS);
        // Nobody answers there: the card was pulled out. A reset would only wait for it.
        if sts == u32::MAX {
            self.recovery.latch();
            self.quarantine_if_dead();
            return;
        }
        if sts & (regs::STS_HSE | regs::STS_HCE) != 0 {
            // Canary: the controller latches at once, as before the decision.
            if cfg!(feature = "canary-xhci-hse-latches") {
                self.recovery.latch();
                return;
            }
            let cause = if sts & regs::STS_HCE != 0 { Fault::HostControllerError } else { Fault::HostSystemError };
            self.fault(cause, 0, 0);
        }
        self.look_at_posted();
        self.go_on_restarting();
    }

    fn handle_event(&mut self, t: Trb) {
        match t.trb_type() {
            // An aborted command stopped the ring (xHCI 1.2, 4.6.1.2). What waits behind it goes on.
            ty::COMMAND_COMPLETION if t.code() == cc::COMMAND_RING_STOPPED => self.doorbell(0, 0),
            ty::COMMAND_COMPLETION => match self.posted.as_mut() {
                Some(p) if p.at == t.param & !0xf => p.done = Some(t.code()),
                _ => self.cmd_done = Some(t),
            },
            ty::PORT_STATUS_CHANGE => self.push_event(HcEvent::PortChange(t.port_id())),
            ty::TRANSFER_EVENT => self.transfer_event(t),
            ty::HOST_CONTROLLER_EVENT => {
                self.push_event(HcEvent::HostError(t.code()));
            }
            _ => {}
        }
    }

    /// Post a command and wait. Anything but success is [`Error::Command`]. An Enable Slot id comes back in the event.
    pub fn command(&mut self, t: Trb) -> Result<Trb, Error> {
        // The ring runs one command at a time, and this one's time must not go on another's.
        self.wait_out_posted();
        if self.recovery.dead() {
            return Err(Error::Dead);
        }
        if self.down() {
            return Err(Error::Reset);
        }
        self.cmd_done = None;
        let ty = t.trb_type();
        let at = self.push_command(t);
        let deadline = self.clock.now_us() + CMD_TIMEOUT_US;
        loop {
            self.poll();
            if let Some(done) = self.cmd_done.take() {
                if done.param & !0xf == at {
                    return if done.code() == cc::SUCCESS { Ok(done) } else { Err(Error::Command(done.code())) };
                }
                // Completion of an older command we already gave up on. Ignore it.
            }
            if self.recovery.dead() {
                return Err(Error::Dead);
            }
            // The controller already reset itself while this command was in flight.
            if self.down() {
                return Err(Error::Reset);
            }
            if self.clock.now_us() >= deadline {
                // Abort the command ring. A late completion must not be taken for the next command.
                self.regs.write64_lo_hi(self.op + regs::CRCR, regs::CRCR_CA);
                self.fault(Fault::Timeout, ty, CMD_TIMEOUT_US / 1000);
                return Err(Error::Timeout);
            }
            self.clock.delay_us(50);
        }
    }

    fn push_command(&mut self, t: Trb) -> u64 {
        let at = self.cmd.push(&self.mem, t);
        // CHAOS `xhci-command-drop` skips the doorbell and the command times out. Not while a reset is in progress.
        if !(self.recovery.live() && azos_chaos::fire(azos_chaos::Point::XhciCommandDrop)) {
            self.doorbell(0, 0);
        }
        at
    }

    /// Post a command and go on. One at a time.
    fn post(&mut self, t: Trb, timeout_us: u64) {
        let ty = t.trb_type();
        let at = self.push_command(t);
        self.posted = Some(Posted { at, ty, until_us: self.clock.now_us().saturating_add(timeout_us), aborting: false, done: None });
    }

    /// Take a posted command that is overdue off the ring. A controller that does not stop its ring is at fault, not the device.
    fn look_at_posted(&mut self) {
        let now = self.clock.now_us();
        let Some(p) = self.posted.as_mut().filter(|p| p.done.is_none() && now >= p.until_us) else { return };
        if p.aborting {
            let ty = p.ty;
            return self.fault(Fault::Timeout, ty, (ADDRESS_TIMEOUT_US + ABORT_TIMEOUT_US) / 1000);
        }
        p.aborting = true;
        p.until_us = now.saturating_add(ABORT_TIMEOUT_US);
        self.regs.write64_lo_hi(self.op + regs::CRCR, regs::CRCR_CA);
    }

    /// Another command needs the ring.
    fn wait_out_posted(&mut self) {
        let grace = self.clock.now_us().saturating_add(ADDRESS_GRACE_US);
        if let Some(p) = self.posted.as_mut().filter(|p| !p.aborting) {
            p.until_us = p.until_us.min(grace);
        }
        // Ended by the answer, by the abort, or by the reset that forgets the command.
        while !self.recovery.dead() && !self.resetting() && self.posted.as_ref().is_some_and(|p| p.done.is_none()) {
            self.poll();
            self.clock.delay_us(50);
        }
    }

    /// Reset, or latch dead once the resets are spent. A fault during a reset fails that reset.
    fn fault(&mut self, cause: Fault, ty: u8, waited_ms: u64) {
        let detail = cause.detail(ty);
        // Canary: the first timeout latches the controller, as before the policy.
        if cfg!(feature = "canary-xhci-no-reset") {
            self.recovery.latch();
            self.halt();
            self.quarantine_if_dead();
            return;
        }
        match self.recovery.timed_out(detail, waited_ms, (self.clock.now_us() / 1_000_000) as u32) {
            Verdict::Reset => return self.reset(detail, waited_ms),
            Verdict::Latch => self.halt(),
            Verdict::Handled => {}
        }
        self.quarantine_if_dead();
    }

    fn quarantine_if_dead(&self) {
        // Canary: a controller whose halt nobody confirmed gets its buffers freed.
        if self.recovery.dead() && !cfg!(feature = "canary-dead-hc-frees") {
            self.mem.quarantine();
        }
    }

    /// A refused release is a fault: the controller may still be writing. Buffers are free again only if it is not latched dead.
    fn stopped_or_fault(&mut self, r: Result<(), Error>, ty: u8) -> bool {
        // Canary: a refused stop is taken for a stop.
        if matches!(r, Err(Error::Command(_))) && !cfg!(feature = "canary-xhci-refusal-ignored") {
            self.fault(Fault::Refused, ty, 0);
        }
        !self.recovery.dead()
    }

    /// Halt and HCRST. The halt is waited out here (16 ms at most, xHCI 1.2, 5.4.1): once a caller sees the fault it may free its buffers.
    /// Driver slots stay until the core drops every device ([`Xhci::reset_pending`]).
    fn reset(&mut self, detail: u64, waited_ms: u64) {
        let op = self.op;
        self.posted = None;
        self.cmd_done = None;
        self.reset_began_us = self.clock.now_us();
        self.steady = [0; 4];
        for p in 1..=self.ports() {
            let st = self.port_status(p);
            if st.connected() && st.changes() & regs::PORTSC_CSC == 0 {
                self.steady[(p as usize - 1) / 64] |= 1 << ((p as usize - 1) % 64);
            }
        }
        self.halt();
        let halted = wait_reg(&self.regs, &self.clock, op + regs::USBSTS, regs::STS_HCH, regs::STS_HCH, HALT_TIMEOUT_US);
        self.restart = Some(Restart { step: Wait::Reset, until_us: self.clock.now_us().saturating_add(RESET_TIMEOUT_US), detail, waited_ms });
        if halted.is_err() {
            return self.end_restart(false);
        }
        self.regs.write32(op + regs::USBCMD, regs::CMD_HCRST);
        self.go_on_restarting();
    }

    /// Take every step of the reset that does not have to wait.
    fn go_on_restarting(&mut self) {
        while let Some((step, until_us)) = self.restart.as_ref().map(|r| (r.step, r.until_us)) {
            let sts = self.regs.read32(self.op + regs::USBSTS);
            let over = match step {
                Wait::Reset => self.regs.read32(self.op + regs::USBCMD) & regs::CMD_HCRST == 0,
                Wait::Ready => sts & regs::STS_CNR == 0,
                Wait::Run => sts & regs::STS_HCH == 0,
                Wait::Noop => self.posted.as_ref().is_some_and(|p| p.done.is_some()),
            };
            if !over {
                if self.clock.now_us() >= until_us {
                    self.end_restart(false);
                }
                return;
            }
            let next = match step {
                Wait::Reset => Wait::Ready,
                Wait::Ready => {
                    if self.start_over().is_err() {
                        return self.end_restart(false);
                    }
                    Wait::Run
                }
                Wait::Run => {
                    // One command round trip before anything else trusts the rings. The step's own time bounds it.
                    self.post(Trb::noop_cmd(), u64::MAX);
                    Wait::Noop
                }
                Wait::Noop => {
                    let ok = self.posted.take().is_some_and(|p| p.done == Some(cc::SUCCESS));
                    return self.end_restart(ok);
                }
            };
            let until_us = self.clock.now_us().saturating_add(RESET_TIMEOUT_US);
            if let Some(r) = self.restart.as_mut() {
                r.step = next;
                r.until_us = until_us;
            }
        }
    }

    fn end_restart(&mut self, ok: bool) {
        let Some(r) = self.restart.take() else { return };
        if ok {
            self.power_ports();
            self.reset_pending = true;
        } else {
            self.posted = None;
            self.halt();
        }
        self.recovery.reset_done(ok, r.detail, r.waited_ms);
        self.quarantine_if_dead();
    }

    /// Demand the same capability registers back, then program the same memory again (scratchpad kept, slots and rings cleared).
    fn start_over(&mut self) -> Result<(), Error> {
        let r = &self.regs;
        let caps = Caps::decode(
            r.read32(regs::CAPLENGTH),
            r.read32(regs::HCSPARAMS1),
            r.read32(regs::HCSPARAMS2),
            r.read32(regs::HCCPARAMS1),
            r.read32(regs::DBOFF),
            r.read32(regs::RTSOFF),
        );
        if caps != self.caps {
            return Err(Error::BadCaps);
        }
        for slot in 1..=self.slots_en as usize {
            self.dcbaa.w64(8 * slot, 0);
        }
        self.cmd.reset(&self.mem);
        // Canary: the event ring keeps the cursor of before the reset, where
        // the controller starts writing at its first entry.
        if !cfg!(feature = "canary-xhci-reset-event-ring") {
            self.evt.reset(&self.mem);
        }
        self.run();
        Ok(())
    }

    /// Clear Run/Stop and interrupt enable. A latched controller stays halted. An unconfirmed halt may still be writing.
    fn halt(&self) {
        let c = self.regs.read32(self.op + regs::USBCMD);
        self.regs.write32(self.op + regs::USBCMD, c & !(regs::CMD_RS | regs::CMD_INTE));
    }

    fn port_reg(&self, port: u8) -> usize {
        self.op + regs::PORT_BASE + (port as usize - 1) * regs::PORT_STRIDE + regs::PORTSC
    }

    pub fn port_status(&self, port: u8) -> PortStatus {
        PortStatus(self.regs.read32(self.port_reg(port)))
    }

    /// Write `bits` to PORTSC. RW1C bits go out as 0, so this cannot disable the port or ack a change.
    pub fn port_write(&self, port: u8, bits: u32) {
        let v = self.regs.read32(self.port_reg(port));
        self.regs.write32(self.port_reg(port), (v & regs::PORTSC_NEUTRAL) | bits);
    }

    pub fn port_ack(&self, port: u8, changes: u32) {
        self.port_write(port, changes & regs::PORTSC_CHANGES);
    }

    pub fn port_reset(&self, port: u8) {
        self.port_write(port, regs::PORTSC_PR);
    }

    /// Ask the link of `port` for state `pls`.
    pub fn port_link(&self, port: u8, pls: u32) {
        let v = self.regs.read32(self.port_reg(port)) & regs::PORTSC_NEUTRAL & !regs::PORTSC_PLS_MASK;
        self.regs.write32(self.port_reg(port), v | pls << regs::PORTSC_PLS_SHIFT | regs::PORTSC_LWS);
    }

    /// Stop every endpoint of `slot`, as its port needs before it is suspended (xHCI 1.2, 4.15.1.1). Nothing queued ends.
    pub fn pause_slot(&mut self, slot: u8) {
        for ix in self.endpoints_of(slot) {
            self.eps[ix as usize].paused = true;
            let t = Trb::stop_endpoint(slot, self.eps[ix as usize].dci).suspending();
            // One that is not running has nothing to stop.
            let r = match self.command(t) {
                Err(Error::Command(cc::CONTEXT_STATE_ERROR)) => Ok(()),
                r => r.map(|_| ()),
            };
            self.stopped_or_fault(r, ty::STOP_ENDPOINT);
        }
    }

    /// The endpoints of a paused `slot` go on with what is queued.
    pub fn resume_slot(&mut self, slot: u8) {
        for ix in self.endpoints_of(slot) {
            let e = &mut self.eps[ix as usize];
            e.paused = false;
            let (dci, streams) = (e.dci, e.streams.as_ref().map(|s| s.count() as u16));
            match streams {
                None if self.eps[ix as usize].count > 0 => self.doorbell(slot as usize, dci as u32),
                None => {}
                Some(n) => (1..=n).filter(|&s| self.eps[ix as usize].tds[s as usize - 1].span != 0).for_each(|s| self.ring_stream(ix as usize, s)),
            }
        }
    }

    fn endpoints_of(&self, slot: u8) -> impl Iterator<Item = u16> {
        self.slot_ix(slot).map_or([NO_EP; 32], |si| self.route[si]).into_iter().filter(|&ix| ix != NO_EP)
    }

    pub fn enable_slot(&mut self) -> Result<u8, Error> {
        let done = self.command(Trb::enable_slot())?;
        let s = done.slot();
        if s == 0 || s > self.slots_en {
            return Err(Error::Invalid);
        }
        Ok(s)
    }

    fn slot_ix(&self, slot: u8) -> Result<usize, Error> {
        if slot == 0 || slot > self.slots_en {
            return Err(Error::Invalid);
        }
        Ok(slot as usize - 1)
    }

    fn ep_ix(&self, ep: u16) -> Result<usize, Error> {
        if (ep as usize) < MAX_EPS { Ok(ep as usize) } else { Err(Error::Invalid) }
    }

    /// Endpoint-table index of the control endpoint on `slot`.
    pub fn ep0_index(slot: u8) -> u16 {
        slot as u16 - 1
    }

    pub fn ep_for_pipe(n: u8) -> u16 {
        (MAX_DEVICES + n as usize) as u16
    }

    /// Post Address Device with BSR clear. `ep0_mps` is endpoint 0's max packet. [`Xhci::address_poll`] has the answer.
    pub fn address_begin(&mut self, slot: u8, params: SlotParams, ep0_mps: u16) -> Result<(), Error> {
        let si = self.slot_ix(slot)?;
        self.wait_out_posted();
        if self.recovery.dead() {
            return Err(Error::Dead);
        }
        if self.down() {
            return Err(Error::Reset);
        }
        let dev = self.arena.page(&self.mem).ok_or(Error::NoMemory)?;
        let ring_page = match self.arena.page(&self.mem) {
            Some(p) => p,
            None => {
                self.arena.release(dev);
                return Err(Error::NoMemory);
            }
        };
        let ring = ProducerRing::new(ring_page);
        let (deq, dcs) = ring.enqueue_ptr();
        self.dcbaa.w64(8 * slot as usize, dev.bus());
        self.mem.to_device(self.dcbaa.cpu().wrapping_add(8 * slot as usize), 8);
        self.mem.to_device(dev.cpu(), PAGE);

        let mut p = params;
        p.entries = 1;
        self.slot_params[si] = p;
        self.configured[si] = 1 << 1;
        self.fill(
            self.address_input,
            si,
            0,
            1 | 1 << 1,
            &[(
                1,
                EpParams {
                    ep_type: context::EP_TYPE_CONTROL,
                    mps: ep0_mps,
                    burst: 0,
                    mult: 0,
                    interval: 0,
                    max_esit: 0,
                    avg_trb_len: 8,
                    deq,
                    dcs,
                    pstreams: 0,
                },
            )],
        );
        let ep = &mut self.eps[Self::ep0_index(slot) as usize];
        *ep = Ep::new();
        ep.ring = Some(ring);
        ep.slot = slot;
        ep.dci = 1;
        ep.mps = ep0_mps;
        self.route[si][1] = Self::ep0_index(slot);
        self.dev_ctx[si] = dev;

        self.post(Trb::address_device(slot, self.address_input.bus(), false), ADDRESS_TIMEOUT_US);
        Ok(())
    }

    /// Whether the device took its address. `None`: not yet. After an error the slot is still to be disabled.
    pub fn address_poll(&mut self) -> Option<Result<(), Error>> {
        self.look_at_posted();
        if self.recovery.dead() {
            return Some(Err(Error::Dead));
        }
        if self.down() {
            return Some(Err(Error::Reset));
        }
        let Some(p) = self.posted.as_ref() else { return Some(Err(Error::Invalid)) };
        let code = p.done?;
        self.posted = None;
        Some(match code {
            cc::SUCCESS => Ok(()),
            cc::COMMAND_ABORTED => Err(Error::Timeout),
            code => Err(Error::Command(code)),
        })
    }

    /// Nobody waits for the address any more. The next command takes it off the ring first.
    pub fn address_cancel(&mut self) {
        let now = self.clock.now_us();
        if let Some(p) = self.posted.as_mut().filter(|p| !p.aborting) {
            p.until_us = now;
        }
        self.wait_out_posted();
        if !self.resetting() {
            self.posted = None;
        }
    }

    fn fill_input(&mut self, si: usize, drop: u32, add: u32, eps: &[(u8, EpParams)]) {
        self.fill(self.input, si, drop, add, eps);
    }

    fn fill(&mut self, buf: DmaBuf, si: usize, drop: u32, add: u32, eps: &[(u8, EpParams)]) {
        let l = self.layout;
        for o in (0..l.input_bytes()).step_by(4) {
            buf.w32(o, 0);
        }
        context::write_input_control(&buf, &l, drop, add);
        let mut sp = self.slot_params[si];
        let top = (31 - self.configured[si].leading_zeros()) as u8;
        sp.entries = top.max(1);
        context::write_slot(&buf, l.input_slot(), &l, &sp);
        for (dci, p) in eps {
            context::write_ep(&buf, l.input_ep(*dci), &l, p);
        }
        self.mem.to_device(buf.cpu(), l.input_bytes());
    }

    pub fn update_slot(&mut self, slot: u8, params: SlotParams) -> Result<(), Error> {
        let si = self.slot_ix(slot)?;
        self.slot_params[si] = params;
        self.fill_input(si, 0, 1, &[]);
        self.command(Trb::evaluate_context(slot, self.input.bus())).map(|_| ())
    }

    pub fn set_ep0_mps(&mut self, slot: u8, mps: u16) -> Result<(), Error> {
        let si = self.slot_ix(slot)?;
        let l = self.layout;
        // The input slot context has to be valid. The new size is written into endpoint 0.
        self.fill_input(si, 0, 1 << 1, &[]);
        let out = self.dev_ctx[si];
        self.mem.from_device(out.cpu(), l.device_bytes());
        // Start from the endpoint 0 context the controller wrote, then patch the size.
        for o in (0..l.size).step_by(4) {
            self.input.w32(l.input_ep(1) + o, out.r32(l.dev_ep(1) + o));
        }
        context::set_ep_mps(&self.input, l.input_ep(1), mps);
        self.mem.to_device(self.input.cpu(), l.input_bytes());
        self.command(Trb::evaluate_context(slot, self.input.bus()))?;
        self.eps[Self::ep0_index(slot) as usize].mps = mps;
        Ok(())
    }

    pub fn configure_endpoints(&mut self, slot: u8, specs: &[EpSpec]) -> Result<(), Error> {
        let si = self.slot_ix(slot)?;
        let mut params = [(0u8, EpParams::default()); 8];
        if specs.is_empty() || specs.len() > params.len() {
            return Err(Error::Invalid);
        }
        // DCI 1 is endpoint 0, and the core owns that one.
        if !cfg!(feature = "canary-ep0-data-endpoint") && specs.iter().any(|s| s.dci < 2) {
            return Err(Error::Invalid);
        }
        if specs.iter().any(|s| s.streams > self.max_streams()) {
            return Err(Error::Invalid);
        }
        let mut add = 1u32;
        let mut pages = [DmaBuf::EMPTY; 8];
        let mut streams = [const { None }; 8];
        for (i, s) in specs.iter().enumerate() {
            let page = match self.arena.page(&self.mem) {
                Some(p) => p,
                None => {
                    for p in &pages[..i] {
                        self.arena.release(*p);
                    }
                    return Err(Error::NoMemory);
                }
            };
            pages[i] = page;
            let (deq, dcs) = match s.streams {
                0 => ProducerRing::new(page).enqueue_ptr(),
                n => (streams[i].insert(Streams::new(&self.mem, page, n)).array(), false),
            };
            params[i] = (
                s.dci,
                EpParams {
                    ep_type: s.ep_type,
                    mps: s.mps,
                    burst: s.burst,
                    mult: s.mult,
                    interval: s.interval,
                    max_esit: s.max_esit,
                    avg_trb_len: if s.max_esit != 0 { s.max_esit.min(0xffff) as u16 } else { 1024 },
                    deq,
                    dcs,
                    pstreams: if s.streams == 0 { 0 } else { stream::exponent(s.streams) },
                },
            );
            add |= 1 << s.dci;
        }
        let was = self.configured[si];
        self.configured[si] |= add & !1;
        self.fill_input(si, 0, add, &params[..specs.len()]);
        match self.command(Trb::configure_endpoint(slot, self.input.bus(), false)) {
            Ok(_) => {}
            Err(e) => {
                self.configured[si] = was;
                for p in &pages[..specs.len()] {
                    self.arena.release(*p);
                }
                return Err(e);
            }
        }
        for (i, s) in specs.iter().enumerate() {
            let ix = s.ep as usize;
            let ep = &mut self.eps[ix];
            *ep = Ep::new();
            ep.streams = streams[i].take();
            ep.ring = ep.streams.is_none().then(|| ProducerRing::new(pages[i]));
            ep.slot = slot;
            ep.dci = s.dci;
            ep.mps = s.mps;
            ep.burst = s.burst;
            ep.isoch = matches!(s.ep_type, context::EP_TYPE_ISOCH_IN | context::EP_TYPE_ISOCH_OUT);
            self.route[si][s.dci as usize] = s.ep;
        }
        Ok(())
    }

    /// Drop endpoints and free their rings. In-flight descriptors complete as stopped once the controller has let go of them.
    pub fn drop_endpoints(&mut self, slot: u8, dcis: u32) -> Result<(), Error> {
        let si = self.slot_ix(slot)?;
        let dcis = dcis & !0b11; // endpoint 0 and the slot are never dropped
        self.configured[si] &= !dcis;
        // Drop flags name those DCIs. The slot's context-entry count is whatever is still configured.
        self.fill_input(si, dcis, 1, &[]);
        let r = self.command(Trb::configure_endpoint(slot, self.input.bus(), false)).map(|_| ());
        if self.stopped_or_fault(r, ty::CONFIGURE_ENDPOINT) {
            for dci in 2..32u8 {
                if dcis & 1 << dci != 0 {
                    self.abort_endpoint(si, dci, cc::STOPPED);
                    self.free_endpoint(si, dci);
                }
            }
        }
        r
    }

    fn abort_endpoint(&mut self, si: usize, dci: u8, code: u8) {
        let ix = self.route[si][dci as usize];
        if ix == NO_EP {
            return;
        }
        let ix = ix as usize;
        let (slot, dci) = (self.eps[ix].slot, self.eps[ix].dci);
        while let Some(t) = self.eps[ix].take() {
            self.push_event(HcEvent::Done(Done { owner: t.owner, tag: t.tag, code, actual: 0, slot, dci }));
        }
    }

    fn free_endpoint(&mut self, si: usize, dci: u8) {
        let ix = self.route[si][dci as usize];
        if ix == NO_EP {
            return;
        }
        self.route[si][dci as usize] = NO_EP;
        let e = core::mem::replace(&mut self.eps[ix as usize], Ep::new());
        if let Some(page) = e.ring.map(|r| r.buf()).or(e.streams.map(|s| s.page())) {
            self.arena.release(page);
        }
    }

    fn release_slot_memory(&mut self, slot: u8) {
        let si = slot as usize - 1;
        for dci in 1..32u8 {
            self.abort_endpoint(si, dci, cc::STOPPED);
            self.free_endpoint(si, dci);
        }
        if self.dev_ctx[si].len() != 0 {
            self.arena.release(self.dev_ctx[si]);
            self.dev_ctx[si] = DmaBuf::EMPTY;
        }
        self.dcbaa.w64(8 * slot as usize, 0);
        self.mem.to_device(self.dcbaa.cpu().wrapping_add(8 * slot as usize), 8);
        self.configured[si] = 0;
    }

    /// Disable a slot. In-flight descriptors complete as stopped, then its memory is freed.
    pub fn disable_slot(&mut self, slot: u8) -> Result<(), Error> {
        self.slot_ix(slot)?;
        let r = self.command(Trb::disable_slot(slot)).map(|_| ());
        if self.stopped_or_fault(r, ty::DISABLE_SLOT) {
            self.release_slot_memory(slot);
        }
        r
    }

    pub fn ep_halted(&self, ep: u16) -> bool {
        self.eps.get(ep as usize).is_some_and(|e| e.halted)
    }

    pub fn ep_inflight(&self, ep: u16) -> usize {
        self.eps.get(ep as usize).map_or(0, |e| e.count as usize)
    }

    pub fn ep_has_room(&self, ep: u16) -> bool {
        self.eps.get(ep as usize).is_some_and(|e| (e.count as usize) < MAX_TDS && !e.halted)
    }

    pub fn queue_td(&mut self, ep: u16, spec: TdSpec) -> Result<(), Error> {
        if self.recovery.dead() {
            return Err(Error::Dead);
        }
        if self.down() {
            return Err(Error::Reset);
        }
        let ix = self.ep_ix(ep)?;
        let mask = self.mask;
        let (buf, len) = match spec.kind {
            TdKind::Control { buf, len, .. } => (buf, len as u32),
            TdKind::Data { buf, len, .. } | TdKind::Isoch { buf, len } | TdKind::Stream { buf, len, .. } => (buf, len),
        };
        if len > 0 && buf.checked_add(len as u64 - 1).is_none_or(|e| e > mask) {
            return Err(Error::Bounce);
        }
        let (slot, dci, mps, burst) = {
            let e = &self.eps[ix];
            let there = if matches!(spec.kind, TdKind::Stream { .. }) { e.streams.is_some() } else { e.ring.is_some() };
            if !there {
                return Err(Error::Invalid);
            }
            if e.halted || e.count as usize == MAX_TDS {
                return Err(Error::Busy);
            }
            (e.slot, e.dci, e.mps.max(1) as u32, e.burst as u32)
        };

        // Setup, data split on 64 KiB boundaries, then status. 31 TRBs cover 2 MiB. Anything longer belongs to the class driver.
        let mut trbs = [Trb::default(); 40];
        let mut n = 0;
        let control = matches!(spec.kind, TdKind::Control { .. });
        match spec.kind {
            TdKind::Control { setup, buf, len, dir_in } => {
                trbs[n] = Trb::setup(setup, len, dir_in);
                n += 1;
                if len > 0 {
                    n = split_data(&mut trbs, n, ty::DATA, buf, len as u32, mps, dir_in, false)?;
                }
                // The status stage runs opposite the data stage.
                trbs[n] = Trb::status_stage(len == 0 || !dir_in);
                n += 1;
            }
            TdKind::Data { buf, len, dir_in } | TdKind::Stream { buf, len, dir_in, .. } => {
                // No TRB would be written, and one of an earlier lap made valid in its place.
                if len == 0 {
                    return Err(Error::Invalid);
                }
                n = split_data(&mut trbs, n, ty::NORMAL, buf, len, mps, dir_in, true)?;
            }
            TdKind::Isoch { buf, len } => {
                if len == 0 || !self.eps[ix].isoch {
                    return Err(Error::Invalid);
                }
                // Bursts are `burst + 1` packets. TBC and the last-burst count are each that number minus one (xHCI 1.2 §6.4.1.3).
                let packets = len.div_ceil(mps);
                let per_burst = burst + 1;
                let tbc = packets.div_ceil(per_burst) - 1;
                let tlbpc = if packets % per_burst == 0 { per_burst - 1 } else { packets % per_burst - 1 };
                // Canary: the packets of the last burst are not counted.
                let tlbpc = if cfg!(feature = "canary-isoch-burst") { 0 } else { tlbpc };
                if tbc > 3 {
                    return Err(Error::Invalid);
                }
                n = split_data(&mut trbs, n, ty::ISOCH, buf, len, mps, true, true)?;
                trbs[0].control |= trb::C_SIA | tbc << 7 | tlbpc << 16;
            }
        }
        let mut td = Td { owner: spec.owner, tag: spec.tag, len, control, ..TD_NONE };
        if let TdKind::Stream { stream, .. } = spec.kind {
            return self.queue_on_stream(ix, stream, td, &trbs[..n]);
        }
        let e = &mut self.eps[ix];
        let ring = e.ring.as_mut().expect("checked above");
        // Leave room for the TRBs, a Link if the TD wraps, and a little spare.
        if e.inflight as usize + n + 2 >= RING_TRBS - 4 || n > ring.max_td() {
            return Err(Error::Busy);
        }
        let at = ring.push_td(&self.mem, &trbs[..n]);
        td.placed(ring, at);
        let slot_td = (e.head as usize + e.count as usize) % MAX_TDS;
        e.tds[slot_td] = td;
        e.count += 1;
        e.inflight += td.span;
        self.doorbell(slot as usize, dci as u32);
        Ok(())
    }

    fn queue_on_stream(&mut self, ix: usize, stream: u16, mut td: Td, trbs: &[Trb]) -> Result<(), Error> {
        let e = &mut self.eps[ix];
        let Some(s) = e.streams.as_mut().filter(|s| s.has(stream)) else { return Err(Error::Invalid) };
        let slot_td = &mut e.tds[stream as usize - 1];
        if slot_td.span != 0 {
            return Err(Error::Busy);
        }
        let at = s.push(&self.mem, stream, trbs).ok_or(Error::Invalid)?;
        td.placed(&s.ring(stream), at);
        *slot_td = td;
        e.count += 1;
        self.ring_stream(ix, stream);
        Ok(())
    }

    fn ring_stream(&self, ix: usize, stream: u16) {
        let e = &self.eps[ix];
        self.doorbell(e.slot as usize, e.dci as u32 | (stream as u32) << 16);
    }

    fn transfer_event(&mut self, ev: Trb) {
        let (slot, dci) = (ev.slot(), ev.endpoint());
        if slot == 0 || slot > self.slots_en {
            return;
        }
        let si = slot as usize - 1;
        let ix = self.route[si][dci as usize & 31];
        if ix == NO_EP {
            return;
        }
        let ix = ix as usize;
        let code = ev.code();
        let ptr = ev.param & !0xf;
        let count = self.eps[ix].count as usize;
        if count == 0 {
            return;
        }
        // The descriptor this event names. Usually the oldest one still in flight.
        // After a short packet the controller may add an event for the last TRB of a descriptor already completed: it names none.
        let e = &self.eps[ix];
        let named = match &e.streams {
            Some(s) => s.locate(ptr).filter(|&(n, idx)| e.tds[n as usize - 1].holds(idx, s.ring(n).trbs())).map(|(n, _)| n as usize - 1),
            None => e.ring.as_ref().and_then(|r| Some((r.index_of(ptr)?, r.trbs()))).and_then(|(idx, trbs)| (0..count).find(|&j| e.td(j).holds(idx, trbs)))
                .or(cfg!(feature = "canary-xhci-stray-completes").then_some(0)),
        };
        let Some(k) = named else {
            self.stray_events = self.stray_events.saturating_add(1);
            return;
        };
        let streams = e.streams.is_some();
        // A stopped endpoint reports what it was on. With streams, or paused, that goes on later, or `flush_tds` ends it with the others.
        if (streams || e.paused) && matches!(code, cc::STOPPED | cc::STOPPED_LENGTH_INVALID | cc::STOPPED_SHORT_PACKET) {
            return;
        }
        // Descriptors the controller skipped after an error are finished here. Streams run in no order.
        for _ in 0..if streams { 0 } else { k } {
            let t = self.eps[ix].pop();
            self.push_event(HcEvent::Done(Done {
                owner: t.owner,
                tag: t.tag,
                code: cc::STOPPED,
                actual: 0,
                slot,
                dci,
            }));
        }
        let at = if streams { k } else { self.eps[ix].head as usize };
        let td = self.eps[ix].tds[at];
        let is_last = ptr == td.last_bus;
        match code {
            cc::SUCCESS | cc::SHORT_PACKET => {
                if td.control && !is_last {
                    // Short data stage. The status stage is what reports completion.
                    if code == cc::SHORT_PACKET {
                        self.eps[ix].tds[at].short = Some(self.eps[ix].moved(at, ptr, ev.residue()));
                    }
                    return;
                }
                // An isochronous TD can report Success and still leave the remainder as residue.
                let actual = if (code == cc::SHORT_PACKET || self.eps[ix].isoch) && !td.control {
                    self.eps[ix].moved(at, ptr, ev.residue())
                } else {
                    td.short.unwrap_or(td.len)
                };
                let t = self.eps[ix].take_at(at);
                self.push_event(HcEvent::Done(Done { owner: t.owner, tag: t.tag, code, actual, slot, dci }));
            }
            _ => {
                let t = self.eps[ix].take_at(at);
                self.push_event(HcEvent::Done(Done { owner: t.owner, tag: t.tag, code, actual: 0, slot, dci }));
                // An isochronous bus error drops that interval and leaves the endpoint running.
                let keeps_running = self.eps[ix].isoch && !cfg!(feature = "canary-isoch-halt");
                if !keeps_running && !matches!(code, cc::STOPPED | cc::STOPPED_LENGTH_INVALID | cc::STOPPED_SHORT_PACKET) {
                    self.eps[ix].halted = true;
                }
            }
        }
    }

    /// Reset every halted endpoint. Descriptors queued behind them complete as stopped. Returns how many were reset.
    pub fn recover_halted(&mut self) -> usize {
        let mut n = 0;
        for ix in 0..MAX_EPS {
            if !self.eps[ix].halted || self.recovery.dead() || self.down() {
                continue;
            }
            let (r, ty) = self.quiesce(ix);
            // A refusal resets the controller. The core's teardown ends the descriptors, not this flush.
            if self.stopped_or_fault(r, ty) && (r.is_ok() || cfg!(feature = "canary-xhci-refusal-ignored")) {
                self.flush_tds(ix);
                n += 1;
            }
        }
        n
    }

    /// Stop `ep` and complete every descriptor as stopped. The controller is done with their buffers.
    /// Endpoint 0 is shared by every pipe on the device.
    pub fn abort_ep(&mut self, ep: u16) {
        let Ok(ix) = self.ep_ix(ep) else { return };
        if self.eps[ix].count == 0 || self.recovery.dead() {
            return;
        }
        // A reset already under way has stopped the controller.
        let (r, ty) = if self.down() { (Ok(()), 0) } else { self.quiesce(ix) };
        if self.stopped_or_fault(r, ty) {
            self.flush_tds(ix);
        }
    }

    /// Reset a halted endpoint, or Stop a running one. The wrong command returns Context State Error, and the halted flag can lag.
    /// Then point dequeue at enqueue. Returns the first failure and that command's TRB type.
    fn quiesce(&mut self, ix: usize) -> (Result<(), Error>, u8) {
        let (slot, dci) = (self.eps[ix].slot, self.eps[ix].dci);
        let reset = (Trb::reset_endpoint(slot, dci), ty::RESET_ENDPOINT);
        let stop = (Trb::stop_endpoint(slot, dci), ty::STOP_ENDPOINT);
        let order = if self.eps[ix].halted { [reset, stop] } else { [stop, reset] };
        for (t, ty) in order {
            match self.command(t) {
                Ok(_) => break,
                Err(Error::Command(cc::CONTEXT_STATE_ERROR)) => {}
                Err(e) => return (Err(e), ty),
            }
        }
        let r = match (&self.eps[ix].ring, &self.eps[ix].streams) {
            (Some(ring), _) => {
                let (deq, dcs) = ring.enqueue_ptr();
                self.command(Trb::set_tr_dequeue(slot, dci, deq, dcs)).map(|_| ())
            }
            (None, Some(s)) => (1..=s.count() as u16).try_for_each(|n| self.skip_stream(ix, n)),
            (None, None) => Ok(()),
        };
        (r, ty::SET_TR_DEQUEUE)
    }

    /// Point the controller past everything on the ring of `stream`. The endpoint is stopped.
    fn skip_stream(&mut self, ix: usize, stream: u16) -> Result<(), Error> {
        let e = &self.eps[ix];
        let Some(s) = &e.streams else { return Err(Error::Invalid) };
        let (deq, dcs) = s.ring(stream).enqueue_ptr();
        let t = Trb::set_tr_dequeue(e.slot, e.dci, deq, dcs).on_stream(stream);
        self.command(t).map(|_| ())
    }

    /// End the transfer of `stream`, completed as stopped if the controller had not finished it. The other streams go on where they were.
    pub fn cancel_stream(&mut self, ep: u16, stream: u16) -> Result<(), Error> {
        let ix = self.ep_ix(ep)?;
        let Some(count) = self.eps[ix].streams.as_ref().filter(|s| s.has(stream)).map(|s| s.count() as u16) else {
            return Err(Error::Invalid);
        };
        let at = stream as usize - 1;
        // A halted endpoint is about to end them all, and so is a reset.
        if self.eps[ix].tds[at].span == 0 || self.eps[ix].halted || self.recovery.dead() || self.down() {
            return Ok(());
        }
        let (slot, dci) = (self.eps[ix].slot, self.eps[ix].dci);
        match self.command(Trb::stop_endpoint(slot, dci)) {
            Ok(_) => {}
            // It halted first, and the event says so.
            Err(Error::Command(cc::CONTEXT_STATE_ERROR)) => return Ok(()),
            r => {
                self.stopped_or_fault(r.map(|_| ()), ty::STOP_ENDPOINT);
                return Ok(());
            }
        }
        // The idle ones too: not every controller writes back where they were, and one that starts from an old place runs a finished transfer again.
        for n in 1..=count {
            if n != stream && self.eps[ix].tds[n as usize - 1].span != 0 {
                continue;
            }
            let r = self.skip_stream(ix, n);
            if !self.stopped_or_fault(r, ty::SET_TR_DEQUEUE) || r.is_err() {
                return Ok(());
            }
        }
        // It may have finished while the endpoint stopped.
        if self.eps[ix].tds[at].span != 0 {
            let t = self.eps[ix].take_at(at);
            self.push_event(HcEvent::Done(Done { owner: t.owner, tag: t.tag, code: cc::STOPPED, actual: 0, slot, dci }));
        }
        for n in 1..=count {
            if self.eps[ix].tds[n as usize - 1].span != 0 {
                self.ring_stream(ix, n);
            }
        }
        Ok(())
    }

    fn flush_tds(&mut self, ix: usize) {
        let (slot, dci) = (self.eps[ix].slot, self.eps[ix].dci);
        while let Some(t) = self.eps[ix].take() {
            self.push_event(HcEvent::Done(Done { owner: t.owner, tag: t.tag, code: cc::STOPPED, actual: 0, slot, dci }));
        }
        self.eps[ix].inflight = 0;
        self.eps[ix].halted = false;
    }

    /// Slot state and USB address, as the controller last wrote them.
    pub fn slot_state(&self, slot: u8) -> Option<(u8, u8)> {
        let si = self.slot_ix(slot).ok()?;
        let d = self.dev_ctx[si];
        if d.len() == 0 {
            return None;
        }
        self.mem.from_device(d.cpu(), self.layout.device_bytes());
        Some(context::slot_state(&d, self.layout.dev_slot()))
    }

    /// Endpoint state of `dci` on `slot`, as the controller last wrote it.
    pub fn endpoint_state(&self, slot: u8, dci: u8) -> Option<u8> {
        let si = self.slot_ix(slot).ok()?;
        let d = self.dev_ctx[si];
        if d.len() == 0 || dci > 31 {
            return None;
        }
        self.mem.from_device(d.cpu(), self.layout.device_bytes());
        Some(context::ep_state(&d, self.layout.dev_ep(dci)))
    }
}

/// TRBs for `len` bytes at `buf`. No TRB crosses a 64 KiB boundary or runs past 64 KiB.
/// All but the last are chained. The last interrupts on completion. IN TRBs also interrupt on a short packet.
/// `first_ty` types the first TRB. A control data stage starts as Data; every TRB after the first is Normal.
#[expect(clippy::too_many_arguments, reason = "TRB splitting needs both the DMA span and the transfer stage flags")]
fn split_data(
    trbs: &mut [Trb],
    mut n: usize,
    first_ty: u8,
    buf: u64,
    len: u32,
    mps: u32,
    dir_in: bool,
    ioc_on_last: bool,
) -> Result<usize, Error> {
    let mut off = 0u32;
    let mut first = true;
    while off < len {
        let at = buf + off as u64;
        #[cfg(not(feature = "canary-64k"))]
        let to_boundary = (0x1_0000 - (at & 0xffff)) as u32;
        #[cfg(feature = "canary-64k")]
        let to_boundary = u32::MAX;
        let chunk = (len - off).min(to_boundary).min(0x1_0000);
        let remaining_after = len - off - chunk;
        let td_size = remaining_after.div_ceil(mps);
        let last = remaining_after == 0;
        if n >= trbs.len() - 1 {
            return Err(Error::Invalid);
        }
        let mut flags = 0;
        if !last {
            flags |= trb::C_CH;
        } else if ioc_on_last {
            flags |= trb::C_IOC;
        }
        if dir_in {
            flags |= trb::C_ISP;
            if first && first_ty == ty::DATA {
                flags |= trb::C_DIR_IN;
            }
        }
        trbs[n] = Trb::data(if first { first_ty } else { ty::NORMAL }, at, chunk, td_size, flags);
        n += 1;
        off += chunk;
        first = false;
    }
    Ok(n)
}

/// The capability registers, refused when they name anything outside `window`.
pub(super) fn read_caps<R: Regs>(regs: &R, window: usize) -> Result<Caps, Error> {
    if window < regs::CAP_MIN_LEN {
        return Err(Error::RegistersOutsideWindow);
    }
    let caps = Caps::decode(
        regs.read32(regs::CAPLENGTH),
        regs.read32(regs::HCSPARAMS1),
        regs.read32(regs::HCSPARAMS2),
        regs.read32(regs::HCCPARAMS1),
        regs.read32(regs::DBOFF),
        regs.read32(regs::RTSOFF),
    );
    // Operational registers are read 32 bits at a time: an unaligned base would trap on the CPU.
    if caps.caplength < regs::CAP_MIN_LEN
        || caps.caplength % 4 != 0
        || caps.max_slots == 0
        || caps.max_ports == 0
        || caps.max_intrs == 0
    {
        return Err(Error::BadCaps);
    }
    if !caps.fits(window) {
        return Err(Error::RegistersOutsideWindow);
    }
    Ok(caps)
}

/// Take the controller at `regs` from the firmware and halt it, before an IOMMU or a cleared bus master bit cuts the DMA
/// the firmware's keyboard emulation lives on. `Ok(true)`: the firmware had it. `Err`: it may still be running.
pub fn quiesce<R: Regs, C: Clock>(regs: &R, clock: &C, window: usize) -> Result<bool, Error> {
    let caps = read_caps(regs, window)?;
    let owned = bios_handoff(regs, clock, &caps, window);
    halt(regs, clock, caps.op_base())?;
    owned
}

fn halt<R: Regs, C: Clock>(regs: &R, clock: &C, op: usize) -> Result<(), Error> {
    let cmd = regs.read32(op + regs::USBCMD);
    if cmd & regs::CMD_RS != 0 {
        regs.write32(op + regs::USBCMD, cmd & !regs::CMD_RS);
    }
    wait_reg(regs, clock, op + regs::USBSTS, regs::STS_HCH, regs::STS_HCH, HALT_TIMEOUT_US)
}

/// Offset of USB Legacy Support, if the controller has it. Every extended capability is inside the window, or the
/// controller is refused before one of them is written.
fn find_legacy<R: Regs>(regs: &R, caps: &Caps, window: usize) -> Result<Option<usize>, Error> {
    let mut legacy = None;
    each_ext_cap(regs, caps.xecp, window, |off, v| {
        if v & 0xff == regs::XCAP_LEGACY {
            // USBLEGCTLSTS is the next dword.
            if !regs::within(window, off, 8) {
                return Err(Error::RegistersOutsideWindow);
            }
            legacy = legacy.or(Some(off));
        }
        Ok(())
    })?;
    Ok(legacy)
}

/// USB Legacy Support. Set the OS-owned semaphore, wait for BIOS-owned to clear, then disable SMIs.
/// Otherwise a PC BIOS keeps its keyboard SMI path and undoes what the OS just programmed.
/// Whether the firmware owned it; `Timeout` when it did not let go in a second, its semaphore and SMIs cleared all the same.
fn bios_handoff<R: Regs, C: Clock>(regs: &R, clock: &C, caps: &Caps, window: usize) -> Result<bool, Error> {
    let Some(off) = find_legacy(regs, caps, window)? else { return Ok(false) };
    let v = regs.read32(off);
    let mut owned = Ok(false);
    if v & regs::LEGSUP_BIOS_OWNED != 0 {
        regs.write32(off, v | regs::LEGSUP_OS_OWNED);
        owned = wait_reg(regs, clock, off, regs::LEGSUP_BIOS_OWNED, 0, HANDOFF_TIMEOUT_US).map(|()| true);
        if owned.is_err() {
            regs.write32(off, (v | regs::LEGSUP_OS_OWNED) & !regs::LEGSUP_BIOS_OWNED);
            if cfg!(feature = "canary-xhci-handoff-unheard") {
                owned = Ok(true);
            }
        }
    }
    let c = regs.read32(off + 4);
    regs.write32(off + 4, (c & !regs::LEGCTL_SMI_ENABLES) | regs::LEGCTL_SMI_STATUS);
    owned
}

/// Every extended capability from `xecp` on: its offset and first dword.
pub(super) fn each_ext_cap<R: Regs>(regs: &R, xecp: usize, window: usize, mut f: impl FnMut(usize, u32) -> Result<(), Error>) -> Result<(), Error> {
    let mut off = xecp;
    // A damaged list is not walked forever.
    for _ in 0..64 {
        if off == 0 {
            break;
        }
        if !regs::within(window, off, 4) {
            return Err(Error::RegistersOutsideWindow);
        }
        let v = regs.read32(off);
        f(off, v)?;
        let next = ((v >> 8) & 0xff) as usize;
        if next == 0 {
            break;
        }
        off += next * 4;
    }
    Ok(())
}

fn wait_reg<R: Regs, C: Clock>(regs: &R, clock: &C, reg: usize, mask: u32, want: u32, timeout_us: u64) -> Result<(), Error> {
    let deadline = clock.now_us() + timeout_us;
    loop {
        if regs.read32(reg) & mask == want {
            return Ok(());
        }
        if clock.now_us() >= deadline {
            return Err(Error::Timeout);
        }
        clock.delay_us(100);
    }
}
