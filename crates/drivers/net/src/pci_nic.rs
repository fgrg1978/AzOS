// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Rings, interrupt and bring-up shared by e1000e and igc.
//! No progress for `NET_TX_TIMEOUT_MS` resets the controller once (`DEVICE_TIMEOUT_RESETS`), then latches it dead.
//! The reset runs in [`Nic::reap_tx`] (the network poller): a sender that finds it due only flags it and wakes the poller.

use crate::e1000e::{
    icr_wakes_rx, rx_accept, rx_post, tx_done, Desc, Link, RxCursor, RxStatus, TxCursor, BUF_SIZE,
    mta_slot, CTRL_GIO_MASTER_DISABLE, DESC_BYTES, ICR_LSC, ICR_RX, ICR_TXDW, IMS_RUN, MTA_DWORDS, RCTL_MPE, REG_CTRL, REG_MTA, REG_RCTL,
    REG_STATUS, RING_MULTIPLE, STATUS_GIO_MASTER_ENABLE, STATUS_LU,
};
use azos_drv_api::net::{NetError, RxFilter, ETH_FRAME_MAX};
use crate::place::Place;
use azos_drv_api::recovery::{Class, Recovery, StallClock, TxWatch, Verdict, STALL_GAP_US, TX_LOOK_US};
use azos_drv_base::kit_irq::MsiIrq;
use azos_drvkit::{Direction, Dma, DmaBuf, DmaError, Irq, Mmio};
use azos_sync::SpinLock;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// The registers of one queue (offsets from BAR 0).
#[derive(Clone, Copy, Debug)]
pub struct RingRegs {
    pub bal: usize,
    pub bah: usize,
    pub len: usize,
    pub head: usize,
    pub tail: usize,
    /// Queue control (`RXDCTL` / `TXDCTL`).
    pub ctl: usize,
}

/// Cause (the read clears it), mask set and mask clear. Offsets from BAR 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqRegs {
    pub icr: usize,
    pub ims: usize,
    pub imc: usize,
}

impl IrqRegs {
    /// The three offsets in one word (16 bits each), so the interrupt path loads them once, without a lock.
    const fn pack(self) -> u64 {
        assert!(self.icr <= 0xffff && self.ims <= 0xffff && self.imc <= 0xffff);
        self.icr as u64 | (self.ims as u64) << 16 | (self.imc as u64) << 32
    }

    const fn unpack(w: u64) -> IrqRegs {
        IrqRegs { icr: (w & 0xffff) as usize, ims: (w >> 16 & 0xffff) as usize, imc: (w >> 32 & 0xffff) as usize }
    }
}

pub trait Wire: Sized + 'static {
    const NAME: &'static str;
    const RX: RingRegs;
    const TX: RingRegs;
    /// Interrupt registers of this driver's own family. Another family gets its own at [`Nic::set_bar`].
    const IRQ: IrqRegs;
    /// The interrupt throttle register and the word that keeps two interrupts Kconfig's `*_ITR_US` apart.
    const THROTTLE: (usize, u32);
    fn rx_status(hi: u64) -> RxStatus;
    fn tx_frame(buf_bus: u64, len: usize) -> Desc;
    fn link(status: u32) -> Link;
    /// Receive queue `q`. A controller with one has only [`Wire::RX`].
    fn rx(_q: usize) -> RingRegs {
        Self::RX
    }
    /// Hash the flows over the queues of `queues` (bit `q`). `key` is the hash's secret.
    fn spread(_r: &Regs<Self>, _queues: u32, _key: &RssKey) {}
    /// The descriptor bit (second word) that asks for a departure stamp.
    const TX_STAMP: u64 = 0;
    /// The controller stamped the frame this write-back is of.
    fn rx_stamped(_hi: u64) -> bool {
        false
    }
}

/// The secret of the receive hash. A peer that knew it could send every flow to one queue.
pub type RssKey = [u8; 40];

/// Interrupts of a controller with a message a queue (MSI-X): bit `v` is vector `v`, which is queue `v`, the one after them the
/// transmit ring's; other causes are on vector 0.
pub const REG_EIMS: usize = 0x1524;
pub const REG_EIMC: usize = 0x1528;

/// BAR 0, typed by the driver whose map it is read with.
pub struct Regs<W> {
    bar: usize,
    irq: IrqRegs,
    _wire: PhantomData<fn() -> W>,
}

impl<W> Clone for Regs<W> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<W> Copy for Regs<W> {}

impl<W: Wire> Regs<W> {
    #[inline(always)]
    fn window(&self) -> azos_drvkit::Window {
        // SAFETY: `bar` is BAR 0 mapped by `map_bars` (a `Regs` exists only from a stored BAR); every offset is in the driver's map.
        unsafe { azos_drvkit::Window::new(self.bar) }
    }

    #[inline(always)]
    pub fn rd(&self, off: usize) -> u32 {
        self.window().read32(off)
    }

    #[inline(always)]
    pub fn wr(&self, off: usize, val: u32) {
        self.window().write32(off, val)
    }

    fn link_is_up(&self) -> bool {
        self.rd(REG_STATUS) & STATUS_LU != 0
    }

    /// Stop PCIe master requests and wait until none is pending, so a reset cuts no DMA short. Whether they ended.
    pub fn stop_master(&self) -> bool {
        if NO_MASTER_STOP_CANARY {
            return true;
        }
        self.wr(REG_CTRL, self.rd(REG_CTRL) | CTRL_GIO_MASTER_DISABLE);
        wait_for(MASTER_DISABLE_WAIT_US, || self.rd(REG_STATUS) & STATUS_GIO_MASTER_ENABLE == 0)
    }

    /// `RCTL.MPE`, on a live receiver.
    fn accept_all_multicast(&self, on: bool) {
        let rctl = self.rd(REG_RCTL);
        self.wr(REG_RCTL, if on { rctl | RCTL_MPE } else { rctl & !RCTL_MPE });
    }

    /// Read the interrupt cause. The read clears it.
    #[inline(always)]
    pub fn irq_cause(&self) -> u32 {
        self.rd(self.irq.icr)
    }

    pub fn irq_unmask(&self, bits: u32) {
        self.wr(self.irq.ims, bits);
    }

    pub fn irq_mask(&self, bits: u32) {
        self.wr(self.irq.imc, bits);
    }

    pub fn irq_mask_all(&self) {
        self.irq_mask(!0);
    }
}

/// A station address in a console line: which of a driver's NICs it is about.
struct Mac([u8; 6]);

impl core::fmt::Display for Mac {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

/// The canary resets in the sender's call (host row only).
const RESET_INLINE_CANARY: bool = cfg!(all(test, feature = "nic-tx-reset-inline-canary"));
/// The canary resets with PCIe master requests in flight (host row only).
const NO_MASTER_STOP_CANARY: bool = cfg!(all(test, feature = "nic-no-master-stop-canary"));
const MASTER_DISABLE_WAIT_US: u64 = 100_000;
/// The canary hands out a copy of each received frame (host row only).
const RX_COPY_CANARY: bool = cfg!(all(test, feature = "nic-rx-copy-canary"));
/// The canary leaves the filter as the reset did (host row only).
const FILTER_LOST_CANARY: bool = cfg!(all(test, feature = "nic-filter-lost-canary"));
/// The canary has every frame that wants a departure stamp ask for it, the latch being another's (host row only).
const LATCH_SHARED_CANARY: bool = cfg!(all(test, feature = "nic-stamp-latch-shared-canary"));
/// The canary has every queue read the receive latch (host row only).
const STAMP_ANY_QUEUE_CANARY: bool = cfg!(all(test, feature = "nic-stamp-any-queue-canary"));
/// The canary goes live with lending still off, as the reset left it (host row only).
const LENDING_LATE_CANARY: bool = cfg!(all(test, feature = "nic-lending-late-canary"));
/// How soon to look again at a consumer a reset waits for.
const READER_LOOK_US: u64 = 100;
/// The canary resets while another queue's consumer reads a frame (host row only).
const RESET_UNDER_READER_CANARY: bool = cfg!(all(test, feature = "nic-reset-under-reader-canary"));
/// The canary leaves every flow on queue 0 after a reset (host row only).
const SPREAD_LOST_CANARY: bool = cfg!(all(test, feature = "nic-spread-lost-canary"));
/// How long a frame just announced may take to leave. Past it the sender goes on with the kernel's stamp.
const TX_STAMP_WAIT_US: u64 = 100;
/// The most receive buffers lent at once, whatever the ring size.
const RX_LEND_MAX: usize = 16;
/// The canary leaves receive interrupts armed while the poller drains (host row only).
const NO_RX_MASK_CANARY: bool = cfg!(all(test, feature = "nic-no-rx-mask-canary"));
/// The canary leaves the throttle register as the reset did (host row only).
const NO_THROTTLE_CANARY: bool = cfg!(all(test, feature = "nic-no-throttle-canary"));
/// The canary spins at bring-up until the link is up, for two seconds at most (host row only).
const LINK_WAIT_CANARY: bool = cfg!(all(test, feature = "nic-link-wait-canary"));

/// Runtime canary `nic-msi-off`: every interrupt cause stays masked.
static IRQ_SILENT: AtomicBool = AtomicBool::new(false);

/// Arm the `nic-msi-off` canary, before bring-up. Inert unless `CANARY_RUNTIME`.
pub fn set_irq_silent(on: bool) {
    IRQ_SILENT.store(on && azos_limits::CANARY_RUNTIME, Ordering::Relaxed);
}

pub(crate) fn now() -> u64 {
    azos_time::now()
}

pub fn wait_us(us: u64) {
    let end = now().saturating_add(us.saturating_mul(azos_time::TIMER_FREQ) / 1_000_000);
    while now() < end {
        core::hint::spin_loop();
    }
}

pub fn wait_for(us: u64, mut cond: impl FnMut() -> bool) -> bool {
    let end = now().saturating_add(us.saturating_mul(azos_time::TIMER_FREQ) / 1_000_000);
    loop {
        if cond() {
            return true;
        }
        if now() >= end {
            return false;
        }
        core::hint::spin_loop();
    }
}

/// Both rings and their buffers, one [`BUF_SIZE`] buffer per descriptor, each in pages of its own (a translating domain maps whole pages).
#[derive(Clone, Copy)]
pub struct Rings<B> {
    pub rx_ring: B,
    pub tx_ring: B,
    pub rx_bufs: B,
    pub tx_bufs: B,
}

impl<B: DmaBuf> Rings<B> {
    pub const fn idle(b: B) -> Self {
        Rings { rx_ring: b, tx_ring: b, rx_bufs: b, tx_bufs: b }
    }

    pub fn alloc<D: Dma<Buf = B>>(dma: &D, rx_n: usize, tx_n: usize) -> Result<Self, DmaError> {
        let want = [
            (rx_n * BUF_SIZE, Direction::FromDevice),
            (tx_n * BUF_SIZE, Direction::ToDevice),
            (rx_n * DESC_BYTES, Direction::Bidirectional),
            (tx_n * DESC_BYTES, Direction::Bidirectional),
        ];
        let mut got = [None; 4];
        for (i, (len, dir)) in want.into_iter().enumerate() {
            match dma.alloc(len, dir) {
                Ok(b) => got[i] = Some(b),
                Err(e) => {
                    give_back(dma, got[..i].iter().flatten());
                    return Err(e);
                }
            }
        }
        let [Some(rx_bufs), Some(tx_bufs), Some(rx_ring), Some(tx_ring)] = got else { return Err(DmaError::NoMemory) };
        Ok(Rings { rx_ring, tx_ring, rx_bufs, tx_bufs })
    }

    /// Out of the device's reach again: it was stopped.
    pub fn free<D: Dma<Buf = B>>(self, dma: &D) {
        give_back(dma, [self.rx_bufs, self.tx_bufs, self.rx_ring, self.tx_ring].iter());
    }

    #[inline(always)]
    pub fn rx_desc(&self, i: usize) -> *mut Desc {
        desc(&self.rx_ring, i)
    }

    #[inline(always)]
    pub fn tx_desc(&self, i: usize) -> *mut Desc {
        desc(&self.tx_ring, i)
    }

    #[inline(always)]
    pub fn rx_buf(&self, i: usize) -> *mut u8 {
        buf(&self.rx_bufs, i)
    }

    #[inline(always)]
    pub fn tx_buf(&self, i: usize) -> *mut u8 {
        buf(&self.tx_bufs, i)
    }
}

/// Last out, first back. The reach remembers a refusal (`KernelDma::let_go`).
fn give_back<'a, D: Dma>(dma: &D, bufs: impl DoubleEndedIterator<Item = &'a D::Buf>)
where
    D::Buf: 'a,
{
    for b in bufs.rev() {
        let _ = dma.free(*b);
    }
}

pub const fn storage_for(rx_n: usize, tx_n: usize) -> usize {
    azos_drv_virtio::virtio::kit_dma::storage_bytes(&[rx_n * BUF_SIZE, tx_n * BUF_SIZE, rx_n * DESC_BYTES, tx_n * DESC_BYTES])
}

// `i` is below the ring length at every call. `wrapping_add` only forms the pointer. Using it is the caller's `unsafe`.

#[inline(always)]
fn desc<B: DmaBuf>(ring: &B, i: usize) -> *mut Desc {
    (ring.cpu() as *mut Desc).wrapping_add(i)
}

#[inline(always)]
fn buf<B: DmaBuf>(bufs: &B, i: usize) -> *mut u8 {
    bufs.cpu().wrapping_add(i * BUF_SIZE)
}

/// Only if the controller snoops. Descriptors share a cache line and neither part has a skip field (unlike DesignWare `DSL`).
/// A non-snooping master writes a stale neighbour over a done bit and the ring stops. No uncached allocation, so this refuses.
pub fn rings_drivable<D: Dma>(dma: &D) -> bool {
    dma.coherent()
}

// Descriptor `i` pairs with buffer `i`. A ring is touched under its side's lock (`Nic::rx`, `Nic::tx`) or by the device, which owns the descriptors the cursors say it owns.
// A posted receive buffer is the device's, then the one consumer's from `lend_rx` to `return_rx`. `post` writes a transmit buffer only while its descriptor is not in flight.
// The rings of all queues are one run of descriptors, `RX_N` a queue, and so are their buffers.
struct RxState<B> {
    ring: B,
    bufs: B,
    cur: RxCursor,
    /// Bumped by every bring-up: buffers lent before it are not returned after it.
    life: u32,
    /// Buffers are out with the consumer.
    lent: bool,
}

struct TxState<B> {
    ring: B,
    bufs: B,
    cur: TxCursor,
    /// Frames published since the last doorbell.
    pending: u16,
    /// The frame that asked for its departure stamp, until that stamp is read. The controller has one latch and does not say whose
    /// stamp is in it, so meanwhile no other frame asks.
    asked: Option<u32>,
    /// The last number given to a frame that asked. It goes on across a reset.
    tickets: u32,
    /// How long the announced frames have sat with no progress.
    watch: TxWatch,
}

// SAFETY: a buffer is memory the device reaches, used under the rule above; its view is plain data.
unsafe impl<B: DmaBuf> Send for RxState<B> {}
unsafe impl<B: DmaBuf> Send for TxState<B> {}

/// One receive queue: its ring, its interrupt, and what its one consumer reads.
pub struct RxQueue<B, I> {
    state: SpinLock<RxState<B>>,
    intr: I,
    /// The interrupt masked the receive causes; the pass that finds the ring empty arms them again.
    masked: AtomicBool,
    /// When the frame being lent came, in monotonic ns, if the NIC stamped it. 0: it did not.
    came: AtomicU64,
    /// Receive interrupts taken.
    irqs: AtomicU32,
}

impl<B: DmaBuf, I: Irq> RxQueue<B, I> {
    pub const fn new(idle: B, intr: I) -> Self {
        RxQueue {
            state: SpinLock::new(RxState { ring: idle, bufs: idle, cur: RxCursor::new(), life: 0, lent: false }),
            intr,
            masked: AtomicBool::new(false),
            came: AtomicU64::new(0),
            irqs: AtomicU32::new(0),
        }
    }
}

/// Which queues have a consumer (bit `q`), and the hash that spreads the flows over them. Queue 0 always has one.
struct Spread {
    queues: u32,
    key: RssKey,
}

/// A received frame out with the consumer.
#[derive(Clone, Copy, Default)]
struct Lent {
    /// Its descriptor and buffer.
    i: u16,
    /// 0: the stack must not see it.
    len: u16,
    stamped: bool,
}

/// The multicast filter asked for: what the registers hold while the NIC is live, and what is written into them after a reset.
struct Filter {
    all: bool,
    table: [u32; MTA_DWORDS],
}

/// The address a reset controller runs under, from what its NVM load left. `own`: the one it had came from there, so another,
/// or none, is a reset that did not finish. One the board gave is written again.
pub fn station_after_reset(nvm: Option<[u8; 6]>, own: bool, was: [u8; 6]) -> Option<[u8; 6]> {
    match nvm {
        Some(mac) => (own && mac == was).then_some(mac),
        None => (!own).then_some(was),
    }
}

/// One PCI NIC. Atomics or the lock of one side, so a `static` of it is `Sync`.
pub struct Nic<W: Wire, B: DmaBuf, I: Irq, const RX_N: usize, const TX_N: usize, const Q: usize = 1> {
    rx: [RxQueue<B, I>; Q],
    /// Queues with an interrupt of their own; 1 when there is one interrupt or none.
    queues: AtomicUsize,
    /// Token of the transmit vector, there when each queue has one.
    room_token: AtomicU32,
    spread: SpinLock<Spread>,
    tx: SpinLock<TxState<B>>,
    /// Every multicast frame until the stack says which it wants.
    filter: SpinLock<Filter>,
    /// A controller is, or is being, brought up in this place.
    claimed: AtomicBool,
    /// Bits of its [`Place`], 0 for none.
    place: AtomicU64,
    /// CPU address of BAR 0; 0 until [`Nic::set_bar`]. The interrupt path reads it without a lock.
    bar: AtomicUsize,
    ready: AtomicBool,
    /// The station address, bytes 0-5 little-endian in the low 48 bits.
    mac: AtomicU64,
    /// `STATUS.LU` as last read: bring-up, the link-change interrupt, or (polled) an empty receive ring.
    link_up: AtomicBool,
    /// The state [`Nic::say_link`] last printed.
    link_said: AtomicBool,
    /// The interrupt is bound and unmasked, so it drives receive and the link.
    irq_on: AtomicBool,
    /// The transmit ring holds announced frames, so the watch takes the lock only then.
    tx_watched: AtomicBool,
    /// A send found the budget spent and woke the poller; cleared when [`Nic::reap_tx`] looks.
    tx_reset_due: AtomicBool,
    /// The transmit budget is spent and a reset is due, but another queue's consumer still reads frames in the buffers it would give
    /// back to the controller: what [`Nic::tx_timed_out`] takes. Meanwhile no queue lends.
    held_reset: SpinLock<Option<(u64, u64)>>,
    lending_off: AtomicBool,
    /// A send found no free slot: the write-back interrupt is armed until [`Nic::reap_tx`] finds [`Nic::TX_ROOM`] slots.
    tx_stopped: AtomicBool,
    /// Live, being reset after a wedged transmit ring, or latched dead.
    recovery: Recovery,
    /// Transmit budget in guest-time milliseconds (Kconfig `NET_TX_TIMEOUT_MS`), and the clock that measures it.
    tx_budget_ms: u64,
    stall: StallClock,
    /// Reset and bring the controller up again over the same memory. `true` when it came back.
    restart: SpinLock<Option<fn(&Self) -> bool>>,
    /// What `init_pci` gave the controller, for [`Nic::restart`].
    #[cfg(any(feature = "e1000e", feature = "igc"))]
    saved: SpinLock<Option<bring_up::Saved<B>>>,
    _wire: PhantomData<fn() -> W>,
    /// The function's [`IrqRegs`], packed; `W::IRQ` until [`Nic::set_bar`].
    irq: AtomicU64,
}

impl<W: Wire, B: DmaBuf, I: Irq, const RX_N: usize, const TX_N: usize, const Q: usize> Nic<W, B, I, RX_N, TX_N, Q> {
    /// Consumed descriptors held before `RDT`: an eighth of the ring, so a batch being read does not starve the controller.
    const RX_RDT_BATCH: u16 = if RX_N / 8 > 0 { (RX_N / 8) as u16 } else { 1 };
    /// Buffers lent at once: no more than the descriptors already held before `RDT`.
    const RX_LEND: usize = if Self::RX_RDT_BATCH as usize > RX_LEND_MAX { RX_LEND_MAX } else { Self::RX_RDT_BATCH as usize };

    /// Free slots a full ring needs before it takes frames again: a quarter, so its senders wake once for a batch, not per frame.
    const TX_ROOM: usize = if TX_N / 4 > 0 { TX_N / 4 } else { 1 };

    const CHECK: () = {
        assert!(RX_N % RING_MULTIPLE == 0 && TX_N % RING_MULTIPLE == 0);
        assert!(RX_N >= 8 && TX_N >= 8 && RX_N <= 4096 && TX_N <= 4096);
        assert!(ETH_FRAME_MAX <= BUF_SIZE);
        assert!(Q >= 1 && Q <= 4);
    };

    /// Buffers stay `idle` until [`Nic::go_live`].
    pub const fn with_queues(idle: B, rx: [RxQueue<B, I>; Q], tx_budget_ms: u64) -> Self {
        let () = Self::CHECK;
        Nic {
            rx,
            queues: AtomicUsize::new(1),
            room_token: AtomicU32::new(u32::MAX),
            spread: SpinLock::new(Spread { queues: 1, key: [0; 40] }),
            tx: SpinLock::new(TxState {
                ring: idle,
                bufs: idle,
                cur: TxCursor::new(),
                pending: 0,
                asked: None,
                tickets: 0,
                watch: TxWatch::new(),
            }),
            filter: SpinLock::new(Filter { all: true, table: [0; MTA_DWORDS] }),
            bar: AtomicUsize::new(0),
            ready: AtomicBool::new(false),
            mac: AtomicU64::new(0),
            claimed: AtomicBool::new(false),
            place: AtomicU64::new(0),
            link_up: AtomicBool::new(false),
            link_said: AtomicBool::new(false),
            irq_on: AtomicBool::new(false),
            tx_watched: AtomicBool::new(false),
            tx_reset_due: AtomicBool::new(false),
            held_reset: SpinLock::new(None),
            lending_off: AtomicBool::new(false),
            tx_stopped: AtomicBool::new(false),
            recovery: Recovery::new(Class::Net, W::NAME, azos_limits::DEVICE_TIMEOUT_RESETS as u8, azos_limits::DEVICE_TIMEOUT_WINDOW_S as u32),
            tx_budget_ms,
            stall: StallClock::new(),
            restart: SpinLock::new(None),
            #[cfg(any(feature = "e1000e", feature = "igc"))]
            saved: SpinLock::new(None),
            _wire: PhantomData,
            irq: AtomicU64::new(W::IRQ.pack()),
        }
    }

    /// How a wedged transmit ring is reset and brought up again. `init_pci` installs the bring-up's.
    pub fn set_restart(&self, f: fn(&Self) -> bool) {
        *self.restart.lock() = Some(f);
    }

    /// Take the place for one controller. `false` if it has one.
    pub fn claim(&self) -> bool {
        !self.claimed.swap(true, Ordering::AcqRel)
    }

    /// Where its controller sits.
    pub fn place(&self) -> Option<Place> {
        Place::from_bits(self.place.load(Ordering::Acquire))
    }

    /// Its controller did not come up: another may take the place.
    pub fn give_back(&self) {
        self.claimed.store(false, Ordering::Release);
    }

    pub fn resets(&self) -> u8 {
        self.recovery.resets()
    }

    pub fn is_dead(&self) -> bool {
        self.recovery.dead()
    }

    /// Where BAR 0 is mapped, and where this function keeps its interrupt registers. Reachable from here on.
    pub fn set_bar(&self, bar: usize, irq: IrqRegs) {
        self.irq.store(irq.pack(), Ordering::Relaxed);
        self.bar.store(bar, Ordering::Release);
    }

    #[inline(always)]
    pub fn regs(&self) -> Regs<W> {
        Regs {
            bar: self.bar.load(Ordering::Relaxed),
            irq: IrqRegs::unpack(self.irq.load(Ordering::Relaxed)),
            _wire: PhantomData,
        }
    }

    /// Receive descriptors carry their buffer, transmit ones are idle, then both rings are made visible. The device is stopped.
    pub fn prime(&self, rings: &Rings<B>) {
        let rx_buf_bus = rings.rx_bufs.bus();
        for i in 0..RX_N * Q {
            // SAFETY: bring-up is single-threaded and the device is stopped.
            unsafe { rings.rx_desc(i).write_volatile(rx_post(rx_buf_bus + (i * BUF_SIZE) as u64)) };
        }
        for i in 0..TX_N {
            // SAFETY: as above.
            unsafe { rings.tx_desc(i).write_volatile(Desc { lo: 0, hi: 0 }) };
        }
        // SAFETY: each sync covers its whole ring.
        unsafe {
            rings.rx_ring.sync_for_device(0, RX_N * Q * DESC_BYTES, Direction::Bidirectional);
            rings.tx_ring.sync_for_device(0, TX_N * DESC_BYTES, Direction::Bidirectional);
        }
    }

    /// After a reset: [`go_live`](Self::go_live) over the same rings and address.
    pub fn relive(&self, rings: Rings<B>, irq: bool) {
        self.go_live(rings, self.mac(), irq);
    }

    /// Last bring-up step: install the rings, hand over every receive descriptor but one, then unmask.
    /// The link is not waited for: its change is an event, and frames are refused until it comes.
    pub fn go_live(&self, rings: Rings<B>, mac: [u8; 6], irq: bool) {
        let r = self.regs();
        let rx_cur = RxCursor::new();
        for q in &self.rx {
            let mut rx = q.state.lock();
            *rx = RxState { ring: rings.rx_ring, bufs: rings.rx_bufs, cur: rx_cur, life: rx.life.wrapping_add(1), lent: false };
        }
        {
            let mut tx = self.tx.lock();
            *tx = TxState {
                ring: rings.tx_ring,
                bufs: rings.tx_bufs,
                cur: TxCursor::new(),
                pending: 0,
                asked: None,
                tickets: tx.tickets,
                watch: TxWatch::new(),
            };
            self.tx_watched.store(false, Ordering::Relaxed);
            self.tx_stopped.store(false, Ordering::Relaxed);
        }
        azos_dma::order::io_wmb();
        for q in 0..Q {
            r.wr(W::rx(q).tail, rx_cur.rdt(RX_N) as u32);
        }

        if LINK_WAIT_CANARY {
            let _ = wait_for(2_000_000, || r.link_is_up());
        }
        self.link_up.store(r.link_is_up(), Ordering::Release);

        // Interrupts last: everything they touch is in place.
        if irq {
            for q in &self.rx {
                q.irqs.store(0, Ordering::Relaxed);
                q.masked.store(false, Ordering::Relaxed);
            }
            if !NO_THROTTLE_CANARY {
                r.wr(W::THROTTLE.0, W::THROTTLE.1);
            }
            self.irq_on.store(true, Ordering::Release);
            for q in &self.rx[..self.queues()] {
                q.intr.unmask();
            }
            let silent = IRQ_SILENT.load(Ordering::Relaxed);
            // The handler may run on another CPU: it finds what is stored above.
            azos_dma::order::io_wmb();
            if self.per_queue() && !silent {
                // The other queues' vectors are armed when they have a consumer, the transmit one when a sender waits for room.
                r.wr(REG_EIMS, 1);
                r.irq_unmask(ICR_LSC);
            } else if !silent {
                r.irq_unmask(IMS_RUN);
            }
        }

        let packed = mac.iter().enumerate().fold(0u64, |a, (i, b)| a | (*b as u64) << (8 * i));
        self.mac.store(packed, Ordering::Release);
        // Lending is on again before the first interrupt can find it off: that consumer would leave its vector masked and sleep.
        // Until `ready` is set nothing is lent anyway.
        if !LENDING_LATE_CANARY {
            self.lending_off.store(false, Ordering::Relaxed);
        }
        self.ready.store(true, Ordering::Release);
        self.restore_filter();
        let s = self.spread.lock();
        self.apply(&s);
    }

    /// Receive queues that can have a consumer of their own.
    pub fn queues(&self) -> usize {
        self.queues.load(Ordering::Acquire).min(Q)
    }

    /// Each queue has a vector: [`REG_EIMS`] arms it, not the cause mask.
    fn per_queue(&self) -> bool {
        self.queues() > 1
    }

    /// Bring-up gave queues `0..n` a vector each, and `room` is the token of the transmit one. Before [`Nic::go_live`].
    pub fn set_queues(&self, n: usize, room: u32) {
        self.room_token.store(room, Ordering::Relaxed);
        self.queues.store(n, Ordering::Release);
    }

    /// Queue `q` has its consumer: flows may go to it from here on, also after a reset. The first `key` stays.
    pub fn join(&self, q: usize, key: &RssKey) {
        if q == 0 || q >= self.queues() {
            return;
        }
        let mut s = self.spread.lock();
        if s.queues == 1 {
            s.key = *key;
        }
        s.queues |= 1 << q;
        if self.ready.load(Ordering::Acquire) {
            self.apply(&s);
        }
    }

    /// Arm the vectors of the queues that have a consumer, then let flows go to them.
    fn apply(&self, s: &Spread) {
        if s.queues != 1 && !SPREAD_LOST_CANARY {
            let r = self.regs();
            // A consumer woken by the first of these interrupts, on another CPU, finds `ready`: a Release store does not order the
            // register write after it, and the consumer would sleep with its vector masked.
            azos_dma::order::io_wmb();
            r.wr(REG_EIMS, s.queues);
            W::spread(&r, s.queues, &s.key);
        }
    }

    /// Hand up only the multicast frames of `filter`. A group newly wanted passes before one no longer wanted stops.
    pub fn set_rx_filter(&self, filter: RxFilter<'_>) -> bool {
        let mut table = [0; MTA_DWORDS];
        let all = match filter {
            RxFilter::AllMulticast => true,
            RxFilter::Groups(macs) => {
                for mac in macs {
                    let (word, bit) = mta_slot(mac);
                    table[word] |= bit;
                }
                false
            }
        };
        let mut f = self.filter.lock();
        // Read under the lock: a reset clears `ready`, waits for this lock, and writes the filter again when it is done.
        let live = self.ready.load(Ordering::Acquire);
        let r = self.regs();
        if live && all {
            r.accept_all_multicast(true);
        }
        for (i, (now, want)) in f.table.iter_mut().zip(table).enumerate() {
            if *now != want {
                *now = want;
                if live {
                    r.wr(REG_MTA + 4 * i, want);
                }
            }
        }
        if live && !all {
            r.accept_all_multicast(false);
        }
        f.all = all;
        true
    }

    /// After a reset the table is zero and `RCTL` lets no multicast in.
    fn restore_filter(&self) {
        if FILTER_LOST_CANARY {
            return;
        }
        let f = self.filter.lock();
        let r = self.regs();
        for (i, word) in f.table.iter().enumerate() {
            r.wr(REG_MTA + 4 * i, *word);
        }
        r.accept_all_multicast(f.all);
    }

    /// Queue `q`'s interrupt.
    #[inline(always)]
    pub fn irq(&self, q: usize) -> &I {
        &self.rx[q].intr
    }

    /// Handler after delivery. Reading `ICR` clears it. Lock-free. Receive causes stay masked until a pass empties the ring, so a
    /// burst costs one interrupt; every interrupt wakes the poller, whatever its cause.
    #[inline(always)]
    pub fn on_irq(&self) {
        let r = self.regs();
        // Before the cause is read: the read pushes the mask to the device, and `rx_masked` is set only after both. The pass
        // that sees the flag then arms after this mask, never before it.
        if !NO_RX_MASK_CANARY {
            r.irq_mask(ICR_RX);
        }
        let icr = r.irq_cause();
        self.rx[0].masked.store(!NO_RX_MASK_CANARY, Ordering::Release);
        if icr & ICR_LSC != 0 {
            self.link_up.store(r.link_is_up(), Ordering::Release);
        }
        if icr_wakes_rx(icr) {
            self.rx[0].irqs.fetch_add(1, Ordering::Relaxed);
        }
        if icr & ICR_TXDW != 0 && self.tx_stopped.load(Ordering::Relaxed) {
            r.irq_mask(ICR_TXDW);
        }
        let _ = self.rx[0].intr.ack();
    }

    /// [`Nic::on_irq`] when each queue has a vector. Vector 0 also brings the link.
    pub fn on_queue_irq(&self, q: usize) {
        let r = self.regs();
        r.wr(REG_EIMC, 1 << q);
        let link = if q == 0 {
            r.irq_cause() & ICR_LSC != 0
        } else {
            let _ = r.rd(REG_STATUS);
            false
        };
        self.rx[q].masked.store(true, Ordering::Release);
        if link {
            self.link_up.store(r.link_is_up(), Ordering::Release);
        } else {
            self.rx[q].irqs.fetch_add(1, Ordering::Relaxed);
        }
        let _ = self.rx[q].intr.ack();
    }

    /// Let queue `q`'s receive interrupt come again.
    fn arm(&self, q: usize) {
        // `masked` is false before the interrupt can come, or its handler's true is lost.
        azos_dma::order::io_wmb();
        if self.per_queue() {
            self.regs().wr(REG_EIMS, 1 << q);
        } else {
            self.regs().irq_unmask(ICR_RX);
        }
    }

    /// Print a link change, once. The poller's: the interrupt and a send only store the state.
    pub(crate) fn say_link(&self) {
        let up = self.link_up.load(Ordering::Acquire);
        if self.link_said.load(Ordering::Relaxed) == up {
            return;
        }
        self.link_said.store(up, Ordering::Relaxed);
        if up {
            azos_records::kprintln!("[NET] {} link up {} Mb/s ({})", W::NAME, W::link(self.regs().rd(REG_STATUS)).mbps, Mac(self.mac()));
        } else {
            azos_records::kwarn!("[NET] {} link down ({}): frames are refused until it comes back", W::NAME, Mac(self.mac()));
        }
    }

    pub fn irq_driven(&self) -> bool {
        self.irq_on.load(Ordering::Acquire)
    }

    pub fn rx_irq_count(&self) -> u32 {
        self.rx.iter().fold(0, |sum, q| sum.wrapping_add(q.irqs.load(Ordering::Relaxed)))
    }

    /// The station address; all-zero before bring-up.
    pub fn mac(&self) -> [u8; 6] {
        let m = self.mac.load(Ordering::Acquire);
        core::array::from_fn(|i| (m >> (8 * i)) as u8)
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    fn flush_tail(&self, q: usize, rx: &mut RxState<B>) {
        if rx.cur.unposted == 0 {
            return;
        }
        azos_dma::order::io_wmb();
        self.regs().wr(W::rx(q).tail, rx.cur.rdt(RX_N) as u32);
        rx.cur.flushed();
    }

    /// [`Nic::reap_rx_on`] queue 0.
    #[inline]
    pub fn reap_rx(&self, max: usize, f: &mut dyn FnMut(&[u8])) -> usize {
        self.reap_rx_on(0, max, f)
    }

    /// Up to `max` frames of queue `q`, lent to `f` in the buffers the controller wrote, with no lock held (`f` may post).
    pub fn reap_rx_on(&self, q: usize, max: usize, f: &mut dyn FnMut(&[u8])) -> usize {
        if q >= Q {
            return 0;
        }
        // The controller has one receive latch, so one queue reads it: the one frames that are not IP come to, PTP over Ethernet with them.
        let stamps_here = W::TX_STAMP != 0 && (q == 0 || STAMP_ANY_QUEUE_CANARY);
        let mut n = 0;
        while n < max {
            let mut lent = [Lent::default(); RX_LEND_MAX];
            let (used, life, bufs) = self.lend_rx(q, &mut lent[..(max - n).min(Self::RX_LEND)]);
            if used == 0 {
                break;
            }
            for &Lent { i, len, stamped } in &lent[..used] {
                let (i, len) = (i as usize, len as usize);
                if len == 0 {
                    // Dropped, but the NIC holds its stamp until it is read.
                    if stamped && stamps_here {
                        let _ = crate::stamp::rx(&self.regs(), true, &[]);
                    }
                    continue;
                }
                // SAFETY: buffer `i` holds `len <= BUF_SIZE` bytes the controller wrote and stays the driver's memory; its descriptor is
                // not posted again before `return_rx`. A restart waits for the other queues' consumers (`reset_when_read`) and runs in queue 0's.
                let frame = unsafe {
                    bufs.sync_for_cpu(i * BUF_SIZE, len, Direction::FromDevice);
                    core::slice::from_raw_parts(buf(&bufs, i), len)
                };
                let came = if stamps_here { crate::stamp::rx(&self.regs(), stamped, frame) } else { None };
                self.rx[q].came.store(came.unwrap_or(0), Ordering::Relaxed);
                if RX_COPY_CANARY {
                    let mut copy = [0u8; ETH_FRAME_MAX];
                    copy[..len].copy_from_slice(frame);
                    f(&copy[..len]);
                } else {
                    f(frame);
                }
                n += 1;
            }
            self.return_rx(q, used, life);
        }
        n
    }

    /// Received frames in ring order, one entry a descriptor, until `out` is full or the ring is
    /// empty: how many, the life of the ring they belong to, and its buffers. An empty ring writes `RDT` and arms the receive interrupt.
    fn lend_rx(&self, q: usize, out: &mut [Lent]) -> (usize, u32, B) {
        let mut rx = self.rx[q].state.lock();
        // Being reset: the ring is the restart's until it is live again. Lent already: a second consumer would hand out the same frames.
        if !self.ready.load(Ordering::Acquire) || rx.lent || self.lending_off.load(Ordering::Relaxed) {
            return (0, rx.life, rx.bufs);
        }
        loop {
            let mut used = 0;
            while used < out.len() {
                let i = q * RX_N + (rx.cur.clean as usize + used) % RX_N;
                // SAFETY: descriptor `i` is in the mapped ring. The controller owns it until it writes DD; the read is volatile.
                let hi = unsafe {
                    rx.ring.sync_for_cpu(i * DESC_BYTES, DESC_BYTES, Direction::Bidirectional);
                    core::ptr::read_volatile(&(*desc(&rx.ring, i)).hi)
                };
                let st = W::rx_status(hi);
                if !st.done {
                    break;
                }
                // The write-back is visible, so the frame it describes is too.
                azos_dma::order::dma_rmb();
                let len = if rx_accept(&st, rx.cur.discarding, ETH_FRAME_MAX) { st.len } else { 0 };
                rx.cur.discarding = !st.eop;
                out[used] = Lent { i: i as u16, len, stamped: W::rx_stamped(hi) };
                used += 1;
            }
            if used != 0 {
                rx.lent = true;
                return (used, rx.life, rx.bufs);
            }
            self.flush_tail(q, &mut rx);
            let masked = &self.rx[q].masked;
            if masked.load(Ordering::Relaxed) && masked.swap(false, Ordering::AcqRel) {
                // Then look again: a frame may have come since the descriptor was read.
                self.arm(q);
                continue;
            }
            if !self.irq_on.load(Ordering::Relaxed) {
                // Polled mode has no link-change interrupt.
                self.link_up.store(self.regs().link_is_up(), Ordering::Relaxed);
            }
            return (0, rx.life, rx.bufs);
        }
    }

    /// Post the `used` descriptors [`lend_rx`](Self::lend_rx) lent again. `RDT` is written every eighth of the ring.
    fn return_rx(&self, q: usize, used: usize, life: u32) {
        let mut rx = self.rx[q].state.lock();
        if rx.life != life {
            return;
        }
        rx.lent = false;
        if !self.ready.load(Ordering::Acquire) {
            return;
        }
        for _ in 0..used {
            let taken = q * RX_N + rx.cur.take(RX_N) as usize;
            let bus = rx.bufs.bus() + (taken * BUF_SIZE) as u64;
            // SAFETY: the descriptor and its buffer are ours again; `RDT` is written only after this store (`flush_tail`).
            // The write-back may have overwritten the buffer address, so the descriptor is posted whole.
            unsafe {
                rx.bufs.sync_for_device(taken * BUF_SIZE, BUF_SIZE, Direction::FromDevice);
                desc(&rx.ring, taken).write_volatile(rx_post(bus));
                rx.ring.sync_for_device(taken * DESC_BYTES, DESC_BYTES, Direction::Bidirectional);
            }
            if rx.cur.flush_due(Self::RX_RDT_BATCH) {
                self.flush_tail(q, &mut rx);
            }
        }
    }

    fn look(&self) -> (u64, u64) {
        let t = now();
        self.stall.observe(t, STALL_GAP_US * azos_time::TIMER_FREQ / 1_000_000);
        (t, self.stall.credit())
    }

    fn reclaim(&self, tx: &mut TxState<B>) {
        let ring = tx.ring;
        let done = tx.cur.reclaim(TX_N, tx.pending, |i| {
            // SAFETY: descriptor `i` is in the mapped ring. The controller writes DD and then leaves it alone.
            unsafe {
                ring.sync_for_cpu(i as usize * DESC_BYTES, DESC_BYTES, Direction::Bidirectional);
                tx_done(core::ptr::read_volatile(&(*desc(&ring, i as usize)).hi))
            }
        });
        let Ok(freed) = done else {
            tx.watch.clear();
            self.tx_watched.store(false, Ordering::Relaxed);
            self.tx_foreign();
            return;
        };
        // Announced frames not yet reclaimed. An open batch is not the controller's yet.
        let held = (tx.cur.tail as usize + TX_N - tx.cur.clean as usize) % TX_N;
        let (t, credit) = self.look();
        tx.watch.reclaimed(t, credit, freed, held.saturating_sub(tx.pending as usize));
        self.tx_watched.store(tx.watch.running(), Ordering::Relaxed);
    }

    /// The controller completed a descriptor it was never given. A reset would not explain that, so the NIC stays down.
    #[cold]
    fn tx_foreign(&self) {
        self.recovery.latch();
        self.stop();
        azos_records::kerr!("[NET] {}: transmit completion on a descriptor never handed over: the NIC is down until reboot", W::NAME);
    }

    /// [`reclaim`](Self::reclaim), then the budget. `Some((held, waited))` means drop the lock and call [`tx_timed_out`](Self::tx_timed_out).
    fn reclaim_and_watch(&self, tx: &mut TxState<B>) -> Option<(u64, u64)> {
        self.reclaim(tx);
        let (t, _) = self.look();
        let budget = self.tx_budget_ms.saturating_mul(azos_time::TIMER_FREQ) / 1000;
        if !tx.watch.expired(&self.stall, t, budget) {
            return None;
        }
        let held = (tx.cur.tail as usize + TX_N - tx.cur.clean as usize) % TX_N;
        Some((held as u64, tx.watch.waited(t)))
    }

    fn tx_free(tx: &TxState<B>) -> usize {
        TX_N - 1 - (tx.cur.tail as usize + TX_N - tx.cur.clean as usize) % TX_N
    }

    /// Whether a ring a send found full takes frames again.
    pub fn tx_room(&self) -> Option<bool> {
        Some(!self.tx_stopped.load(Ordering::Acquire))
    }

    /// Interrupt at the next write-back of a sent frame. With a vector a queue that is a vector of its own, or every frame sent would
    /// interrupt: there a write-back does not go through the cause mask.
    fn arm_room(&self) {
        if self.per_queue() {
            self.regs().wr(REG_EIMS, self.room_vector());
        } else {
            self.regs().irq_unmask(ICR_TXDW);
        }
    }

    fn disarm_room(&self) {
        if self.per_queue() {
            self.regs().wr(REG_EIMC, self.room_vector());
        } else {
            self.regs().irq_mask(ICR_TXDW);
        }
    }

    /// The bit of the transmit vector, the one after the queues'.
    fn room_vector(&self) -> u32 {
        1 << self.queues()
    }

    /// The transmit vector came: once is enough, the poller looks.
    pub fn on_room_irq(&self) {
        self.disarm_room();
        let _ = self.regs().rd(REG_STATUS);
    }

    /// The poller's half of a full ring, after a reclaim: room, or the write-back interrupt armed for the next one.
    fn look_for_room(&self, tx: &mut TxState<B>) {
        if Self::tx_free(tx) < Self::TX_ROOM {
            if self.irq_on.load(Ordering::Relaxed) {
                self.arm_room();
                // A write-back since the reclaim may have raised nothing: its cause went with another interrupt's read.
                self.reclaim(tx);
            }
            if Self::tx_free(tx) < Self::TX_ROOM {
                return;
            }
        }
        self.disarm_room();
        self.tx_stopped.store(false, Ordering::Release);
    }

    /// Look at the transmit ring between sends, so a quiet sender still trips `TxWatch`. The poller's context: a reset runs here.
    pub fn reap_tx(&self) -> Option<u64> {
        self.tx_reset_due.store(false, Ordering::Relaxed);
        self.say_link();
        let held = self.held_reset.lock().take();
        if let Some((held, waited)) = held {
            return self.reset_when_read(held, waited);
        }
        let stopped = self.tx_stopped.load(Ordering::Relaxed);
        if !(self.tx_watched.load(Ordering::Relaxed) || stopped) || !self.ready.load(Ordering::Acquire) {
            return None;
        }
        let mut tx = self.tx.lock();
        if !self.ready.load(Ordering::Acquire) {
            return None;
        }
        if let Some((held, waited)) = self.reclaim_and_watch(&mut tx) {
            drop(tx);
            return self.reset_when_read(held, waited);
        }
        if stopped {
            self.look_for_room(&mut tx);
        }
        tx.watch.running().then(|| now() + TX_LOOK_US * azos_time::TIMER_FREQ / 1_000_000)
    }

    /// [`Nic::tx_timed_out`], once no other queue's consumer reads a lent frame: the reset hands every buffer to the controller again.
    /// Until then, when to look again. The caller is queue 0's consumer and reads none.
    fn reset_when_read(&self, held: u64, waited: u64) -> Option<u64> {
        // Before the look: a consumer that takes its queue's lock after it lends nothing.
        self.lending_off.store(true, Ordering::Relaxed);
        if !RESET_UNDER_READER_CANARY && self.rx[1..].iter().any(|q| q.state.lock().lent) {
            *self.held_reset.lock() = Some((held, waited));
            return Some(now() + READER_LOOK_US * azos_time::TIMER_FREQ / 1_000_000);
        }
        self.tx_timed_out(held, waited);
        self.lending_off.store(false, Ordering::Relaxed);
        None
    }

    pub fn ring(&self) {
        let mut tx = self.tx.lock();
        // Under the lock reset and `stop` use. While the controller restarts or is down, the tail is not ours to write.
        if !self.ready.load(Ordering::Acquire) || tx.pending == 0 {
            return;
        }
        azos_dma::order::io_wmb();
        self.regs().wr(W::TX.tail, tx.cur.tail as u32);
        tx.pending = 0;
        let (t, credit) = self.look();
        tx.watch.published(t, credit);
        self.tx_watched.store(true, Ordering::Relaxed);
    }

    /// `held` frames sat `waited` ticks with the controller taking none. The policy resets once, then latches the NIC dead. No lock held.
    #[cold]
    fn tx_timed_out(&self, held: u64, waited: u64) {
        let ms = waited.saturating_mul(1000) / azos_time::TIMER_FREQ.max(1);
        match self.recovery.timed_out(held, ms, (now() / azos_time::TIMER_FREQ.max(1)) as u32) {
            Verdict::Reset => {
                azos_records::kerr!("[NET] {}: {} frames sat {} ms in the transmit ring: resetting the controller", W::NAME, held, ms);
                let f = *self.restart.lock();
                let ok = f.is_some_and(|f| f(self));
                if !ok {
                    self.stop();
                    azos_records::kerr!("[NET] {}: the reset did not bring the controller back: the NIC is down until reboot", W::NAME);
                }
                self.recovery.reset_done(ok, held, ms);
            }
            Verdict::Latch => {
                self.stop();
                azos_records::kerr!("[NET] {}: transmit ring wedged again with its resets spent: the NIC is down until reboot", W::NAME);
            }
            Verdict::Handled => {}
        }
    }

    /// A send found the budget spent. The reset quiesces both paths and resets the controller, so it is the poller's, not the sender's.
    #[cold]
    fn reset_due(&self, held: u64, waited: u64) {
        if RESET_INLINE_CANARY {
            self.tx_timed_out(held, waited);
        } else if !self.tx_reset_due.swap(true, Ordering::Relaxed) {
            crate::net_queue::kick_worker();
        }
    }

    /// Stop for good: no send or receive, interrupts masked, both engines off. The buffers stay the driver's.
    pub(crate) fn stop(&self) {
        self.ready.store(false, Ordering::Release);
        self.irq_on.store(false, Ordering::Release);
        self.mask_all();
        // A filter being written ends first: it would turn the receiver on again.
        drop(self.filter.lock());
        drop(self.spread.lock());
        let r = self.regs();
        if self.per_queue() {
            r.wr(REG_EIMC, !0);
        }
        r.irq_mask_all();
        r.wr(REG_RCTL, 0);
        r.wr(crate::e1000e::REG_TCTL, 0);
        // Whoever waits for room tries again and is told the NIC is down.
        self.tx_stopped.store(false, Ordering::Release);
    }

    /// Once `ready` is clear, wait out a send or receive already inside its lock. The next one leaves the rings alone.
    pub(crate) fn quiesce_paths(&self) {
        self.ready.store(false, Ordering::Release);
        self.tx.lock().pending = 0;
        for q in &self.rx {
            drop(q.state.lock());
        }
        drop(self.filter.lock());
        drop(self.spread.lock());
    }

    fn mask_all(&self) {
        for q in &self.rx {
            q.intr.mask();
        }
    }

    pub fn stamps(&self) -> bool {
        self.ready.load(Ordering::Acquire) && crate::stamp::on(&self.regs())
    }

    /// Inside [`Nic::reap_rx`]'s `f`.
    #[inline]
    pub fn rx_came_at(&self, q: usize) -> Option<u64> {
        Some(self.rx.get(q)?.came.load(Ordering::Relaxed)).filter(|&t| t != 0)
    }

    /// [`Nic::post`], asking the controller for its departure stamp. The number [`Nic::tx_left_at`] takes, or `None`: this frame gets
    /// none, for the NIC does not stamp or still owes an earlier frame's.
    pub fn post_stamped(&self, frame: &[u8]) -> Result<Option<u32>, NetError> {
        self.post_as(frame, true)
    }

    /// With the frame's descriptor about to be written.
    fn ask_stamp(&self, tx: &mut TxState<B>) -> Option<u32> {
        let r = self.regs();
        if !crate::stamp::on(&r) {
            return None;
        }
        // The frame before left after its sender gave up. Until it does its stamp may come at any moment: `DD` says the controller
        // took the frame, not that it is on the wire.
        if tx.asked.is_some() && !crate::stamp::tx_latched(&r) && !LATCH_SHARED_CANARY {
            return None;
        }
        crate::stamp::forget_tx(&r);
        tx.tickets = tx.tickets.wrapping_add(1);
        tx.asked = Some(tx.tickets);
        tx.asked
    }

    /// When the frame `ticket` left, in monotonic ns. Waits [`TX_STAMP_WAIT_US`] at most. `None` also once another frame asked, or after a reset.
    pub fn tx_left_at(&self, ticket: u32) -> Option<u64> {
        let r = self.regs();
        let mut left = None;
        wait_for(TX_STAMP_WAIT_US, || {
            let mut tx = self.tx.lock();
            if tx.asked != Some(ticket) || !self.ready.load(Ordering::Acquire) {
                return true;
            }
            if !crate::stamp::tx_latched(&r) {
                return false;
            }
            left = crate::stamp::tx(&r);
            tx.asked = None;
            true
        });
        left
    }

    /// Copy `frame` into the next descriptor's buffer and publish it. [`Nic::ring`] announces it.
    #[inline]
    pub fn post(&self, frame: &[u8]) -> Result<usize, NetError> {
        self.post_as(frame, false).map(|_| frame.len())
    }

    #[inline]
    fn post_as(&self, frame: &[u8], stamped: bool) -> Result<Option<u32>, NetError> {
        if !self.ready.load(Ordering::Acquire) {
            return Err(NetError::NotReady);
        }
        if frame.is_empty() || frame.len() > ETH_FRAME_MAX {
            return Err(NetError::BadLength);
        }
        if !self.link_up.load(Ordering::Acquire) {
            // The MAC would hold the frame until the link is up. A change whose interrupt the CPU has not taken yet is read here.
            if !self.regs().link_is_up() {
                return Err(NetError::NotReady);
            }
            // With the interrupt armed, only its handler stores the state: this read may already be old.
            if !self.irq_on.load(Ordering::Relaxed) {
                self.link_up.store(true, Ordering::Release);
            }
        }
        let mut tx = self.tx.lock();
        if !self.ready.load(Ordering::Acquire) {
            // Being reset: the ring is the restart's until it is live again.
            return Err(NetError::NotReady);
        }
        if let Some((held, waited)) = self.reclaim_and_watch(&mut tx) {
            drop(tx);
            self.reset_due(held, waited);
            return Err(NetError::NotReady);
        }
        if !self.ready.load(Ordering::Acquire) {
            return Err(NetError::NotReady);
        }
        let Some(i) = tx.cur.push(TX_N) else {
            // The caller wakes the poller, whose `look_for_room` arms the interrupt and looks again.
            self.tx_stopped.store(true, Ordering::Release);
            return Err(NetError::QueueFull);
        };
        let i = i as usize;
        let ticket = if stamped { self.ask_stamp(&mut tx) } else { None };
        let ask = if ticket.is_some() { W::TX_STAMP } else { 0 };
        let bus = tx.bufs.bus() + (i * BUF_SIZE) as u64;
        // SAFETY: slot `i` is ours (not in flight); the buffer holds `frame.len() <= BUF_SIZE` bytes after the copy.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), buf(&tx.bufs, i), frame.len());
            tx.bufs.sync_for_device(i * BUF_SIZE, frame.len(), Direction::ToDevice);
            let d = W::tx_frame(bus, frame.len());
            desc(&tx.ring, i).write_volatile(Desc { hi: d.hi | ask, ..d });
            tx.ring.sync_for_device(i * DESC_BYTES, DESC_BYTES, Direction::Bidirectional);
        }
        tx.pending = tx.pending.saturating_add(1);
        Ok(ticket)
    }
}

impl<W: Wire, B: DmaBuf, I: Irq, const RX_N: usize, const TX_N: usize> Nic<W, B, I, RX_N, TX_N, 1> {
    /// One receive queue, with interrupt `irq`.
    pub const fn new(idle: B, irq: I) -> Self {
        Self::with_tx_budget(idle, irq, azos_limits::NET_TX_TIMEOUT_MS as u64)
    }

    /// [`Nic::new`] with a transmit budget of `tx_budget_ms` instead of Kconfig's.
    pub const fn with_tx_budget(idle: B, irq: I, tx_budget_ms: u64) -> Self {
        Self::with_queues(idle, [RxQueue::new(idle, irq)], tx_budget_ms)
    }
}

impl<W: Wire, B: DmaBuf, const RX_N: usize, const TX_N: usize, const Q: usize> Nic<W, B, MsiIrq, RX_N, TX_N, Q> {
    /// The tokens of the vectors that are unmasked, each passed to `each`: what [`Nic::msi_irq`] answers for.
    pub fn msi_tokens(&self, each: &mut dyn FnMut(u32)) {
        for t in self.rx[..self.queues()].iter().filter_map(|q| q.intr.bound_token()) {
            each(t);
        }
        if self.per_queue() && self.irq_on.load(Ordering::Acquire) {
            each(self.room_token.load(Ordering::Relaxed));
        }
    }

    /// The queue whose vector `token` is, if it is this NIC's and was unmasked. Its handler has then run.
    #[inline]
    pub fn msi_irq(&self, token: u32) -> Option<usize> {
        if self.per_queue() && token == self.room_token.load(Ordering::Relaxed) && self.irq_on.load(Ordering::Acquire) {
            self.on_room_irq();
            // Whoever waits for room is woken by queue 0's consumer.
            return Some(0);
        }
        let q = self.rx[..self.queues()].iter().position(|q| q.intr.claim(token))?;
        if self.per_queue() { self.on_queue_irq(q) } else { self.on_irq() }
        Some(q)
    }
}

#[cfg(any(feature = "e1000e", feature = "igc"))]
pub use bring_up::*;

#[cfg(any(feature = "e1000e", feature = "igc"))]
mod bring_up {
    use super::*;
    use crate::e1000e::{
        mac_from_ra, ra_from_mac, ring_bytes, CTRL_CLEAR, CTRL_SLU, EECD_AUTO_RD, REG_EECD,
        REG_RAH0, REG_RAL0, REG_TCTL, TCTL_PSP, XDCTL_QUEUE_ENABLE,
    };
    use azos_records::{kprintln, kwarn};
    use azos_drv_virtio::virtio::kit_dma::{KernelBuf, KernelDma, Storage};
    use azos_drv_virtio::virtio::pci::msix_selftest::{kernel_bar, map_bars_no_dma, settle, Lease, MsiRoute, SelftestError};
    use azos_drv_virtio::virtio::Dma as Domain;
    use azos_pci::{BarWindow, ConfigSpace, Function, FunctionInfo};


    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum NicError {
        /// Every place the driver has for a controller is taken (Kconfig `NET_MAX_NICS`).
        NoPlace,
        /// The function's device id is not one the driver brings up.
        UnknownDevice,
        Bars(SelftestError),
        /// BAR 0 is not a memory BAR.
        NoRegisters,
        /// A buffer mapping or the DMA domain was refused, or there is no memory where the device reaches.
        Dma,
        /// It did not come up, and may still reach the memory it was given: its place stays taken.
        StillMapped,
        /// The reset bit did not clear (e1000e).
        ResetTimeout,
        /// The function's DMA is not cache-coherent ([`rings_drivable`]).
        NonCoherent,
        /// The function's MSI-X did not come on.
        NoMessages,
        /// Bus mastering was on before the reset.
        MasterOn,
    }

    pub trait Chip: Wire {
        type Model: Copy;
        /// Which part this function is. Refused when this driver does not drive it. Before any register is touched.
        fn identify(info: &FunctionInfo) -> Result<Self::Model, NicError>;
        fn irq_regs(model: Self::Model) -> IrqRegs;
        /// Reset the controller and set the link up, before the station address is read.
        fn reset(r: &Regs<Self>, info: &FunctionInfo, model: Self::Model) -> Result<(), NicError>;
        /// Describe both rings, enable the queues and start the engines (`TCTL`, `RCTL` last). Interrupts stay masked.
        /// `rx_queues` receive rings of `rx_n` descriptors, one after the other.
        fn start_queues(r: &Regs<Self>, rx_ring_bus: u64, tx_ring_bus: u64, rx_queues: usize, rx_n: usize, tx_n: usize);
        /// Give queue `v` vector `v` for each `v < n`, the transmit ring vector `n`, and the other causes vector 0. Only for a controller with more than one queue.
        fn start_vectors(_r: &Regs<Self>, _model: Self::Model, _n: usize) {}
        /// The part-specific words of the bring-up line (`desc=ext`, `model=Igb`).
        fn detail(model: Self::Model, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result;
    }

    /// What [`Nic::init_pci`] gave the controller. [`Nic::restart`] brings it up again with the same function, rings, buffers and interrupt.
    #[derive(Clone, Copy)]
    pub struct Saved<B> {
        info: FunctionInfo,
        rings: Rings<B>,
        irq: bool,
        /// The station address is the controller's own, not one the board gave.
        own_mac: bool,
    }

    // SAFETY: as `RxState`: the buffers' views are plain data.
    unsafe impl<B: DmaBuf> Send for Saved<B> {}

    struct Detail<C: Chip>(C::Model);

    impl<C: Chip> core::fmt::Display for Detail<C> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            C::detail(self.0, f)
        }
    }

    impl<W: Wire> Regs<W> {
        /// Stop the PCIe master, mask interrupts, stop both engines and let in-flight DMA finish. A master that stays busy is
        /// reported and not fatal.
        pub fn quiesce(&self, info: &FunctionInfo) {
            if !self.stop_master() {
                kwarn!("[NET] {} {}: PCIe master requests still pending; resetting anyway", W::NAME, info.bdf);
            }
            self.irq_mask_all();
            self.wr(REG_RCTL, 0);
            self.wr(REG_TCTL, TCTL_PSP);
            let _ = self.rd(REG_STATUS); // flush the posted writes
            wait_us(10_000);
        }

        /// Set `bit` in `CTRL` and wait for it to clear itself. Whether it did.
        pub fn reset_via(&self, bit: u32) -> bool {
            self.wr(REG_CTRL, self.rd(REG_CTRL) | bit);
            wait_us(20_000);
            wait_for(100_000, || self.rd(REG_CTRL) & bit == 0)
        }

        /// After reset, wait for the NVM load in `EECD`. Not every part has the bit, so a timeout is not an error. Then clear what the reset raised.
        pub fn after_reset(&self) {
            let _ = wait_for(20_000, || self.rd(REG_EECD) & EECD_AUTO_RD != 0);
            self.irq_mask_all();
            let _ = self.irq_cause(); // clears what the reset raised
        }

        /// Set link up and let the master run (a reset that did not finish left it stopped). Leave speed and duplex to auto-negotiation.
        pub fn link_setup(&self) {
            self.wr(REG_CTRL, (self.rd(REG_CTRL) | CTRL_SLU) & !(CTRL_CLEAR | CTRL_GIO_MASTER_DISABLE));
        }

        /// Station address as the NVM load left it; `None` when the NVM is blank or the reset did not finish.
        pub fn nvm_mac(&self) -> Option<[u8; 6]> {
            mac_from_ra(self.rd(REG_RAL0), self.rd(REG_RAH0))
        }

        /// Unicast filter entry 0; the multicast table is cleared until [`Nic::go_live`] writes the filter asked for.
        pub fn program_mac(&self, mac: [u8; 6]) {
            let (ral, rah) = ra_from_mac(mac);
            self.wr(REG_RAL0, ral);
            self.wr(REG_RAH0, rah);
            for i in 0..MTA_DWORDS {
                self.wr(REG_MTA + 4 * i, 0);
            }
        }

        pub fn describe_ring(&self, q: &RingRegs, bus: u64, n: usize) {
            self.wr(q.bal, bus as u32);
            self.wr(q.bah, (bus >> 32) as u32);
            self.wr(q.len, ring_bytes(n));
        }

        /// Head and tail to 0. The receive tail is written again in [`Nic::go_live`].
        pub fn zero_ring(&self, q: &RingRegs) {
            self.wr(q.head, 0);
            self.wr(q.tail, 0);
        }

        /// Wait for both queues to report enabled. A part that does not is not refused: the first frames say whether it runs.
        pub fn await_queues(&self) {
            let enabled = |q: &RingRegs| self.rd(q.ctl) & XDCTL_QUEUE_ENABLE != 0;
            if !wait_for(10_000, || enabled(&W::TX) && enabled(&W::RX)) {
                kwarn!("[NET] {}: a queue did not report enabled (TXDCTL {:#x} RXDCTL {:#x}); continuing",
                    W::NAME, self.rd(W::TX.ctl), self.rd(W::RX.ctl));
            }
        }
    }

    /// Bring `info` up in the first of `nics` no controller has, over the storage beside it.
    /// `cpus`: at most that many queues get a vector.
    pub fn init_in_free_place<C: Chip, Cfg: ConfigSpace, R: MsiRoute, const RX_N: usize, const TX_N: usize, const Q: usize, const N: usize>(
        nics: &'static [Nic<C, KernelBuf, MsiIrq, RX_N, TX_N, Q>],
        storage: &'static [Storage<N>],
        cfg: &mut Cfg,
        info: &FunctionInfo,
        window: &mut BarWindow,
        route: &mut R,
        cpus: usize,
        mask: u64,
    ) -> Result<(), NicError> {
        let (nic, mem) = nics.iter().zip(storage).find(|(n, _)| n.claim()).ok_or(NicError::NoPlace)?;
        let up = nic.init_pci(cfg, info, window, route, cpus, mem, mask);
        if matches!(up, Err(e) if e != NicError::StillMapped) {
            nic.give_back();
        }
        up
    }

    impl<C: Chip, const RX_N: usize, const TX_N: usize, const Q: usize> Nic<C, KernelBuf, MsiIrq, RX_N, TX_N, Q> {
        /// Bring up `info`: map BAR 0, carve rings from `storage`, reset, start.
        /// MSI when `route` has a target; otherwise the receive path is polled.
        /// A controller with no address of its own is left with its engines off until [`Nic::name_station`].
        fn init_pci<Cfg, R, const N: usize>(
            &self,
            cfg: &mut Cfg,
            info: &FunctionInfo,
            window: &mut BarWindow,
            route: &mut R,
            cpus: usize,
            storage: &'static Storage<N>,
            mask: u64,
        ) -> Result<(), NicError>
        where
            Cfg: ConfigSpace,
            R: MsiRoute,
        {
            let model = C::identify(info)?;
            let dma = KernelDma::new(Domain::pci(info.bdf.requester_id()), storage, mask).map_err(|_| NicError::Dma)?;
            if !rings_drivable(&dma) {
                return Err(NicError::NonCoherent);
            }
            let bar_base = map_bars_no_dma(cfg, info, window).map_err(NicError::Bars)?;
            let bar = bar_base[0];
            if bar == 0 {
                return Err(NicError::NoRegisters);
            }
            self.set_bar(bar, C::irq_regs(model));
            let gave_up = |e: NicError| if dma.let_go() { e } else { NicError::StillMapped };
            let rings = Rings::alloc(&dma, RX_N * Q, TX_N).map_err(|_| gave_up(NicError::Dma))?;
            let mut lease = Lease::new(route, R::release_quiesced);
            let r = self.bring_up(cfg, info, &bar_base, &mut lease, cpus, model, &dma, rings);
            settle(&mut lease, cfg, info, r.is_ok());
            if let Err(e) = r {
                azos_pci::clear_command_bits(cfg, info.bdf, azos_pci::CMD_BUS_MASTER);
                let r = self.regs();
                r.irq_mask_all();
                r.wr(REG_RCTL, 0);
                r.wr(REG_TCTL, 0);
                self.irq_on.store(false, Ordering::Release);
                self.mask_all();
                self.set_queues(1, u32::MAX);
                // Another controller may take this memory: this one's domain must not reach it then.
                rings.free(&dma);
                return Err(gave_up(e));
            }
            r
        }

        /// A vector a queue and one for the transmit ring, for as many queues as the table, the CPUs and the route allow. How many
        /// queues; 0 when fewer than two, and nothing is changed then. `None`: the domain refuses the messages, so the NIC is polled.
        fn vector_a_queue<Cfg: ConfigSpace, R: MsiRoute>(
            &self,
            cfg: &mut Cfg,
            info: &FunctionInfo,
            bars: &[usize],
            route: &mut Lease<'_, R>,
            cpus: usize,
            dma: &KernelDma,
        ) -> Result<Option<usize>, NicError> {
            let Some(m) = info.msix else { return Ok(Some(0)) };
            let table = bars.get(m.table_bar as usize).copied().unwrap_or(0);
            let mut n = Q.min(cpus).min((m.table_size as usize).saturating_sub(1));
            while n > 1 && !route.prepare(n as u16 + 1) {
                n -= 1;
            }
            if n < 2 {
                return Ok(Some(0));
            }
            if table == 0 {
                return Err(NicError::NoRegisters);
            }
            let table = kernel_bar(table);
            // The message is a DMA write: a translating domain has its say in it.
            if !azos_pci::program_msix_entries(&table, &m, n as u16 + 1, |vec| dma.domain().message(route.target(vec)).ok()) {
                return Ok(None);
            }
            for (v, rx) in self.rx[..n].iter().enumerate() {
                rx.intr.bind(route.isr_token(v as u16));
            }
            azos_pci::msix_set_enable(cfg, info.bdf, &m, true);
            if !azos_pci::msix_is_enabled(cfg, info.bdf, &m) {
                return Err(NicError::NoMessages);
            }
            route.running();
            Ok(Some(n))
        }

        fn bring_up<Cfg: ConfigSpace, R: MsiRoute>(
            &self,
            cfg: &mut Cfg,
            info: &FunctionInfo,
            bars: &[usize],
            route: &mut Lease<'_, R>,
            cpus: usize,
            model: C::Model,
            dma: &KernelDma,
            rings: Rings<KernelBuf>,
        ) -> Result<(), NicError> {
            let r = self.regs();

            // What the firmware left running must not reach memory before this reset has stopped it.
            if cfg.read16(info.bdf, azos_pci::OFF_COMMAND) & azos_pci::CMD_BUS_MASTER != 0 {
                return Err(NicError::MasterOn);
            }
            C::reset(&r, info, model)?;
            let mac = r.nvm_mac();
            self.prime(&rings);

            // MSI is programmed through the function's own config space before interrupts are unmasked.
            let mut token = None;
            let vectors = self.vector_a_queue(cfg, info, bars, route, cpus, dma)?;
            let queues = vectors.unwrap_or(0);
            if queues != 0 {
                self.set_queues(queues, route.isr_token(queues as u16));
            } else if let Some(msi) = info.msi.filter(|_| vectors.is_some()) {
                let message = route.prepare(1).then(|| dma.domain().message(route.target(0)).ok()).flatten();
                if let Some((addr, data)) = message {
                    let mut f = Function::new(cfg, info.bdf);
                    if azos_pci::program_msi_on(&mut f, &msi, addr, data) && azos_pci::msi_is_enabled_on(&f, &msi) {
                        token = Some(route.isr_token(0));
                    }
                }
            }
            if let Some(t) = token {
                self.rx[0].intr.bind(t);
                route.running();
            }
            let irq = queues != 0 || token.is_some();

            // Every buffer is mapped: a translating domain now refuses the controller anything else.
            dma.domain().enable().map_err(|_| NicError::Dma)?;

            azos_pci::set_command_bits(cfg, info.bdf, azos_pci::CMD_BUS_MASTER);
            let sv = Saved { info: *info, rings, irq, own_mac: mac.is_some() };
            *self.saved.lock() = Some(sv);
            self.set_restart(Self::restart);

            if queues != 0 {
                kprintln!("[NET] {} {} mode=irq queues={} {} rx={} tx={}",
                    C::NAME, info.bdf, queues, Detail::<C>(model), RX_N, TX_N);
            } else if let Some(token) = token {
                kprintln!("[NET] {} {} mode=irq token={} {} rx={} tx={}",
                    C::NAME, info.bdf, token, Detail::<C>(model), RX_N, TX_N);
            } else {
                kprintln!("[NET] {} {} mode=poll (no MSI it may use) {} rx={} tx={}",
                    C::NAME, info.bdf, Detail::<C>(model), RX_N, TX_N);
            }
            let place = azos_pci::path_to(cfg, info.bdf).and_then(|p| Place::new(p.steps()));
            self.place.store(place.map_or(0, Place::to_bits), Ordering::Release);
            match mac {
                Some(mac) => self.start(&sv, model, mac),
                None => kprintln!("[NET] {}: no station address of its own; it waits for the board's", C::NAME),
            }
            Ok(())
        }

        /// Start the engines under `mac`: from here on frames move.
        fn start(&self, sv: &Saved<KernelBuf>, model: C::Model, mac: [u8; 6]) {
            let r = self.regs();
            r.program_mac(mac);
            C::start_queues(&r, sv.rings.rx_ring.bus(), sv.rings.tx_ring.bus(), Q, RX_N, TX_N);
            if self.per_queue() {
                C::start_vectors(&r, model, self.queues());
            }
            self.go_live(sv.rings, mac, sv.irq);
            self.say_link();
            if !self.link_up.load(Ordering::Acquire) {
                kprintln!("[NET] {}: no link yet; frames are refused until it comes", C::NAME);
            }
            match self.place() {
                Some(p) => kprintln!("[NET] {}: MAC {} at {}", C::NAME, Mac(mac), p),
                None => kprintln!("[NET] {}: MAC {}", C::NAME, Mac(mac)),
            }
        }

        /// Start a controller that brought no address, under the one `source` gives for where it sits. Boot calls it once, when
        /// the board seed can be read. With none to give, the controller stays off.
        pub fn name_station(&self, source: &dyn Fn(&[u8]) -> Option<[u8; 6]>) {
            let Some(sv) = *self.saved.lock() else { return };
            let Ok(model) = C::identify(&sv.info) else { return };
            if self.is_ready() {
                return;
            }
            let [_, _, hi, lo] = sv.info.bdf.requester_id().to_be_bytes();
            match source(&[b'p', b'c', b'i', b':', hi, lo]) {
                Some(mac) => self.start(&sv, model, mac),
                None => kwarn!("[NET] {} {}: no station address; not used", C::NAME, sv.info.bdf),
            }
        }

        /// After a wedged transmit ring: quiesce, reset, and bring up over the same rings. `CTRL.RST` leaves config space alone.
        /// `false` if it did not come back, or the station address changed. Frames in the ring are dropped.
        fn restart(&self) -> bool {
            let Some(sv) = *self.saved.lock() else { return false };
            let Ok(model) = C::identify(&sv.info) else { return false };
            self.quiesce_paths();
            let r = self.regs();
            if C::reset(&r, &sv.info, model).is_err() {
                return false;
            }
            let Some(mac) = station_after_reset(r.nvm_mac(), sv.own_mac, self.mac()) else {
                kwarn!("[NET] {} {}: no station address, or another one, after the reset", C::NAME, sv.info.bdf);
                return false;
            };
            r.program_mac(mac);
            self.prime(&sv.rings);
            C::start_queues(&r, sv.rings.rx_ring.bus(), sv.rings.tx_ring.bus(), Q, RX_N, TX_N);
            if self.per_queue() {
                C::start_vectors(&r, model, self.queues());
            }
            self.relive(sv.rings, sv.irq);
            kprintln!("[NET] {} {}: controller reset and brought up again", C::NAME, sv.info.bdf);
            true
        }
    }
}
