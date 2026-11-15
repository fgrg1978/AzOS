// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The device half the PCI NICs share: [`crate::e1000e`] and [`crate::igc`]
//! program different registers and write different descriptors, but the
//! memory the controller sees, the receive and transmit paths over it, the
//! interrupt hook, the MSI wiring and the bring-up order are one thing.
//!
//! # Shape
//!
//! * [`Wire`] is what differs and needs no bring-up: the queue register
//!   map, the interrupt registers, the descriptor encoders and the link
//!   decoder. [`Chip`] (behind the drivers' features) is what differs during
//!   bring-up: identify the part, reset it, describe and enable the queues.
//!   The interrupt registers are per function, not per driver ([`IrqRegs`]):
//!   igc drives two families that keep them in different places, so
//!   [`Chip::irq_regs`] picks them for the identified part.
//! * [`Rings`] is the memory the controller sees: both rings and their
//!   buffers, `azos_drvkit::DmaBuf`s of the host's DMA reach.
//! * [`Nic`] is the driver state and every path over it, generic over the
//!   buffers and the interrupt (`azos_drvkit::{DmaBuf, Irq}`). A driver is
//!   one `static` of it, the storage its buffers are carved from, and thin
//!   free functions the NIC table calls.
//!
//! The ring paths, the interrupt handler and [`Nic::go_live`] reach the
//! machine only through the kit's traits, so `tests/host/drivers-tests` runs
//! both drivers' [`Wire`]s through them over a register file and the kit's
//! fakes. The PCI bring-up ([`Nic::init_pci`]) is the kernel host's, behind
//! the `e1000e` / `igc` features.
//!
//! # A wedged transmit ring (`net-timeout`)
//!
//! Frames announced to the controller that it takes none of for Kconfig
//! `NET_TX_TIMEOUT_MS` (time the guest ran, [`TxWatch`]) are a wedged NIC:
//! the send that sees it asks the timeout policy (`azos_drv_api::recovery`).
//! Once per boot (`DEVICE_TIMEOUT_RESETS`) the controller is reset and
//! brought up again over the same rings and buffers ([`Nic::restart`], the
//! bring-up's steps), the frames in the ring dropped; after that the NIC is
//! stopped and latched dead until reboot. Both are `net-timeout` decision
//! records.

use crate::e1000e::{
    icr_wakes_rx, rx_accept, rx_post, tx_done, Desc, Link, RxCursor, RxStatus, TxCursor, BUF_SIZE,
    DESC_BYTES, ICR_LSC, IMS_RUN, REG_STATUS, RING_MULTIPLE, STATUS_LU, TX_FRAME_MAX,
};
use azos_drv_api::net::{NetError, ETH_FRAME_MAX};
use azos_drv_api::recovery::{Class, Recovery, StallClock, TxWatch, Verdict, STALL_GAP_US, TX_LOOK_US};
use azos_drv_sys::kit_irq::MsiIrq;
use azos_drvkit::{Direction, Dma, DmaBuf, DmaError, Irq, Mmio};
use azos_sync::SpinLock;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// The registers of one queue (offsets from BAR 0).
#[derive(Clone, Copy, Debug)]
pub struct RingRegs {
    /// Ring base, low and high dwords.
    pub bal: usize,
    pub bah: usize,
    /// Ring length in bytes.
    pub len: usize,
    pub head: usize,
    pub tail: usize,
    /// Queue control (`RXDCTL` / `TXDCTL`).
    pub ctl: usize,
}

/// The interrupt registers of one controller (offsets from BAR 0): the
/// cause (read clears it), mask set and mask clear.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqRegs {
    pub icr: usize,
    pub ims: usize,
    pub imc: usize,
}

impl IrqRegs {
    /// The three offsets in one word (16 bits each), so the interrupt path
    /// reads them with one lock-free load.
    const fn pack(self) -> u64 {
        assert!(self.icr <= 0xffff && self.ims <= 0xffff && self.imc <= 0xffff);
        self.icr as u64 | (self.ims as u64) << 16 | (self.imc as u64) << 32
    }

    const fn unpack(w: u64) -> IrqRegs {
        IrqRegs { icr: (w & 0xffff) as usize, ims: (w >> 16 & 0xffff) as usize, imc: (w >> 32 & 0xffff) as usize }
    }
}

/// What differs between the controllers and is needed once they run.
pub trait Wire: Sized + 'static {
    /// The driver's name in the console.
    const NAME: &'static str;
    const RX: RingRegs;
    const TX: RingRegs;
    /// The interrupt registers of the driver's own family; a function of
    /// another family it binds gets its own at bring-up ([`Nic::set_bar`]).
    const IRQ: IrqRegs;
    /// Decode the write-back of a receive descriptor from its second word.
    fn rx_status(hi: u64) -> RxStatus;
    /// A transmit descriptor for one whole frame in one buffer.
    fn tx_frame(buf_bus: u64, len: usize) -> Desc;
    /// What `STATUS` says about the link.
    fn link(status: u32) -> Link;
}

// ---------------------------------------------------------------------
// Registers
// ---------------------------------------------------------------------

/// BAR 0 of the controller, typed by the driver whose map it is read with.
pub struct Regs<W> {
    bar: usize,
    /// The function's interrupt registers.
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
    /// BAR 0's registers.
    #[inline(always)]
    fn window(&self) -> azos_drvkit::Window {
        // SAFETY: `bar` is BAR 0 mapped by `map_bars` (a `Regs` is made only
        // from a stored BAR); every offset is a register of the driver's map.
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

    /// Read (and so clear) the interrupt cause.
    #[inline(always)]
    pub fn irq_cause(&self) -> u32 {
        self.rd(self.irq.icr)
    }

    /// Unmask the causes in `bits`.
    pub fn irq_unmask(&self, bits: u32) {
        self.wr(self.irq.ims, bits);
    }

    /// Mask every cause.
    pub fn irq_mask_all(&self) {
        self.wr(self.irq.imc, !0);
    }
}

fn now() -> u64 {
    azos_drv_sys::timebase::now()
}

/// Spin for `us` microseconds.
pub fn wait_us(us: u64) {
    let end = now().saturating_add(us.saturating_mul(azos_drv_sys::timebase::TIMER_FREQ) / 1_000_000);
    while now() < end {
        core::hint::spin_loop();
    }
}

/// Spin up to `us` microseconds for `cond`; whether it held.
pub fn wait_for(us: u64, mut cond: impl FnMut() -> bool) -> bool {
    let end = now().saturating_add(us.saturating_mul(azos_drv_sys::timebase::TIMER_FREQ) / 1_000_000);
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

// ---------------------------------------------------------------------
// Memory the controller sees
// ---------------------------------------------------------------------

/// The rings and their buffers, one `BUF_SIZE` buffer per descriptor, each
/// in pages of its own (a translating domain maps whole pages).
#[derive(Clone, Copy)]
pub struct Rings<B> {
    pub rx_ring: B,
    pub tx_ring: B,
    pub rx_bufs: B,
    pub tx_bufs: B,
}

impl<B: DmaBuf> Rings<B> {
    /// `b` for all four: the state before bring-up.
    pub const fn idle(b: B) -> Self {
        Rings { rx_ring: b, tx_ring: b, rx_bufs: b, tx_bufs: b }
    }

    /// The four from `dma`, buffers first.
    pub fn alloc<D: Dma<Buf = B>>(dma: &D, rx_n: usize, tx_n: usize) -> Result<Self, DmaError> {
        Ok(Rings {
            rx_bufs: dma.alloc(rx_n * BUF_SIZE, Direction::FromDevice)?,
            tx_bufs: dma.alloc(tx_n * BUF_SIZE, Direction::ToDevice)?,
            rx_ring: dma.alloc(rx_n * DESC_BYTES, Direction::Bidirectional)?,
            tx_ring: dma.alloc(tx_n * DESC_BYTES, Direction::Bidirectional)?,
        })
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

/// Bytes of the kernel storage a NIC of `rx_n` and `tx_n` descriptors carves
/// its [`Rings`] from (`azos_drv_virtio::virtio::kit_dma::Storage`).
pub const fn storage_for(rx_n: usize, tx_n: usize) -> usize {
    azos_drv_virtio::virtio::kit_dma::storage_bytes(&[rx_n * BUF_SIZE, tx_n * BUF_SIZE, rx_n * DESC_BYTES, tx_n * DESC_BYTES])
}

// The pointers below are in bounds for `i` below the ring length, which
// every caller keeps (`wrapping_add` makes forming one safe; using it is
// the callers' unsafe).

#[inline(always)]
fn desc<B: DmaBuf>(ring: &B, i: usize) -> *mut Desc {
    (ring.cpu() as *mut Desc).wrapping_add(i)
}

#[inline(always)]
fn buf<B: DmaBuf>(bufs: &B, i: usize) -> *mut u8 {
    bufs.cpu().wrapping_add(i * BUF_SIZE)
}

/// Whether the rings can be driven behind `dma`: only where the controller
/// snoops the CPU's caches. Several 16-byte descriptors share a cache line, and
/// neither controller can space them apart (the ring is a dense array of
/// `RDLEN`/`TDLEN` bytes; there is no descriptor skip field, as DesignWare's
/// DSL). Behind a master that does not snoop, writing one descriptor back
/// writes the CPU's stale copy of its neighbours too, over the done bits the
/// controller stored in them, and the ring stops. Linux gives these rings
/// uncached memory (`dma_alloc_coherent`); there is none here, so the
/// function is refused instead.
pub fn rings_drivable<D: Dma>(dma: &D) -> bool {
    dma.coherent()
}

// ---------------------------------------------------------------------
// State
// ---------------------------------------------------------------------

// Descriptor `i` of a ring and buffer `i` of its buffers belong together: a
// ring is touched only under the lock of its side (`Nic::rx`, `Nic::tx`) or
// by the device, which owns the descriptors the cursors say it owns. Buffer
// `i` is written by the device while its receive descriptor is posted and
// read by the one caller that consumed it (under the receive lock) until it
// is posted again; a transmit buffer is written by `post` (under the transmit
// lock) only while its descriptor is not in flight.
struct RxState<B> {
    ring: B,
    bufs: B,
    cur: RxCursor,
}

struct TxState<B> {
    ring: B,
    bufs: B,
    cur: TxCursor,
    /// Frames published since the last doorbell.
    pending: u16,
    /// How long the announced frames have sat with no progress.
    watch: TxWatch,
}

// SAFETY: a buffer is memory the device reaches, used under the rule above;
// its view is plain data.
unsafe impl<B: DmaBuf> Send for RxState<B> {}
unsafe impl<B: DmaBuf> Send for TxState<B> {}

/// One PCI NIC: its state and the paths over `mem`. Everything is atomics or
/// behind the lock of its side, so a `static` of it is `Sync`.
pub struct Nic<W: Wire, B: DmaBuf, I: Irq, const RX_N: usize, const TX_N: usize> {
    rx: SpinLock<RxState<B>>,
    tx: SpinLock<TxState<B>>,
    /// The controller's interrupt.
    intr: I,
    /// CPU address of BAR 0; 0 until [`Nic::set_bar`]. Read by the
    /// interrupt path without a lock.
    bar: AtomicUsize,
    ready: AtomicBool,
    /// The station address, bytes 0-5 little-endian in the low 48 bits.
    mac: AtomicU64,
    /// `STATUS.LU` as last read: at bring-up, by the link-change interrupt,
    /// and (polled mode) by the receive path when it finds the ring empty.
    link_up: AtomicBool,
    /// The interrupt drives the receive path (and the link): it is bound
    /// and unmasked.
    irq_on: AtomicBool,
    /// Receive interrupts taken (`ICR` carried a receive cause).
    rx_irqs: AtomicU32,
    /// The transmit ring holds announced frames (`TxState::watch` runs):
    /// [`Nic::tx_watch`] takes the lock only then.
    tx_watched: AtomicBool,
    /// Live, being reset after a wedged transmit ring, or latched dead.
    recovery: Recovery,
    /// The transmit ring's budget in time the guest ran (Kconfig
    /// `NET_TX_TIMEOUT_MS`), and the clock that measures it.
    tx_budget_ms: u64,
    stall: StallClock,
    /// Reset the controller and bring it up again over the same memory
    /// (`init_pci` installs [`Nic::restart`]); `true` when it came back.
    restart: SpinLock<Option<fn(&Self) -> bool>>,
    /// What `init_pci` gave the controller, for [`Nic::restart`].
    #[cfg(any(feature = "e1000e", feature = "igc"))]
    saved: SpinLock<Option<bring_up::Saved<B>>>,
    _wire: PhantomData<fn() -> W>,
    /// The function's [`IrqRegs`], packed; `W::IRQ` until [`Nic::set_bar`].
    irq: AtomicU64,
}

impl<W: Wire, B: DmaBuf, I: Irq, const RX_N: usize, const TX_N: usize> Nic<W, B, I, RX_N, TX_N> {
    /// Consumed receive descriptors held back before `RDT` is written: an
    /// eighth of the ring, so the controller never runs short while a
    /// batch is being read, and one write covers many frames.
    const RX_RDT_BATCH: u16 = if RX_N / 8 > 0 { (RX_N / 8) as u16 } else { 1 };

    const CHECK: () = {
        assert!(RX_N % RING_MULTIPLE == 0 && TX_N % RING_MULTIPLE == 0);
        assert!(RX_N >= 8 && TX_N >= 8 && RX_N <= 4096 && TX_N <= 4096);
        assert!(TX_FRAME_MAX <= BUF_SIZE);
    };

    /// A NIC whose buffers are `idle` until [`Nic::go_live`] and whose
    /// interrupt is `irq`.
    pub const fn new(idle: B, irq: I) -> Self {
        Self::with_tx_budget(idle, irq, azos_limits::NET_TX_TIMEOUT_MS as u64)
    }

    /// [`Nic::new`] with a transmit budget of `tx_budget_ms` instead of
    /// Kconfig's (the host tests, whose time is short).
    pub const fn with_tx_budget(idle: B, irq: I, tx_budget_ms: u64) -> Self {
        let () = Self::CHECK;
        Nic {
            rx: SpinLock::new(RxState { ring: idle, bufs: idle, cur: RxCursor::new() }),
            tx: SpinLock::new(TxState {
                ring: idle,
                bufs: idle,
                cur: TxCursor::new(),
                pending: 0,
                watch: TxWatch::new(),
            }),
            bar: AtomicUsize::new(0),
            ready: AtomicBool::new(false),
            mac: AtomicU64::new(0),
            intr: irq,
            link_up: AtomicBool::new(false),
            irq_on: AtomicBool::new(false),
            rx_irqs: AtomicU32::new(0),
            tx_watched: AtomicBool::new(false),
            recovery: Recovery::new(Class::Net, W::NAME, azos_limits::DEVICE_TIMEOUT_RESETS as u8),
            tx_budget_ms,
            stall: StallClock::new(),
            restart: SpinLock::new(None),
            #[cfg(any(feature = "e1000e", feature = "igc"))]
            saved: SpinLock::new(None),
            _wire: PhantomData,
            irq: AtomicU64::new(W::IRQ.pack()),
        }
    }

    /// How the controller is reset and brought up again after a wedged
    /// transmit ring (`init_pci` installs the bring-up's; a host test its
    /// model's).
    pub fn set_restart(&self, f: fn(&Self) -> bool) {
        *self.restart.lock() = Some(f);
    }

    /// Resets the timeout policy has done since boot.
    pub fn resets(&self) -> u8 {
        self.recovery.resets()
    }

    /// Latched dead until reboot.
    pub fn is_dead(&self) -> bool {
        self.recovery.dead()
    }

    /// Where BAR 0 is mapped and where this function keeps its interrupt
    /// registers; the registers are reachable from here on.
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

    /// Descriptors: receive ones carry their buffer, transmit ones are idle;
    /// then both rings are made visible to the device. Bring-up, with the
    /// device stopped.
    pub fn prime(&self, rings: &Rings<B>) {
        let rx_buf_bus = rings.rx_bufs.bus();
        for i in 0..RX_N {
            // SAFETY: bring-up is single-threaded and the device is stopped.
            unsafe { rings.rx_desc(i).write_volatile(rx_post(rx_buf_bus + (i * BUF_SIZE) as u64)) };
        }
        for i in 0..TX_N {
            // SAFETY: as above.
            unsafe { rings.tx_desc(i).write_volatile(Desc { lo: 0, hi: 0 }) };
        }
        // SAFETY: each sync is the whole of its ring.
        unsafe {
            rings.rx_ring.sync_for_device(0, RX_N * DESC_BYTES, Direction::Bidirectional);
            rings.tx_ring.sync_for_device(0, TX_N * DESC_BYTES, Direction::Bidirectional);
        }
    }

    /// The last bring-up step, once the controller runs: install the state
    /// the paths below read, give the controller every receive descriptor
    /// but one (the first tail write), wait up to `link_wait_us` for the
    /// link once, unmask the interrupt when `irq` (it is bound), and publish
    /// the station address and readiness.
    pub fn go_live(&self, rings: Rings<B>, mac: [u8; 6], link_wait_us: u64, irq: bool) {
        let r = self.regs();
        let rx_cur = RxCursor::new();
        {
            let mut rx = self.rx.lock();
            *rx = RxState { ring: rings.rx_ring, bufs: rings.rx_bufs, cur: rx_cur };
        }
        {
            let mut tx = self.tx.lock();
            *tx = TxState { ring: rings.tx_ring, bufs: rings.tx_bufs, cur: TxCursor::new(), pending: 0, watch: TxWatch::new() };
            self.tx_watched.store(false, Ordering::Relaxed);
        }
        azos_dma::order::io_wmb();
        r.wr(W::RX.tail, rx_cur.rdt(RX_N) as u32);

        // Link: wait for it once, here.
        let up = wait_for(link_wait_us, || r.link_is_up()) || r.link_is_up();
        self.link_up.store(up, Ordering::Release);

        // Interrupts last: everything they touch is in place.
        if irq {
            self.rx_irqs.store(0, Ordering::Relaxed);
            self.irq_on.store(true, Ordering::Release);
            self.intr.unmask();
            r.irq_unmask(IMS_RUN);
        }

        let packed = mac.iter().enumerate().fold(0u64, |a, (i, b)| a | (*b as u64) << (8 * i));
        self.mac.store(packed, Ordering::Release);
        self.ready.store(true, Ordering::Release);
    }

    // ---- Interrupt path ----

    /// The controller's interrupt.
    #[inline(always)]
    pub fn irq(&self) -> &I {
        &self.intr
    }

    /// The handler, once the interrupt was delivered: `ICR` is read (which
    /// clears it), a link change refreshes the cached link, a receive cause is
    /// counted, the interrupt is acknowledged. Lock-free and bounded.
    #[inline(always)]
    pub fn on_irq(&self) {
        let r = self.regs();
        let icr = r.irq_cause();
        if icr & ICR_LSC != 0 {
            self.link_up.store(r.link_is_up(), Ordering::Release);
        }
        if icr_wakes_rx(icr) {
            self.rx_irqs.fetch_add(1, Ordering::Relaxed);
        }
        let _ = self.intr.ack();
    }

    /// `true` once the NIC's interrupt is programmed and unmasked: the
    /// receive ring is read after an interrupt, so whatever calls `net_poll`
    /// is woken by one.
    pub fn irq_driven(&self) -> bool {
        self.irq_on.load(Ordering::Acquire)
    }

    /// Receive interrupts taken so far.
    pub fn rx_irq_count(&self) -> u32 {
        self.rx_irqs.load(Ordering::Relaxed)
    }

    /// The station address; all-zero before bring-up.
    pub fn mac(&self) -> [u8; 6] {
        let m = self.mac.load(Ordering::Acquire);
        core::array::from_fn(|i| (m >> (8 * i)) as u8)
    }

    /// Whether bring-up completed.
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    // ---- Receive ----

    /// Write `RDT` for every consumed descriptor re-posted so far.
    fn flush_tail(&self, rx: &mut RxState<B>) {
        if rx.cur.unposted == 0 {
            return;
        }
        azos_dma::order::io_wmb();
        self.regs().wr(W::RX.tail, rx.cur.rdt(RX_N) as u32);
        rx.cur.flushed();
    }

    /// Hand up to `max` received frames to `f`, in arrival order, and return
    /// how many. Each frame is copied out under the ring's lock and handed up
    /// with no lock held: `f` may post, and a post that finds the ring wedged
    /// resets the controller, which takes this lock.
    pub fn reap_rx(&self, max: usize, f: &mut dyn FnMut(&[u8])) -> usize {
        let mut buf = [0u8; ETH_FRAME_MAX];
        let mut n = 0;
        while n < max {
            let len = self.take_rx(&mut buf);
            if len == 0 {
                break;
            }
            f(&buf[..len]);
            n += 1;
        }
        n
    }

    /// Copy the next received frame into `buf`; 0 when none is queued. A frame
    /// the stack must not see (errored, split, runt, too big for `buf`) is
    /// dropped here, its descriptor re-posted, and the next one looked at.
    /// `RDT` is written once per eighth of the ring and when the ring is found
    /// empty.
    #[inline]
    fn take_rx(&self, out: &mut [u8]) -> usize {
        if !self.ready.load(Ordering::Acquire) {
            return 0;
        }
        let mut rx = self.rx.lock();
        if !self.ready.load(Ordering::Acquire) {
            // Being reset: the ring is the restart's until it is live again.
            return 0;
        }
        loop {
            let i = rx.cur.clean as usize;
            // SAFETY: descriptor `i` is in the mapped ring; the controller
            // owns it until it writes DD, and reads of it are volatile.
            let st = unsafe {
                rx.ring.sync_for_cpu(i * DESC_BYTES, DESC_BYTES, Direction::Bidirectional);
                W::rx_status(core::ptr::read_volatile(&(*desc(&rx.ring, i)).hi))
            };
            if !st.done {
                self.flush_tail(&mut rx);
                if !self.irq_on.load(Ordering::Relaxed) {
                    // Polled mode has no link-change interrupt.
                    self.link_up.store(self.regs().link_is_up(), Ordering::Relaxed);
                }
                return 0;
            }
            // The write-back is visible: the frame it describes is too.
            azos_dma::order::dma_rmb();
            let len = st.len as usize;
            let accept = rx_accept(&st, rx.cur.discarding, out.len().min(BUF_SIZE));
            if accept {
                // SAFETY: buffer `i` holds `len <= BUF_SIZE` bytes the
                // controller wrote; `out` has room for them.
                unsafe {
                    rx.bufs.sync_for_cpu(i * BUF_SIZE, len, Direction::FromDevice);
                    core::ptr::copy_nonoverlapping(buf(&rx.bufs, i) as *const u8, out.as_mut_ptr(), len);
                }
            }
            rx.cur.discarding = !st.eop;
            let taken = rx.cur.take(RX_N) as usize;
            let bus = rx.bufs.bus() + (taken * BUF_SIZE) as u64;
            // SAFETY: the descriptor and its buffer are ours again; the new
            // `RDT` is written only after this store (see `flush_tail`). The
            // write-back may have overwritten the buffer address: the
            // descriptor is posted whole.
            unsafe {
                rx.bufs.sync_for_device(taken * BUF_SIZE, BUF_SIZE, Direction::FromDevice);
                desc(&rx.ring, taken).write_volatile(rx_post(bus));
                rx.ring.sync_for_device(taken * DESC_BYTES, DESC_BYTES, Direction::Bidirectional);
            }
            if rx.cur.flush_due(Self::RX_RDT_BATCH) {
                self.flush_tail(&mut rx);
            }
            if accept {
                return len;
            }
        }
    }

    // ---- Transmit ----

    /// The stall clock looks at the controller now: the tick, and its credit.
    fn look(&self) -> (u64, u64) {
        let t = now();
        self.stall.observe(t, STALL_GAP_US * azos_drv_sys::timebase::TIMER_FREQ / 1_000_000);
        (t, self.stall.credit())
    }

    fn reclaim(&self, tx: &mut TxState<B>) {
        let ring = tx.ring;
        let freed = tx.cur.reclaim(TX_N, |i| {
            // SAFETY: descriptor `i` is in the mapped ring; the controller
            // writes DD and then leaves it alone.
            unsafe {
                ring.sync_for_cpu(i as usize * DESC_BYTES, DESC_BYTES, Direction::Bidirectional);
                tx_done(core::ptr::read_volatile(&(*desc(&ring, i as usize)).hi))
            }
        });
        // Frames announced and not yet taken back (the ones of an open batch
        // are not the controller's to take).
        let held = (tx.cur.tail as usize + TX_N - tx.cur.clean as usize) % TX_N;
        let (t, credit) = self.look();
        tx.watch.reclaimed(t, credit, freed, held.saturating_sub(tx.pending as usize));
        self.tx_watched.store(tx.watch.running(), Ordering::Relaxed);
    }

    /// [`reclaim`](Self::reclaim), then look at the ring's budget:
    /// `Some((held, waited))` when its announced frames sat past it, for the
    /// caller to drop the lock and call [`tx_timed_out`](Self::tx_timed_out).
    fn reclaim_and_watch(&self, tx: &mut TxState<B>) -> Option<(u64, u64)> {
        self.reclaim(tx);
        let (t, _) = self.look();
        let budget = self.tx_budget_ms.saturating_mul(azos_drv_sys::timebase::TIMER_FREQ) / 1000;
        if !tx.watch.expired(&self.stall, t, budget) {
            return None;
        }
        let held = (tx.cur.tail as usize + TX_N - tx.cur.clean as usize) % TX_N;
        Some((held as u64, tx.watch.waited(t)))
    }

    /// `NetQueue::reap_tx`: look at the transmit ring between sends, so its
    /// budget runs out for a sender that sends seldom too (`TxWatch`).
    pub fn reap_tx(&self) -> Option<u64> {
        if !self.tx_watched.load(Ordering::Relaxed) || !self.ready.load(Ordering::Acquire) {
            return None;
        }
        let mut tx = self.tx.lock();
        if !self.ready.load(Ordering::Acquire) {
            return None;
        }
        if let Some((held, waited)) = self.reclaim_and_watch(&mut tx) {
            drop(tx);
            self.tx_timed_out(held, waited);
            return None;
        }
        tx.watch.running().then(|| now() + TX_LOOK_US * azos_drv_sys::timebase::TIMER_FREQ / 1_000_000)
    }

    /// Tell the controller about every frame published so far.
    pub fn ring(&self) {
        let mut tx = self.tx.lock();
        // Under the lock the reset and `stop` use: while the controller restarts
        // or is down, the tail is not the ring's to write.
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

    /// Frames sat in the transmit ring past the budget with the controller
    /// taking none (`held` of them, for `waited` ticks): the timeout policy
    /// resets the controller once, then latches it dead. Called by `post`
    /// or [`Nic::reap_tx`] with no lock held.
    #[cold]
    fn tx_timed_out(&self, held: u64, waited: u64) {
        let ms = waited.saturating_mul(1000) / azos_drv_sys::timebase::TIMER_FREQ.max(1);
        match self.recovery.timed_out(held, ms) {
            Verdict::Reset => {
                azos_drv_sys::kerr!("[NET] {}: {} frames sat {} ms in the transmit ring: resetting the controller", W::NAME, held, ms);
                let f = *self.restart.lock();
                let ok = f.is_some_and(|f| f(self));
                if !ok {
                    self.stop();
                    azos_drv_sys::kerr!("[NET] {}: the reset did not bring the controller back: the NIC is down until reboot", W::NAME);
                }
                self.recovery.reset_done(ok, held, ms);
            }
            Verdict::Latch => {
                self.stop();
                azos_drv_sys::kerr!("[NET] {}: transmit ring wedged again with its resets spent: the NIC is down until reboot", W::NAME);
            }
            Verdict::Handled => {}
        }
    }

    /// Stop the controller for good: no send or receive from here on, its
    /// interrupts masked and both engines off (the buffers stay the
    /// driver's, never reused).
    pub(crate) fn stop(&self) {
        self.ready.store(false, Ordering::Release);
        self.irq_on.store(false, Ordering::Release);
        self.intr.mask();
        let r = self.regs();
        r.irq_mask_all();
        r.wr(crate::e1000e::REG_RCTL, 0);
        r.wr(crate::e1000e::REG_TCTL, 0);
    }

    /// Wait out every send and receive already inside its lock, once
    /// `ready` is clear: the next one sees it and leaves the rings alone.
    pub(crate) fn quiesce_paths(&self) {
        self.ready.store(false, Ordering::Release);
        self.tx.lock().pending = 0;
        drop(self.rx.lock());
    }

    /// Queue `frame` for transmission: copied into the staging buffer of the
    /// next descriptor, which is published. [`Nic::ring`] announces it.
    #[inline]
    pub fn post(&self, frame: &[u8]) -> Result<usize, NetError> {
        if !self.ready.load(Ordering::Acquire) {
            return Err(NetError::NotReady);
        }
        if frame.is_empty() || frame.len() > TX_FRAME_MAX {
            return Err(NetError::BadLength);
        }
        if !self.link_up.load(Ordering::Acquire) {
            // The MAC would hold the frame until the link comes: refuse it
            // instead of filling the ring. Polled mode learns of the link
            // here; with the interrupt it is the link-change cause.
            if self.irq_on.load(Ordering::Relaxed) || !self.regs().link_is_up() {
                return Err(NetError::NotReady);
            }
            self.link_up.store(true, Ordering::Release);
        }
        let mut tx = self.tx.lock();
        if !self.ready.load(Ordering::Acquire) {
            // Being reset: the ring is the restart's until it is live again.
            return Err(NetError::NotReady);
        }
        if let Some((held, waited)) = self.reclaim_and_watch(&mut tx) {
            drop(tx);
            self.tx_timed_out(held, waited);
            return Err(NetError::NotReady);
        }
        let Some(i) = tx.cur.push(TX_N) else {
            return Err(NetError::QueueFull);
        };
        let i = i as usize;
        let bus = tx.bufs.bus() + (i * BUF_SIZE) as u64;
        // SAFETY: slot `i` is ours (not in flight); the buffer holds
        // `frame.len() <= BUF_SIZE` bytes after the copy.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), buf(&tx.bufs, i), frame.len());
            tx.bufs.sync_for_device(i * BUF_SIZE, frame.len(), Direction::ToDevice);
            desc(&tx.ring, i).write_volatile(W::tx_frame(bus, frame.len()));
            tx.ring.sync_for_device(i * DESC_BYTES, DESC_BYTES, Direction::Bidirectional);
        }
        tx.pending = tx.pending.saturating_add(1);
        Ok(frame.len())
    }
}

impl<W: Wire, B: DmaBuf, const RX_N: usize, const TX_N: usize> Nic<W, B, MsiIrq, RX_N, TX_N> {
    /// Interrupt-path hook: `true` when `token` is this NIC's vector,
    /// unmasked; [`Nic::on_irq`] has then run.
    #[inline]
    pub fn msi_irq(&self, token: u32) -> bool {
        if !self.intr.claim(token) {
            return false;
        }
        self.on_irq();
        true
    }
}

// ---------------------------------------------------------------------
// PCI bring-up
// ---------------------------------------------------------------------

#[cfg(any(feature = "e1000e", feature = "igc"))]
pub use bring_up::*;

#[cfg(any(feature = "e1000e", feature = "igc"))]
mod bring_up {
    use super::*;
    use crate::e1000e::{
        mac_from_ra, ra_from_mac, ring_bytes, CTRL_CLEAR, CTRL_SLU, EECD_AUTO_RD, MTA_DWORDS, REG_CTRL, REG_EECD,
        REG_MTA, REG_RAH0, REG_RAL0, REG_RCTL, REG_TCTL, TCTL_PSP, XDCTL_QUEUE_ENABLE,
    };
    use azos_drv_sys::{kprintln, kwarn};
    use azos_drv_virtio::virtio::kit_dma::{KernelBuf, KernelDma, Storage};
    use azos_drv_virtio::virtio::pci::msix_selftest::{map_bars, MsiRoute, SelftestError};
    use azos_drv_virtio::virtio::Dma as Domain;
    use azos_pci::{BarWindow, ConfigSpace, Function, FunctionInfo};


    /// Why [`Nic::init_pci`] did not bring the controller up.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum NicError {
        AlreadyUp,
        /// The function's device id is not one the driver knows (igc).
        UnknownDevice,
        Bars(SelftestError),
        /// BAR 0 is not a memory BAR.
        NoRegisters,
        /// A buffer mapping or the DMA domain was refused.
        Dma,
        /// The reset bit did not clear (e1000e).
        ResetTimeout,
        /// `RAL0/RAH0` hold no usable station address (reset did not
        /// finish, or the NVM is blank).
        NoMac,
        /// The function's DMA is not cache-coherent ([`rings_drivable`]).
        NonCoherent,
    }

    /// What differs between the controllers during bring-up.
    pub trait Chip: Wire {
        /// What [`Chip::identify`] learns from the PCI function.
        type Model: Copy;
        /// How long [`Nic::go_live`] waits for the link.
        const LINK_WAIT_US: u64;
        /// Which part this function is; refused when the driver does not
        /// drive it. Before any register is touched.
        fn identify(info: &FunctionInfo) -> Result<Self::Model, NicError>;
        /// Where that part keeps its interrupt registers.
        fn irq_regs(model: Self::Model) -> IrqRegs;
        /// Reset the controller and set its link up: everything before the
        /// station address is read (see the [`Regs`] steps they share).
        fn reset(r: &Regs<Self>, info: &FunctionInfo, model: Self::Model) -> Result<(), NicError>;
        /// Describe both rings to the controller, enable the queues and
        /// start the engines (`TCTL`, `RCTL` last). The interrupts are
        /// still masked.
        fn start_queues(r: &Regs<Self>, rx_ring_bus: u64, tx_ring_bus: u64, rx_n: usize, tx_n: usize);
        /// The part-specific words of the bring-up line (`desc=ext`,
        /// `model=Igb`).
        fn detail(model: Self::Model, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result;
    }

    /// What [`Nic::init_pci`] gave the controller: [`Nic::restart`] brings
    /// it up again with the same function, rings, buffers and interrupt.
    #[derive(Clone, Copy)]
    pub struct Saved<B> {
        info: FunctionInfo,
        rings: Rings<B>,
        /// The interrupt is bound.
        irq: bool,
    }

    // SAFETY: as `RxState`: the buffers' views are plain data.
    unsafe impl<B: DmaBuf> Send for Saved<B> {}

    struct Detail<C: Chip>(C::Model);

    impl<C: Chip> core::fmt::Display for Detail<C> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            C::detail(self.0, f)
        }
    }

    /// The reset and queue steps both controllers take the same way.
    impl<W: Wire> Regs<W> {
        /// Mask the interrupts, stop both engines and let in-flight DMA
        /// finish.
        pub fn quiesce(&self) {
            self.irq_mask_all();
            self.wr(REG_RCTL, 0);
            self.wr(REG_TCTL, TCTL_PSP);
            let _ = self.rd(REG_STATUS); // flush the posted writes
            wait_us(10_000);
        }

        /// Set the reset `bit` of `CTRL` and wait for it to clear itself;
        /// whether it did.
        pub fn reset_via(&self, bit: u32) -> bool {
            self.wr(REG_CTRL, self.rd(REG_CTRL) | bit);
            wait_us(20_000);
            wait_for(100_000, || self.rd(REG_CTRL) & bit == 0)
        }

        /// After the reset: the NVM load (station address, configuration)
        /// runs and is reported in `EECD` by controllers that have the bit
        /// (PCH parts do not, so a timeout is not an error); then what the
        /// reset raised is cleared.
        pub fn after_reset(&self) {
            let _ = wait_for(20_000, || self.rd(REG_EECD) & EECD_AUTO_RD != 0);
            self.irq_mask_all();
            let _ = self.irq_cause(); // clears what the reset raised
        }

        /// Link: set link up, leave speed and duplex to the auto-negotiation.
        pub fn link_setup(&self) {
            self.wr(REG_CTRL, (self.rd(REG_CTRL) | CTRL_SLU) & !CTRL_CLEAR);
        }

        /// The station address as the NVM load left it; the unicast filter
        /// is entry 0, the multicast table is cleared (`MPE` accepts
        /// multicast).
        pub fn program_mac(&self) -> Result<[u8; 6], NicError> {
            let mac = mac_from_ra(self.rd(REG_RAL0), self.rd(REG_RAH0)).ok_or(NicError::NoMac)?;
            let (ral, rah) = ra_from_mac(mac);
            self.wr(REG_RAL0, ral);
            self.wr(REG_RAH0, rah);
            for i in 0..MTA_DWORDS {
                self.wr(REG_MTA + 4 * i, 0);
            }
            Ok(mac)
        }

        /// Tell the controller where a ring of `n` descriptors is.
        pub fn describe_ring(&self, q: &RingRegs, bus: u64, n: usize) {
            self.wr(q.bal, bus as u32);
            self.wr(q.bah, (bus >> 32) as u32);
            self.wr(q.len, ring_bytes(n));
        }

        /// Head and tail to 0; the receive tail is written again when the
        /// controller is given its descriptors ([`Nic::go_live`]).
        pub fn zero_ring(&self, q: &RingRegs) {
            self.wr(q.head, 0);
            self.wr(q.tail, 0);
        }

        /// Wait for both queues to report enabled. A part that does not is
        /// not refused on that (Linux does not wait for it everywhere): the
        /// first frames say whether the queue runs.
        pub fn await_queues(&self) {
            let enabled = |q: &RingRegs| self.rd(q.ctl) & XDCTL_QUEUE_ENABLE != 0;
            if !wait_for(10_000, || enabled(&W::TX) && enabled(&W::RX)) {
                kwarn!("[NET] {}: a queue did not report enabled (TXDCTL {:#x} RXDCTL {:#x}); continuing",
                    W::NAME, self.rd(W::TX.ctl), self.rd(W::RX.ctl));
            }
        }
    }

    impl<C: Chip, const RX_N: usize, const TX_N: usize> Nic<C, KernelBuf, MsiIrq, RX_N, TX_N> {
        /// Bring up the function `info` as a NIC of the table.
        ///
        /// Its BAR 0 is assigned from `window` and mapped, the buffers and
        /// rings are carved from `storage` and mapped through the function's
        /// DMA domain, the controller is reset, its link set up and its rings
        /// started. Interrupt mode is chosen when `info` has an MSI capability
        /// and `route.prepare` provides a target for it; otherwise the receive
        /// path is polled.
        pub fn init_pci<Cfg, R, const N: usize>(
            &self,
            cfg: &mut Cfg,
            info: &FunctionInfo,
            window: &mut BarWindow,
            route: &mut R,
            storage: &'static Storage<N>,
        ) -> Result<(), NicError>
        where
            Cfg: ConfigSpace,
            R: MsiRoute,
        {
            if self.ready.load(Ordering::Acquire) {
                return Err(NicError::AlreadyUp);
            }
            let model = C::identify(info)?;
            let dma = KernelDma::new(Domain::pci(info.bdf.requester_id()), storage);
            if !rings_drivable(&dma) {
                return Err(NicError::NonCoherent);
            }
            let bar_base = map_bars(cfg, info, window).map_err(NicError::Bars)?;
            let bar = bar_base[0];
            if bar == 0 {
                return Err(NicError::NoRegisters);
            }
            self.set_bar(bar, C::irq_regs(model));
            let r = self.bring_up(cfg, info, route, model, &dma);
            if r.is_err() {
                // Stop the DMA and the interrupts before the error is reported.
                let r = self.regs();
                r.irq_mask_all();
                r.wr(REG_RCTL, 0);
                r.wr(REG_TCTL, 0);
                self.irq_on.store(false, Ordering::Release);
                self.intr.mask();
            }
            r
        }

        fn bring_up<Cfg: ConfigSpace, R: MsiRoute>(
            &self,
            cfg: &mut Cfg,
            info: &FunctionInfo,
            route: &mut R,
            model: C::Model,
            dma: &KernelDma,
        ) -> Result<(), NicError> {
            let r = self.regs();
            let rings = Rings::alloc(dma, RX_N, TX_N).map_err(|_| NicError::Dma)?;

            C::reset(&r, info, model)?;
            let mac = r.program_mac()?;
            self.prime(&rings);

            // MSI: programmed through the function's own configuration space
            // before the interrupts are unmasked.
            let mut token = None;
            if let Some(msi) = info.msi {
                if route.prepare(1) {
                    let (addr, data) = route.target(0);
                    // The message is a DMA write to the doorbell: a
                    // translating domain must let it through.
                    dma.domain().allow_msi(addr).map_err(|_| NicError::Dma)?;
                    let mut f = Function::new(cfg, info.bdf);
                    if azos_pci::program_msi_on(&mut f, &msi, addr, data) && azos_pci::msi_is_enabled_on(&f, &msi) {
                        token = Some(route.isr_token(0));
                    }
                }
            }
            if let Some(t) = token {
                self.intr.bind(t);
            }

            // Every buffer is mapped: from here a translating domain refuses
            // the controller anything else.
            dma.domain().enable().map_err(|_| NicError::Dma)?;

            C::start_queues(&r, rings.rx_ring.bus(), rings.tx_ring.bus(), RX_N, TX_N);
            *self.saved.lock() = Some(Saved { info: *info, rings, irq: token.is_some() });
            self.set_restart(Self::restart);
            self.go_live(rings, mac, C::LINK_WAIT_US, token.is_some());

            let link = C::link(r.rd(REG_STATUS));
            if let Some(token) = token {
                kprintln!("[NET] {} {} mode=irq token={} {} rx={} tx={}",
                    C::NAME, info.bdf, token, Detail::<C>(model), RX_N, TX_N);
            } else {
                kprintln!("[NET] {} {} mode=poll (no MSI route on this machine) {} rx={} tx={}",
                    C::NAME, info.bdf, Detail::<C>(model), RX_N, TX_N);
            }
            if link.up {
                kprintln!("[NET] {} link up {} Mb/s", C::NAME, link.mbps);
            } else {
                kwarn!("[NET] {} link down after {} ms: frames are refused until it comes", C::NAME, C::LINK_WAIT_US / 1000);
            }
            kprintln!(
                "[NET] {}: MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                C::NAME, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
            Ok(())
        }

        /// After a wedged transmit ring (the timeout policy handed out the
        /// reset): stop every path, reset the controller and bring it up
        /// again as `bring_up` did, over the same rings and buffers (no
        /// mapping, no MSI programming: the function's config space is
        /// untouched by `CTRL.RST`). The frames in the ring are dropped.
        /// `false`: the controller did not come back, or it is not the same
        /// one (another station address).
        fn restart(&self) -> bool {
            let Some(sv) = *self.saved.lock() else { return false };
            let Ok(model) = C::identify(&sv.info) else { return false };
            self.quiesce_paths();
            let r = self.regs();
            if C::reset(&r, &sv.info, model).is_err() {
                return false;
            }
            match r.program_mac() {
                Ok(mac) if mac == self.mac() => {}
                _ => {
                    kwarn!("[NET] {} {}: no station address, or another one, after the reset", C::NAME, sv.info.bdf);
                    return false;
                }
            }
            self.prime(&sv.rings);
            C::start_queues(&r, sv.rings.rx_ring.bus(), sv.rings.tx_ring.bus(), RX_N, TX_N);
            self.go_live(sv.rings, self.mac(), C::LINK_WAIT_US, sv.irq);
            kprintln!("[NET] {} {}: controller reset and brought up again", C::NAME, sv.info.bdf);
            true
        }
    }
}
