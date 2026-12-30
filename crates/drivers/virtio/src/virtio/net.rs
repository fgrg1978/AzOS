// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Only one NIC owns the interface. MMIO polls until the kernel wires its interrupt line.
//! PCI polls when it has no MSI-X route.

use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use azos_dma::Direction;

use super::{
    Dma, Transport, VirtioDev, Virtq,
    VIRTIO_DEV_NET,
    VIRTQ_DESC_F_WRITE, VIRTQ_AVAIL_F_NO_INTERRUPT,
    probe, virtq_notify_pci,
    init_with as virtio_init_with, VIRTIO_F_EVENT_IDX,
    mmio_ack_irq, mmio_read, mmio_write, VIRTIO_MMIO_STATUS, VIRTIO_STATUS_DRIVER_OK,
};
use azos_drv_api::recovery::{Class, Recovery, StallClock, TxWatch, Verdict, STALL_GAP_US, TX_LOOK_US};
use azos_sync::SpinLock;

use azos_virtio_proto::net::{HDR_BYTES as NET_HDR_MODERN, HDR_BYTES_LEGACY as NET_HDR_LEGACY};

/// Modern headers always include `num_buffers`. Legacy headers omit it because we never negotiate mergeable RX buffers.
#[inline]
fn net_hdr_size(dev: &VirtioDev) -> usize {
    if dev.version == 1 { NET_HDR_LEGACY } else { NET_HDR_MODERN }
}

const RX_BUF_SIZE: usize = NET_HDR_MODERN + ETH_FRAME_MAX;
/// Each posted RX buffer needs one descriptor.
const NUM_RX_BUFS: usize = azos_limits::NET_VIRTIO_RXQ_SIZE as usize;

const TX_BUF_SIZE: usize = ETH_FRAME_MAX;
/// The payload descriptor indexes its staging buffer until completion. Each frame also needs a header descriptor.
const NUM_TX_BUFS: usize = azos_limits::NET_VIRTIO_TXQ_SIZE as usize;
const EVENT_IDX_WANTED: bool = azos_limits::NET_VIRTIO_EVENT_IDX;

/// Counters since boot. A skipped doorbell means the device suppressed the notification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetQueueStats {
    pub tx_frames: u64,
    pub tx_doorbells: u64,
    pub tx_skipped: u64,
    pub tx_dropped: u32,
    pub rx_frames: u64,
    pub rx_doorbells: u64,
    pub rx_skipped: u64,
    pub irqs: u32,
}

impl NetQueueStats {
    const fn zeroed() -> Self {
        NetQueueStats { tx_frames: 0, tx_doorbells: 0, tx_skipped: 0, tx_dropped: 0,
                        rx_frames: 0, rx_doorbells: 0, rx_skipped: 0, irqs: 0 }
    }
}

struct NetState {
    dev:     VirtioDev,
    rxq:     Virtq,
    txq:     Virtq,
    dma:     Dma,
    tx_bus:  u64,
    tx_hdr_bus: u64,
    mac:     [u8; 6],
    ready:   bool,
    /// Frames dropped because the TX ring was still full after reclaiming.
    tx_dropped: u32,
    /// Per-queue PCI notify addresses. Zero selects the MMIO doorbell.
    notify: [usize; 2],
    /// RX draining is interrupt-driven on either transport once its route is wired.
    irq: bool,
    /// IRQ mode: TX completion interrupts currently requested (the ring
    /// filled up; the next reclaim switches them off again).
    tx_cb_on: bool,
    /// Frames published on the TX ring since the last doorbell decision.
    tx_pending: u16,
    /// RX buffers re-posted since the last doorbell decision.
    rx_pending: u16,
    /// RX interrupts stay disabled while the ring is being drained.
    rx_irq_on: bool,
    /// Frames the device collects before an RX interrupt ([`moderate_rx`]); 1 is every frame.
    rx_after: u16,
    /// Runtime canary `net-event-idx-flags`: with EVENT_IDX negotiated,
    /// interrupts are still switched with `avail.flags`, which the device
    /// then ignores (an interrupt per used entry).
    ei_flags_canary: bool,
    /// Runtime canary `net-kick-per-frame`: a doorbell per frame (TX) and
    /// per re-posted buffer (RX), NO_NOTIFY ignored — the pre-batching cost.
    kick_every_frame: bool,
    stats: NetQueueStats,
    /// How long the announced TX frames have sat with no progress.
    watch: TxWatch,
    /// Kconfig CHAOS `virtio-net-tx-wedge` fired: the device is taken to
    /// have stopped taking frames: it is not told of new ones and nothing is
    /// reclaimed until a reset.
    tx_wedged: bool,
    /// Taken down by [`suspend`]: reset, its rings and buffers kept, and
    /// brought back by [`resume`].
    suspended: bool,
    /// Feature word 0 the MMIO transport accepted: a reset device must
    /// accept the same again.
    accepted: u32,
    /// RX buffers [`reap_rx`] holds off the ring (bit `b`: buffer `b`):
    /// a reset gives the device every other one, and these go back when
    /// the batch re-posts them.
    rx_lent: [u64; RX_LENT_WORDS],
    /// The virtio-pci transport, for a reset (`None` on MMIO).
    #[cfg(all(feature = "pci", target_os = "none"))]
    pci: Option<super::pci::VirtioPciDevice<super::pci::msix_selftest::KernelBar>>,
}

const RX_LENT_WORDS: usize = NUM_RX_BUFS.div_ceil(64);

impl NetState {
    const fn zeroed() -> Self {
        NetState {
            dev:     VirtioDev::zeroed(),
            rxq:     Virtq::zeroed(),
            txq:     Virtq::zeroed(),
            dma:     Dma::fallback(),
            tx_bus:  0,
            tx_hdr_bus: 0,
            mac:     [0u8; 6],
            ready:   false,
            tx_dropped: 0,
            notify:  [0; 2],
            irq:     false,
            tx_cb_on: false,
            tx_pending: 0,
            rx_pending: 0,
            rx_irq_on: true,
            rx_after: 1,
            ei_flags_canary: false,
            kick_every_frame: false,
            stats: NetQueueStats::zeroed(),
            watch: TxWatch::new(),
            tx_wedged: false,
            suspended: false,
            accepted: 0,
            rx_lent: [0; RX_LENT_WORDS],
            #[cfg(all(feature = "pci", target_os = "none"))]
            pci: None,
        }
    }
}

unsafe impl Send for NetState {}

#[cfg(not(test))]
static NET: SpinLock<NetState> = SpinLock::new(NetState::zeroed());
#[cfg(test)]
static NET: PerTest<SpinLock<NetState>> = PerTest(|| {
    thread_local! { static HERE: &'static SpinLock<NetState> = Box::leak(Box::new(SpinLock::new(NetState::zeroed()))); }
    HERE.with(|n| *n)
});

/// Both transports share a recovery budget because the driver serves one interface.
#[cfg(not(test))]
static RECOVERY: Recovery = Recovery::new(Class::Net, "virtio-net", azos_limits::DEVICE_TIMEOUT_RESETS as u8, azos_limits::DEVICE_TIMEOUT_WINDOW_S as u32);
#[cfg(test)]
static RECOVERY: PerTest<Recovery> = PerTest(|| {
    thread_local! {
        static HERE: &'static Recovery = Box::leak(Box::new(Recovery::new(Class::Net, "virtio-net", azos_limits::DEVICE_TIMEOUT_RESETS as u8, azos_limits::DEVICE_TIMEOUT_WINDOW_S as u32)));
    }
    HERE.with(|r| *r)
});

/// The device state and its budget, one per test thread: a test that latches the NIC or leaves it up does not show in the others.
#[cfg(test)]
struct PerTest<T: 'static>(fn() -> &'static T);

#[cfg(test)]
impl<T: 'static> core::ops::Deref for PerTest<T> {
    type Target = T;
    fn deref(&self) -> &T {
        (self.0)()
    }
}

/// A send found the transmit budget spent and woke the poller: [`reap_tx`] runs the reset.
static TX_RESET_DUE: AtomicBool = AtomicBool::new(false);
/// The canary resets in the sender's call (host row only).
const RESET_INLINE_CANARY: bool = cfg!(all(test, feature = "virtio-net-reset-inline-canary"));
/// The time the guest did not run while frames sat in the transmit ring.
static STALL: StallClock = StallClock::new();

fn look() -> (u64, u64) {
    let t = azos_time::now();
    STALL.observe(t, STALL_GAP_US * azos_time::TIMER_FREQ / 1_000_000);
    (t, STALL.credit())
}

/// RX buffers live outside `NET` so the stack can borrow them while the lock is released.
/// Each descriptor owns the buffer at the same index.
#[repr(C, align(4096))]
struct RxBufs(core::cell::UnsafeCell<[RxBuf; NUM_RX_BUFS]>);

/// One RX buffer, alone in its cache lines: behind a non-coherent device the
/// CPU flushes a buffer's lines as it re-posts it, and a neighbour the
/// device is writing must not share one.
#[repr(C, align(128))]
struct RxBuf([u8; RX_BUF_SIZE]);

const RX_STRIDE: u64 = core::mem::size_of::<RxBuf>() as u64;

/// The bus address of RX buffer 0, set when the buffers are mapped (they are
/// laid out `RX_STRIDE` apart).
static RX_BUS: AtomicU64 = AtomicU64::new(0);
// SAFETY: buffer `b` is written by the device only while descriptor `b` is
// posted, and read only by the one caller that popped `b` off the used ring
// (under `NET`) until that caller posts it again (under `NET`); two callers
// never hold the same slot.
unsafe impl Sync for RxBufs {}
static RX_BUFS: RxBufs =
    RxBufs(core::cell::UnsafeCell::new([const { RxBuf([0u8; RX_BUF_SIZE]) }; NUM_RX_BUFS]));

/// The constant virtio-net header every TX frame starts with: all zero (no
/// checksum offload, no GSO; `num_buffers` is ignored by the device on TX)
/// and read-only, so one shared static serves frames in flight. Sized for the
/// modern header; the legacy transport is told the shorter length.
static TX_HDR: TxHdr = TxHdr([0u8; NET_HDR_MODERN]);

/// A page of its own: the NIC's translating domain maps whole pages, and what
/// the device may read must not share one with the driver's state.
#[repr(C, align(4096))]
struct TxHdr([u8; NET_HDR_MODERN]);

/// The TX staging buffers, one per descriptor index, in storage of their own
/// (page-aligned and padded to whole pages, for the same reason). The device
/// is never handed a caller address: `post` returns as soon as the frame is
/// queued, so a caller buffer could be reused or popped off the stack while
/// the device is still reading it. Written only by `post`, under `NET`.
#[repr(C, align(4096))]
struct TxBufs(core::cell::UnsafeCell<[[u8; TX_BUF_SIZE]; NUM_TX_BUFS]>);
// SAFETY: written only under `NET`, by the one `post` that owns the
// descriptor index; read by the device only while that descriptor is posted.
unsafe impl Sync for TxBufs {}
static TX_BUFS: TxBufs = TxBufs(core::cell::UnsafeCell::new([[0u8; TX_BUF_SIZE]; NUM_TX_BUFS]));

/// CPU address of TX staging buffer `idx` (`idx < NUM_TX_BUFS`).
#[inline(always)]
fn tx_buf_ptr(idx: usize) -> *mut u8 {
    // SAFETY: in bounds for `idx < NUM_TX_BUFS`, a descriptor index.
    unsafe { (TX_BUFS.0.get() as *mut [u8; TX_BUF_SIZE]).add(idx) as *mut u8 }
}

fn map_buffers(net: &mut NetState, dma: Dma) -> Result<(), ()> {
    net.dma = dma;
    RX_BUS.store(
        dma.map(RX_BUFS.0.get() as *const u8, NUM_RX_BUFS * RX_STRIDE as usize, Direction::FromDevice).map_err(|_| ())?,
        Ordering::Release,
    );
    // Gate canary `iommu-tx-canary`: the TX staging buffers are left unmapped,
    // so behind a translating domain the device's first read of a frame is
    // refused and the fault task must report it.
    net.tx_bus = if cfg!(feature = "iommu-tx-canary") {
        azos_mm::addr::virt_to_phys(TX_BUFS.0.get() as usize) as u64
    } else {
        dma.map(TX_BUFS.0.get() as *const u8, NUM_TX_BUFS * TX_BUF_SIZE, Direction::ToDevice).map_err(|_| ())?
    };
    net.tx_hdr_bus = dma.map(TX_HDR.0.as_ptr(), NET_HDR_MODERN, Direction::ToDevice).map_err(|_| ())?;
    // The header is never written again: out to RAM once.
    unsafe { dma.sync_for_device(TX_HDR.0.as_ptr(), NET_HDR_MODERN, Direction::ToDevice) };
    Ok(())
}

/// CPU address of RX buffer `b` (`b < NUM_RX_BUFS`).
#[inline(always)]
fn rx_buf_ptr(b: usize) -> *mut u8 {
    // SAFETY: in bounds for `b < NUM_RX_BUFS`, which every caller checks.
    unsafe { (RX_BUFS.0.get() as *mut RxBuf).add(b) as *mut u8 }
}

#[inline(always)]
fn rx_buf_dma(b: usize) -> u64 {
    RX_BUS.load(Ordering::Relaxed) + b as u64 * RX_STRIDE
}

/// Frames one [`reap_rx`] call pops under one lock (Kconfig
/// `NET_RX_BATCH_MAX`); their buffers are off the ring until the batch has
/// been handed to the stack.
const RX_BATCH: usize = azos_limits::NET_RX_BATCH_MAX;
const _: () = assert!(RX_BATCH >= 1 && RX_BATCH <= NUM_RX_BUFS);

// Outside `NET`: `msi_irq` runs in interrupt context and must not take a
// lock a task on the same hart may hold.

/// MSI-X vector of the device-configuration-change interrupt.
pub const VEC_CONFIG: u16 = 0;
/// MSI-X vector of RX queue 0.
pub const VEC_RX: u16 = 1;
/// MSI-X vector of TX queue 1.
pub const VEC_TX: u16 = 2;
/// Vectors this driver programs (`VEC_CONFIG..=VEC_TX`).
pub const NUM_VECTORS: usize = 3;

/// Set once `init_pci` has programmed the vectors and stored their tokens.
static MSI_ARMED: AtomicBool = AtomicBool::new(false);
/// What the kernel's interrupt path passes to [`msi_irq`] for each vector
/// (`MsiRoute::isr_token`): an IMSIC identity, or an LPI slot.
static MSI_TOKEN: [AtomicU32; NUM_VECTORS] = [const { AtomicU32::new(0) }; NUM_VECTORS];
static MSI_COUNT: [AtomicU32; NUM_VECTORS] = [const { AtomicU32::new(0) }; NUM_VECTORS];
/// IRQ handlers open this gate. The polling path leaves it open.
static RX_PENDING: AtomicBool = AtomicBool::new(true);
/// Frames may sit on the ring with no interrupt ([`moderate_rx`]): a pass looks whatever [`RX_PENDING`] says.
static RX_MODERATED: AtomicBool = AtomicBool::new(false);

/// Interrupt on RX after `frames` frames from the next arming on; 1 goes back to every frame. `false`, nothing changed, for a NIC that
/// is polled or counts no events. The caller polls while it is above 1, as fewer frames raise nothing, and makes one more pass when it goes
/// back to 1.
pub fn moderate_rx(frames: u16) -> bool {
    let mut net = NET.lock();
    if !net.ready || !net.irq || !net.rxq.event_idx {
        return false;
    }
    net.rx_after = frames.max(1);
    RX_MODERATED.store(frames > 1, Ordering::Relaxed);
    if frames <= 1 {
        if net.rx_irq_on {
            irqs(&mut net, Q_RX, true);
        }
        // Frames that waited for the old count raise nothing any more: the caller's next pass takes them.
        RX_PENDING.store(true, Ordering::Release);
    }
    true
}
/// `NetState::irq`, readable without the lock.
static IRQ_MODE: AtomicBool = AtomicBool::new(false);

/// PCI normally requests TX interrupts only when the ring fills. Completions are reclaimed lazily.
#[cfg(all(feature = "pci", target_os = "none"))]
const TX_IRQ_ALWAYS: bool = false;

/// The vectors the NIC armed, each passed to `each`: what [`msi_irq`] answers for.
pub fn msi_tokens(mut each: impl FnMut(u32)) {
    if MSI_ARMED.load(Ordering::Acquire) {
        for t in &MSI_TOKEN {
            each(t.load(Ordering::Relaxed));
        }
    }
}

/// [`msi_irq`] answers for these vectors from here. The device has had its receive buffers for a while: the interrupt of a frame that came
/// first found no token and was dropped, and with EVENT_IDX there is no second one before a pass reads the ring. So the gate opens, and the
/// next pass looks.
#[cfg(any(test, all(feature = "pci", target_os = "none")))]
fn arm_vectors(tokens: [u32; NUM_VECTORS]) {
    for (slot, token) in MSI_TOKEN.iter().zip(tokens) {
        slot.store(token, Ordering::Relaxed);
    }
    MSI_ARMED.store(true, Ordering::Release);
    RX_PENDING.store(true, Ordering::Release);
}

/// Interrupt-path hook: `token` is the number the interrupt controller
/// reported (riscv64: the IMSIC identity `irqchip::claim` returned;
/// aarch64: `intid - LPI_INTID_BASE`). Returns `true` when it is one of
/// this NIC's vectors — counted, and for the RX vector the RX gate opened.
/// The caller then wakes whatever drains the ring. Lock-free, bounded:
/// callable from an ISR.
#[inline]
pub fn msi_irq(token: u32) -> bool {
    if !MSI_ARMED.load(Ordering::Acquire) {
        return false;
    }
    for v in 0..NUM_VECTORS {
        if MSI_TOKEN[v].load(Ordering::Relaxed) == token {
            MSI_COUNT[v].fetch_add(1, Ordering::Relaxed);
            if v == VEC_RX as usize {
                RX_PENDING.store(true, Ordering::Release);
            }
            return true;
        }
    }
    false
}

/// Interrupts [`msi_irq`] accepted, per vector (`[config, rx, tx]`).
pub fn msi_counts() -> [u32; NUM_VECTORS] {
    [
        MSI_COUNT[0].load(Ordering::Relaxed),
        MSI_COUNT[1].load(Ordering::Relaxed),
        MSI_COUNT[2].load(Ordering::Relaxed),
    ]
}

/// RX interrupts taken so far: RX MSIs (virtio-pci) plus MMIO-line
/// interrupts ([`mmio_irq`]; one line carries both queues there).
pub fn rx_irq_count() -> u32 {
    MSI_COUNT[VEC_RX as usize].load(Ordering::Relaxed)
        .wrapping_add(MMIO_IRQ_COUNT.load(Ordering::Relaxed))
}

/// When true, an RX interrupt must wake the task that drains the ring.
pub fn irq_driven() -> bool {
    IRQ_MODE.load(Ordering::Relaxed)
}

pub fn transport() -> &'static str {
    let net = NET.lock();
    if !net.ready {
        "none"
    } else if net.notify[0] == 0 {
        if net.irq { "mmio-irq" } else { "mmio" }
    } else if net.irq {
        "pci-irq"
    } else {
        "pci-poll"
    }
}

use super::slots::SLOTS;

/// Bind the MMIO network device at `base`. Only one NIC can own the interface across both transports.
pub fn init_at(base: usize) -> Result<(), ()> {
    let mut net = NET.lock();
    if net.ready {
        return Err(());
    }

    {
        let mut dev = VirtioDev::zeroed();
        if unsafe { probe(base, &mut dev) }.is_err() || dev.device_id != VIRTIO_DEV_NET {
            return Err(());
        }

        let want = if EVENT_IDX_WANTED && dev.version != 1 { VIRTIO_F_EVENT_IDX } else { 0 };
        let accepted = unsafe { virtio_init_with(&mut dev, want) }?;
        net.accepted = accepted;

        let dma = Dma::mmio(base);
        map_buffers(&mut net, dma)?;
        net.rxq.init_sized(&dev, 0, NUM_RX_BUFS, &dma)?;
        net.txq.init_sized(&dev, 1, NUM_TX_BUFS, &dma)?;
        dma.enable()?;
        let ei = accepted & VIRTIO_F_EVENT_IDX != 0;
        net.rxq.event_idx = ei;
        net.txq.event_idx = ei;

        // Each MMIO read needs an aligned 32-bit offset. The six MAC bytes occupy two little-endian words.
        let w0 = unsafe { mmio_read(dev.base, super::VIRTIO_MMIO_CONFIG) };
        let w1 = unsafe { mmio_read(dev.base, super::VIRTIO_MMIO_CONFIG + 4) };
        net.mac[0] =  w0        as u8;
        net.mac[1] = (w0 >>  8) as u8;
        net.mac[2] = (w0 >> 16) as u8;
        net.mac[3] = (w0 >> 24) as u8;
        net.mac[4] =  w1        as u8;
        net.mac[5] = (w1 >>  8) as u8;

        let s = unsafe { mmio_read(dev.base, VIRTIO_MMIO_STATUS) };
        unsafe { mmio_write(dev.base, VIRTIO_MMIO_STATUS, s | VIRTIO_STATUS_DRIVER_OK) };

        post_rx_buffers(&mut net);
        dev.notify(0);

        net.dev   = dev;
        net.ready = true;

        azos_records::kprintln!(
            "[NET] VirtIO net: MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            net.mac[0], net.mac[1], net.mac[2],
            net.mac[3], net.mac[4], net.mac[5]
        );
        return Ok(());
    }
}

pub fn get_mac() -> [u8; 6] {
    NET.lock().mac
}

pub fn is_ready() -> bool {
    NET.lock().ready
}

/// A successful suspend confirms that DMA has stopped and retains the rings and mappings for [`resume`].
/// A NIC that fails to confirm reset is taken down for good.
pub fn suspend() -> Result<(), ()> {
    let mut net = NET.lock();
    if !net.ready {
        return Err(());
    }
    if !stop_confirmed(&mut net) {
        stop_locked(&mut net);
        return Err(());
    }
    net.ready = false;
    net.suspended = true;
    TX_WATCHED.store(false, Ordering::Relaxed);
    TX_STOPPED.store(false, Ordering::Release);
    Ok(())
}

/// Reuse the suspended NIC's queue memory. Frames pending on the TX ring are discarded.
pub fn resume() -> Result<(), ()> {
    let mut net = NET.lock();
    if !net.suspended {
        return Err(());
    }
    net.suspended = false;
    if !reset_locked(&mut net) {
        stop_locked(&mut net);
        return Err(());
    }
    net.ready = true;
    Ok(())
}

/// Reset the device on its transport and wait for it to read back 0.
fn stop_confirmed(net: &mut NetState) -> bool {
    #[cfg(all(feature = "pci", target_os = "none"))]
    if let Some(dev) = net.pci.as_mut() {
        return dev.reset(&azos_time::Timebase);
    }
    if net.dev.base.is_null() {
        return false;
    }
    // SAFETY: the MMIO transport the NIC was brought up on.
    unsafe { super::reset_confirmed(net.dev.base) }
}

/// Free the chain `post` published under `head`. `false`: `head` is no in-flight chain (a non-head, a repeat or a
/// stale id), and nothing is freed.
#[cfg(not(feature = "virtio-net-desc-walk-canary"))]
fn tx_reclaim_chain(net: &mut NetState, head: usize) -> bool {
    net.txq.reclaim_chain(head)
}

#[cfg(feature = "virtio-net-desc-walk-canary")]
fn tx_reclaim_chain(net: &mut NetState, head: usize) -> bool {
    use super::VIRTQ_DESC_F_NEXT;
    let qsize = net.txq.num() as usize;
    let mut idx = head;
    for _ in 0..qsize {
        let Some(d) = net.txq.desc(idx) else { break };
        net.txq.free_desc(idx);
        if d.flags & VIRTQ_DESC_F_NEXT == 0 { break; }
        idx = d.next as usize;
    }
    true
}

/// Queue an Ethernet frame including its Ethernet header. The caller may reuse `data` on return.
/// The driver keeps the staged copy until TX completes. [`ring`] handles notification.
pub fn post(data: &[u8]) -> Result<(), ()> {
    if data.is_empty() || data.len() > TX_BUF_SIZE { return Err(()); }

    let mut net = NET.lock();
    if !net.ready || !RECOVERY.live() { return Err(()); }

    if !net.tx_wedged && azos_chaos::fire(azos_chaos::Point::VirtioNetTxWedge) {
        net.tx_wedged = true;
    }
    if let Some((held, waited)) = tx_reclaim(&mut net) {
        drop(net);
        reset_due(held, waited);
        return Err(());
    }
    if !net.ready {
        return Err(());
    }
    // While someone waits for room, the interrupt is the poller's to turn off.
    if net.tx_cb_on && net.txq.free_count() >= 2 && !TX_STOPPED.load(Ordering::Relaxed) {
        net.tx_cb_on = false;
        irqs(&mut net, Q_TX, false);
    }
    tx_push(&mut net, data)
}

fn tx_push(net: &mut NetState, data: &[u8]) -> Result<(), ()> {
    let hdr_idx = match net.txq.alloc_desc() {
        Some(i) => i,
        None    => { tx_ring_full(net); return Err(()); }
    };
    let data_idx = match net.txq.alloc_desc() {
        Some(i) => i,
        None    => {
            net.txq.free_desc(hdr_idx);
            tx_ring_full(net);
            return Err(());
        }
    };

    let hdr_len = net_hdr_size(&net.dev);

    let len = data.len();
    // SAFETY: `data_idx` is a descriptor this call allocated (`< NUM_TX_BUFS`)
    // and the device does not own it until it is published below.
    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), tx_buf_ptr(data_idx), len) };
    // Behind a non-coherent device the frame goes out to RAM before the
    // descriptor that names it is published.
    unsafe { net.dma.sync_for_device(tx_buf_ptr(data_idx), len, Direction::ToDevice) };
    let buf_ptr = net.tx_bus + (data_idx * TX_BUF_SIZE) as u64;

    net.txq.set_desc(hdr_idx, net.tx_hdr_bus, hdr_len as u32, 0);
    net.txq.set_desc(data_idx, buf_ptr, len as u32, 0);
    net.txq.link(hdr_idx, data_idx);
    // Published at once (the device may pick it up on its own if it is
    // already draining); the doorbell is [`ring`]'s.
    let _ = net.txq.publish(hdr_idx);
    net.stats.tx_frames += 1;
    net.tx_pending = net.tx_pending.saturating_add(1);
    Ok(())
}

/// On timeout, return the announced frame count and elapsed ticks. Drop `NET` before calling [`tx_timed_out`].
fn tx_reclaim(net: &mut NetState) -> Option<(u64, u64)> {
    let mut freed = 0;
    while !net.tx_wedged {
        let Some(done) = net.txq.poll() else {
            if net.txq.bad_completions != 0 {
                tx_foreign(net, "outside the queue");
                return None;
            }
            break;
        };
        if !tx_reclaim_chain(net, done) {
            tx_foreign(net, done);
            return None;
        }
        freed += 1;
    }
    // Frames still in the ring (two descriptors each), less those of an
    // open batch, which the device was never told about.
    let held = (net.txq.num() - net.txq.free_count()) as usize / 2;
    let (t, credit) = look();
    let announced = held.saturating_sub(net.tx_pending as usize);
    net.watch.reclaimed(t, credit, freed, announced);
    TX_WATCHED.store(net.watch.running(), Ordering::Relaxed);
    let budget = azos_limits::NET_TX_TIMEOUT_MS as u64 * azos_time::TIMER_FREQ / 1000;
    net.watch.expired(&STALL, t, budget).then(|| (held as u64, net.watch.waited(t)))
}

/// The device completed a TX id that names no chain in flight: it no longer follows the ring, and a reset would not
/// explain that, so the NIC stays down; the in-flight chains are never freed.
#[cold]
fn tx_foreign(net: &mut NetState, id: impl core::fmt::Display) {
    RECOVERY.latch();
    stop_locked(net);
    azos_records::kerr!("[NET] virtio-net: transmit completion {} names no frame in flight: the NIC is down until reboot", id);
}

/// The transmit ring holds announced frames (`NetState::watch` runs): the
/// poller's [`reap_tx`] takes `NET` only then.
static TX_WATCHED: AtomicBool = AtomicBool::new(false);

/// A send found no room, and [`reap_tx`] has not found a quarter of the ring free since.
static TX_STOPPED: AtomicBool = AtomicBool::new(false);

/// The poller's half of a full ring, after a reclaim: room, or the completion interrupt armed for the next one (with EVENT_IDX it is
/// good for one).
fn look_for_room(net: &mut NetState) {
    let short = |net: &NetState| net.txq.free_count() < (net.txq.num() / 4).max(2);
    if short(net) && net.irq {
        net.tx_cb_on = true;
        irqs(net, Q_TX, true);
        // What completed since the reclaim raised nothing. A budget found spent here is found again at the next look.
        let _ = tx_reclaim(net);
    }
    if net.ready && short(net) {
        return;
    }
    if net.tx_cb_on {
        net.tx_cb_on = false;
        irqs(net, Q_TX, false);
    }
    TX_STOPPED.store(false, Ordering::Release);
}

/// `NetQueue::reap_tx`: look at the transmit ring between sends, so its
/// budget runs out for a sender that sends seldom too (`TxWatch`).
pub fn reap_tx() -> Option<u64> {
    TX_RESET_DUE.store(false, Ordering::Relaxed);
    let stopped = TX_STOPPED.load(Ordering::Relaxed);
    if !TX_WATCHED.load(Ordering::Relaxed) && !stopped {
        return None;
    }
    let mut net = NET.lock();
    if !net.ready || !RECOVERY.live() {
        return None;
    }
    if let Some((held, waited)) = tx_reclaim(&mut net) {
        drop(net);
        tx_timed_out(held, waited);
        return None;
    }
    if stopped {
        look_for_room(&mut net);
    }
    net.watch.running().then(|| {
        azos_time::now() + TX_LOOK_US * azos_time::TIMER_FREQ / 1_000_000
    })
}

/// Ring doorbell `q` (0 = RX, 1 = TX) through this NIC's transport.
#[inline(always)]
unsafe fn ring_doorbell(net: &NetState, q: u16) {
    let notify = net.notify[q as usize];
    if notify == 0 {
        net.dev.notify(q as u32);
    } else {
        virtq_notify_pci(notify, q);
    }
}

/// Announce the TX frames published since the last decision: one doorbell
/// for all of them, or none while the device reports NO_NOTIFY (it is
/// draining the ring and re-reads `avail.idx` before it stops).
#[inline]
fn tx_kick(net: &mut NetState) {
    if net.tx_pending == 0 { return; }
    net.tx_pending = 0;
    // Announced: the device owes these frames progress from now (whether or
    // not NO_NOTIFY spares the doorbell).
    let (t, credit) = look();
    net.watch.published(t, credit);
    TX_WATCHED.store(true, Ordering::Relaxed);
    if net.tx_wedged {
        return;
    }
    if net.kick_every_frame || net.txq.kick_decision() {
        unsafe { ring_doorbell(net, 1) };
        net.stats.tx_doorbells += 1;
    } else {
        net.stats.tx_skipped += 1;
    }
}

#[inline]
fn rx_kick(net: &mut NetState) {
    if net.rx_pending == 0 { return; }
    net.rx_pending = 0;
    if net.kick_every_frame || net.rxq.kick_decision() {
        unsafe { ring_doorbell(net, 0) };
        net.stats.rx_doorbells += 1;
    } else {
        net.stats.rx_skipped += 1;
    }
}

/// The doorbells: announce the TX frames [`post`] published and the RX
/// buffers re-posted since the last ring. `azos_drv_net::net_queue` decides
/// when (a flush point), the device's NO_NOTIFY decides whether the write is
/// needed.
pub fn ring() {
    let mut net = NET.lock();
    if net.ready {
        tx_kick(&mut net);
        rx_kick(&mut net);
    }
}

/// Queue counters since boot (frames, doorbells issued and skipped, drops).
pub fn queue_stats() -> NetQueueStats {
    let net = NET.lock();
    let mut st = net.stats;
    st.tx_dropped = net.tx_dropped;
    st.irqs = MMIO_IRQ_COUNT.load(Ordering::Relaxed);
    st
}

const Q_RX: u16 = 0;
const Q_TX: u16 = 1;

/// Interrupts on queue `q` on or off ([`Virtq::set_interrupts`]: `used_event`
/// with EVENT_IDX, `avail.flags` without).
#[inline(always)]
fn irqs(net: &mut NetState, q: u16, on: bool) {
    let canary = net.ei_flags_canary;
    let vq = if q == Q_RX { &mut net.rxq } else { &mut net.txq };
    if canary {
        vq.set_avail_flags(if on { 0 } else { VIRTQ_AVAIL_F_NO_INTERRUPT });
    } else {
        vq.set_interrupts(on);
    }
}

/// Whether EVENT_IDX was negotiated with the NIC (Kconfig
/// `NET_VIRTIO_EVENT_IDX`, modern transports only).
pub fn event_idx() -> bool {
    NET.lock().rxq.event_idx
}

/// Runtime canary `net-event-idx-flags` (see `NetState::ei_flags_canary`).
pub fn set_event_idx_flags_canary(on: bool) {
    NET.lock().ei_flags_canary = on;
}

/// Runtime canary `net-kick-per-frame` (the kernel arms it from the
/// command line): a doorbell per TX frame and per RX re-post, ignoring
/// batches and NO_NOTIFY — what a driver without batching does.
pub fn set_kick_every_frame(on: bool) {
    NET.lock().kick_every_frame = on;
}

/// The TX ring had no room for a frame: count the drop and, in IRQ mode,
/// ask the device to interrupt on the next completion (the ring-full case
/// is the one where a completion is worth an interrupt).
#[cold]
fn tx_ring_full(net: &mut NetState) {
    net.tx_dropped = net.tx_dropped.saturating_add(1);
    TX_STOPPED.store(true, Ordering::Release);
    if net.irq && !net.tx_cb_on {
        net.tx_cb_on = true;
        irqs(net, Q_TX, true);
    }
}

/// Frames dropped because the TX ring was full. Diagnostic only.
pub fn tx_dropped() -> u32 { NET.lock().tx_dropped }


/// Take the next good frame off the RX used ring: `(slot, frame length)`,
/// the frame being `rx_buf_ptr(slot)[hdr .. hdr + len]`. The slot is the
/// caller's until it hands it back with [`rx_repost`]. `None`: the ring is
/// empty (in IRQ mode, RX interrupts are back on and the gate closed).
///
/// In IRQ mode the pass keeps RX interrupts off while it finds frames and
/// turns them back on when the ring is empty, before closing the gate and
/// looking once more (NAPI).
fn rx_pop(net: &mut NetState) -> Option<(usize, usize)> {
    loop {
        match net.rxq.poll_with_len() {
            Some((desc_idx, dev_len)) => {
                if net.irq && net.rx_irq_on {
                    net.rx_irq_on = false;
                    irqs(net, Q_RX, false);
                }
                if desc_idx < NUM_RX_BUFS
                    && net.rxq.desc(desc_idx).is_some_and(|d| d.addr == rx_buf_dma(desc_idx))
                {
                    // The device reports the header in the length and can report more than the buffer holds.
                    let hdr_len = net_hdr_size(&net.dev);
                    let avail = RX_BUF_SIZE.saturating_sub(hdr_len);
                    let frame_len = dev_len.saturating_sub(hdr_len).min(avail);
                    // Behind a non-coherent device: drop the CPU's lines
                    // over what the device just wrote, before the frame is read.
                    unsafe {
                        net.dma.sync_for_cpu(
                            rx_buf_ptr(desc_idx), dev_len.min(RX_BUF_SIZE), Direction::FromDevice);
                    }
                    net.stats.rx_frames += 1;
                    return Some((desc_idx, frame_len));
                }
                // Repair the descriptor's buffer address on repost. Freeing the descriptor would permanently shrink the RX ring.
                if desc_idx < NUM_RX_BUFS {
                    rx_repost(net, desc_idx);
                } else {
                    net.rxq.free_desc(desc_idx);
                }
            }
            None => {
                if !net.irq { return None; }
                // Recheck after arming interrupts and closing the gate. A completion before the device sees the arm
                // is visible in the ring, and a later one reopens the gate through the handler.
                if !net.rx_irq_on {
                    net.rx_irq_on = true;
                    if net.rx_after > 1 && !net.ei_flags_canary {
                        net.rxq.interrupt_after(net.rx_after);
                    } else {
                        irqs(net, Q_RX, true);
                    }
                }
                RX_PENDING.store(false, Ordering::SeqCst);
                fence(Ordering::SeqCst);
                if !net.rxq.has_used() { return None; }
                RX_PENDING.store(true, Ordering::Relaxed);
            }
        }
    }
}

/// Restore the slot's DMA address and length even if the descriptor was scrubbed or corrupted.
#[inline(always)]
fn rx_repost(net: &mut NetState, slot: usize) {
    let addr = rx_buf_dma(slot);
    // Behind a non-coherent device the frame the stack just read must not
    // be written back over what the device is about to store.
    // SAFETY: `slot` is an RX buffer the device gave back.
    unsafe { net.dma.sync_for_device(rx_buf_ptr(slot), RX_BUF_SIZE, Direction::FromDevice) };
    net.rxq.set_desc(slot, addr, RX_BUF_SIZE as u32, VIRTQ_DESC_F_WRITE);
    rx_requeue(net, slot);
}

/// Lend up to `max` frames to `f` in ring order and return the count. Each borrow lasts one callback.
/// The callback runs outside `NET` so the stack can transmit. [`ring`] handles notification after repost.
pub fn reap_rx(max: usize, f: &mut dyn FnMut(&[u8])) -> usize {
    if !RX_PENDING.load(Ordering::Acquire) && !RX_MODERATED.load(Ordering::Relaxed) { return 0; }
    let mut got = [(0u16, 0u16); RX_BATCH];
    let want = max.min(RX_BATCH);
    let mut k = 0usize;
    let hdr_len = {
        let mut net = NET.lock();
        if !net.ready { return 0; }
        while k < want {
            match rx_pop(&mut net) {
                Some((slot, len)) => {
                    got[k] = (slot as u16, len as u16);
                    net.rx_lent[slot / 64] |= 1 << (slot % 64);
                    k += 1;
                }
                None => break,
            }
        }
        net_hdr_size(&net.dev)
    };
    if k == 0 { return 0; }
    for &(slot, len) in &got[..k] {
        // SAFETY: popped above, so this caller owns the slot until the
        // re-post below; `hdr_len + len` is within RX_BUF_SIZE (`rx_pop`).
        let frame = unsafe {
            core::slice::from_raw_parts(rx_buf_ptr(slot as usize).add(hdr_len), len as usize)
        };
        f(frame);
    }
    let mut net = NET.lock();
    for &(slot, _) in &got[..k] {
        let slot = slot as usize;
        net.rx_lent[slot / 64] &= !(1 << (slot % 64));
        // A NIC stopped for good while the batch ran keeps its buffers.
        if net.ready {
            rx_repost(&mut net, slot);
        }
    }
    k
}

/// Reserve descriptor `b` for RX buffer `b`, including buffers on loan to [`reap_rx`].
/// Lent buffers stay off the ring until their borrowers repost them. The caller rings the doorbell.
fn post_rx_buffers(net: &mut NetState) {
    for b in 0..NUM_RX_BUFS {
        let Some(desc_idx) = net.rxq.alloc_desc() else { break };
        if net.rx_lent[b / 64] & (1 << (b % 64)) != 0 {
            continue;
        }
        // A fresh free list hands out descriptors in order, so `desc_idx == b`.
        // SAFETY: buffer `b` is not the device's until published.
        unsafe { net.dma.sync_for_device(rx_buf_ptr(b), RX_BUF_SIZE, Direction::FromDevice) };
        net.rxq.set_desc(desc_idx, rx_buf_dma(b), RX_BUF_SIZE as u32, VIRTQ_DESC_F_WRITE);
        let _ = net.rxq.publish(desc_idx);
    }
}

/// A send found the budget spent. The reset stops the device and programs it again, so it is the poller's, not the sender's.
#[cold]
fn reset_due(held: u64, waited: u64) {
    if RESET_INLINE_CANARY {
        tx_timed_out(held, waited);
    } else if !TX_RESET_DUE.swap(true, Ordering::Relaxed) {
        azos_drv_api::net::kick_worker();
    }
}

/// Call outside `NET`. Recovery drops queued TX frames and stops the NIC when its reset budget is spent.
#[cold]
fn tx_timed_out(held: u64, waited: u64) {
    let ms = waited.saturating_mul(1000) / azos_time::TIMER_FREQ.max(1);
    match RECOVERY.timed_out(held, ms, (azos_time::now() / azos_time::TIMER_FREQ.max(1)) as u32) {
        Verdict::Reset => {
            azos_records::kerr!("[NET] virtio-net: {} frames sat {} ms in the transmit ring: resetting the device", held, ms);
            let ok = {
                let mut net = NET.lock();
                let ok = reset_locked(&mut net);
                if !ok {
                    stop_locked(&mut net);
                }
                ok
            };
            if ok {
                azos_records::kprintln!("[NET] virtio-net: device reset and programmed again");
            } else {
                azos_records::kerr!("[NET] virtio-net: the reset did not bring the device back: the NIC is down until reboot");
            }
            RECOVERY.reset_done(ok, held, ms);
        }
        Verdict::Latch => {
            stop_locked(&mut NET.lock());
            azos_records::kerr!("[NET] virtio-net: transmit ring wedged again with its resets spent: the NIC is down until reboot");
        }
        Verdict::Handled => {}
    }
}

/// Reset the device, confirm it stopped (status reads 0: it no longer
/// touches the rings or buffers), negotiate again, give it both queues over
/// the memory it had and every RX buffer not lent out, and set DRIVER_OK.
/// The TX ring's frames are dropped. `false`: the device did not confirm its
/// reset, or it is not the device that was brought up. Holds `NET` (the
/// reset of a virtio device is a few register writes).
fn reset_locked(net: &mut NetState) -> bool {
    #[cfg(all(feature = "pci", target_os = "none"))]
    let ok = if net.pci.is_some() { reset_pci(net) } else { reset_mmio(net) };
    #[cfg(not(all(feature = "pci", target_os = "none")))]
    let ok = reset_mmio(net);
    if !ok {
        return false;
    }
    net.tx_pending = 0;
    net.rx_pending = 0;
    net.tx_cb_on = false;
    net.rx_irq_on = true;
    net.watch.clear();
    TX_WATCHED.store(false, Ordering::Relaxed);
    TX_STOPPED.store(false, Ordering::Release);
    net.tx_wedged = false;
    post_rx_buffers(net);
    // SAFETY: the RX queue was just given to the device again.
    unsafe { ring_doorbell(net, 0) };
    // The ring is full of fresh buffers: the next read looks at it.
    RX_PENDING.store(true, Ordering::Release);
    true
}

fn reset_mmio(net: &mut NetState) -> bool {
    let mut dev = net.dev;
    let want = if EVENT_IDX_WANTED && dev.version != 1 { VIRTIO_F_EVENT_IDX } else { 0 };
    // SAFETY: the transport the NIC was brought up on; status 0 resets it.
    unsafe {
        if !super::reset_confirmed(dev.base) {
            return false;
        }
        match virtio_init_with(&mut dev, want) {
            Ok(a) if a == net.accepted => {}
            _ => return false,
        }
        if net.rxq.reprogram(&dev, Q_RX as u32).is_err()
            || net.txq.reprogram(&dev, Q_TX as u32).is_err()
        {
            return false;
        }
        let s = mmio_read(dev.base, VIRTIO_MMIO_STATUS);
        mmio_write(dev.base, VIRTIO_MMIO_STATUS, s | VIRTIO_STATUS_DRIVER_OK);
    }
    true
}

#[cfg(all(feature = "pci", target_os = "none"))]
fn reset_pci(net: &mut NetState) -> bool {
    use super::pci::VIRTIO_PCI_NO_VECTOR;
    let irq = net.irq;
    let ei = net.rxq.event_idx;
    let Some(dev) = net.pci.as_mut() else { return false };
    let want = VIRTIO_NET_F_MAC | if EVENT_IDX_WANTED { VIRTIO_F_EVENT_IDX } else { 0 };
    if dev.begin(&azos_time::Timebase, u64::from(want), net.dma.translated()).is_err()
        || (dev.driver_features_low() & VIRTIO_F_EVENT_IDX != 0) != ei
    {
        return false;
    }
    dev.set_msix_config_vector(if irq { VEC_CONFIG } else { VIRTIO_PCI_NO_VECTOR });
    for (qi, vec) in [(Q_RX, VEC_RX), (Q_TX, VEC_TX)] {
        let vq = if qi == Q_RX { &mut net.rxq } else { &mut net.txq };
        // The device is reset.
        vq.reset_rings();
        let [d, a, u] = vq.bus;
        let v = if irq { vec } else { VIRTIO_PCI_NO_VECTOR };
        if dev.setup_queue(qi, vq.num(), d, a, u, v) != vq.num() || (irq && dev.queue_msix_vector(qi) != vec) {
            return false;
        }
    }
    dev.set_driver_ok();
    if irq && !TX_IRQ_ALWAYS {
        irqs(net, Q_TX, false);
    }
    true
}

/// Stop the device for good: reset, and no send or receive from here on (its
/// buffers stay the driver's, never reused).
fn stop_locked(net: &mut NetState) {
    #[cfg(all(feature = "pci", target_os = "none"))]
    if let Some(dev) = net.pci.as_mut() {
        dev.abandon();
    }
    if !net.dev.base.is_null() {
        // SAFETY: the MMIO transport the NIC was brought up on.
        unsafe { mmio_write(net.dev.base, VIRTIO_MMIO_STATUS, 0) };
    }
    net.ready = false;
    TX_WATCHED.store(false, Ordering::Relaxed);
    TX_STOPPED.store(false, Ordering::Release);
}

/// Hand RX descriptor `desc_idx` (already filled in) back to the device:
/// published at once, so the ring is never left short of a buffer; the
/// doorbell is [`ring`]'s (per buffer under the `net-kick-per-frame` canary).
#[inline(always)]
fn rx_requeue(net: &mut NetState, desc_idx: usize) {
    let _ = net.rxq.publish(desc_idx);
    net.rx_pending = net.rx_pending.saturating_add(1);
    if net.kick_every_frame {
        rx_kick(net);
    }
}

// Outside `NET`, like the MSI state: `mmio_irq` runs in interrupt context.

/// The interrupt line the kernel wired for the MMIO NIC (`u32::MAX`: none).
static MMIO_IRQ_LINE: AtomicU32 = AtomicU32::new(u32::MAX);
/// The MMIO NIC's register base, for the handler's status read + ACK.
static MMIO_IRQ_BASE: AtomicUsize = AtomicUsize::new(0);
/// Interrupts [`mmio_irq`] accepted.
static MMIO_IRQ_COUNT: AtomicU32 = AtomicU32::new(0);

/// The MMIO NIC's transport slot ([`super::slots`]) and that
/// slot's register base, or `None` (no NIC, or the NIC is virtio-pci).
/// The kernel turns the slot into its interrupt line per ISA.
pub fn mmio_slot() -> Option<(usize, usize)> {
    let net = NET.lock();
    if !net.ready || net.notify[0] != 0 || net.dev.base.is_null() {
        return None;
    }
    let base = net.dev.base as usize;
    Some((SLOTS.at(base)?, base))
}

/// The line the MMIO NIC was wired to, if any (`enable_mmio_irq`): the
/// block driver's wiring checks its own line is a different one.
pub fn mmio_irq_line() -> Option<u32> {
    let l = MMIO_IRQ_LINE.load(Ordering::Acquire);
    if l == u32::MAX { None } else { Some(l) }
}

/// Call before unmasking `line` at the interrupt controller. RX starts open to drain pending frames.
/// Returns false if there is no MMIO NIC.
pub fn enable_mmio_irq(line: u32) -> bool {
    let mut net = NET.lock();
    if !net.ready || net.notify[0] != 0 || net.dev.base.is_null() {
        return false;
    }
    MMIO_IRQ_BASE.store(net.dev.base as usize, Ordering::Relaxed);
    MMIO_IRQ_LINE.store(line, Ordering::Release);
    net.tx_cb_on = false;
    irqs(&mut net, Q_TX, false);
    net.rx_irq_on = true;
    irqs(&mut net, Q_RX, true);
    net.irq = true;
    IRQ_MODE.store(true, Ordering::Release);
    true
}

/// Interrupt-path hook for the MMIO NIC: `line` is what the interrupt
/// controller reported (PLIC/APLIC source, GIC INTID, IOAPIC GSI). Returns
/// `true` when it is this NIC's line: the device's interrupt is
/// acknowledged (the line is level on PLIC/IOAPIC: unacknowledged it fires
/// again at once) and, for a used-buffer interrupt, the RX gate opened.
/// The caller then wakes whatever drains the ring. Lock-free, bounded.
#[inline]
pub fn mmio_irq(line: u32) -> bool {
    if line != MMIO_IRQ_LINE.load(Ordering::Acquire) {
        return false;
    }
    let base = MMIO_IRQ_BASE.load(Ordering::Relaxed) as *mut u32;
    if base.is_null() {
        return false;
    }
    // SAFETY: the window of the initialised NIC.
    let status = unsafe { mmio_ack_irq(base) };
    MMIO_IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
    // Bit 0: used buffer (RX or TX — a TX completion only interrupts while
    // the TX ring is full, and opening the gate for it costs one ring look).
    if status & 1 != 0 {
        RX_PENDING.store(true, Ordering::Release);
    }
    true
}

pub fn info() {
    let net = NET.lock();
    if !net.ready {
        azos_records::kprintln!("[NET] VirtIO net: not initialized");
        return;
    }
    azos_records::kprintln!(
        "[NET] VirtIO net ready — MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        net.mac[0], net.mac[1], net.mac[2],
        net.mac[3], net.mac[4], net.mac[5]
    );
}

use azos_drv_api::net::{NetError, NetQueue, ETH_FRAME_MAX};

pub struct VirtioNetQueue;

impl NetQueue for VirtioNetQueue {
    #[inline]
    fn post(&self, frame: &[u8]) -> Result<usize, NetError> {
        if frame.is_empty() || frame.len() > TX_BUF_SIZE {
            return Err(NetError::BadLength);
        }
        let len = frame.len();
        match post(frame) {
            Ok(()) => Ok(len),
            Err(()) => {
                if is_ready() && !TX_RESET_DUE.load(Ordering::Relaxed) {
                    Err(NetError::QueueFull)
                } else {
                    Err(NetError::NotReady)
                }
            }
        }
    }

    #[inline]
    fn ring(&self) {
        ring()
    }

    #[inline]
    fn reap_rx(&self, max: usize, f: &mut dyn FnMut(&[u8])) -> usize {
        reap_rx(max, f)
    }

    #[inline]
    fn mac(&self) -> [u8; 6] {
        get_mac()
    }

    #[inline]
    fn is_ready(&self) -> bool {
        is_ready()
    }

    #[inline]
    fn reap_tx(&self) -> Option<u64> {
        reap_tx()
    }

    fn tx_room(&self) -> Option<bool> {
        Some(!TX_STOPPED.load(Ordering::Acquire))
    }
}

#[cfg(all(feature = "pci", target_os = "none"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciNetError {
    /// A NIC (either transport) is already up.
    AlreadyUp,
    /// Not a `1af4:1041` (virtio-net, modern) function.
    NotVirtioNet,
    Bars(super::pci::msix_selftest::SelftestError),
    /// COMMON/NOTIFY/ISR capability missing or not in one mapped BAR.
    NoVirtioCaps,
    Negotiate(super::pci::NegotiateError),
    /// A queue the device offers is smaller than two entries, or has none.
    QueueTooSmall,
    /// The device read back `VIRTIO_PCI_NO_VECTOR` for a queue vector.
    VectorRefused,
    /// No page for a ring.
    NoMemory,
    /// A DMA mapping was refused, or the NIC's domain would not start.
    Dma,
}

/// `VIRTIO_NET_F_MAC` (bit 5): the device config carries the MAC.
#[cfg(all(feature = "pci", target_os = "none"))]
const VIRTIO_NET_F_MAC: u32 = azos_virtio_proto::feature::word(azos_virtio_proto::net::F_MAC, 0);

/// A usable MSI-X route selects interrupt-driven RX on the route's target CPU. Otherwise RX is polled.
/// The MSI-X Enable readback is diagnostic only. A failed enable leaves delivery visibly broken, which the gate canary relies on.
#[cfg(all(feature = "pci", target_os = "none"))]
pub fn init_pci<C, R>(
    cfg: &mut C,
    info: &azos_pci::FunctionInfo,
    window: &mut azos_pci::BarWindow,
    route: &mut R,
) -> Result<(), PciNetError>
where
    C: azos_pci::ConfigSpace,
    R: super::pci::msix_selftest::MsiRoute,
{
    use super::pci::msix_selftest::{settle, Lease};
    let mut lease = Lease::new(route, R::release_quiesced).disarmed_by(&disarm);
    let r = init_pci_on(cfg, info, window, &mut lease);
    settle(&mut lease, cfg, info, r.is_ok());
    r
}

#[cfg(all(feature = "pci", target_os = "none"))]
fn init_pci_on<C, R>(
    cfg: &mut C,
    info: &azos_pci::FunctionInfo,
    window: &mut azos_pci::BarWindow,
    route: &mut super::pci::msix_selftest::Lease<'_, R>,
) -> Result<(), PciNetError>
where
    C: azos_pci::ConfigSpace,
    R: super::pci::msix_selftest::MsiRoute,
{
    use super::pci::msix_selftest::{kernel_bar, map_bars};
    use super::pci::{
        common_cfg_bar, find_virtio_caps, Mmio, VirtioPciDevice, VIRTIO_PCI_NO_VECTOR,
    };

    let mut net = NET.lock();
    if net.ready {
        return Err(PciNetError::AlreadyUp);
    }
    if info.vendor != 0x1af4 || info.device != 0x1041 {
        return Err(PciNetError::NotVirtioNet);
    }

    let bar_base = map_bars(cfg, info, window).map_err(PciNetError::Bars)?;

    let dma = Dma::pci(info.bdf.requester_id());
    map_buffers(&mut net, dma).map_err(|_| PciNetError::Dma)?;

    let msix = info.msix.filter(|m| m.table_size as usize >= NUM_VECTORS);
    let mut irq = msix.is_some() && route.prepare(NUM_VECTORS as u16);
    let mut msix_on = false;
    if let (true, Some(m)) = (irq, msix) {
        let table_base = bar_base.get(m.table_bar as usize).copied().unwrap_or(0);
        if table_base == 0 {
            return Err(PciNetError::Bars(super::pci::msix_selftest::SelftestError::BarAssign));
        }
        let table = kernel_bar(table_base);
        // The message is a DMA write: a translating domain has its say in it, and a refused one leaves the NIC polled.
        irq = azos_pci::program_msix_entries(&table, &m, NUM_VECTORS as u16, |vec| dma.message(route.target(vec)).ok());
        if irq {
            // Read one entry back so a table the device ignores shows up here
            // rather than as silence later.
            let _ = Mmio::read32(&table, m.table_offset as usize);
            azos_pci::msix_set_enable(cfg, info.bdf, &m, true);
            msix_on = azos_pci::msix_is_enabled(cfg, info.bdf, &m);
        }
    }

    let (caps, n) = find_virtio_caps(cfg, info.bdf);
    let common_bar = common_cfg_bar(&caps, n).ok_or(PciNetError::NoVirtioCaps)?;
    let dev_base = bar_base.get(common_bar as usize).copied().unwrap_or(0);
    if dev_base == 0 {
        return Err(PciNetError::NoVirtioCaps);
    }
    let mut dev = VirtioPciDevice::new(kernel_bar(dev_base), &caps, n, common_bar, info.bar_len(common_bar))
        .ok_or(PciNetError::NoVirtioCaps)?;
    if !dev.device_cfg_holds(6) {
        return Err(PciNetError::NoVirtioCaps);
    }
    let want = VIRTIO_NET_F_MAC | if EVENT_IDX_WANTED { VIRTIO_F_EVENT_IDX } else { 0 };
    dev.begin(&azos_time::Timebase, u64::from(want), dma.translated()).map_err(PciNetError::Negotiate)?;
    let ei = dev.driver_features_low() & VIRTIO_F_EVENT_IDX != 0;
    dev.set_msix_config_vector(if irq { VEC_CONFIG } else { VIRTIO_PCI_NO_VECTOR });

    for (qi, vec) in [(0u16, VEC_RX), (1u16, VEC_TX)] {
        let q = if qi == 0 { NUM_RX_BUFS as u16 } else { NUM_TX_BUFS as u16 };
        let vq = if qi == 0 { &mut net.rxq } else { &mut net.txq };
        let (d, a, u) = vq.alloc_rings(q, &dma).map_err(|_| PciNetError::NoMemory)?;
        let v = if irq { vec } else { VIRTIO_PCI_NO_VECTOR };
        let agreed = dev.setup_queue(qi, q, d, a, u, v);
        if agreed < 2 {
            dev.give_up(cfg, info, &azos_time::Timebase);
            return Err(PciNetError::QueueTooSmall);
        }
        if agreed < q && !vq.resize(agreed) {
            dev.give_up(cfg, info, &azos_time::Timebase);
            return Err(PciNetError::QueueTooSmall);
        }
        if irq && dev.queue_msix_vector(qi) != vec {
            dev.give_up(cfg, info, &azos_time::Timebase);
            return Err(PciNetError::VectorRefused);
        }
    }
    let (rx_off, tx_off) = (dev.queue_notify_off_of(0), dev.queue_notify_off_of(1));
    let (Some(rx_at), Some(tx_at)) = (dev.queue_notify_offset(rx_off), dev.queue_notify_offset(tx_off)) else {
        dev.give_up(cfg, info, &azos_time::Timebase);
        return Err(PciNetError::NoVirtioCaps);
    };
    let (notify_rx, notify_tx) = (dev_base + rx_at, dev_base + tx_at);
    net.rxq.event_idx = ei;
    net.txq.event_idx = ei;
    if irq && !TX_IRQ_ALWAYS {
        irqs(&mut net, Q_TX, false);
    }

    let cfg_bar = kernel_bar(dev_base);
    for i in 0..6 {
        net.mac[i] = cfg_bar.read8(dev.device_cfg + i);
    }

    // IRQ mode: the gate stays closed until [`arm_vectors`].
    if irq {
        RX_PENDING.store(false, Ordering::SeqCst);
    }
    // Every buffer is mapped: from here a translating domain refuses the
    // NIC anything else.
    dma.enable().map_err(|_| PciNetError::Dma)?;
    dev.set_driver_ok();

    post_rx_buffers(&mut net);
    unsafe { virtq_notify_pci(notify_rx, 0) };

    net.dev = VirtioDev { base: core::ptr::null_mut(), device_id: VIRTIO_DEV_NET, version: 2 };
    net.notify = [notify_rx, notify_tx];
    net.irq = irq;
    net.pci = Some(dev);
    net.ready = true;
    if irq {
        arm_vectors(core::array::from_fn(|v| route.isr_token(v as u16)));
        IRQ_MODE.store(true, Ordering::Relaxed);
        route.running();
    }

    let mac = net.mac;
    drop(net);
    if irq {
        azos_records::kprintln!(
            "[NET] virtio-net-pci {} mode=irq msix={} vectors={} tokens={},{},{} tx-irq={}",
            info.bdf, if msix_on { "y" } else { "n" }, NUM_VECTORS,
            MSI_TOKEN[0].load(Ordering::Relaxed), MSI_TOKEN[1].load(Ordering::Relaxed),
            MSI_TOKEN[2].load(Ordering::Relaxed),
            if TX_IRQ_ALWAYS { "always" } else { "ring-full" });
    } else {
        azos_records::kprintln!("[NET] virtio-net-pci {} mode=poll (no MSI it may use)",
            info.bdf);
    }
    azos_records::kprintln!(
        "[NET] VirtIO net: MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    );
    Ok(())
}

/// `true` once a virtio-pci NIC's MSI-X vectors are programmed (not for
/// the virtio-mmio line, which [`irq_driven`] also reports).
pub fn msi_armed() -> bool {
    MSI_ARMED.load(Ordering::Acquire)
}

/// `token` goes back to the pool. When it is the NIC's, the NIC no longer answers for any of its vectors, so the next holder is not
/// matched by this one. The vectors of a second NIC this driver refused are not its own.
pub fn disarm(token: u32) {
    if !MSI_ARMED.load(Ordering::Acquire) || MSI_TOKEN.iter().all(|t| t.load(Ordering::Relaxed) != token) {
        return;
    }
    MSI_ARMED.store(false, Ordering::Release);
    for t in &MSI_TOKEN {
        t.store(u32::MAX, Ordering::Relaxed);
    }
}

/// One line with the per-vector MSI counts, `tag` saying when it was taken.
/// Prints nothing unless the NIC is virtio-pci in MSI mode.
pub fn print_msi_counts(tag: &str) {
    if !msi_armed() {
        return;
    }
    let c = msi_counts();
    azos_records::kprintln!("[NET] msix counts ({}): config={} rx={} tx={}", tag, c[0], c[1], c[2]);
}

// TX reclaim against a device simulated in host memory that rewrites what it may write: descriptors and used entries.
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    /// `tx_push` stages frames in the shared `TX_BUFS`.
    static SERIAL: StdMutex<()> = StdMutex::new(());

    fn ready_net() -> NetState {
        let mut net = NetState::zeroed();
        net.txq = Virtq::leaked(NUM_TX_BUFS as u16);
        net.ready = true;
        net
    }

    /// Two frames in flight: `(head, data)` of each, as published.
    fn two_chains(net: &mut NetState) -> [(usize, usize); 2] {
        assert_eq!(tx_push(net, &[0xA5; 60]), Ok(()));
        assert_eq!(tx_push(net, &[0x5A; 60]), Ok(()));
        core::array::from_fn(|i| {
            let (desc, avail, _) = net.txq.rings();
            let head = unsafe { (*avail).ring[i] } as usize;
            (head, unsafe { (*desc.add(head)).next } as usize)
        })
    }

    fn complete(net: &mut NetState, id: usize) {
        net.txq.device_completes(id as u32, 0);
    }

    #[test]
    fn next_rewrite_spares_other_chain() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut net = ready_net();
        let [(a, a_data), (b, b_data)] = two_chains(&mut net);
        unsafe { (*net.txq.rings().0.add(a)).next = b as u16 };
        complete(&mut net, a);
        let _ = tx_reclaim(&mut net);
        assert!(net.txq.in_use(b) && net.txq.in_use(b_data), "the device still owns chain B");
        assert!(!net.txq.in_use(a) && !net.txq.in_use(a_data), "chain A is back");
        assert_eq!(net.txq.free_count() as usize, NUM_TX_BUFS - 2);
        assert!(net.ready);
    }

    #[test]
    fn foreign_completion_latches_queue() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut net = ready_net();
        let [(a, a_data), (b, b_data)] = two_chains(&mut net);
        complete(&mut net, b_data);
        complete(&mut net, a);
        let _ = tx_reclaim(&mut net);
        assert!(!net.ready && !RECOVERY.live(), "a foreign id takes the NIC down");
        assert!(net.txq.in_use(b) && net.txq.in_use(b_data), "a non-head id frees nothing");
        assert!(net.txq.in_use(a) && net.txq.in_use(a_data), "nothing is reclaimed after the latch");

        let mut net = ready_net();
        let [(a, _), _] = two_chains(&mut net);
        complete(&mut net, NUM_TX_BUFS);
        complete(&mut net, a);
        let _ = tx_reclaim(&mut net);
        assert!(!net.ready && net.txq.in_use(a), "an out-of-range id also stops reclaim");

        let mut net = ready_net();
        let [(a, _), (b, b_data)] = two_chains(&mut net);
        complete(&mut net, a);
        complete(&mut net, a);
        let _ = tx_reclaim(&mut net);
        assert!(!net.ready, "a repeated head is a bad completion");
        assert!(net.txq.in_use(b) && net.txq.in_use(b_data));
        assert_eq!(net.txq.free_count() as usize, NUM_TX_BUFS - 2, "chain A is freed once");
    }

    /// A full ring keeps the completion interrupt on until a quarter is free, and finds what completed before it was armed.
    /// Mutant `virtio-net-room-at-once`: one free slot is enough.
    #[test]
    fn full_ring_waits_for_room() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut net = ready_net();
        net.irq = true;
        TX_STOPPED.store(false, Ordering::Relaxed);
        let frames = NUM_TX_BUFS / 2;
        for _ in 0..frames {
            assert_eq!(tx_push(&mut net, &[0xA5; 60]), Ok(()));
        }
        assert_eq!(VirtioNetQueue.tx_room(), Some(true));
        assert_eq!(tx_push(&mut net, &[0xA5; 60]), Err(()));
        assert_eq!(VirtioNetQueue.tx_room(), Some(false));
        let head = |net: &NetState, i: usize| unsafe { (*net.txq.rings().1).ring[i] } as usize;
        let quiet = |net: &NetState| unsafe { (*net.txq.rings().1).flags } & VIRTQ_AVAIL_F_NO_INTERRUPT != 0;
        for i in 0..(frames / 4).max(1) {
            assert_eq!(VirtioNetQueue.tx_room(), Some(false), "{i} frames free wake the senders");
            assert!(!quiet(&net), "nothing will say when the ring drains");
            let id = head(&net, i);
            complete(&mut net, id);
            look_for_room(&mut net);
        }
        assert_eq!(VirtioNetQueue.tx_room(), Some(true));
        assert!(quiet(&net), "every completion interrupts");
    }

    /// A receive the device reports longer than its buffer is cut to the buffer, and a buffer it returns twice or an id past
    /// the ring is lent to nobody.
    ///
    /// **Canary.** `virtio-chain-table-walk-canary`: the poll no longer checks the id against the buffers the device holds,
    /// and the buffer already lent is lent again.
    #[test]
    fn rx_from_a_lying_device() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut net = NetState::zeroed();
        net.rxq = Virtq::leaked(NUM_RX_BUFS as u16);
        net.ready = true;
        post_rx_buffers(&mut net);
        let hdr = net_hdr_size(&net.dev);
        net.rxq.device_completes(0, u32::MAX);
        assert_eq!(rx_pop(&mut net), Some((0, RX_BUF_SIZE - hdr)), "a length past the buffer is cut to it");
        net.rxq.device_completes(0, 64);
        assert_eq!(rx_pop(&mut net), None, "a buffer already lent is not lent again");
        net.rxq.device_completes(NUM_RX_BUFS as u32, 64);
        assert_eq!(rx_pop(&mut net), None, "an id past the ring");
        assert_eq!(net.rxq.bad_completions, 2);
        rx_repost(&mut net, 0);
        net.rxq.device_completes(0, (hdr + 64) as u32);
        assert_eq!(rx_pop(&mut net), Some((0, 64)), "back in the device's hands, the buffer is taken again");
    }

    /// A send that finds the transmit budget spent answers at once and leaves the verdict to `reap_tx` (the poller).
    /// The host has no register file to reset, so the budget is already spent: the verdict is the latch.
    /// Canary `virtio-net-reset-inline-canary`: the sender's call runs the verdict.
    #[test]
    fn reset_left_to_poller() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let _t = crate::clint::VirtualTime::start();
        azos_drv_api::net::set_tx_kick(crate::pci_nic_tests::kick);
        *NET.lock() = ready_net();
        TX_RESET_DUE.store(false, Ordering::Relaxed);
        let now_s = (azos_time::now() / azos_time::TIMER_FREQ.max(1)) as u32;
        for _ in 0..azos_limits::DEVICE_TIMEOUT_RESETS {
            assert_eq!(RECOVERY.timed_out(0, 0, now_s), Verdict::Reset);
            RECOVERY.reset_done(true, 0, 0);
        }
        {
            let mut net = NET.lock();
            assert_eq!(tx_push(&mut net, &[0xA5; 60]), Ok(()));
            net.tx_pending = 0;
            let (t, credit) = look();
            net.watch.published(t, credit);
        }
        let wedged = (0..azos_limits::NET_TX_TIMEOUT_MS as u64 * 1000 / TX_LOOK_US + 2).any(|_| {
            crate::clint::advance_us(TX_LOOK_US);
            tx_reclaim(&mut NET.lock()).is_some()
        });
        assert!(wedged, "a ring that never moves was never declared wedged");

        let kicked = crate::pci_nic_tests::kicks();
        assert_eq!(post(&[0x5A; 60]), Err(()));
        assert_eq!(crate::pci_nic_tests::kicks(), kicked + 1, "the poller was not woken");
        assert!(NET.lock().ready && RECOVERY.live(), "the sender ran the verdict");
        assert_eq!(post(&[0x5A; 60]), Err(()));
        assert_eq!(crate::pci_nic_tests::kicks(), kicked + 1, "a second sender woke the poller again");
        assert!(NET.lock().ready && RECOVERY.live(), "a second sender ran the verdict");
        assert_eq!(VirtioNetQueue.post(&[0x5A; 60]), Err(NetError::NotReady));

        assert_eq!(reap_tx(), None);
        assert!(!NET.lock().ready && RECOVERY.dead(), "the poller did not apply the verdict");
        assert!(!TX_RESET_DUE.load(Ordering::Relaxed));
    }

    /// A frame that comes between the buffers and the tokens is read by the next pass.
    ///
    /// Mutant `net-frame-before-tokens-lost`: the gate stays closed, and the ring is read by nobody.
    #[test]
    fn early_frame_opens_the_gate() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        MSI_ARMED.store(false, Ordering::Release);
        RX_PENDING.store(false, Ordering::SeqCst);
        assert!(!msi_irq(20 + VEC_RX as u32), "no token yet: the interrupt is dropped");
        arm_vectors(core::array::from_fn(|v| 20 + v as u32));
        assert!(RX_PENDING.load(Ordering::Acquire), "nobody reads the frame that came first");
        disarm(20);
    }

    /// A NIC that gave its vectors back answers for none of them.
    ///
    /// Mutation: leave a token in `disarm` (or drop the `MSI_ARMED` store): the old vector is still claimed. Mutant
    /// `net-refused-nic-disarms`: the vectors of a second NIC, refused, take the first one's with them.
    #[test]
    fn disarm_ends_msi_answers() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        for v in 0..NUM_VECTORS {
            MSI_TOKEN[v].store(10 + v as u32, Ordering::Relaxed);
        }
        MSI_ARMED.store(true, Ordering::Release);
        assert!(msi_irq(11), "armed");
        disarm(10 + NUM_VECTORS as u32);
        assert!(msi_irq(11), "another NIC's vector went back");
        disarm(11);
        assert!(!msi_armed());
        for v in 0..NUM_VECTORS {
            assert!(!msi_irq(10 + v as u32), "vector {v} still claimed");
        }
        MSI_ARMED.store(true, Ordering::Release);
        assert!(!msi_irq(11), "a token left behind matches again once armed");
        MSI_ARMED.store(false, Ordering::Release);
    }
}
