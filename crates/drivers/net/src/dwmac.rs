// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Synopsys DesignWare Ethernet QoS MAC (dwmac 4.x/5.x): one DMA channel, one
//! MTL queue, MDIO and the PHY. The VisionFive 2 `gmac0` is [`board`].
//! [`Config::JH7110_GMAC0`] is the DTS (2048-byte FIFOs, threshold DMA, PBL 16,
//! AXI burst 256..32, OSR 15, RGMII-ID, PHY 0). `MAC_VERSION` is checked at init.
//!
//! The JH7110 DMA masters are not coherent. Four 16-byte descriptors share a
//! cache line, so each sits alone in a [`DESC_STRIDE`] line and the channel
//! skips the rest (`DSL`, [`dsl_words`]). Buffers are whole lines. Hand-over
//! is bracketed by [`DmaOps`] syncs.
//!
//! Clocks, resets and the YT8531 delay registers belong to `azos_drv_soc` and
//! a PHY driver. Until then this relies on firmware and the PHY's straps.

use azos_dma::Direction;
use azos_drvkit::{Mmio, Ticks};
use azos_drv_api::net::{NetError, ETH_FRAME_MAX};

/// Register offsets from the window base (`dwmac4.h`, `dwmac4_dma.h`).
pub mod reg {
    pub const MAC_CONFIGURATION: usize = 0x000;
    pub const MAC_PACKET_FILTER: usize = 0x008;
    pub const MAC_Q0_TX_FLOW_CTRL: usize = 0x070;
    pub const MAC_RX_FLOW_CTRL: usize = 0x090;
    pub const MAC_RXQ_CTRL0: usize = 0x0A0;
    pub const MAC_INTERRUPT_ENABLE: usize = 0x0B4;
    pub const MAC_VERSION: usize = 0x110;
    pub const MAC_MDIO_ADDRESS: usize = 0x200;
    pub const MAC_MDIO_DATA: usize = 0x204;
    pub const MAC_ADDRESS0_HIGH: usize = 0x300;
    pub const MAC_ADDRESS0_LOW: usize = 0x304;

    pub const MTL_OPERATION_MODE: usize = 0xC00;
    pub const MTL_TXQ0_OPERATION_MODE: usize = 0xD00;
    pub const MTL_RXQ0_OPERATION_MODE: usize = 0xD30;

    pub const DMA_MODE: usize = 0x1000;
    pub const DMA_SYSBUS_MODE: usize = 0x1004;
    pub const DMA_CH0_CONTROL: usize = 0x1100;
    pub const DMA_CH0_TX_CONTROL: usize = 0x1104;
    pub const DMA_CH0_RX_CONTROL: usize = 0x1108;
    pub const DMA_CH0_TXDESC_HADDR: usize = 0x1110;
    pub const DMA_CH0_TXDESC_LADDR: usize = 0x1114;
    pub const DMA_CH0_RXDESC_HADDR: usize = 0x1118;
    pub const DMA_CH0_RXDESC_LADDR: usize = 0x111C;
    pub const DMA_CH0_TXDESC_TAIL: usize = 0x1120;
    pub const DMA_CH0_RXDESC_TAIL: usize = 0x1128;
    pub const DMA_CH0_TXDESC_LEN: usize = 0x112C;
    pub const DMA_CH0_RXDESC_LEN: usize = 0x1130;
    pub const DMA_CH0_INTR_ENA: usize = 0x1134;
    pub const DMA_CH0_STATUS: usize = 0x1160;

    /// Window the driver touches. The DTS `reg` is 64 KiB; the last register used ends below this.
    pub const WINDOW: usize = 0x2000;
}

/// MAC configuration, filter, queue, version and MDIO bits.
pub mod mac {
    pub const CFG_RE: u32 = 1 << 0;
    pub const CFG_TE: u32 = 1 << 1;
    pub const CFG_DM: u32 = 1 << 13;
    pub const CFG_FES: u32 = 1 << 14;
    pub const CFG_PS: u32 = 1 << 15;
    /// Strip the pad and the FCS of every received frame.
    pub const CFG_CST: u32 = 1 << 21;
    pub const CFG_ACS: u32 = 1 << 20;

    /// Pass every multicast frame; the stack filters IPv6 and mDNS.
    pub const FILTER_PM: u32 = 1 << 4;

    /// RX queue 0 enabled for generic/DCB use.
    pub const RXQ0_DCB: u32 = 2;

    pub const VERSION_SNPS_MASK: u32 = 0xFF;
    /// The first core with the dwmac4 register map (4.00).
    pub const VERSION_MIN: u32 = 0x40;

    pub const MDIO_GB: u32 = 1 << 0;
    pub const MDIO_GOC_SHIFT: u32 = 2;
    pub const MDIO_GOC_WRITE: u32 = 1 << MDIO_GOC_SHIFT;
    pub const MDIO_GOC_READ: u32 = 3 << MDIO_GOC_SHIFT;
    pub const MDIO_CR_SHIFT: u32 = 8;
    pub const MDIO_RDA_SHIFT: u32 = 16;
    pub const MDIO_PA_SHIFT: u32 = 21;
}

/// MTL queue and DMA channel fields.
pub mod dma {
    pub const MODE_SWR: u32 = 1 << 0;

    pub const SYSBUS_FB: u32 = 1 << 0;
    pub const SYSBUS_BLEN_32: u32 = 1 << 4;
    pub const SYSBUS_BLEN_64: u32 = 1 << 5;
    pub const SYSBUS_BLEN_128: u32 = 1 << 6;
    pub const SYSBUS_BLEN_256: u32 = 1 << 7;
    pub const SYSBUS_RD_OSR_SHIFT: u32 = 16;
    pub const SYSBUS_WR_OSR_SHIFT: u32 = 24;

    /// `DMA_CH0_CONTROL.DSL`: words skipped between descriptors.
    pub const CTRL_DSL_SHIFT: u32 = 18;
    pub const CTRL_DSL_MAX: u32 = 7;

    pub const TX_CTRL_ST: u32 = 1 << 0;
    /// Operate on a second frame before the first one's status is written.
    pub const TX_CTRL_OSF: u32 = 1 << 4;
    pub const TX_CTRL_PBL_SHIFT: u32 = 16;

    pub const RX_CTRL_SR: u32 = 1 << 0;
    pub const RX_CTRL_RBSZ_SHIFT: u32 = 1;
    pub const RX_CTRL_RBSZ_MASK: u32 = 0x3FFF << 1;
    pub const RX_CTRL_PBL_SHIFT: u32 = 16;

    /// `DMA_CH0_INTR_ENA` / `DMA_CH0_STATUS`. Summary bits are the 4.10+ positions (normal 15, abnormal 14).
    pub const INT_RI: u32 = 1 << 6;
    pub const INT_RBU: u32 = 1 << 7;
    pub const INT_FBE: u32 = 1 << 12;
    pub const INT_AIS: u32 = 1 << 14;
    pub const INT_NIS: u32 = 1 << 15;
    /// A received frame, the RX ring running dry, a fatal bus error, and the summaries that carry them.
    pub const INT_ENABLED: u32 = INT_RI | INT_RBU | INT_FBE | INT_NIS | INT_AIS;

    /// `MTL_TXQ0_OPERATION_MODE`: queue enabled, threshold mode, 64-byte threshold (`snps,force_thresh_dma_mode`).
    pub const MTL_TXQEN: u32 = 2 << 2;
    pub const MTL_TQS_SHIFT: u32 = 16;
    pub const MTL_RQS_SHIFT: u32 = 20;
}

/// Descriptor word bits (`dwmac4_descs.h`).
pub mod desc {
    /// TX, driver to device: `des2`.
    pub const TDES2_B1_LEN_MASK: u32 = 0x3FFF;
    pub const TDES2_IOC: u32 = 1 << 31;
    /// TX, driver to device: `des3`.
    pub const TDES3_LEN_MASK: u32 = 0x7FFF;
    pub const TDES3_LD: u32 = 1 << 28;
    pub const TDES3_FD: u32 = 1 << 29;
    pub const TDES3_CTXT: u32 = 1 << 30;
    pub const TDES3_OWN: u32 = 1 << 31;
    /// TX write-back: error summary.
    pub const TDES3_ES: u32 = 1 << 15;

    /// RX, driver to device: `des3`.
    pub const RDES3_BUF1V: u32 = 1 << 24;
    pub const RDES3_IOC: u32 = 1 << 30;
    /// RX write-back: `des3`.
    pub const RDES3_LEN_MASK: u32 = 0x7FFF;
    pub const RDES3_ES: u32 = 1 << 15;
    pub const RDES3_LD: u32 = 1 << 28;
    pub const RDES3_FD: u32 = 1 << 29;
    pub const RDES3_CTXT: u32 = 1 << 30;
    pub const RDES3_OWN: u32 = 1 << 31;
}

/// Bytes the hardware reads per descriptor.
pub const DESC_BYTES: usize = 16;
/// One descriptor per cache line (the JH7110's U74 line is 64 bytes).
pub const DESC_STRIDE: usize = 64;
/// One receive buffer: a whole frame (1518, 1522 tagged), a multiple of the cache line and the AXI width.
pub const BUF_SIZE: usize = 1536;
/// RX descriptors (Kconfig `DWMAC_RX_DESCS`). One stays unposted so the tail never equals the head.
pub const RX_N: usize = azos_limits::DWMAC_RX_DESCS as usize;
/// Receive buffers: one per posted descriptor.
pub const RX_BUFS: usize = RX_N - 1;
/// Descriptors per TX ring (Kconfig `DWMAC_TX_DESCS`).
pub const TX_N: usize = azos_limits::DWMAC_TX_DESCS as usize;
/// Frames one [`Dwmac::rx_harvest`] hands out.
pub const RX_BATCH: usize = 16;

/// One descriptor, alone in its cache line.
#[repr(C, align(64))]
pub struct Desc(pub [u32; 4]);

/// One frame buffer, line-aligned.
#[repr(C, align(64))]
pub struct Buf(pub [u8; BUF_SIZE]);

/// Both rings and every buffer. One static in the kernel, one allocation in a test.
#[repr(C, align(64))]
pub struct DmaMem {
    rx_desc: [Desc; RX_N],
    tx_desc: [Desc; TX_N],
    rx_buf: [Buf; RX_BUFS],
    tx_buf: [Buf; TX_N],
}

impl DmaMem {
    pub const fn new() -> Self {
        DmaMem {
            rx_desc: [const { Desc([0; 4]) }; RX_N],
            tx_desc: [const { Desc([0; 4]) }; TX_N],
            rx_buf: [const { Buf([0; BUF_SIZE]) }; RX_BUFS],
            tx_buf: [const { Buf([0; BUF_SIZE]) }; TX_N],
        }
    }
}

/// Words to skip after each descriptor (`DSL`). `None` if `stride` is not a multiple of `bus_bytes`, or the skip exceeds the 3-bit field.
pub const fn dsl_words(stride: usize, bus_bytes: usize) -> Option<u32> {
    if bus_bytes == 0 || stride < DESC_BYTES || (stride - DESC_BYTES) % bus_bytes != 0 {
        return None;
    }
    let words = ((stride - DESC_BYTES) / bus_bytes) as u32;
    if words > dma::CTRL_DSL_MAX { None } else { Some(words) }
}

/// TX words for one frame, device-owned. `des3` (OWN) is last so the caller publishes it after the rest.
pub const fn tx_words(buf_bus: u64, len: usize, ioc: bool) -> [u32; 4] {
    [
        buf_bus as u32,
        (buf_bus >> 32) as u32,
        (len as u32 & desc::TDES2_B1_LEN_MASK) | if ioc { desc::TDES2_IOC } else { 0 },
        desc::TDES3_OWN | desc::TDES3_FD | desc::TDES3_LD | (len as u32 & desc::TDES3_LEN_MASK),
    ]
}

/// RX descriptor words handing a buffer to the device.
pub const fn rx_words(buf_bus: u64) -> [u32; 4] {
    [
        buf_bus as u32,
        (buf_bus >> 32) as u32,
        0,
        desc::RDES3_OWN | desc::RDES3_IOC | desc::RDES3_BUF1V,
    ]
}

/// What the device wrote back into an RX descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxStatus {
    /// Still the device's.
    Device,
    /// A context descriptor (timestamps): nothing to deliver.
    Context,
    /// A frame, or a piece of one.
    Frame { len: usize, first: bool, last: bool, error: bool },
}

/// Decode RX `des3`. The length is the device's, 15 bits wide, and untrusted against [`BUF_SIZE`].
pub const fn rx_status(des3: u32) -> RxStatus {
    if des3 & desc::RDES3_OWN != 0 {
        return RxStatus::Device;
    }
    if des3 & desc::RDES3_CTXT != 0 {
        return RxStatus::Context;
    }
    RxStatus::Frame {
        len: (des3 & desc::RDES3_LEN_MASK) as usize,
        first: des3 & desc::RDES3_FD != 0,
        last: des3 & desc::RDES3_LD != 0,
        error: des3 & desc::RDES3_ES != 0,
    }
}

/// Clause 22 registers and the YT8531 id (`PHY_ID_YT8531` in `motorcomm.c`).
pub mod phy {
    pub const BMCR: u8 = 0;
    pub const BMSR: u8 = 1;
    pub const PHYSID1: u8 = 2;
    pub const PHYSID2: u8 = 3;
    pub const ADVERTISE: u8 = 4;
    pub const LPA: u8 = 5;
    pub const CTRL1000: u8 = 9;
    pub const STAT1000: u8 = 10;

    pub const BMCR_RESET: u16 = 1 << 15;
    pub const BMCR_ANENABLE: u16 = 1 << 12;
    pub const BMCR_ANRESTART: u16 = 1 << 9;
    pub const BMSR_LSTATUS: u16 = 1 << 2;
    pub const BMSR_ANEGCOMPLETE: u16 = 1 << 5;

    /// 10/100 half and full duplex plus the CSMA selector.
    pub const ADVERTISE_ALL_10_100: u16 = 0x01E1;
    pub const ADVERTISE_1000FULL: u16 = 1 << 9;

    pub const ID_YT8531: u32 = 0x4F51_E91B;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Speed {
    M10,
    M100,
    M1000,
}

/// The negotiated link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    pub up: bool,
    pub speed: Speed,
    pub full_duplex: bool,
}

impl Link {
    pub const DOWN: Link = Link { up: false, speed: Speed::M10, full_duplex: false };
}

/// Clause 28/40 resolution: 1000FD, 1000HD, 100FD, 100HD, 10FD, 10HD. `None` if nothing is common.
pub const fn resolve_link(adv: u16, lpa: u16, ctrl1000: u16, stat1000: u16) -> Option<(Speed, bool)> {
    // STAT1000 reports the partner's 1000BASE-T abilities at bits 11:10,
    // CTRL1000 holds ours at bits 9:8.
    let g = ctrl1000 & (stat1000 >> 2);
    if g & (1 << 9) != 0 {
        return Some((Speed::M1000, true));
    }
    if g & (1 << 8) != 0 {
        return Some((Speed::M1000, false));
    }
    let n = adv & lpa;
    if n & (1 << 8) != 0 {
        Some((Speed::M100, true))
    } else if n & (1 << 7) != 0 {
        Some((Speed::M100, false))
    } else if n & (1 << 6) != 0 {
        Some((Speed::M10, true))
    } else if n & (1 << 5) != 0 {
        Some((Speed::M10, false))
    } else {
        None
    }
}

/// `MAC_CONFIGURATION` speed and duplex: GMII is `PS=0`, 100 is `PS=1 FES=1`, 10 is `PS=1 FES=0`.
pub const fn config_bits(speed: Speed, full_duplex: bool) -> u32 {
    let s = match speed {
        Speed::M1000 => 0,
        Speed::M100 => mac::CFG_PS | mac::CFG_FES,
        Speed::M10 => mac::CFG_PS,
    };
    s | if full_duplex { mac::CFG_DM } else { 0 }
}

/// DMA mapping and cache maintenance for a non-coherent master (a no-op when coherent).
pub trait DmaOps: Copy {
    /// Map `len` bytes at the kernel address `ptr`; the bus address.
    fn map(&self, ptr: *const u8, len: usize, dir: Direction) -> Result<u64, ()>;
    /// Start the domain enforcing; after every buffer is mapped.
    fn enable(&self) -> Result<(), ()>;
    /// # Safety
    /// `[ptr, ptr + len)` must be mapped kernel memory.
    unsafe fn sync_for_device(&self, ptr: *const u8, len: usize, dir: Direction);
    /// # Safety
    /// `[ptr, ptr + len)` must be mapped kernel memory.
    unsafe fn sync_for_cpu(&self, ptr: *const u8, len: usize, dir: Direction);
}

impl DmaOps for azos_drv_virtio::virtio::Dma {
    fn map(&self, ptr: *const u8, len: usize, dir: Direction) -> Result<u64, ()> {
        azos_drv_virtio::virtio::Dma::map(self, ptr, len, dir).map_err(|_| ())
    }
    fn enable(&self) -> Result<(), ()> {
        azos_drv_virtio::virtio::Dma::enable(self)
    }
    unsafe fn sync_for_device(&self, ptr: *const u8, len: usize, dir: Direction) {
        unsafe { azos_drv_virtio::virtio::Dma::sync_for_device(self, ptr, len, dir) }
    }
    unsafe fn sync_for_cpu(&self, ptr: *const u8, len: usize, dir: Direction) {
        unsafe { azos_drv_virtio::virtio::Dma::sync_for_cpu(self, ptr, len, dir) }
    }
}

/// Per-board parameters the silicon does not fix.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// MDIO address of the PHY.
    pub phy_addr: u8,
    /// Used when the firmware left no valid station address in the MAC.
    pub fallback_mac: [u8; 6],
    /// AXI data width in bytes, for `DSL`.
    pub axi_bus_bytes: usize,
    /// `MAC_MDIO_ADDRESS.CR`. 7 divides by 324, so MDC stays under 2.5 MHz up to an 800 MHz CSR clock.
    pub mdio_cr: u32,
    pub rx_fifo: u32,
    pub tx_fifo: u32,
    pub txpbl: u32,
    pub rxpbl: u32,
    pub axi_wr_osr: u32,
    pub axi_rd_osr: u32,
    /// How long `init` waits for the first link-up, in microseconds.
    pub link_wait_us: u64,
}

impl Config {
    /// JH7110 `gmac0`. The fallback MAC is locally administered and shared by every board.
    pub const JH7110_GMAC0: Config = Config {
        phy_addr: 0,
        fallback_mac: [0x02, 0x41, 0x7A, 0x4F, 0x53, 0x01],
        axi_bus_bytes: 8,
        mdio_cr: 7,
        rx_fifo: 2048,
        tx_fifo: 2048,
        txpbl: 16,
        rxpbl: 16,
        axi_wr_osr: 15,
        axi_rd_osr: 15,
        link_wait_us: 2_500_000,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// `MAC_VERSION` is not a dwmac4/5 core (the value read is attached).
    UnsupportedCore(u32),
    /// The DMA soft reset did not finish (on RGMII, usually a missing PHY RX clock).
    ResetTimeout,
    /// The MDIO busy bit did not clear.
    MdioTimeout,
    /// Nothing answers at the PHY address.
    NoPhy,
    /// A PHY other than the YT8531 answers (its ID attached).
    UnknownPhy(u32),
    /// The PHY's reset bit did not clear.
    PhyResetTimeout,
    /// A ring or buffer was refused by the DMA domain.
    DmaMap,
    /// The stride/bus-width pair cannot be expressed in `DSL`.
    BadStride,
}

/// Counters, for the link-change log line.
#[derive(Clone, Copy, Default, Debug)]
pub struct Stats {
    pub tx_frames: u64,
    pub rx_frames: u64,
    /// The device flagged the frame (TX error summary, RX error summary).
    pub tx_errors: u64,
    pub rx_errors: u64,
    /// RX descriptors dropped without delivery: spanning buffers, runts.
    pub rx_dropped: u64,
}

/// What an interrupt found, after acknowledging it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct IrqCause {
    /// A frame arrived, or the RX ring ran dry: look at the ring.
    pub rx: bool,
    /// The bus faulted: the channel has stopped.
    pub fatal: bool,
}

/// Acknowledge channel 0 (write-1-to-clear). Only `DMA_CH0_STATUS`, so no lock against the ring thread.
pub fn irq_ack<M: Mmio>(hw: &M) -> IrqCause {
    let st = hw.read32(reg::DMA_CH0_STATUS);
    let handled = st & dma::INT_ENABLED;
    if handled != 0 {
        hw.write32(reg::DMA_CH0_STATUS, handled);
    }
    IrqCause {
        rx: st & (dma::INT_RI | dma::INT_RBU) != 0,
        fatal: st & dma::INT_FBE != 0,
    }
}

/// One MAC and its rings. Not locked: [`board`] holds the lock, and [`irq_ack`] runs without it.
pub struct Dwmac<M: Mmio, T: Ticks, D: DmaOps> {
    hw: M,
    clock: T,
    dma: D,
    cfg: Config,
    mem: *mut DmaMem,
    rx_desc_bus: u64,
    tx_desc_bus: u64,
    rx_buf_bus: u64,
    tx_buf_bus: u64,
    mac: [u8; 6],
    link: Link,
    last_link_us: u64,
    /// Producer index and count of the TX ring: `tx_tail` is the oldest frame
    /// the device may still own.
    tx_head: usize,
    tx_tail: usize,
    tx_inflight: usize,
    tx_unannounced: bool,
    /// Next RX descriptor the device fills, and the first one not posted
    /// (the tail pointer). The posted descriptors are `rx_next..rx_post`,
    /// always `RX_N - 1` of them.
    rx_next: usize,
    rx_post: usize,
    /// Which buffer each posted descriptor carries. Descriptors must be
    /// posted in ring order, so a buffer returns to whichever descriptor is
    /// next, not to the one it came out of.
    rx_buf_of: [u8; RX_N],
    /// Dropping the rest of a frame that spilled over its first buffer.
    rx_skipping: bool,
    stats: Stats,
}

// SAFETY: `mem` points at the `DmaMem` the owner of the `Dwmac` was given
// exclusively for its lifetime.
unsafe impl<M: Mmio + Send, T: Ticks + Send, D: DmaOps + Send> Send for Dwmac<M, T, D> {}

/// MDC is idle between frames; give a transaction this long.
const MDIO_TIMEOUT_US: u64 = 10_000;
const SOFT_RESET_TIMEOUT_US: u64 = 10_000;
const PHY_RESET_TIMEOUT_US: u64 = 500_000;
/// How often a quiet receive path looks at the PHY.
pub const LINK_POLL_US: u64 = 500_000;

impl<M: Mmio, T: Ticks, D: DmaOps> Dwmac<M, T, D> {
    /// Bring the MAC, DMA channel and PHY up. `mem` must stay valid and unaliased for the driver's life.
    pub fn init(hw: M, clock: T, dma: D, cfg: Config, mem: *mut DmaMem) -> Result<Self, Error> {
        let version = hw.read32(reg::MAC_VERSION);
        if version & mac::VERSION_SNPS_MASK < mac::VERSION_MIN {
            return Err(Error::UnsupportedCore(version));
        }
        let dsl = dsl_words(DESC_STRIDE, cfg.axi_bus_bytes).ok_or(Error::BadStride)?;

        // Firmware station address, before the reset clears it.
        let fw_mac = Self::read_mac(&hw);
        let mac = if fw_mac != [0; 6] && fw_mac[0] & 1 == 0 { fw_mac } else { cfg.fallback_mac };

        // SAFETY: `mem` is valid (caller contract); only addresses are taken.
        let (rx_desc, tx_desc, rx_buf, tx_buf) = unsafe {
            (
                core::ptr::addr_of!((*mem).rx_desc) as *const u8,
                core::ptr::addr_of!((*mem).tx_desc) as *const u8,
                core::ptr::addr_of!((*mem).rx_buf) as *const u8,
                core::ptr::addr_of!((*mem).tx_buf) as *const u8,
            )
        };
        let map = |p: *const u8, len: usize, dir: Direction| dma.map(p, len, dir).map_err(|_| Error::DmaMap);
        let rx_desc_bus = map(rx_desc, RX_N * DESC_STRIDE, Direction::Bidirectional)?;
        let tx_desc_bus = map(tx_desc, TX_N * DESC_STRIDE, Direction::Bidirectional)?;
        let rx_buf_bus = map(rx_buf, RX_BUFS * BUF_SIZE, Direction::FromDevice)?;
        let tx_buf_bus = map(tx_buf, TX_N * BUF_SIZE, Direction::ToDevice)?;
        dma.enable().map_err(|_| Error::DmaMap)?;

        let mut d = Dwmac {
            hw,
            clock,
            dma,
            cfg,
            mem,
            rx_desc_bus,
            tx_desc_bus,
            rx_buf_bus,
            tx_buf_bus,
            mac,
            link: Link::DOWN,
            last_link_us: 0,
            tx_head: 0,
            tx_tail: 0,
            tx_inflight: 0,
            tx_unannounced: false,
            rx_next: 0,
            rx_post: 0,
            rx_buf_of: [0; RX_N],
            rx_skipping: false,
            stats: Stats::default(),
        };
        d.soft_reset()?;
        d.program_mac();
        d.program_mtl();
        d.program_dma(dsl);
        d.post_all_rx();
        d.phy_start()?;
        d.start_dma();
        d.wait_link(cfg.link_wait_us);
        Ok(d)
    }

    fn read_mac(hw: &M) -> [u8; 6] {
        let hi = hw.read32(reg::MAC_ADDRESS0_HIGH);
        let lo = hw.read32(reg::MAC_ADDRESS0_LOW);
        [lo as u8, (lo >> 8) as u8, (lo >> 16) as u8, (lo >> 24) as u8, hi as u8, (hi >> 8) as u8]
    }

    fn wait_clear(&self, off: usize, mask: u32, timeout_us: u64) -> bool {
        self.clock.wait_us(timeout_us, || self.hw.read32(off) & mask == 0)
    }

    fn soft_reset(&mut self) -> Result<(), Error> {
        self.hw.write32(reg::DMA_MODE, dma::MODE_SWR);
        if self.wait_clear(reg::DMA_MODE, dma::MODE_SWR, SOFT_RESET_TIMEOUT_US) {
            Ok(())
        } else {
            Err(Error::ResetTimeout)
        }
    }

    /// Station address and filters. Transmit and receive stay off until the link is up.
    fn program_mac(&mut self) {
        let m = self.mac;
        self.hw.write32(reg::MAC_ADDRESS0_HIGH, (1 << 31) | (m[4] as u32) | (m[5] as u32) << 8);
        self.hw.write32(
            reg::MAC_ADDRESS0_LOW,
            (m[0] as u32) | (m[1] as u32) << 8 | (m[2] as u32) << 16 | (m[3] as u32) << 24,
        );
        self.hw.write32(reg::MAC_PACKET_FILTER, mac::FILTER_PM);
        self.hw.write32(reg::MAC_Q0_TX_FLOW_CTRL, 0);
        self.hw.write32(reg::MAC_RX_FLOW_CTRL, 0);
        self.hw.write32(reg::MAC_RXQ_CTRL0, mac::RXQ0_DCB);
        self.hw.write32(reg::MAC_INTERRUPT_ENABLE, 0);
        self.hw.write32(reg::MAC_CONFIGURATION, mac::CFG_CST | mac::CFG_ACS);
    }

    /// One TX queue and one RX queue, 64-byte threshold (`snps,force_thresh_dma_mode`), FIFOs from the DTS depths.
    fn program_mtl(&mut self) {
        self.hw.write32(reg::MTL_OPERATION_MODE, 0);
        let tqs = (self.cfg.tx_fifo / 256).saturating_sub(1);
        let rqs = (self.cfg.rx_fifo / 256).saturating_sub(1);
        self.hw.write32(reg::MTL_TXQ0_OPERATION_MODE, dma::MTL_TXQEN | (tqs << dma::MTL_TQS_SHIFT));
        self.hw.write32(reg::MTL_RXQ0_OPERATION_MODE, rqs << dma::MTL_RQS_SHIFT);
    }

    fn program_dma(&mut self, dsl: u32) {
        let c = &self.cfg;
        self.hw.write32(
            reg::DMA_SYSBUS_MODE,
            dma::SYSBUS_FB
                | dma::SYSBUS_BLEN_256
                | dma::SYSBUS_BLEN_128
                | dma::SYSBUS_BLEN_64
                | dma::SYSBUS_BLEN_32
                | (c.axi_rd_osr << dma::SYSBUS_RD_OSR_SHIFT)
                | (c.axi_wr_osr << dma::SYSBUS_WR_OSR_SHIFT),
        );
        self.hw.write32(reg::DMA_CH0_CONTROL, dsl << dma::CTRL_DSL_SHIFT);
        self.hw.write32(reg::DMA_CH0_TX_CONTROL, dma::TX_CTRL_OSF | (c.txpbl << dma::TX_CTRL_PBL_SHIFT));
        self.hw.write32(
            reg::DMA_CH0_RX_CONTROL,
            ((BUF_SIZE as u32) << dma::RX_CTRL_RBSZ_SHIFT & dma::RX_CTRL_RBSZ_MASK)
                | (c.rxpbl << dma::RX_CTRL_PBL_SHIFT),
        );
        self.hw.write32(reg::DMA_CH0_TXDESC_HADDR, (self.tx_desc_bus >> 32) as u32);
        self.hw.write32(reg::DMA_CH0_TXDESC_LADDR, self.tx_desc_bus as u32);
        self.hw.write32(reg::DMA_CH0_RXDESC_HADDR, (self.rx_desc_bus >> 32) as u32);
        self.hw.write32(reg::DMA_CH0_RXDESC_LADDR, self.rx_desc_bus as u32);
        self.hw.write32(reg::DMA_CH0_TXDESC_LEN, TX_N as u32 - 1);
        self.hw.write32(reg::DMA_CH0_RXDESC_LEN, RX_N as u32 - 1);
        self.hw.write32(reg::DMA_CH0_TXDESC_TAIL, self.tx_desc_bus as u32);
    }

    fn start_dma(&mut self) {
        let tx = self.hw.read32(reg::DMA_CH0_TX_CONTROL);
        self.hw.write32(reg::DMA_CH0_TX_CONTROL, tx | dma::TX_CTRL_ST);
        let rx = self.hw.read32(reg::DMA_CH0_RX_CONTROL);
        self.hw.write32(reg::DMA_CH0_RX_CONTROL, rx | dma::RX_CTRL_SR);
        self.hw.write32(reg::DMA_CH0_STATUS, !0);
        self.hw.write32(reg::DMA_CH0_INTR_ENA, dma::INT_ENABLED);
    }

    fn rx_desc(&self, i: usize) -> *mut Desc {
        debug_assert!(i < RX_N);
        // SAFETY: `i` is in range; the pointer is into `mem`.
        unsafe { core::ptr::addr_of_mut!((*self.mem).rx_desc[i]) }
    }
    fn tx_desc(&self, i: usize) -> *mut Desc {
        debug_assert!(i < TX_N);
        // SAFETY: as `rx_desc`.
        unsafe { core::ptr::addr_of_mut!((*self.mem).tx_desc[i]) }
    }
    fn rx_buf(&self, i: usize) -> *mut u8 {
        // SAFETY: as `rx_desc`.
        unsafe { core::ptr::addr_of_mut!((*self.mem).rx_buf[i]) as *mut u8 }
    }
    fn tx_buf(&self, i: usize) -> *mut u8 {
        // SAFETY: as `rx_desc`.
        unsafe { core::ptr::addr_of_mut!((*self.mem).tx_buf[i]) as *mut u8 }
    }

    /// Write `w` with `des3` (OWN) last. `dma_wmb` is the device's order; `fence(Release)` is only `dmb ish` on aarch64.
    fn publish(&self, d: *mut Desc, w: [u32; 4]) {
        let p = d as *mut u32;
        // SAFETY: `d` is a descriptor of `mem`.
        unsafe {
            core::ptr::write_volatile(p, w[0]);
            core::ptr::write_volatile(p.add(1), w[1]);
            core::ptr::write_volatile(p.add(2), w[2]);
            azos_dma::order::dma_wmb();
            core::ptr::write_volatile(p.add(3), w[3]);
            self.dma.sync_for_device(d as *const u8, DESC_STRIDE, Direction::Bidirectional);
        }
    }

    /// `des3` after taking the line back. Callers test OWN, then read the write-back; `dma_rmb` orders that.
    fn des3(&self, d: *mut Desc) -> u32 {
        // SAFETY: `d` is a descriptor of `mem`.
        let d3 = unsafe {
            self.dma.sync_for_cpu(d as *const u8, DESC_STRIDE, Direction::Bidirectional);
            core::ptr::read_volatile((d as *const u32).add(3))
        };
        azos_dma::order::dma_rmb();
        d3
    }

    fn rx_give(&mut self, desc: usize, buf: usize) {
        self.rx_buf_of[desc] = buf as u8;
        // SAFETY: buffer `buf` is in `mem`.
        unsafe { self.dma.sync_for_device(self.rx_buf(buf), BUF_SIZE, Direction::FromDevice) };
        self.publish(self.rx_desc(desc), rx_words(self.rx_buf_bus + (buf * BUF_SIZE) as u64));
    }

    /// At start: every buffer posted, one descriptor short of the ring.
    fn post_all_rx(&mut self) {
        for i in 0..RX_BUFS {
            self.rx_give(i, i);
        }
        self.rx_next = 0;
        self.rx_post = RX_BUFS;
        self.announce_rx();
    }

    /// The tail write is the doorbell: `io_wmb` orders the descriptors before it.
    fn announce_rx(&self) {
        azos_dma::order::io_wmb();
        let tail = self.rx_desc_bus + (self.rx_post * DESC_STRIDE) as u64;
        self.hw.write32(reg::DMA_CH0_RXDESC_TAIL, tail as u32);
    }

    /// Up to `out.len()` frames, in order. Each entry is `(descriptor, length)`; the bytes stay valid until [`Self::rx_release`].
    /// Returns `(frames, descriptors)` — the second includes drops and is what `rx_release` consumes.
    /// The status word is untrusted: only one whole, error-free buffer of at least a header is delivered, length clamped to the buffer.
    pub fn rx_harvest(&mut self, out: &mut [(u16, u16)]) -> (usize, usize) {
        let mut frames = 0;
        let mut used = 0;
        while frames < out.len() && used < RX_BUFS {
            let d = (self.rx_next + used) % RX_N;
            match rx_status(self.des3(self.rx_desc(d))) {
                RxStatus::Device => break,
                RxStatus::Context => {}
                RxStatus::Frame { len, first, last, error } => {
                    if self.rx_skipping || !(first && last) {
                        // A frame that did not fit one buffer, and the rest of it.
                        self.stats.rx_dropped += 1;
                        self.rx_skipping = !last;
                    } else if error {
                        self.stats.rx_errors += 1;
                    } else if len < 14 {
                        self.stats.rx_dropped += 1;
                    } else {
                        let len = len.min(BUF_SIZE);
                        let buf = self.rx_buf_of[d] as usize;
                        // SAFETY: buffer `buf` is in `mem`.
                        unsafe { self.dma.sync_for_cpu(self.rx_buf(buf), len, Direction::FromDevice) };
                        out[frames] = (d as u16, len as u16);
                        frames += 1;
                        self.stats.rx_frames += 1;
                    }
                }
            }
            used += 1;
        }
        self.rx_next = (self.rx_next + used) % RX_N;
        (frames, used)
    }

    /// The bytes of a harvested frame.
    pub fn rx_frame(&self, desc: u16, len: u16) -> &[u8] {
        let buf = self.rx_buf_of[desc as usize] as usize;
        // SAFETY: `desc`/`len` came from `rx_harvest`: the buffer is in `mem` and stays the CPU's until `rx_release`.
        unsafe { core::slice::from_raw_parts(self.rx_buf(buf), len as usize) }
    }

    /// The descriptor the next harvest starts at.
    pub fn rx_first(&self) -> usize {
        self.rx_next
    }

    /// Hand the `used` descriptors from `first` back, in ring order on the next free slots, one tail write.
    pub fn rx_release(&mut self, first: usize, used: usize) {
        for k in 0..used {
            let buf = self.rx_buf_of[(first + k) % RX_N] as usize;
            self.rx_give(self.rx_post, buf);
            self.rx_post = (self.rx_post + 1) % RX_N;
        }
        if used != 0 {
            self.announce_rx();
        }
    }

    /// Whether the next RX descriptor holds something. No state change.
    pub fn rx_ready(&self) -> bool {
        rx_status(self.des3(self.rx_desc(self.rx_next))) != RxStatus::Device
    }

    fn tx_reclaim(&mut self) {
        while self.tx_inflight > 0 {
            let d3 = self.des3(self.tx_desc(self.tx_tail));
            if d3 & desc::TDES3_OWN != 0 {
                break;
            }
            if d3 & desc::TDES3_ES != 0 {
                self.stats.tx_errors += 1;
            }
            self.tx_tail = (self.tx_tail + 1) % TX_N;
            self.tx_inflight -= 1;
        }
    }

    /// Queue `frame` (a whole Ethernet frame without FCS) for transmission.
    pub fn post(&mut self, frame: &[u8]) -> Result<usize, NetError> {
        if !self.link.up {
            return Err(NetError::NotReady);
        }
        if frame.is_empty() || frame.len() > ETH_FRAME_MAX {
            return Err(NetError::BadLength);
        }
        // One slot stays empty: the device reads head == tail as idle.
        if self.tx_inflight >= TX_N - 1 {
            self.tx_reclaim();
            if self.tx_inflight >= TX_N - 1 {
                return Err(NetError::QueueFull);
            }
        }
        let i = self.tx_head;
        let buf = self.tx_buf(i);
        // SAFETY: buffer `i` is in `mem`, the device is done with it (reclaimed or never used), and `frame.len() <= BUF_SIZE`.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), buf, frame.len());
            self.dma.sync_for_device(buf, frame.len(), Direction::ToDevice);
        }
        let bus = self.tx_buf_bus + (i * BUF_SIZE) as u64;
        self.publish(self.tx_desc(i), tx_words(bus, frame.len(), false));
        self.tx_head = (i + 1) % TX_N;
        self.tx_inflight += 1;
        self.stats.tx_frames += 1;
        self.tx_unannounced = true;
        Ok(frame.len())
    }

    /// Announce everything [`Self::post`] queued with one tail write.
    pub fn ring(&mut self) {
        if self.tx_unannounced {
            azos_dma::order::io_wmb();
            let tail = self.tx_desc_bus + (self.tx_head * DESC_STRIDE) as u64;
            self.hw.write32(reg::DMA_CH0_TXDESC_TAIL, tail as u32);
            self.tx_unannounced = false;
        }
    }

    fn mdio_op(&self, reg: u8, goc: u32, data: Option<u16>) -> Result<u32, Error> {
        if !self.wait_clear(reg::MAC_MDIO_ADDRESS, mac::MDIO_GB, MDIO_TIMEOUT_US) {
            return Err(Error::MdioTimeout);
        }
        if let Some(v) = data {
            self.hw.write32(reg::MAC_MDIO_DATA, v as u32);
        }
        self.hw.write32(
            reg::MAC_MDIO_ADDRESS,
            (self.cfg.phy_addr as u32) << mac::MDIO_PA_SHIFT
                | (reg as u32) << mac::MDIO_RDA_SHIFT
                | self.cfg.mdio_cr << mac::MDIO_CR_SHIFT
                | goc
                | mac::MDIO_GB,
        );
        if !self.wait_clear(reg::MAC_MDIO_ADDRESS, mac::MDIO_GB, MDIO_TIMEOUT_US) {
            return Err(Error::MdioTimeout);
        }
        Ok(self.hw.read32(reg::MAC_MDIO_DATA))
    }

    /// Clause 22 read of PHY register `r`.
    pub fn mdio_read(&self, r: u8) -> Result<u16, Error> {
        self.mdio_op(r, mac::MDIO_GOC_READ, None).map(|v| v as u16)
    }

    /// Clause 22 write of PHY register `r`.
    pub fn mdio_write(&self, r: u8, v: u16) -> Result<(), Error> {
        self.mdio_op(r, mac::MDIO_GOC_WRITE, Some(v)).map(|_| ())
    }

    /// Reset the PHY and advertise every speed it shares with us.
    fn phy_start(&mut self) -> Result<(), Error> {
        let id1 = self.mdio_read(phy::PHYSID1)? as u32;
        let id2 = self.mdio_read(phy::PHYSID2)? as u32;
        let id = id1 << 16 | id2;
        if id1 == 0xFFFF || id1 == 0 && id2 == 0 {
            return Err(Error::NoPhy);
        }
        if id != phy::ID_YT8531 {
            return Err(Error::UnknownPhy(id));
        }
        self.mdio_write(phy::BMCR, phy::BMCR_RESET)?;
        let t0 = self.clock.now_us();
        while self.mdio_read(phy::BMCR)? & phy::BMCR_RESET != 0 {
            if self.clock.now_us().wrapping_sub(t0) > PHY_RESET_TIMEOUT_US {
                return Err(Error::PhyResetTimeout);
            }
        }
        self.mdio_write(phy::ADVERTISE, phy::ADVERTISE_ALL_10_100)?;
        self.mdio_write(phy::CTRL1000, phy::ADVERTISE_1000FULL)?;
        self.mdio_write(phy::BMCR, phy::BMCR_ANENABLE | phy::BMCR_ANRESTART)
    }

    /// Read the PHY and program the MAC to match. The link, if it changed.
    pub fn link_update(&mut self) -> Option<Link> {
        let now = self.phy_link().unwrap_or(Link::DOWN);
        if now == self.link {
            return None;
        }
        self.apply_link(now);
        self.link = now;
        Some(now)
    }

    fn phy_link(&self) -> Result<Link, Error> {
        // Link status latches low: the first read is a drop since last time, the second is present.
        let _ = self.mdio_read(phy::BMSR)?;
        let bmsr = self.mdio_read(phy::BMSR)?;
        if bmsr & phy::BMSR_LSTATUS == 0 || bmsr & phy::BMSR_ANEGCOMPLETE == 0 {
            return Ok(Link::DOWN);
        }
        let adv = self.mdio_read(phy::ADVERTISE)?;
        let lpa = self.mdio_read(phy::LPA)?;
        let ctrl = self.mdio_read(phy::CTRL1000)?;
        let stat = self.mdio_read(phy::STAT1000)?;
        Ok(match resolve_link(adv, lpa, ctrl, stat) {
            Some((speed, full_duplex)) => Link { up: true, speed, full_duplex },
            None => Link::DOWN,
        })
    }

    fn apply_link(&mut self, l: Link) {
        let mut c = self.hw.read32(reg::MAC_CONFIGURATION);
        c &= !(mac::CFG_PS | mac::CFG_FES | mac::CFG_DM | mac::CFG_TE | mac::CFG_RE);
        c |= config_bits(l.speed, l.full_duplex);
        self.hw.write32(reg::MAC_CONFIGURATION, c);
        if l.up {
            self.hw.write32(reg::MAC_CONFIGURATION, c | mac::CFG_TE | mac::CFG_RE);
        }
    }

    fn wait_link(&mut self, budget_us: u64) {
        let t0 = self.clock.now_us();
        loop {
            self.link_update();
            if self.link.up || self.clock.now_us().wrapping_sub(t0) >= budget_us {
                break;
            }
        }
        self.last_link_us = self.clock.now_us();
    }

    /// When the ring is empty: poll the PHY at most every [`LINK_POLL_US`]. The link, if it changed.
    pub fn link_poll(&mut self) -> Option<Link> {
        let now = self.clock.now_us();
        if now.wrapping_sub(self.last_link_us) < LINK_POLL_US {
            return None;
        }
        self.last_link_us = now;
        self.link_update()
    }

    pub fn link(&self) -> Link {
        self.link
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }
}

/// VF2 `gmac0` statics, interrupt hook and [`NetQueue`]. Board-only: the rings are ~75 KiB of `.bss`.
#[cfg(feature = "starfive")]
pub mod board {
    use super::*;
    use azos_drv_api::net::NetQueue;
    use azos_drv_virtio::virtio::Dma;
    use azos_drvkit::Window;
    use azos_sync::SpinLock;
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

    /// The `gmac0` window the device tree's node gives ([`init`]).
    static BASE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

    #[inline(always)]
    fn registers() -> Window {
        // SAFETY: the kernel mapped `[BASE, BASE + reg::WINDOW)` before
        // `init` stored it; nothing calls this before `READY`.
        unsafe { Window::new(BASE.load(Ordering::Relaxed)) }
    }

    use azos_time::Timebase as Clock;

    struct Mem(UnsafeCell<DmaMem>);
    // SAFETY: handed to exactly one `Dwmac` by `init`, under `STATE`'s lock.
    unsafe impl Sync for Mem {}
    static MEM: Mem = Mem(UnsafeCell::new(DmaMem::new()));

    static STATE: SpinLock<Option<Dwmac<Window, Clock, Dma>>> = SpinLock::new(None);
    static READY: AtomicBool = AtomicBool::new(false);
    /// The PLIC source `enable_irq` armed; `u32::MAX` while polled.
    static IRQ_LINE: AtomicU32 = AtomicU32::new(u32::MAX);
    /// RX interrupt or ring-dry since the last empty drain. Interrupt mode only.
    static RX_PENDING: AtomicBool = AtomicBool::new(true);
    /// Fatal bus error: set in the interrupt, reported by the next drain (no printing there).
    static FATAL: AtomicBool = AtomicBool::new(false);

    /// Bring up the MAC at `base` (mapped for at least `reg::WINDOW`). Clocks and resets must already run; a non-dwmac window is refused.
    pub fn init(base: usize, cfg: Config) -> Result<(), Error> {
        let mut st = STATE.lock();
        if st.is_some() {
            return Ok(());
        }
        BASE.store(base, Ordering::Relaxed);
        let dev = Dwmac::init(registers(), Clock, Dma::mmio(base), cfg, MEM.0.get())?;
        let (mac, link) = (dev.mac(), dev.link());
        *st = Some(dev);
        READY.store(true, Ordering::Release);
        azos_records::kprintln!(
            "[ETH] dwmac gmac0 @ {:#x}: MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, link {}",
            base, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], link_str(link)
        );
        Ok(())
    }

    fn link_str(l: Link) -> &'static str {
        match (l.up, l.speed, l.full_duplex) {
            (false, _, _) => "down",
            (true, Speed::M1000, true) => "up 1000 full",
            (true, Speed::M1000, false) => "up 1000 half",
            (true, Speed::M100, true) => "up 100 full",
            (true, Speed::M100, false) => "up 100 half",
            (true, Speed::M10, true) => "up 10 full",
            (true, Speed::M10, false) => "up 10 half",
        }
    }

    /// Arm PLIC source `line` before it is unmasked. `false` when there is no NIC.
    pub fn enable_irq(line: u32) -> bool {
        if !READY.load(Ordering::Acquire) {
            return false;
        }
        IRQ_LINE.store(line, Ordering::Release);
        true
    }

    /// Whether the receive path is woken by interrupts.
    #[inline]
    pub fn irq_driven() -> bool {
        IRQ_LINE.load(Ordering::Acquire) != u32::MAX
    }

    /// `true` when `line` is this NIC: acknowledged, RX gate open. Lock-free.
    #[inline]
    pub fn irq(line: u32) -> bool {
        if line != IRQ_LINE.load(Ordering::Acquire) {
            return false;
        }
        let cause = irq_ack(&registers());
        if cause.rx {
            RX_PENDING.store(true, Ordering::Release);
        }
        if cause.fatal {
            FATAL.store(true, Ordering::Relaxed);
        }
        true
    }

    /// Next PHY poll, in microseconds. The receive path tests this without the lock.
    static NEXT_LINK_US: AtomicU64 = AtomicU64::new(0);

    fn poll_link_if_due() {
        let now = Clock.now_us();
        if now < NEXT_LINK_US.load(Ordering::Relaxed) {
            return;
        }
        NEXT_LINK_US.store(now + LINK_POLL_US, Ordering::Relaxed);
        if let Some(d) = STATE.lock().as_mut() {
            if let Some(l) = d.link_poll() {
                report(l, d.stats());
            }
        }
    }

    fn report(l: Link, s: Stats) {
        azos_records::kprintln!(
            "[ETH] link {} (tx {} err {}, rx {} err {} drop {})",
            link_str(l), s.tx_frames, s.tx_errors, s.rx_frames, s.rx_errors, s.rx_dropped
        );
    }

    /// The `NetQueue` face; zero-sized, every method forwards to the static.
    pub struct DwmacNetQueue;

    impl NetQueue for DwmacNetQueue {
        #[inline]
        fn post(&self, frame: &[u8]) -> Result<usize, NetError> {
            match STATE.lock().as_mut() {
                Some(d) => d.post(frame),
                None => Err(NetError::NotReady),
            }
        }

        #[inline]
        fn ring(&self) {
            if let Some(d) = STATE.lock().as_mut() {
                d.ring();
            }
        }

        #[inline]
        fn mac(&self) -> [u8; 6] {
            STATE.lock().as_ref().map_or([0; 6], |d| d.mac())
        }

        #[inline]
        fn is_ready(&self) -> bool {
            READY.load(Ordering::Acquire)
        }

        /// One lock to harvest, none while `f` runs, one to release. One consumer: overlapping drains would release out of order.
        fn reap_rx(&self, max: usize, f: &mut dyn FnMut(&[u8])) -> usize {
            if irq_driven() && !RX_PENDING.load(Ordering::Acquire) {
                poll_link_if_due();
                return 0;
            }
            let mut got = [(0u16, 0u16); RX_BATCH];
            let mut views = [(core::ptr::null::<u8>(), 0usize); RX_BATCH];
            let (first, frames, used) = {
                let mut st = STATE.lock();
                let Some(d) = st.as_mut() else { return 0 };
                let first = d.rx_first();
                let (frames, used) = d.rx_harvest(&mut got[..max.min(RX_BATCH)]);
                for (v, &(desc, len)) in views.iter_mut().zip(&got[..frames]) {
                    let b = d.rx_frame(desc, len);
                    *v = (b.as_ptr(), b.len());
                }
                if used == 0 {
                    if irq_driven() {
                        // Close the gate, then look again so a frame that landed in between is not lost.
                        RX_PENDING.store(false, Ordering::SeqCst);
                        if d.rx_ready() {
                            RX_PENDING.store(true, Ordering::Release);
                        }
                    }
                    if let Some(l) = d.link_poll() {
                        report(l, d.stats());
                    }
                    if FATAL.swap(false, Ordering::Relaxed) {
                        azos_records::kerr!("[ETH] DMA bus error: the channel has stopped");
                    }
                }
                (first, frames, used)
            };
            for &(p, n) in &views[..frames] {
                // SAFETY: the bytes are in the static `MEM`, which does not move, and stay the CPU's until the release below (one consumer).
                f(unsafe { core::slice::from_raw_parts(p, n) });
            }
            if used != 0 {
                if let Some(d) = STATE.lock().as_mut() {
                    d.rx_release(first, used);
                }
            }
            frames
        }
    }
}
