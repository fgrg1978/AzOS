// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Intel igc (`DRV_IGC`): I225/I226 and QEMU's 82576 `igb`. Rings and bring-up are a second [`crate::pci_nic`], so both drivers can be in one image.
//! Reset is `CTRL.RST` after disabling PCIe master requests, not `CTRL.DEV_RST` (bit 29, the 82580).

#[cfg(not(target_endian = "little"))]
compile_error!("igc descriptors are little-endian words read as native u64s");

use crate::e1000e::{Desc, Link};

pub const REG_CTRL_EXT: usize = 0x0018;
pub const REG_ICR: usize = 0x1500;
pub const REG_IMS: usize = 0x1508;
pub const REG_IMC: usize = 0x150c;
/// `IGC_EITR(0)`, `E1000_EITR(0)`: the least time between two interrupts of vector 0, in microseconds from bit 2. 0: none.
pub const REG_EITR0: usize = 0x1680;

/// Receive queue 0. Queue `n` is [`RX_STRIDE`]` * n` further.
pub const REG_RDBAL: usize = 0xc000;
pub const REG_RDBAH: usize = 0xc004;
pub const REG_RDLEN: usize = 0xc008;
pub const REG_SRRCTL: usize = 0xc00c;
pub const REG_RDH: usize = 0xc010;
pub const REG_RDT: usize = 0xc018;
pub const REG_RXDCTL: usize = 0xc028;
/// Transmit queue 0 (`TDBAL(n)` = 0xe000 + 0x40 n).
pub const REG_TDBAL: usize = 0xe000;
pub const REG_TDBAH: usize = 0xe004;
pub const REG_TDLEN: usize = 0xe008;
pub const REG_TDH: usize = 0xe010;
pub const REG_TDT: usize = 0xe018;
pub const REG_TXDCTL: usize = 0xe028;

/// `RDBAL(n)` = 0xc000 + 0x40 n, and so its other registers.
pub const RX_STRIDE: usize = 0x40;

/// Vectors and causes with a message a queue (MSI-X).
pub const REG_GPIE: usize = 0x1514;
pub const REG_EIAC: usize = 0x152c;
pub const REG_IVAR0: usize = 0x1700;
pub const REG_IVAR_MISC: usize = 0x1740;
pub const IVAR_VALID: u32 = 0x80;
/// `NSICR` (a read of `ICR` clears it), `MSIX_MODE`, `EIAME`, `PBA`.
pub const GPIE_MSIX: u32 = 1 | 1 << 4 | 1 << 30 | 1 << 31;

/// The receive hash: its secret, the queue of each of its 128 values (a byte each), and what is hashed.
pub const REG_RSSRK: usize = 0x5c80;
pub const REG_RETA: usize = 0x5c00;
pub const REG_MRQC: usize = 0x5818;
const RETA_DWORDS: usize = 32;
/// Hash over queues: addresses and ports of TCP, addresses of any other IPv4 and IPv6. Not the ports of UDP: a fragment has none, and
/// would leave the queue of its flow. A frame that is not IP goes to queue 0.
pub const MRQC_RSS: u32 = 2 | 1 << 16 | 1 << 17 | 1 << 20 | 1 << 21;
/// `RXCSUM.PCSD`: the write-back has the hash, which the hash needs, in place of a checksum nobody reads.
pub const RXCSUM_PCSD: u32 = 1 << 13;

/// Tells the manageability firmware a driver owns the controller.
pub const CTRL_EXT_DRV_LOAD: u32 = 1 << 28;

pub const STATUS_LU: u32 = 1 << 1;
pub const STATUS_SPEED_100: u32 = 0x40;
pub const STATUS_SPEED_1000: u32 = 0x80;
pub const STATUS_SPEED_2500: u32 = 1 << 22;

/// `SRRCTL.DESCTYPE` = 1 (bits 27:25): advanced descriptors, one buffer, no header split.
pub const SRRCTL_DESCTYPE_ADV_ONEBUF: u32 = 1 << 25;
/// `SRRCTL.BSIZEPKT` (bits 6:0) is in 1 KiB units.
pub const SRRCTL_BSIZEPKT_SHIFT: u32 = 10;

/// `SRRCTL.DROP_EN`: a frame for a full ring is dropped, and does not hold back those for the other queues.
pub const SRRCTL_DROP_EN: u32 = 1 << 31;

/// `SRRCTL` for a `buf`-byte receive buffer: advanced one-buffer descriptors, size in KiB (multiple of 1 KiB, at most 127).
pub const fn srrctl(buf: usize) -> u32 {
    SRRCTL_DESCTYPE_ADV_ONEBUF | ((buf >> SRRCTL_BSIZEPKT_SHIFT) as u32 & 0x7f)
}

/// Linux's thresholds with `WTHRESH` left 0, so a descriptor is written back as soon as it is done.
pub const RXDCTL_RUN: u32 = 8 | (8 << 8) | crate::e1000e::XDCTL_QUEUE_ENABLE;
pub const TXDCTL_RUN: u32 = 8 | (1 << 8) | crate::e1000e::XDCTL_QUEUE_ENABLE;

/// The two families. Programmed the same way except [`family`]; the bring-up line names which (`model=Igb` is QEMU's 82576).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Model {
    /// I220/I221/I225/I226.
    I225,
    /// The 82576 QEMU's `igb` models.
    Igb,
}

/// I220/I221/I225/I226 ids (`IGC_DEV_ID_*`). Blank-NVM ids 0x125f and 0x15fd are omitted: they have no station address.
pub const I225_DEVICE_IDS: [u16; 14] = [
    0x15f2, // I225-LM
    0x15f3, // I225-V
    0x15f8, // I225-I
    0x15f7, // I220-V
    0x3100, // I225-K
    0x3101, // I225-K2
    0x3102, // I226-K
    0x5502, // I225-LMVP
    0x5503, // I226-LMVP
    0x0d9f, // I225-IT
    0x125b, // I226-LM
    0x125c, // I226-V
    0x125d, // I226-IT
    0x125e, // I221-V
];
/// QEMU `-device igb`: an 82576 (`E1000_DEV_ID_82576`).
pub const IGB_QEMU_DEVICE_ID: u16 = 0x10c9;

pub const fn model_for(device: u16) -> Option<Model> {
    if device == IGB_QEMU_DEVICE_ID {
        return Some(Model::Igb);
    }
    let mut i = 0;
    while i < I225_DEVICE_IDS.len() {
        if I225_DEVICE_IDS[i] == device {
            return Some(Model::I225);
        }
        i += 1;
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Family {
    pub irq: crate::pci_nic::IrqRegs,
    /// The internal PHY's address on the MDIO bus (`MDIC.PHYADD`).
    pub phy_addr: u32,
}

/// The I225 block is 0x1500; those offsets on an 82576 mask nothing (`E1000_GPIE` starts at 0x1514).
/// The I225 PHY is address 0. The 82576's is 1, the only address QEMU answers.
pub const fn family(model: Model) -> Family {
    match model {
        Model::I225 => Family { irq: crate::pci_nic::IrqRegs { icr: REG_ICR, ims: REG_IMS, imc: REG_IMC }, phy_addr: 0 },
        Model::Igb => Family { irq: crate::e1000e::IRQ_REGS, phy_addr: 1 },
    }
}

/// The byte of the `IVAR` table that names receive queue `q`'s vector: the register, and the shift in it.
pub const fn rx_ivar(model: Model, q: usize) -> (usize, u32) {
    match model {
        Model::Igb => (REG_IVAR0 + 4 * q, 0),
        Model::I225 => (REG_IVAR0 + 4 * (q >> 1), (q as u32 & 1) << 4),
    }
}

/// One PHY register read or written per command.
pub const REG_MDIC: usize = 0x0020;
pub const MDIC_REG_SHIFT: u32 = 16;
pub const MDIC_PHY_SHIFT: u32 = 21;
pub const MDIC_OP_WRITE: u32 = 1 << 26;
pub const MDIC_OP_READ: u32 = 1 << 27;
pub const MDIC_READY: u32 = 1 << 28;
pub const MDIC_ERROR: u32 = 1 << 30;

/// The PHY's control register (IEEE 802.3 clause 22 register 0) and bits.
pub const PHY_CONTROL: u32 = 0x00;
pub const MII_CR_RESTART_AUTO_NEG: u16 = 0x0200;
pub const MII_CR_POWER_DOWN: u16 = 0x0800;
pub const MII_CR_AUTO_NEG_EN: u16 = 0x1000;

pub const fn mdic(op: u32, phy: u32, reg: u32, data: u16) -> u32 {
    op | (phy & 0x1f) << MDIC_PHY_SHIFT | (reg & 0x1f) << MDIC_REG_SHIFT | data as u32
}

/// Power the PHY up and restart auto-negotiation, keeping every other bit.
pub const fn phy_ctrl_autoneg(ctrl: u16) -> u16 {
    (ctrl & !MII_CR_POWER_DOWN) | MII_CR_AUTO_NEG_EN | MII_CR_RESTART_AUTO_NEG
}

/// A receive descriptor: packet-buffer address, header address 0 (bit 0 of that word is `DD`, so a posted descriptor is not done).
/// The write-back overwrites both words, so a consumed descriptor is posted again whole.
pub const fn rx_post(buf_bus: u64) -> Desc {
    crate::e1000e::rx_post(buf_bus)
}

/// Advanced receive write-back, e1000e's extended layout: status and errors in 31:0, length in 47:32, VLAN in 63:48.
pub const fn rx_status(hi: u64) -> crate::e1000e::RxStatus {
    crate::e1000e::rx_status(hi, true)
}

/// Advanced transmit descriptor command bits (the `cmd_type_len` dword).
pub const ADVTXD_DTYP_DATA: u32 = 3 << 20;
pub const ADVTXD_DCMD_EOP: u32 = 1 << 24;
pub const ADVTXD_DCMD_IFCS: u32 = 1 << 25;
pub const ADVTXD_DCMD_RS: u32 = 1 << 27;
pub const ADVTXD_DCMD_DEXT: u32 = 1 << 29;
pub const ADVTXD_PAYLEN_SHIFT: u32 = 14;

/// `ADVTXD_MAC_TSTAMP`: latch the clock when the frame leaves (`stamp.rs`).
pub const ADVTXD_MAC_TSTAMP: u32 = 1 << 19;
/// `RXDADV_STAT_TS` of a receive write-back: the clock was latched for this frame.
pub const RXD_STAT_TS: u64 = 1 << 16;

/// One whole frame: EOP, controller FCS, status write-back.
/// Low dword is `cmd_type_len` (length 15:0, `DTYP` 23:20, command above); high dword repeats the length in `PAYLEN`.
pub const fn tx_frame(buf_bus: u64, len: usize) -> Desc {
    let cmd_type_len = (len as u32 & 0xffff)
        | ADVTXD_DTYP_DATA
        | ADVTXD_DCMD_EOP
        | ADVTXD_DCMD_IFCS
        | ADVTXD_DCMD_RS
        | ADVTXD_DCMD_DEXT;
    let olinfo_status = (len as u32) << ADVTXD_PAYLEN_SHIFT;
    Desc { lo: buf_bus, hi: cmd_type_len as u64 | (olinfo_status as u64) << 32 }
}

/// `DD` is bit 0 of the status dword over `olinfo_status` (bit 32 of the second word), where e1000e keeps it.
/// `PAYLEN` starts at bit 14 of that dword, so a filled descriptor is not done.
pub const fn tx_done(hi: u64) -> bool {
    crate::e1000e::tx_done(hi)
}

pub const fn link_from_status(status: u32) -> Link {
    if status & STATUS_LU == 0 {
        return Link { up: false, mbps: 0 };
    }
    let mbps = if status & STATUS_SPEED_1000 != 0 {
        if status & STATUS_SPEED_2500 != 0 { 2500 } else { 1000 }
    } else if status & STATUS_SPEED_100 != 0 {
        100
    } else {
        10
    };
    Link { up: true, mbps }
}

/// [`REG_EITR0`] for interrupts `us` microseconds apart.
pub const fn eitr_word(us: u32) -> u32 {
    us << 2 & 0x7ffc
}

pub struct IgcWire;

impl crate::pci_nic::Wire for IgcWire {
    const NAME: &'static str = "igc";
    const RX: crate::pci_nic::RingRegs = crate::pci_nic::RingRegs {
        bal: REG_RDBAL,
        bah: REG_RDBAH,
        len: REG_RDLEN,
        head: REG_RDH,
        tail: REG_RDT,
        ctl: REG_RXDCTL,
    };
    const TX: crate::pci_nic::RingRegs = crate::pci_nic::RingRegs {
        bal: REG_TDBAL,
        bah: REG_TDBAH,
        len: REG_TDLEN,
        head: REG_TDH,
        tail: REG_TDT,
        ctl: REG_TXDCTL,
    };
    const IRQ: crate::pci_nic::IrqRegs = family(Model::I225).irq;
    /// Kconfig `IGC_EITR_US`.
    const THROTTLE: (usize, u32) = (REG_EITR0, eitr_word(azos_limits::IGC_EITR_US as u32));

    #[inline(always)]
    fn rx_status(hi: u64) -> crate::e1000e::RxStatus {
        rx_status(hi)
    }

    #[inline(always)]
    fn tx_frame(buf_bus: u64, len: usize) -> Desc {
        tx_frame(buf_bus, len)
    }

    #[inline(always)]
    fn link(status: u32) -> Link {
        link_from_status(status)
    }

    fn rx(q: usize) -> crate::pci_nic::RingRegs {
        let (r, at) = (Self::RX, RX_STRIDE * q);
        crate::pci_nic::RingRegs { bal: r.bal + at, bah: r.bah + at, len: r.len + at, head: r.head + at, tail: r.tail + at, ctl: r.ctl + at }
    }

    fn spread(r: &crate::pci_nic::Regs<Self>, queues: u32, key: &crate::pci_nic::RssKey) {
        for (i, k) in key.chunks_exact(4).enumerate() {
            r.wr(REG_RSSRK + 4 * i, u32::from_le_bytes([k[0], k[1], k[2], k[3]]));
        }
        let mut turn = (0..u32::BITS).filter(|q| queues >> q & 1 != 0).cycle();
        for i in 0..RETA_DWORDS {
            r.wr(REG_RETA + 4 * i, (0..4).fold(0, |w, byte| w | turn.next().unwrap_or(0) << (8 * byte)));
        }
        r.wr(crate::e1000e::REG_RXCSUM, RXCSUM_PCSD);
        r.wr(REG_MRQC, MRQC_RSS);
    }

    const TX_STAMP: u64 = ADVTXD_MAC_TSTAMP as u64;

    #[inline(always)]
    fn rx_stamped(hi: u64) -> bool {
        hi & RXD_STAT_TS != 0
    }
}

/// Vector `v` for receive queue `v`, vector `n` for the transmit ring, vector 0 for the other causes too. A delivered cause clears itself. Every vector keeps Kconfig's spacing.
pub fn start_vectors(r: &crate::pci_nic::Regs<IgcWire>, model: Model, n: usize) {
    use crate::pci_nic::Wire;
    r.wr(REG_GPIE, GPIE_MSIX);
    for q in 0..n {
        let (reg, shift) = rx_ivar(model, q);
        r.wr(reg, r.rd(reg) & !(0xff << shift) | (q as u32 | IVAR_VALID) << shift);
        r.wr(REG_EITR0 + 4 * q, IgcWire::THROTTLE.1);
    }
    // Transmit queue 0: the second byte of the first word, on both models.
    r.wr(REG_IVAR0, r.rd(REG_IVAR0) & !(0xff << 8) | (n as u32 | IVAR_VALID) << 8);
    r.wr(REG_EITR0 + 4 * n, IgcWire::THROTTLE.1);
    r.wr(REG_IVAR_MISC, IVAR_VALID << 8);
    r.wr(REG_EIAC, (2 << n) - 1);
}

#[cfg(feature = "igc")]
pub use device::*;

#[cfg(feature = "igc")]
mod device {
    use super::*;
    use crate::e1000e::{RCTL_RUN, REG_RCTL, REG_RXCSUM, REG_TCTL, TCTL_RUN};
    use crate::net_queue::MAX_NICS;
    use crate::pci_nic::{init_in_free_place, storage_for, wait_for, Chip, IrqRegs, Nic, NicError, Regs, RxQueue, Wire};
    use azos_drv_base::kit_irq::MsiIrq;
    use azos_drv_virtio::virtio::kit_dma::{KernelBuf, Storage};
    use azos_records::kwarn;
    use azos_drv_virtio::virtio::pci::msix_selftest::MsiRoute;
    use azos_pci::{BarWindow, ConfigSpace, FunctionInfo};

    /// Kconfig `IGC_RX_DESCS` / `IGC_TX_DESCS`.
    const RX_N: usize = azos_limits::IGC_RX_DESCS as usize;
    const TX_N: usize = azos_limits::IGC_TX_DESCS as usize;

    /// Kconfig `IGC_RX_QUEUES`.
    pub const RX_QUEUES: usize = azos_limits::IGC_RX_QUEUES as usize;

    const _: () = assert!(crate::e1000e::BUF_SIZE % (1 << SRRCTL_BSIZEPKT_SHIFT) == 0);

    const MDIC_WAIT_US: u64 = 100_000;

    /// One MDIC command. The register once `READY`, or `None` on timeout or a PHY error.
    fn mdic_run(r: &Regs<IgcWire>, cmd: u32) -> Option<u32> {
        r.wr(REG_MDIC, cmd);
        let mut v = 0;
        if !wait_for(MDIC_WAIT_US, || {
            v = r.rd(REG_MDIC);
            v & MDIC_READY != 0
        }) || v & MDIC_ERROR != 0
        {
            return None;
        }
        Some(v)
    }

    /// Power the PHY up and restart auto-negotiation (one read-modify-write of `PHY_CONTROL`). Whether it answered.
    fn phy_autoneg(r: &Regs<IgcWire>, phy: u32) -> bool {
        let Some(ctrl) = mdic_run(r, mdic(MDIC_OP_READ, phy, PHY_CONTROL, 0)) else { return false };
        mdic_run(r, mdic(MDIC_OP_WRITE, phy, PHY_CONTROL, phy_ctrl_autoneg(ctrl as u16))).is_some()
    }

    static MEM: [Storage<{ storage_for(RX_N * RX_QUEUES, TX_N) }>; MAX_NICS] = [const { Storage::new() }; MAX_NICS];
    /// A place each, whose rings are allocated when a controller comes up in it.
    pub static NICS: [Nic<IgcWire, KernelBuf, MsiIrq, RX_N, TX_N, RX_QUEUES>; MAX_NICS] = [const {
        let queues = [const { RxQueue::new(KernelBuf::IDLE, MsiIrq::new()) }; RX_QUEUES];
        Nic::with_queues(KernelBuf::IDLE, queues, azos_limits::NET_TX_TIMEOUT_MS as u64)
    }; MAX_NICS];

    impl Chip for IgcWire {
        type Model = Model;

        fn identify(info: &FunctionInfo) -> Result<Model, NicError> {
            model_for(info.device).ok_or(NicError::UnknownDevice)
        }

        fn irq_regs(model: Model) -> IrqRegs {
            family(model).irq
        }

        /// A master that stays busy or a bit that does not clear is reported and not fatal: a controller still in reset reads all ones and is refused for want of a MAC.
        fn reset(r: &Regs<Self>, info: &FunctionInfo, model: Model) -> Result<(), NicError> {
            r.quiesce(info);
            if !r.reset_via(crate::e1000e::CTRL_RST) {
                kwarn!("[NET] igc {}: CTRL.RST did not clear; continuing", info.bdf);
            }
            r.after_reset();
            r.link_setup();
            r.wr(REG_CTRL_EXT, r.rd(REG_CTRL_EXT) | CTRL_EXT_DRV_LOAD);
            // The I225 writes its stamps into the packet buffer instead, which is not read here.
            if azos_limits::NET_HW_TIMESTAMP && model == Model::Igb {
                crate::stamp::start(r);
            }
            let phy = family(model).phy_addr;
            if !phy_autoneg(r, phy) {
                kwarn!("[NET] igc {}: the PHY at MDIO address {} did not answer; auto-negotiation not restarted", info.bdf, phy);
            }
            Ok(())
        }

        fn start_queues(r: &Regs<Self>, rx_ring_bus: u64, tx_ring_bus: u64, rx_queues: usize, rx_n: usize, tx_n: usize) {
            // Transmit ring, then receive, then the engines. Enable a queue only after its ring is described.
            r.describe_ring(&Self::TX, tx_ring_bus, tx_n);
            r.zero_ring(&Self::TX);
            r.wr(REG_TXDCTL, TXDCTL_RUN);
            for q in 0..rx_queues {
                let ring = Self::rx(q);
                r.describe_ring(&ring, rx_ring_bus + crate::e1000e::ring_bytes(q * rx_n) as u64, rx_n);
                let drop = if rx_queues > 1 { SRRCTL_DROP_EN } else { 0 };
                r.wr(REG_SRRCTL + RX_STRIDE * q, srrctl(crate::e1000e::BUF_SIZE) | drop);
                r.zero_ring(&ring);
                r.wr(ring.ctl, RXDCTL_RUN);
            }
            r.await_queues();
            r.wr(REG_RXCSUM, 0);
            r.wr(REG_TCTL, TCTL_RUN);
            r.wr(REG_RCTL, RCTL_RUN);
        }

        fn start_vectors(r: &Regs<Self>, model: Model, n: usize) {
            super::start_vectors(r, model, n)
        }

        fn detail(model: Model, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "model={:?}", model)
        }
    }

    pub fn init_pci<C, R>(
        cfg: &mut C,
        info: &FunctionInfo,
        window: &mut BarWindow,
        route: &mut R,
        cpus: usize,
        mask: u64,
    ) -> Result<(), NicError>
    where
        C: ConfigSpace,
        R: MsiRoute,
    {
        init_in_free_place(&NICS, &MEM, cfg, info, window, route, cpus, mask)
    }

    pub fn name_station(source: &dyn Fn(&[u8]) -> Option<[u8; 6]>) {
        for n in &NICS {
            n.name_station(source);
        }
    }

    #[inline]
    pub fn msi_irq(token: u32) -> Option<usize> {
        NICS.iter().find_map(|n| n.msi_irq(token))
    }

    pub fn msi_tokens(each: &mut dyn FnMut(u32)) {
        for n in &NICS {
            n.msi_tokens(each);
        }
    }

    pub fn irq_driven() -> bool {
        NICS.iter().any(|n| n.irq_driven())
    }

    pub fn rx_irq_count() -> u32 {
        NICS.iter().fold(0, |sum, n| sum.wrapping_add(n.rx_irq_count()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::e1000e::{RxCursor, RxStatus, TxCursor, RXD_STAT_DD, RXD_STAT_EOP, TCTL_RUN};

    #[test]
    fn advanced_rx_writeback_decodes_status_length_and_errors() {
        let hi = (RXD_STAT_DD | RXD_STAT_EOP) as u64 | 0x0456 << 32 | 0x8100 << 48;
        assert_eq!(rx_status(hi), RxStatus { done: true, eop: true, len: 0x0456, bad: false });
        assert!(!rx_status(rx_post(0x1000).hi).done);
        assert!(rx_status(hi | 1 << 24).bad);
        assert!(rx_status(hi | 1 << 31).bad);
        assert!(!rx_status(hi | 1 << 29 | 1 << 30).bad);
    }

    #[test]
    fn tx_frame_is_the_advanced_data_descriptor() {
        let d = tx_frame(0x1000, 60);
        assert_eq!(d.lo, 0x1000);
        assert_eq!(d.hi, 0x000f_0000_2b30_003c);
        assert_eq!(tx_frame(0, 1514).hi, (1514u64 << 14) << 32 | 0x2b30_0000 | 1514);
        assert_ne!(d.hi, crate::e1000e::tx_frame(0x1000, 60, true).hi);
    }

    #[test]
    fn tx_done_is_the_status_dword_dd() {
        for len in [1usize, 60, 64, 1000, 1514] {
            assert!(!tx_done(tx_frame(0x1000, len).hi), "len {len}");
        }
        assert!(tx_done(tx_frame(0x1000, 60).hi | 1 << 32));
        assert!(tx_done(0x0000_0001_0000_0000));
        assert!(!tx_done(0x0000_0000_ffff_ffff), "the low dword is not a status");
    }

    #[test]
    fn srrctl_selects_advanced_descriptors_and_the_buffer_size() {
        assert_eq!(srrctl(2048), 0x0200_0002);
        assert_eq!(srrctl(4096), 0x0200_0004);
        assert_eq!(srrctl(1 << 20) & 0x7f, 0, "the size field does not spill into DESCTYPE");
        assert_eq!(srrctl(1 << 20) >> 25, 1);
    }

    #[test]
    fn link_from_status_decodes_speed_including_2500() {
        assert_eq!(link_from_status(STATUS_SPEED_100 | STATUS_SPEED_2500), Link { up: false, mbps: 0 });
        assert_eq!(link_from_status(STATUS_LU), Link { up: true, mbps: 10 });
        assert_eq!(link_from_status(STATUS_LU | STATUS_SPEED_100), Link { up: true, mbps: 100 });
        assert_eq!(link_from_status(STATUS_LU | STATUS_SPEED_1000), Link { up: true, mbps: 1000 });
        assert_eq!(link_from_status(STATUS_LU | 0xc0), Link { up: true, mbps: 1000 });
        assert_eq!(link_from_status(STATUS_LU | STATUS_SPEED_1000 | STATUS_SPEED_2500), Link { up: true, mbps: 2500 });
        assert_eq!(link_from_status(STATUS_LU | STATUS_SPEED_2500), Link { up: true, mbps: 10 }, "2.5G needs the gigabit bit");
    }

    #[test]
    fn model_follows_the_device_id() {
        assert_eq!(model_for(0x15f3), Some(Model::I225));
        assert_eq!(model_for(0x125c), Some(Model::I225));
        assert_eq!(model_for(IGB_QEMU_DEVICE_ID), Some(Model::Igb));
        assert_eq!(model_for(0x10d3), None, "an 82574L is the e1000e driver's");
        assert_eq!(model_for(0x125f), None, "I226 blank NVM");
        assert_eq!(model_for(0x15fd), None, "I225 blank NVM");
        assert_eq!(model_for(0), None);
    }

    #[test]
    fn device_ids_are_igc_hw_h() {
        let igc_hw_h: [(&str, u16); 14] = [
            ("IGC_DEV_ID_I225_LM", 0x15F2),
            ("IGC_DEV_ID_I225_V", 0x15F3),
            ("IGC_DEV_ID_I225_I", 0x15F8),
            ("IGC_DEV_ID_I220_V", 0x15F7),
            ("IGC_DEV_ID_I225_K", 0x3100),
            ("IGC_DEV_ID_I225_K2", 0x3101),
            ("IGC_DEV_ID_I226_K", 0x3102),
            ("IGC_DEV_ID_I225_LMVP", 0x5502),
            ("IGC_DEV_ID_I226_LMVP", 0x5503),
            ("IGC_DEV_ID_I225_IT", 0x0D9F),
            ("IGC_DEV_ID_I226_LM", 0x125B),
            ("IGC_DEV_ID_I226_V", 0x125C),
            ("IGC_DEV_ID_I226_IT", 0x125D),
            ("IGC_DEV_ID_I221_V", 0x125E),
        ];
        for (name, id) in igc_hw_h {
            assert!(I225_DEVICE_IDS.contains(&id), "{name} {id:#x}");
            assert_eq!(model_for(id), Some(Model::I225), "{name}");
        }
        assert_eq!(I225_DEVICE_IDS.len(), igc_hw_h.len());
        assert_eq!(IGB_QEMU_DEVICE_ID, 0x10C9, "E1000_DEV_ID_82576");
    }

    #[test]
    fn hwbus_ids_and_model_for_agree() {
        let ids = include_str!("../hwbus.ids");
        let mut bound = [0u16; 64];
        let mut n = 0;
        for line in ids.lines().filter(|l| l.split_whitespace().next() == Some("igc")) {
            let sel = line.split_whitespace().nth(1).expect("an igc line has a selector");
            let dev = sel.strip_prefix("pci:8086:").expect("igc binds Intel functions by id");
            let dev = u16::from_str_radix(dev, 16).expect("a hex device id");
            assert!(model_for(dev).is_some(), "{sel} is bound but model_for refuses it");
            assert!(line.contains("if=DRV_IGC"), "{line}");
            bound[n] = dev;
            n += 1;
        }
        let bound = &bound[..n];
        for id in I225_DEVICE_IDS.iter().chain([&IGB_QEMU_DEVICE_ID]) {
            assert!(bound.contains(id), "{id:#x} is classified but not bound");
        }
        assert_eq!(n, I225_DEVICE_IDS.len() + 1);
    }

    #[test]
    fn tctl_is_linuxs_final_word_with_cold_in_tctl() {
        let tctl = 0x2 | 0x8 | 0x0100_0000 | (15 << 4) | (63 << 12);
        assert_eq!(TCTL_RUN, tctl);
        assert_eq!(TCTL_RUN & 0x0000_0ff0, 15 << 4, "IGC_TCTL_CT");
        assert_eq!(TCTL_RUN & 0x003f_f000, 63 << 12, "IGC_TCTL_COLD");
        assert_eq!(TCTL_RUN & !(0x2 | 0x8 | 0x0100_0000 | 0x0ff0 | 0x003f_f000), 0, "no other bit");
    }

    #[test]
    fn reset_is_ctrl_rst_after_master_disable() {
        assert_eq!(crate::e1000e::CTRL_RST, 0x0400_0000);
        assert_eq!(crate::e1000e::CTRL_GIO_MASTER_DISABLE, 0x0000_0004);
        assert_eq!(crate::e1000e::STATUS_GIO_MASTER_ENABLE, 0x0008_0000);
        let dev_rst = 0x2000_0000u32; // E1000_CTRL_DEV_RST: the 82580 only, not an I225 bit.
        assert_ne!(crate::e1000e::CTRL_RST, dev_rst);
        let ctrl_bits = crate::e1000e::CTRL_CLEAR | crate::e1000e::CTRL_SLU | crate::e1000e::CTRL_GIO_MASTER_DISABLE;
        assert_eq!(ctrl_bits & dev_rst, 0);
    }

    #[test]
    fn shared_registers_and_bits_are_igc_regs_h_and_igc_defines_h() {
        use crate::e1000e as e;
        assert_eq!(e::REG_CTRL, 0x00000, "IGC_CTRL");
        assert_eq!(e::REG_STATUS, 0x00008, "IGC_STATUS");
        assert_eq!(e::REG_EECD, 0x00010, "IGC_EECD");
        assert_eq!(REG_CTRL_EXT, 0x00018, "IGC_CTRL_EXT");
        assert_eq!(e::REG_RCTL, 0x00100, "IGC_RCTL");
        assert_eq!(e::REG_TCTL, 0x00400, "IGC_TCTL");
        assert_eq!(e::REG_RXCSUM, 0x05000, "IGC_RXCSUM");
        assert_eq!(e::REG_MTA, 0x05200, "IGC_MTA");
        assert_eq!(e::REG_RAL0, 0x05400, "IGC_RAL(0)");
        assert_eq!(e::REG_RAH0, 0x05404, "IGC_RAH(0)");
        assert_eq!((REG_ICR, REG_IMS, REG_IMC), (0x01500, 0x01508, 0x0150C), "IGC_ICR, IGC_IMS, IGC_IMC");
        assert_eq!(CTRL_EXT_DRV_LOAD, 0x1000_0000, "IGC_CTRL_EXT_DRV_LOAD");
        assert_eq!(e::CTRL_SLU, 0x0000_0040, "IGC_CTRL_SLU");
        assert_eq!(e::CTRL_FRCSPD, 0x0000_0800, "IGC_CTRL_FRCSPD");
        assert_eq!(e::CTRL_FRCDPX, 0x0000_1000, "IGC_CTRL_FRCDPX");
        assert_eq!(e::CTRL_VME, 0x4000_0000, "IGC_CTRL_VME");
        assert_eq!(e::CTRL_PHY_RST, 0x8000_0000, "IGC_CTRL_PHY_RST");
        assert_eq!(STATUS_LU, 0x0000_0002, "IGC_STATUS_LU");
        assert_eq!(STATUS_SPEED_100, 0x0000_0040, "IGC_STATUS_SPEED_100");
        assert_eq!(STATUS_SPEED_1000, 0x0000_0080, "IGC_STATUS_SPEED_1000");
        assert_eq!(STATUS_SPEED_2500, 0x0040_0000, "IGC_STATUS_SPEED_2500");
        assert_eq!(e::EECD_AUTO_RD, 0x0000_0200, "IGC_EECD_AUTO_RD");
        assert_eq!(e::RAH_AV, 0x8000_0000, "IGC_RAH_AV");
        assert_eq!(e::RCTL_EN, 0x0000_0002, "IGC_RCTL_EN");
        assert_eq!(e::RCTL_MPE, 0x0000_0010, "IGC_RCTL_MPE");
        assert_eq!(e::RCTL_BAM, 0x0000_8000, "IGC_RCTL_BAM");
        assert_eq!(e::RCTL_SECRC, 0x0400_0000, "IGC_RCTL_SECRC");
        assert_eq!(e::RCTL_RUN, 0x0400_8002, "EN | BAM | SECRC, 2 KiB buffers (BSIZE 0)");
        assert_eq!(e::TCTL_EN, 0x0000_0002, "IGC_TCTL_EN");
        assert_eq!(e::TCTL_PSP, 0x0000_0008, "IGC_TCTL_PSP");
        assert_eq!(e::TCTL_RTLC, 0x0100_0000, "IGC_TCTL_RTLC");
        assert_eq!(e::ICR_LSC, 0x0000_0004, "IGC_ICR_LSC");
        assert_eq!(e::ICR_RXDMT0, 0x0000_0010, "IGC_ICR_RXDMT0");
        assert_eq!(e::ICR_RXO, 0x0000_0040, "IGC_ICR_RXO");
        assert_eq!(e::ICR_RXT0, 0x0000_0080, "IGC_ICR_RXT0");
        assert_eq!(e::XDCTL_QUEUE_ENABLE, 0x0200_0000);
    }

    /// The Linux igc.h rate constants, in the same units.
    #[test]
    fn eitr_word_is_microseconds() {
        assert_eq!(eitr_word(49), 196, "IGC_20K_ITR");
        assert_eq!(eitr_word(245), 980, "IGC_4K_ITR");
        assert_eq!(eitr_word(0), 0);
        assert_eq!(eitr_word(8000) >> 2, 8000, "Kconfig's largest fits the field");
    }

    #[test]
    fn family_follows_the_device_id() {
        use crate::pci_nic::IrqRegs;
        let igc_regs_h = IrqRegs { icr: 0x01500, ims: 0x01508, imc: 0x0150C };
        let igb_e1000_regs_h = IrqRegs { icr: 0x000C0, ims: 0x000D0, imc: 0x000D8 };
        for id in I225_DEVICE_IDS {
            assert_eq!(model_for(id).map(family), Some(Family { irq: igc_regs_h, phy_addr: 0 }), "{id:#x}");
        }
        assert_eq!(model_for(IGB_QEMU_DEVICE_ID).map(family), Some(Family { irq: igb_e1000_regs_h, phy_addr: 1 }));
        assert_eq!(crate::e1000e::IRQ_REGS, igb_e1000_regs_h, "the 82576 kept the 8254x block");
        assert_eq!(<IgcWire as crate::pci_nic::Wire>::IRQ, igc_regs_h);
    }

    #[test]
    fn mdic_word_is_igc_defines_h() {
        assert_eq!(REG_MDIC, 0x00020);
        assert_eq!((MDIC_REG_SHIFT, MDIC_PHY_SHIFT), (16, 21));
        assert_eq!((MDIC_OP_WRITE, MDIC_OP_READ), (0x0400_0000, 0x0800_0000));
        assert_eq!((MDIC_READY, MDIC_ERROR), (0x1000_0000, 0x4000_0000));
        assert_eq!(mdic(MDIC_OP_READ, 1, PHY_CONTROL, 0), 0x0820_0000);
        assert_eq!(mdic(MDIC_OP_WRITE, 1, PHY_CONTROL, 0x1340), 0x0420_1340);
        assert_eq!(mdic(MDIC_OP_READ, 0, 2, 0), 0x0802_0000, "PHY_ID1 of the I225's PHY");
        assert_eq!(mdic(MDIC_OP_READ, 0x3f, 0x3f, 0) & !(0x03ff_0000), MDIC_OP_READ);
    }

    #[test]
    fn phy_ctrl_powers_up_and_restarts_autoneg() {
        assert_eq!((MII_CR_RESTART_AUTO_NEG, MII_CR_POWER_DOWN, MII_CR_AUTO_NEG_EN), (0x0200, 0x0800, 0x1000));
        assert_eq!(PHY_CONTROL, 0);
        assert_eq!(phy_ctrl_autoneg(0x0800), 0x1200, "a powered-down PHY comes up");
        assert_eq!(phy_ctrl_autoneg(0x1140), 0x1340, "the 1000/full selection is kept");
        assert_eq!(phy_ctrl_autoneg(0), 0x1200);
        assert_eq!(phy_ctrl_autoneg(0xffff), 0xf7ff);
    }

    #[test]
    fn queue_blocks_follow_igc_regs_h_and_igbs_stride() {
        let rdbal = |n: usize| 0x0C000 + n * 0x40;
        let tdbal = |n: usize| 0x0E000 + n * 0x40;
        assert_eq!(REG_RDBAL, rdbal(0));
        assert_eq!(REG_RDBAH, rdbal(0) + 4);
        assert_eq!(REG_RDLEN, rdbal(0) + 8);
        assert_eq!(REG_SRRCTL, 0x0C00C);
        assert_eq!(REG_RDH, 0x0C010);
        assert_eq!(REG_RDT, 0x0C018);
        assert_eq!(REG_RXDCTL, 0x0C028);
        assert_eq!(REG_TDBAL, tdbal(0));
        assert_eq!(REG_TDBAH, 0x0E004);
        assert_eq!(REG_TDLEN, 0x0E008);
        assert_eq!(REG_TDH, 0x0E010);
        assert_eq!(REG_TDT, 0x0E018);
        assert_eq!(REG_TXDCTL, 0x0E028);
        assert_eq!((rdbal(4), tdbal(4)), (0x0C100, 0x0E100));
    }

    #[test]
    fn queue_thresholds_are_linuxs_without_writeback_batching() {
        assert_eq!(RXDCTL_RUN, 8 | (8 << 8) | 0x0200_0000);
        assert_eq!(TXDCTL_RUN, 8 | (1 << 8) | 0x0200_0000);
        for r in [RXDCTL_RUN, TXDCTL_RUN] {
            assert_eq!(r & (0x1f << 16), 0, "WTHRESH 0");
        }
    }

    #[test]
    fn advanced_descriptor_bits_are_igc_base_h() {
        assert_eq!(ADVTXD_DTYP_DATA, 0x0030_0000);
        assert_eq!(ADVTXD_DCMD_EOP, 0x0100_0000);
        assert_eq!(ADVTXD_DCMD_IFCS, 0x0200_0000);
        assert_eq!(ADVTXD_DCMD_RS, 0x0800_0000);
        assert_eq!(ADVTXD_DCMD_DEXT, 0x2000_0000);
        assert_eq!(ADVTXD_PAYLEN_SHIFT, 14);
        assert_eq!(SRRCTL_DESCTYPE_ADV_ONEBUF, 0x0200_0000);
        assert_eq!(SRRCTL_BSIZEPKT_SHIFT, 10);
        assert_eq!(srrctl(2048) & 0x7f, 2048 / 1024);
        assert_eq!(srrctl(2048) & !0x7f, 0x0200_0000, "no BSIZEHDR, no other field");
    }

    #[test]
    fn rx_error_bits_are_igbs_frame_error_mask() {
        let igb_mask = 0x0100_0000u32 | 0x0200_0000 | 0x0400_0000 | 0x1000_0000 | 0x8000_0000;
        assert_eq!(u32::from(crate::e1000e::RXD_ERR_FRAME) << 24, igb_mask);
        let ok = (RXD_STAT_DD | RXD_STAT_EOP) as u64 | 60 << 32;
        for bit in [24, 25, 26, 28, 31] {
            assert!(rx_status(ok | 1 << bit).bad, "bit {bit}");
        }
        for bit in [29, 30] {
            assert!(!rx_status(ok | 1 << bit).bad, "checksum error bit {bit}");
        }
    }

    /// Write-back replaces both words, including the buffer address (RSS hash and packet type on the device).
    struct FakeAdvRx {
        ring: [Desc; 8],
        head: usize,
    }

    impl FakeAdvRx {
        fn deliver(&mut self, tail: usize, len: u16, eop: bool) -> bool {
            if self.head == tail {
                return false;
            }
            let status = RXD_STAT_DD | if eop { RXD_STAT_EOP } else { 0 };
            self.ring[self.head] = Desc { lo: 0xdead_beef_0000_0001, hi: status as u64 | (len as u64) << 32 };
            self.head = (self.head + 1) % 8;
            true
        }
    }

    #[test]
    fn rx_ring_reposts_the_whole_descriptor_after_the_writeback_clobbers_it() {
        let n = 8;
        let mut dev = FakeAdvRx { ring: [rx_post(0); 8], head: 0 };
        for (i, d) in dev.ring.iter_mut().enumerate() {
            *d = rx_post(0x1000 * (i as u64 + 1));
        }
        let mut cur = RxCursor::new();
        let tail = cur.rdt(n) as usize;
        let accepted: usize = (0..8).map(|i| dev.deliver(tail, 60 + i, true) as usize).sum();
        assert_eq!(accepted, 7);
        let mut lens = [0u16; 7];
        for len in lens.iter_mut() {
            let st = rx_status(dev.ring[cur.clean as usize].hi);
            assert!(st.done && crate::e1000e::rx_accept(&st, cur.discarding, 1514));
            *len = st.len;
            let i = cur.take(n) as usize;
            assert_eq!(dev.ring[i].lo, 0xdead_beef_0000_0001, "the model clobbered the address word");
            dev.ring[i] = rx_post(0x1000 * (i as u64 + 1));
        }
        assert_eq!(lens, [60, 61, 62, 63, 64, 65, 66]);
        assert!(dev.ring.iter().enumerate().all(|(i, d)| d.lo == 0x1000 * (i as u64 + 1) && !rx_status(d.hi).done));
        let tail = cur.rdt(n) as usize;
        assert_eq!(tail, 6);
        assert!(dev.deliver(tail, 100, true));
        assert_eq!(rx_status(dev.ring[cur.clean as usize].hi).len, 100);
    }

    #[test]
    fn tx_ring_completes_in_order_by_the_status_dword() {
        let n = 8;
        let mut ring = [Desc { lo: 0, hi: 0 }; 8];
        let mut cur = TxCursor::new();
        for k in 0..5u16 {
            let i = cur.push(n).expect("room") as usize;
            ring[i] = tx_frame(0x1000 * (i as u64 + 1), 60 + k as usize);
        }
        assert_eq!(cur.reclaim(n, 0, |i| tx_done(ring[i as usize].hi)), Ok(0), "nothing sent yet");
        for (seq, d) in ring.iter_mut().take(3).enumerate() {
            d.hi = seq as u64 | 1 << 32;
        }
        assert_eq!(cur.reclaim(n, 0, |i| tx_done(ring[i as usize].hi)), Ok(3));
        assert_eq!(cur.clean, 3);
    }
}
