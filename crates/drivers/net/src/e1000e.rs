// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Intel e1000e (`DRV_E1000E`): the 82574L. [`E1000eWire`] is the register map igc also uses.
//! The PCH LAN parts (I217, I218, I219) are refused: their ME/LANPHYPC/ULP sequence and descriptor-ring flush are not here. The MAC is whatever the NVM load left in `RAL0`/`RAH0`.

#[cfg(not(target_endian = "little"))]
compile_error!("e1000e descriptors are little-endian words read as native u64s");

/// `E1000_DEV_ID_82574L`: the one part [`E1000eWire`]'s bring-up is for.
pub const DEVICE_ID_82574L: u16 = 0x10d3;

/// Whether this driver brings `device` up.
pub fn drives(device: u16) -> bool {
    device == DEVICE_ID_82574L || cfg!(feature = "e1000e-any-id-canary")
}

pub const REG_CTRL: usize = 0x0000;
pub const REG_STATUS: usize = 0x0008;
pub const REG_EECD: usize = 0x0010;
pub const REG_ICR: usize = 0x00c0;
/// `E1000_ITR`: the least time between two interrupts, in units of 256 ns. 0: none.
pub const REG_ITR: usize = 0x00c4;
pub const REG_IMS: usize = 0x00d0;
pub const REG_IMC: usize = 0x00d8;
/// Interrupt block at 0xc0: the 8254x's, kept by the 82574 and the 82576 (QEMU `igb`).
pub const IRQ_REGS: crate::pci_nic::IrqRegs = crate::pci_nic::IrqRegs { icr: REG_ICR, ims: REG_IMS, imc: REG_IMC };
pub const REG_RCTL: usize = 0x0100;
pub const REG_TCTL: usize = 0x0400;
pub const REG_TIPG: usize = 0x0410;
pub const REG_RDBAL: usize = 0x2800;
pub const REG_RDBAH: usize = 0x2804;
pub const REG_RDLEN: usize = 0x2808;
pub const REG_RDH: usize = 0x2810;
pub const REG_RDT: usize = 0x2818;
pub const REG_RXDCTL: usize = 0x2828;
pub const REG_TDBAL: usize = 0x3800;
pub const REG_TDBAH: usize = 0x3804;
pub const REG_TDLEN: usize = 0x3808;
pub const REG_TDH: usize = 0x3810;
pub const REG_TDT: usize = 0x3818;
pub const REG_TXDCTL: usize = 0x3828;
pub const REG_RXCSUM: usize = 0x5000;
pub const REG_RFCTL: usize = 0x5008;
pub const REG_MTA: usize = 0x5200;
pub const MTA_DWORDS: usize = 128;
pub const REG_RAL0: usize = 0x5400;
pub const REG_RAH0: usize = 0x5404;

pub const CTRL_SLU: u32 = 1 << 6;
/// `CTRL.GIO_MASTER_DISABLE`: stop PCIe master requests. First step of a reset.
pub const CTRL_GIO_MASTER_DISABLE: u32 = 1 << 2;
/// `STATUS.GIO_MASTER_ENABLE`: still set while a master request is pending.
pub const STATUS_GIO_MASTER_ENABLE: u32 = 1 << 19;
pub const CTRL_FRCSPD: u32 = 1 << 11;
pub const CTRL_FRCDPX: u32 = 1 << 12;
pub const CTRL_RST: u32 = 1 << 26;
pub const CTRL_VME: u32 = 1 << 30;
pub const CTRL_PHY_RST: u32 = 1 << 31;
/// `CTRL` bits bring-up clears: forced speed and duplex, VLAN mode, PHY reset.
pub const CTRL_CLEAR: u32 = CTRL_FRCSPD | CTRL_FRCDPX | CTRL_VME | CTRL_PHY_RST;

pub const STATUS_LU: u32 = 1 << 1;
pub const STATUS_SPEED_MASK: u32 = 0xc0;

pub const RCTL_EN: u32 = 1 << 1;
pub const RCTL_MPE: u32 = 1 << 4;
pub const RCTL_BAM: u32 = 1 << 15;
pub const RCTL_SECRC: u32 = 1 << 26;
/// Receive enabled, broadcast, CRC stripped. Multicast is `RCTL_MPE` or the table ([`mta_slot`]). `BSIZE`/`BSEX` 0 is a 2048-byte buffer.
pub const RCTL_RUN: u32 = RCTL_EN | RCTL_BAM | RCTL_SECRC;

/// The table's word and bit for `mac`: bits 47:36 of the address, what `RCTL.MO` 0 selects. 4096 bits, so groups collide and the stack still checks.
pub const fn mta_slot(mac: &[u8; 6]) -> (usize, u32) {
    let hash = (mac[4] as usize >> 4) | (mac[5] as usize) << 4;
    (hash / 32, 1 << (hash % 32))
}

pub const TCTL_EN: u32 = 1 << 1;
pub const TCTL_PSP: u32 = 1 << 3;
pub const TCTL_RTLC: u32 = 1 << 24;
/// Transmit enabled, pad to 60, collision threshold 15 and distance 63 (full duplex), retransmit late collisions.
pub const TCTL_RUN: u32 = TCTL_EN | TCTL_PSP | TCTL_RTLC | (15 << 4) | (63 << 12);
/// Inter-packet gap for copper: IPGT 8, IPGR1 8, IPGR2 6.
pub const TIPG_COPPER: u32 = 8 | (8 << 10) | (6 << 20);

pub const XDCTL_GRAN: u32 = 1 << 24;
pub const XDCTL_QUEUE_ENABLE: u32 = 1 << 25;
pub const RFCTL_EXTEN: u32 = 1 << 15;
pub const EECD_AUTO_RD: u32 = 1 << 9;
pub const RAH_AV: u32 = 1 << 31;

/// A transmit descriptor was written back.
pub const ICR_TXDW: u32 = 1 << 0;
pub const ICR_LSC: u32 = 1 << 2;
pub const ICR_RXDMT0: u32 = 1 << 4;
pub const ICR_RXO: u32 = 1 << 6;
pub const ICR_RXT0: u32 = 1 << 7;
pub const ICR_RX: u32 = ICR_RXT0 | ICR_RXDMT0 | ICR_RXO;
pub const IMS_RUN: u32 = ICR_RX | ICR_LSC;

/// Bytes of one descriptor, in every format.
pub const DESC_BYTES: usize = 16;
pub const BUF_SIZE: usize = 2048;
/// The programmed ring length is a multiple of 128 bytes.
pub const RING_MULTIPLE: usize = 128 / DESC_BYTES;

pub const fn ring_bytes(n: usize) -> u32 {
    (n * DESC_BYTES) as u32
}

pub const fn ring_next(i: u16, n: usize) -> u16 {
    if i as usize + 1 >= n { 0 } else { i + 1 }
}

/// One descriptor as two little-endian words. Meaning depends on the ring and the direction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Desc {
    pub lo: u64,
    pub hi: u64,
}

const _: () = assert!(core::mem::size_of::<Desc>() == DESC_BYTES);

/// A receive descriptor: the buffer's bus address. Same in both formats.
pub const fn rx_post(buf_bus: u64) -> Desc {
    Desc { lo: buf_bus, hi: 0 }
}

/// Receive status bits (the low byte of the status word, both formats).
pub const RXD_STAT_DD: u8 = 1 << 0;
pub const RXD_STAT_EOP: u8 = 1 << 1;
/// Frame errors (`CE`, `SE`, `SEQ`, `CXE`, `RXE`). Checksum errors are omitted: no offload is enabled.
pub const RXD_ERR_FRAME: u8 = 0x01 | 0x02 | 0x04 | 0x10 | 0x80;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxStatus {
    pub done: bool,
    /// Last descriptor of its frame.
    pub eop: bool,
    /// Bytes written to the buffer (CRC stripped).
    pub len: u16,
    pub bad: bool,
}

/// Legacy: length 15:0, checksum 31:16, status 39:32, errors 47:40.
/// Extended: status and errors in 31:0 (status low byte, errors top byte), length 47:32, VLAN 63:48.
pub const fn rx_status(hi: u64, extended: bool) -> RxStatus {
    let (status, errors, len) = if extended {
        (hi as u8, (hi >> 24) as u8, (hi >> 32) as u16)
    } else {
        ((hi >> 32) as u8, (hi >> 40) as u8, hi as u16)
    };
    RxStatus {
        done: status & RXD_STAT_DD != 0,
        eop: status & RXD_STAT_EOP != 0,
        len,
        bad: errors & RXD_ERR_FRAME != 0,
    }
}

/// `discarding` is the tail of a spilled frame (2 KiB buffers, jumbo off: a hardware misbehaviour).
pub const fn rx_accept(st: &RxStatus, discarding: bool, room: usize) -> bool {
    !discarding && st.eop && !st.bad && st.len as usize >= 14 && st.len as usize <= room
}

/// Next descriptor to read, and consumed ones not yet written back to `RDT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxCursor {
    pub clean: u16,
    pub unposted: u16,
    /// The tail of a frame the driver dropped is still arriving.
    pub discarding: bool,
}

impl RxCursor {
    pub const fn new() -> Self {
        RxCursor { clean: 0, unposted: 0, discarding: false }
    }

    /// `RDT` with every descriptor but the one before `clean` handed over, so head == tail is empty. Initially `n - 1`.
    pub const fn rdt(&self, n: usize) -> u16 {
        if self.clean == 0 { (n - 1) as u16 } else { self.clean - 1 }
    }

    /// Re-post the returned descriptor before the next `flush_due`.
    pub fn take(&mut self, n: usize) -> u16 {
        let i = self.clean;
        self.clean = ring_next(i, n);
        self.unposted = self.unposted.saturating_add(1);
        i
    }

    pub const fn flush_due(&self, batch: u16) -> bool {
        self.unposted >= batch
    }

    pub fn flushed(&mut self) {
        self.unposted = 0;
    }
}

/// Transmit command bits (the byte above the length, both formats).
pub const TXD_CMD_EOP: u8 = 1 << 0;
pub const TXD_CMD_IFCS: u8 = 1 << 1;
pub const TXD_CMD_RS: u8 = 1 << 3;
pub const TXD_CMD_DEXT: u8 = 1 << 5;
/// `DTYP` = 1 (data descriptor), bits 23:20 of the extended format.
pub const TXD_DTYP_DATA: u64 = 1 << 20;
/// Descriptor done, in the status nibble of the second dword.
pub const TXD_STAT_DD: u64 = 1;

/// One whole frame: EOP, controller FCS, status write-back.
/// Legacy: length 15:0, command 31:24. Extended: length 19:0, `DTYP` 23:20, command with `DEXT` in 31:24.
pub const fn tx_frame(buf_bus: u64, len: usize, extended: bool) -> Desc {
    let cmd = (TXD_CMD_EOP | TXD_CMD_IFCS | TXD_CMD_RS) as u64;
    let dword = if extended {
        (len as u64 & 0xf_ffff) | TXD_DTYP_DATA | ((cmd | TXD_CMD_DEXT as u64) << 24)
    } else {
        (len as u64 & 0xffff) | (cmd << 24)
    };
    Desc { lo: buf_bus, hi: dword }
}

/// `DD`, bit 0 of the second dword's status nibble. Same place in both formats.
pub const fn tx_done(hi: u64) -> bool {
    (hi >> 32) & TXD_STAT_DD != 0
}

/// Oldest descriptor the controller may own (`clean`) and the next to fill (`tail`). One slot stays empty, so `clean == tail` is empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxCursor {
    pub clean: u16,
    pub tail: u16,
}

impl TxCursor {
    pub const fn new() -> Self {
        TxCursor { clean: 0, tail: 0 }
    }

    pub const fn full(&self, n: usize) -> bool {
        ring_next(self.tail, n) == self.clean
    }

    pub fn push(&mut self, n: usize) -> Option<u16> {
        if self.full(n) {
            return None;
        }
        let i = self.tail;
        self.tail = ring_next(i, n);
        Some(i)
    }

    /// Free what `done` reports sent. The last `unannounced` descriptors were never handed to the controller (the tail register
    /// does not cover them), so a completion there is no frame of ours: `Err`, and `clean` stays on it.
    pub fn reclaim(&mut self, n: usize, unannounced: u16, mut done: impl FnMut(u16) -> bool) -> Result<usize, ForeignDone> {
        let mut freed = 0;
        while self.clean != self.tail && done(self.clean) {
            let held = (self.tail as usize + n - self.clean as usize) % n;
            if held <= unannounced as usize && !ANNOUNCED_CANARY {
                return Err(ForeignDone);
            }
            self.clean = ring_next(self.clean, n);
            freed += 1;
        }
        Ok(freed)
    }
}

/// The controller completed a descriptor it was never given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForeignDone;

const ANNOUNCED_CANARY: bool = cfg!(all(test, feature = "nic-tx-announced-canary"));

/// Station address from `RAL0`/`RAH0` (the NVM load at reset). `None` for all-zero, all-ones, or multicast.
pub const fn mac_from_ra(ral: u32, rah: u32) -> Option<[u8; 6]> {
    let mac = [ral as u8, (ral >> 8) as u8, (ral >> 16) as u8, (ral >> 24) as u8, rah as u8, (rah >> 8) as u8];
    let mut zero = true;
    let mut ones = true;
    let mut i = 0;
    while i < 6 {
        zero &= mac[i] == 0;
        ones &= mac[i] == 0xff;
        i += 1;
    }
    if zero || ones || mac[0] & 1 != 0 {
        None
    } else {
        Some(mac)
    }
}

pub const fn ra_from_mac(mac: [u8; 6]) -> (u32, u32) {
    let ral = mac[0] as u32 | (mac[1] as u32) << 8 | (mac[2] as u32) << 16 | (mac[3] as u32) << 24;
    let rah = mac[4] as u32 | (mac[5] as u32) << 8 | RAH_AV;
    (ral, rah)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    pub up: bool,
    /// 10, 100 or 1000 (0 when the link is down).
    pub mbps: u16,
}

pub const fn link_from_status(status: u32) -> Link {
    if status & STATUS_LU == 0 {
        return Link { up: false, mbps: 0 };
    }
    let mbps = match status & STATUS_SPEED_MASK {
        0x00 => 10,
        0x40 => 100,
        _ => 1000,
    };
    Link { up: true, mbps }
}

/// [`REG_ITR`] for interrupts `us` microseconds apart.
pub const fn itr_word(us: u32) -> u32 {
    us * 1000 / 256
}

pub const fn icr_wakes_rx(icr: u32) -> bool {
    icr & ICR_RX != 0
}

/// Kconfig `E1000E_EXT_DESC`.
pub const EXT: bool = azos_limits::E1000E_EXT_DESC;

pub struct E1000eWire;

impl crate::pci_nic::Wire for E1000eWire {
    const NAME: &'static str = "e1000e";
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
    const IRQ: crate::pci_nic::IrqRegs = IRQ_REGS;
    /// Kconfig `E1000E_ITR_US`.
    const THROTTLE: (usize, u32) = (REG_ITR, itr_word(azos_limits::E1000E_ITR_US as u32));

    #[inline(always)]
    fn rx_status(hi: u64) -> RxStatus {
        rx_status(hi, EXT)
    }

    #[inline(always)]
    fn tx_frame(buf_bus: u64, len: usize) -> Desc {
        tx_frame(buf_bus, len, EXT)
    }

    #[inline(always)]
    fn link(status: u32) -> Link {
        link_from_status(status)
    }
}

#[cfg(feature = "e1000e")]
pub use device::*;

#[cfg(feature = "e1000e")]
mod device {
    use super::*;
    use crate::net_queue::MAX_NICS;
    use crate::pci_nic::{init_in_free_place, storage_for, Chip, IrqRegs, Nic, NicError, Regs, Wire};
    use azos_drv_base::kit_irq::MsiIrq;
    use azos_drv_virtio::virtio::kit_dma::{KernelBuf, Storage};
    use azos_drv_virtio::virtio::pci::msix_selftest::MsiRoute;
    use azos_pci::{BarWindow, ConfigSpace, FunctionInfo};

    /// Kconfig `E1000E_RX_DESCS` / `E1000E_TX_DESCS`.
    const RX_N: usize = azos_limits::E1000E_RX_DESCS as usize;
    const TX_N: usize = azos_limits::E1000E_TX_DESCS as usize;

    static MEM: [Storage<{ storage_for(RX_N, TX_N) }>; MAX_NICS] = [const { Storage::new() }; MAX_NICS];
    /// A place each, whose rings are allocated when a controller comes up in it.
    pub static NICS: [Nic<E1000eWire, KernelBuf, MsiIrq, RX_N, TX_N>; MAX_NICS] = [const { Nic::new(KernelBuf::IDLE, MsiIrq::new()) }; MAX_NICS];

    impl Chip for E1000eWire {
        type Model = ();

        fn identify(info: &FunctionInfo) -> Result<(), NicError> {
            if drives(info.device) { Ok(()) } else { Err(NicError::UnknownDevice) }
        }

        fn irq_regs(_model: ()) -> IrqRegs {
            IRQ_REGS
        }

        /// Stop the PCIe master, mask, stop both engines, drain DMA, then `CTRL.RST` (it clears itself).
        fn reset(r: &Regs<Self>, info: &FunctionInfo, _model: ()) -> Result<(), NicError> {
            r.quiesce(info);
            if !r.reset_via(CTRL_RST) {
                return Err(NicError::ResetTimeout);
            }
            r.after_reset();
            r.link_setup();
            Ok(())
        }

        fn start_queues(r: &Regs<Self>, rx_ring_bus: u64, tx_ring_bus: u64, _rx_queues: usize, rx_n: usize, tx_n: usize) {
            // Transmit ring, then receive ring, then the engines.
            r.describe_ring(&Self::TX, tx_ring_bus, tx_n);
            r.zero_ring(&Self::TX);
            r.wr(REG_TXDCTL, r.rd(REG_TXDCTL) | XDCTL_GRAN | XDCTL_QUEUE_ENABLE);
            r.wr(REG_TIPG, TIPG_COPPER);
            r.describe_ring(&Self::RX, rx_ring_bus, rx_n);
            r.zero_ring(&Self::RX);
            r.wr(REG_RXDCTL, r.rd(REG_RXDCTL) | XDCTL_GRAN | XDCTL_QUEUE_ENABLE);
            // The 82574 leaves the queue-enable bit sticky.
            r.await_queues();
            r.wr(REG_RXCSUM, 0);
            if EXT {
                r.wr(REG_RFCTL, r.rd(REG_RFCTL) | RFCTL_EXTEN);
            } else {
                r.wr(REG_RFCTL, r.rd(REG_RFCTL) & !RFCTL_EXTEN);
            }
            r.wr(REG_TCTL, TCTL_RUN);
            r.wr(REG_RCTL, RCTL_RUN);
        }

        fn detail(_model: (), f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "desc={}", if EXT { "ext" } else { "legacy" })
        }
    }

    pub fn init_pci<C, R>(
        cfg: &mut C,
        info: &FunctionInfo,
        window: &mut BarWindow,
        route: &mut R,
        mask: u64,
    ) -> Result<(), NicError>
    where
        C: ConfigSpace,
        R: MsiRoute,
    {
        init_in_free_place(&NICS, &MEM, cfg, info, window, route, 1, mask)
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

    /// Canary `e1000e-any-id-canary`: an I219 passes for an 82574L.
    #[test]
    fn only_the_82574l_is_bound() {
        for id in [0x153a, 0x15b8, 0x15e3, 0] {
            assert!(!drives(id), "{id:#x}");
        }
        let mut bound = 0;
        for line in include_str!("../hwbus.ids").lines().filter(|l| l.split_whitespace().next() == Some("e1000e")) {
            let id = line.split_whitespace().nth(1).and_then(|s| s.strip_prefix("pci:8086:")).expect("an Intel id");
            assert!(drives(u16::from_str_radix(id, 16).expect("a hex device id")), "{line}");
            bound += 1;
        }
        assert_eq!(bound, 1);
    }

    #[test]
    fn rx_status_reads_each_format_where_the_manual_puts_it() {
        let legacy = 0x0123 | 0xbeef << 16 | ((RXD_STAT_DD | RXD_STAT_EOP) as u64) << 32;
        let st = rx_status(legacy, false);
        assert_eq!(st, RxStatus { done: true, eop: true, len: 0x0123, bad: false });
        let ext = 0x3 | 0x0456 << 32 | 0x8100 << 48;
        let st = rx_status(ext, true);
        assert_eq!(st, RxStatus { done: true, eop: true, len: 0x0456, bad: false });
        assert_ne!(rx_status(legacy, true).len, 0x0123);
        assert_ne!(rx_status(ext, false).len, 0x0456);
    }

    #[test]
    fn rx_status_done_and_errors() {
        assert!(!rx_status(0x0600, false).done);
        assert!(!rx_status(0x0600 << 32, true).done);
        let dd_eop = (RXD_STAT_DD | RXD_STAT_EOP) as u64;
        assert!(rx_status(dd_eop << 32 | 0x01 << 40 | 60, false).bad);
        assert!(rx_status(dd_eop | 0x01 << 24 | 60 << 32, true).bad);
        assert!(rx_status(dd_eop << 32 | 0x80 << 40 | 60, false).bad);
        assert!(rx_status(dd_eop | 0x80 << 24 | 60 << 32, true).bad);
        assert!(!rx_status(dd_eop << 32 | 0x60 << 40 | 60, false).bad);
        assert!(!rx_status(dd_eop | 0x60 << 24 | 60 << 32, true).bad);
    }

    #[test]
    fn rx_accept_refuses_everything_but_a_whole_good_frame() {
        let good = RxStatus { done: true, eop: true, len: 60, bad: false };
        assert!(rx_accept(&good, false, 1514));
        assert!(!rx_accept(&RxStatus { eop: false, ..good }, false, 1514), "no EOP");
        assert!(!rx_accept(&RxStatus { bad: true, ..good }, false, 1514), "errors");
        assert!(!rx_accept(&RxStatus { len: 13, ..good }, false, 1514), "shorter than a header");
        assert!(rx_accept(&RxStatus { len: 14, ..good }, false, 1514), "exactly a header");
        assert!(!rx_accept(&RxStatus { len: 1515, ..good }, false, 1514), "does not fit");
        assert!(rx_accept(&RxStatus { len: 1514, ..good }, false, 1514), "exactly fits");
        assert!(!rx_accept(&good, true, 1514), "draining a dropped frame");
    }

    #[test]
    fn tx_frame_encodes_both_layouts() {
        let legacy = tx_frame(0x1000, 60, false);
        assert_eq!(legacy.lo, 0x1000);
        assert_eq!(legacy.hi, 0x0b00_003c);
        let ext = tx_frame(0x1000, 60, true);
        assert_eq!(ext.lo, 0x1000);
        assert_eq!(ext.hi, 0x2b10_003c);
        assert_eq!(tx_frame(0, 1514, false).hi & 0xffff, 1514);
        assert_eq!(tx_frame(0, 70000, false).hi & 0xffff_ffff, 0x0b00_0000 | (70000 & 0xffff));
        assert_eq!(tx_frame(0, 70000, true).hi & 0xf_ffff, 70000);
    }

    #[test]
    fn tx_done_reads_the_status_nibble() {
        assert!(!tx_done(tx_frame(0x1000, 60, false).hi));
        assert!(!tx_done(tx_frame(0x1000, 60, true).hi));
        assert!(tx_done(tx_frame(0x1000, 60, false).hi | 1 << 32));
        assert!(tx_done(tx_frame(0x1000, 60, true).hi | 1 << 32));
        assert!(!tx_done(1));
    }

    #[test]
    fn mac_from_ra_orders_bytes_and_refuses_junk() {
        let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let (ral, rah) = ra_from_mac(mac);
        assert_eq!(ral, 0x1200_5452);
        assert_eq!(rah, 0x8000_5634);
        assert_eq!(mac_from_ra(ral, rah), Some(mac));
        assert_eq!(mac_from_ra(ral, rah & !RAH_AV), Some(mac), "AV is not part of the address");
        assert_eq!(mac_from_ra(0, 0), None);
        assert_eq!(mac_from_ra(!0, 0xffff), None);
        assert_eq!(mac_from_ra(0x1200_5453, rah), None, "multicast");
    }

    #[test]
    fn link_from_status_decodes_speed() {
        assert_eq!(link_from_status(0x40), Link { up: false, mbps: 0 });
        assert_eq!(link_from_status(STATUS_LU), Link { up: true, mbps: 10 });
        assert_eq!(link_from_status(STATUS_LU | 0x40), Link { up: true, mbps: 100 });
        assert_eq!(link_from_status(STATUS_LU | 0x80), Link { up: true, mbps: 1000 });
        assert_eq!(link_from_status(STATUS_LU | 0xc0), Link { up: true, mbps: 1000 });
    }

    #[test]
    fn tx_cursor_fills_to_n_minus_one_and_wraps() {
        let n = 8;
        let mut c = TxCursor::new();
        for i in 0..7 {
            assert_eq!(c.push(n), Some(i));
        }
        assert!(c.full(n));
        assert_eq!(c.push(n), None);
        let mut done = [true, true, true, false, false, false, false, false];
        let freed = c.reclaim(n, 0, |i| done[i as usize]).unwrap();
        assert_eq!(freed, 3);
        assert!(!c.full(n));
        assert_eq!(c.push(n), Some(7));
        assert_eq!(c.push(n), Some(0));
        assert_eq!(c.push(n), Some(1));
        assert!(c.full(n));
        done = [false, true, true, false, true, true, true, true];
        assert_eq!(c.reclaim(n, 0, |i| done[i as usize]), Ok(0), "descriptor 3 is oldest and not done");
    }

    /// Five posted, the last two never announced. A completion on an announced one frees it. A completion on an unannounced one is
    /// refused, and nothing after it is freed.
    /// Canary `nic-tx-announced-canary`: reclaim stops asking which descriptors the controller was given.
    #[test]
    fn foreign_tx_done_is_refused() {
        let n = 8;
        let mut c = TxCursor::new();
        for _ in 0..5 {
            c.push(n).unwrap();
        }
        let all = |_| true;
        assert_eq!(c.reclaim(n, 2, |i| i < 3), Ok(3), "the announced three complete");
        assert_eq!(c.clean, 3);
        assert_eq!(c.reclaim(n, 2, all), Err(ForeignDone), "descriptor 3 was never announced");
        assert_eq!(c.clean, 3, "it is not freed");
        assert_eq!(c.reclaim(n, 1, |i| i == 3), Ok(1), "announced after a doorbell, it frees");
        assert_eq!(c.reclaim(n, 1, all), Err(ForeignDone), "the one still unannounced is the last");
    }

    /// The ring wraps: the oldest unannounced descriptor sits at a low index while `clean` is high.
    #[test]
    fn foreign_done_across_the_wrap() {
        let n = 8;
        let mut c = TxCursor { clean: 6, tail: 6 };
        for _ in 0..4 {
            c.push(n).unwrap();
        }
        assert_eq!(c.reclaim(n, 1, |i| i != 1), Ok(3), "6, 7 and 0 were announced");
        assert_eq!(c.clean, 1);
        assert_eq!(c.reclaim(n, 1, |_| true), Err(ForeignDone), "descriptor 1 is the unannounced one");
    }

    #[test]
    fn rx_cursor_tail_trails_the_read_index_by_one() {
        let n = 8;
        let mut c = RxCursor::new();
        assert_eq!(c.rdt(n), 7);
        assert_eq!(c.take(n), 0);
        assert_eq!(c.rdt(n), 0);
        for _ in 1..7 {
            c.take(n);
        }
        assert_eq!(c.clean, 7);
        assert_eq!(c.rdt(n), 6);
        assert_eq!(c.take(n), 7);
        assert_eq!(c.clean, 0);
        assert_eq!(c.rdt(n), 7, "full circle");
    }

    #[test]
    fn rx_cursor_batches_the_tail_write() {
        let n = 64;
        let mut c = RxCursor::new();
        for _ in 0..7 {
            c.take(n);
        }
        assert!(!c.flush_due(8));
        c.take(n);
        assert!(c.flush_due(8));
        c.flushed();
        assert!(!c.flush_due(8));
        assert_eq!(c.unposted, 0);
    }

    /// Owns descriptors from `RDH` to `RDT` and writes them back.
    struct FakeRx {
        ring: [Desc; 8],
        head: usize,
        ext: bool,
    }

    impl FakeRx {
        fn deliver(&mut self, tail: usize, len: u16, eop: bool, errors: u8) -> bool {
            if self.head == tail {
                return false; // the controller owns nothing: frame dropped
            }
            let status = RXD_STAT_DD | if eop { RXD_STAT_EOP } else { 0 };
            self.ring[self.head].hi = if self.ext {
                status as u64 | (errors as u64) << 24 | (len as u64) << 32
            } else {
                len as u64 | (status as u64) << 32 | (errors as u64) << 40
            };
            self.head = (self.head + 1) % 8;
            true
        }
    }

    #[test]
    fn rx_ring_round_trips_a_burst_in_both_formats() {
        for ext in [false, true] {
            let n = 8;
            let mut dev = FakeRx { ring: [rx_post(0); 8], head: 0, ext };
            let mut cur = RxCursor::new();
            let mut tail = cur.rdt(n) as usize;
            let accepted: usize = (0..8).map(|i| dev.deliver(tail, 60 + i, true, 0) as usize).sum();
            assert_eq!(accepted, 7, "one descriptor always stays with the driver");
            let mut got = [0u16; 8];
            let mut k = 0;
            loop {
                let st = rx_status(dev.ring[cur.clean as usize].hi, ext);
                if !st.done {
                    break;
                }
                assert!(rx_accept(&st, cur.discarding, 1514));
                got[k] = st.len;
                k += 1;
                let i = cur.take(n);
                dev.ring[i as usize] = rx_post(0x1000 * i as u64);
            }
            assert_eq!(&got[..7], &[60, 61, 62, 63, 64, 65, 66]);
            assert_eq!(k, 7);
            tail = cur.rdt(n) as usize;
            cur.flushed();
            assert_eq!(tail, 6);
            assert!(dev.deliver(tail, 100, true, 0));
            assert!(rx_status(dev.ring[cur.clean as usize].hi, ext).done);
            assert_eq!(rx_status(dev.ring[cur.clean as usize].hi, ext).len, 100);
        }
    }

    #[test]
    fn rx_split_frame_is_dropped_as_a_whole() {
        let first = RxStatus { done: true, eop: false, len: 2048, bad: false };
        let second = RxStatus { done: true, eop: true, len: 300, bad: false };
        let next = RxStatus { done: true, eop: true, len: 90, bad: false };
        let mut discarding = false;
        let mut verdicts = [false; 3];
        for (i, st) in [first, second, next].iter().enumerate() {
            verdicts[i] = rx_accept(st, discarding, 1514);
            discarding = !st.eop;
        }
        assert_eq!(verdicts, [false, false, true]);
    }

    #[test]
    fn programmed_values() {
        assert_eq!(RING_MULTIPLE, 8);
        assert_eq!(ring_bytes(64), 1024);
        assert_eq!(RCTL_RUN, 1 << 1 | 1 << 15 | 1 << 26, "no MPE: multicast comes by the filter");
        assert_eq!(TCTL_RUN, 0x0100_000a | 15 << 4 | 63 << 12);
        assert_eq!(TIPG_COPPER, 0x0060_2008);
        assert_eq!(IMS_RUN, 0x80 | 0x10 | 0x40 | 0x04);
        assert_eq!(itr_word(50), 195, "Linux e1000e's 1e9 / (20000 * 256)");
        assert!(itr_word(8000) <= 0xffff, "Kconfig's largest fits the field");
        assert!(icr_wakes_rx(ICR_RXT0));
        assert!(!icr_wakes_rx(ICR_LSC), "a link change alone is not a frame");
    }

    #[test]
    fn mta_slot_is_the_datasheets() {
        // Linux e1000_hash_mc_addr's example, filter type 0: ...:34:56 is 0x563.
        assert_eq!(mta_slot(&[0x01, 0xaa, 0x00, 0x12, 0x34, 0x56]), (0x563 / 32, 1 << (0x563 % 32)));
        assert_eq!(mta_slot(&[0x33, 0x33, 0, 0, 0, 1]), (0, 1 << 16));
        assert_eq!(mta_slot(&[0xff; 6]), (MTA_DWORDS - 1, 1 << 31));
    }

    /// pci_nic maps all its DMA through the function's domain; an id without `dma` is blocked when failing closed.
    #[test]
    fn every_pci_nic_declares_dma() {
        let mut n = 0;
        for line in include_str!("../hwbus.ids").lines().filter(|l| matches!(l.split_whitespace().next(), Some("e1000e" | "igc"))) {
            assert!(line.split_whitespace().any(|w| w == "dma"), "{line}");
            n += 1;
        }
        assert!(n > 2);
    }
}
