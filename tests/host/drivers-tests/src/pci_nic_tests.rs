// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Shared `Nic` for e1000e and igc. A driver that kept its own ring code would not go through these paths.

use super::e1000e::{
    E1000eWire, CTRL_GIO_MASTER_DISABLE, CTRL_SLU, EXT, ICR_LSC, ICR_RX, ICR_RXT0, ICR_TXDW, REG_RDT as E_RDT, REG_CTRL, REG_STATUS, REG_TDT as E_TDT, RXD_STAT_DD, RXD_STAT_EOP,
    mta_slot, MTA_DWORDS, RCTL_MPE, RCTL_RUN, REG_MTA, REG_RCTL, STATUS_GIO_MASTER_ENABLE, STATUS_LU,
};
use super::igc::{family, IgcWire, Model};
use super::pci_nic::{rings_drivable, station_after_reset, storage_for, IrqRegs, Nic, Rings, RxQueue, Wire, REG_EIMC, REG_EIMS};
use azos_drv_api::net::{NetError, RxFilter};
use azos_drv_base::kit_irq::MsiIrq;
use azos_drvkit::{DmaBuf, Irq};
use azos_drv_virtio::virtio::kit_dma::{KernelBuf, KernelDma, Storage};

/// One frame the way the table sends outside a batch: post, then ring.
trait PostRing {
    fn send(&self, frame: &[u8]) -> Result<usize, NetError>;
    fn recv(&self, buf: &mut [u8]) -> Result<usize, NetError>;
}

impl<W: Wire, B: DmaBuf, I: Irq, const R: usize, const T: usize> PostRing for Nic<W, B, I, R, T> {
    fn send(&self, frame: &[u8]) -> Result<usize, NetError> {
        let r = self.post(frame);
        self.ring();
        r
    }

    fn recv(&self, buf: &mut [u8]) -> Result<usize, NetError> {
        let mut n = 0;
        self.reap_rx(1, &mut |f| {
            n = f.len();
            buf[..n].copy_from_slice(f);
        });
        Ok(n)
    }
}
use azos_drv_virtio::virtio::Dma;

const N: usize = 8;
type Mem = Storage<{ storage_for(N, N) }>;
type KNic<W> = Nic<W, KernelBuf, MsiIrq, N, N>;
const BUF: usize = 2048;
const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const TOKEN: u32 = 7;

/// Both maps fit. The highest offset is igc `TXDCTL` at 0xe028.
struct Regs(&'static [core::sync::atomic::AtomicU32]);

impl Regs {
    fn new() -> Regs {
        let v: Vec<core::sync::atomic::AtomicU32> = (0..0x4000).map(|_| core::sync::atomic::AtomicU32::new(0)).collect();
        Regs(Box::leak(v.into_boxed_slice()))
    }
    fn addr(&self) -> usize {
        self.0.as_ptr() as usize
    }
    fn get(&self, off: usize) -> u32 {
        self.0[off / 4].load(core::sync::atomic::Ordering::SeqCst)
    }
    fn set(&self, off: usize, v: u32) {
        self.0[off / 4].store(v, core::sync::atomic::Ordering::SeqCst)
    }
}

fn writeback_for<W: Wire>(len: u16) -> u64 {
    let st = (RXD_STAT_DD | RXD_STAT_EOP) as u64;
    let wire_is_legacy_e1000e = W::NAME == "e1000e" && !EXT;
    if wire_is_legacy_e1000e {
        // Legacy: length 15:0, status 39:32.
        len as u64 | st << 32
    } else {
        // Extended / advanced: status 7:0, length 47:32.
        st | (len as u64) << 32
    }
}

struct Rig<W: Wire, B: DmaBuf + 'static, I: Irq + 'static> {
    nic: &'static Nic<W, B, I, N, N>,
    mem: Rings<B>,
    regs: Regs,
    tx_buf_bus: u64,
    rx_buf_bus: u64,
}

fn bring_up_over<W: Wire, D: azos_drvkit::Dma<Buf: 'static>, I: Irq + 'static>(
    nic: &'static Nic<W, D::Buf, I, N, N>,
    dma: &D,
    irq_on: bool,
    irq: IrqRegs,
) -> Rig<W, D::Buf, I> {
    let regs = Regs::new();
    regs.set(REG_STATUS, STATUS_LU);
    nic.set_bar(regs.addr(), irq);
    let mem = Rings::alloc(dma, N, N).unwrap();
    nic.prime(&mem);
    nic.go_live(mem, MAC, irq_on);
    Rig { nic, mem, regs, tx_buf_bus: mem.tx_bufs.bus(), rx_buf_bus: mem.rx_bufs.bus() }
}

fn bring_up<W: Wire>(nic: &'static KNic<W>, mem: &'static Mem, msi_token: Option<u32>, irq: IrqRegs) -> Rig<W, KernelBuf, MsiIrq> {
    if let Some(t) = msi_token {
        nic.irq(0).bind(t);
    }
    bring_up_over(nic, &KernelDma::new(Dma::fallback(), mem, u64::MAX).unwrap(), msi_token.is_some(), irq)
}

fn deliver<W: Wire, B: DmaBuf + 'static, I: Irq + 'static>(rig: &Rig<W, B, I>, i: usize, payload: &[u8]) {
    // SAFETY: the test is the controller; slot `i` is posted and idle.
    unsafe {
        core::ptr::copy_nonoverlapping(payload.as_ptr(), rig.mem.rx_buf(i), payload.len());
        (*rig.mem.rx_desc(i)).hi = writeback_for::<W>(payload.len() as u16);
    }
}

fn scenario<W: Wire, B: DmaBuf + 'static, I: Irq + 'static>(rig: &Rig<W, B, I>) {
    // The first tail hands over every receive descriptor but one, at this driver's RDT.
    assert!(rig.nic.is_ready());
    assert_eq!(rig.nic.mac(), MAC);
    assert_eq!(rig.regs.get(W::RX.tail), (N - 1) as u32);
    for i in 0..N {
        // SAFETY: reading the test's own ring.
        let d = unsafe { *rig.mem.rx_desc(i) };
        assert_eq!(d.lo, rig.rx_buf_bus + (i * BUF) as u64);
    }

    let frame: Vec<u8> = (0..60u8).collect();
    assert_eq!(rig.nic.send(&frame), Ok(60));
    // SAFETY: reading the test's own ring and buffer.
    unsafe {
        assert_eq!(*rig.mem.tx_desc(0), W::tx_frame(rig.tx_buf_bus, 60));
        assert_eq!(core::slice::from_raw_parts(rig.mem.tx_buf(0), 60), &frame[..]);
    }
    assert_eq!(rig.regs.get(W::TX.tail), 1);
    // Not completed by the controller yet: a second frame takes slot 1.
    assert_eq!(rig.nic.send(&frame[..14]), Ok(14));
    assert_eq!(rig.regs.get(W::TX.tail), 2);

    assert_eq!(rig.nic.post(&frame), Ok(60));
    assert_eq!(rig.nic.post(&frame), Ok(60));
    assert_eq!(rig.regs.get(W::TX.tail), 2, "the doorbell waits for the ring");
    rig.nic.ring();
    assert_eq!(rig.regs.get(W::TX.tail), 4);
    rig.nic.ring();
    assert_eq!(rig.regs.get(W::TX.tail), 4, "a ring with nothing posted writes nothing");

    assert_eq!(rig.nic.send(&[]), Err(NetError::BadLength));
    assert_eq!(rig.nic.send(&[0u8; 1519]), Err(NetError::BadLength));

    let mut buf = [0u8; 2048];
    assert_eq!(rig.nic.recv(&mut buf), Ok(0));
    let payload: Vec<u8> = (0..100u8).map(|b| b ^ 0x5a).collect();
    deliver(rig, 0, &payload);
    assert_eq!(rig.nic.recv(&mut buf), Ok(100));
    assert_eq!(&buf[..100], &payload[..]);
    // SAFETY: reading the test's own ring.
    let d = unsafe { *rig.mem.rx_desc(0) };
    assert_eq!(d.lo, rig.rx_buf_bus);
    assert_eq!(d.hi, 0, "re-posted whole: the write-back is gone");
    // Batch of one: `clean` is 1, so the tail is 0.
    assert_eq!(rig.regs.get(W::RX.tail), 0);

    // SAFETY: the test is the controller.
    unsafe {
        (*rig.mem.rx_desc(1)).hi = writeback_for::<W>(60) | if W::NAME == "e1000e" && !EXT { 1u64 << 40 } else { 1u64 << 24 };
    }
    deliver(rig, 2, &payload[..64]);
    assert_eq!(rig.nic.recv(&mut buf), Ok(64), "the errored frame is skipped");
}

/// e1000e's map through the shared paths. Point them at igc's `RDT` and the first tail checks fail.
#[test]
fn e1000e_wire_runs_through_the_shared_rings() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<E1000eWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    let rig = bring_up(&NIC, &MEM, None, E1000eWire::IRQ);
    scenario(&rig);
    // Only e1000e's registers were written: igc's queue block is untouched.
    assert_eq!(rig.regs.get(IgcWire::RX.tail), 0);
    assert_eq!(rig.regs.get(IgcWire::TX.tail), 0);
    assert_eq!(E_RDT, E1000eWire::RX.tail);
    assert_eq!(E_TDT, E1000eWire::TX.tail);
}

/// igc's map through the same code: advanced descriptors, queue block at 0xc000/0xe000.
#[test]
fn igc_wire_runs_through_the_shared_rings() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<IgcWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    let rig = bring_up(&NIC, &MEM, None, IgcWire::IRQ);
    scenario(&rig);
    assert_eq!(rig.regs.get(E1000eWire::RX.tail), 0);
    assert_eq!(rig.regs.get(E1000eWire::TX.tail), 0);
}

/// Own `ICR` and vector only. Receive causes count, a link change refreshes the cached link, and nothing answers before `go_live`.
/// `other` is the other family's interrupt block and stays masked.
fn irq_scenario<W: Wire>(nic: &'static KNic<W>, mem: &'static Mem, irq: IrqRegs, other: IrqRegs) {
    assert!(!nic.irq_driven());
    let rig = bring_up(nic, mem, Some(TOKEN), irq);
    assert!(nic.irq_driven());
    assert!(nic.msi_irq(TOKEN + 1).is_none(), "another vector's interrupt is not ours");
    assert_eq!(nic.rx_irq_count(), 0);
    rig.regs.set(irq.icr, ICR_RXT0);
    assert!(nic.msi_irq(TOKEN).is_some());
    assert_eq!(nic.rx_irq_count(), 1, "the receive cause is read at ICR {:#x}", irq.icr);
    // Link down: sends are refused.
    rig.regs.set(REG_STATUS, 0);
    rig.regs.set(irq.icr, ICR_LSC);
    assert!(nic.msi_irq(TOKEN).is_some());
    assert_eq!(nic.rx_irq_count(), 1, "a link change is not a receive cause");
    assert_eq!(nic.send(&[0u8; 60]), Err(NetError::NotReady));
    rig.regs.set(REG_STATUS, STATUS_LU);
    rig.regs.set(irq.icr, ICR_LSC);
    assert!(nic.msi_irq(TOKEN).is_some());
    assert_eq!(nic.send(&[0u8; 60]), Ok(60));
    assert_ne!(rig.regs.get(irq.ims), 0);
    assert_eq!(rig.regs.get(other.ims), 0, "IMS {:#x} is the other family's", other.ims);
}

#[test]
fn e1000e_interrupt_hook_uses_its_own_icr() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<E1000eWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    irq_scenario(&NIC, &MEM, E1000eWire::IRQ, family(Model::I225).irq);
}

#[test]
fn igc_interrupt_hook_uses_its_own_icr() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<IgcWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    irq_scenario(&NIC, &MEM, family(Model::I225).irq, family(Model::Igb).irq);
}

/// 82576 (`Model::Igb`) uses the block at 0xc0, not the I225's at 0x1500. Reading 0x1500 counts no receive interrupt.
#[test]
fn igc_on_an_82576_uses_the_igb_interrupt_block() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<IgcWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    irq_scenario(&NIC, &MEM, family(Model::Igb).irq, family(Model::I225).irq);
}

/// An interrupt masks the receive causes; a pass that stops at its budget leaves them masked, and the one that empties the ring arms
/// them. A link change is masked and armed the same way. Canary `nic-no-rx-mask-canary`: nothing is masked.
fn rx_mask_scenario<W: Wire>(nic: &'static KNic<W>, mem: &'static Mem) {
    let rig = bring_up(nic, mem, Some(TOKEN), W::IRQ);
    for i in 0..3 {
        deliver(&rig, i, &[i as u8; 60]);
    }
    rig.regs.set(W::IRQ.ims, 0);
    rig.regs.set(W::IRQ.icr, ICR_RXT0);
    assert!(nic.msi_irq(TOKEN).is_some());
    assert_eq!(rig.regs.get(W::IRQ.imc), ICR_RX, "the interrupt left the receive causes armed");
    assert_eq!(nic.reap_rx(2, &mut |_| {}), 2);
    assert_eq!(rig.regs.get(W::IRQ.ims), 0, "armed with a frame still in the ring");
    assert_eq!(nic.reap_rx(2, &mut |_| {}), 1);
    assert_eq!(rig.regs.get(W::IRQ.ims), ICR_RX, "not armed again: the NIC is silent from here on");
    rig.regs.set(W::IRQ.ims, 0);
    assert_eq!(nic.reap_rx(2, &mut |_| {}), 0);
    assert_eq!(rig.regs.get(W::IRQ.ims), 0, "armed twice for one interrupt");
    rig.regs.set(W::IRQ.icr, ICR_LSC);
    assert!(nic.msi_irq(TOKEN).is_some());
    assert_eq!(nic.reap_rx(2, &mut |_| {}), 0);
    assert_eq!(rig.regs.get(W::IRQ.ims), ICR_RX, "a link change left the receive causes masked");
}

#[test]
fn e1000e_masks_until_drained() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<E1000eWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    rx_mask_scenario(&NIC, &MEM);
}

#[test]
fn igc_masks_until_drained() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<IgcWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    rx_mask_scenario(&NIC, &MEM);
}

/// The consumer reads the frame where the controller wrote it, may post meanwhile, and gets nothing from a nested drain; the descriptor
/// goes back to the controller only afterwards. Canary `nic-rx-copy-canary`: it reads a copy.
#[test]
fn rx_lends_the_dma_buffer() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<E1000eWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    let rig = bring_up(&NIC, &MEM, None, E1000eWire::IRQ);
    for i in 0..2 {
        deliver(&rig, i, &[i as u8; 60]);
    }
    let mut at = 0;
    let n = NIC.reap_rx(8, &mut |f| {
        assert_eq!(f.as_ptr(), rig.mem.rx_buf(at) as *const u8);
        assert_eq!(f, &[at as u8; 60]);
        // SAFETY: reading the test's own ring.
        assert_ne!(unsafe { (*rig.mem.rx_desc(at)).hi }, 0, "posted again while the frame is read");
        assert_eq!(NIC.reap_rx(8, &mut |_| panic!("a frame lent twice")), 0);
        assert_eq!(NIC.send(f), Ok(60));
        at += 1;
    });
    assert_eq!(n, 2);
    // SAFETY: as above.
    assert_eq!(unsafe { ((*rig.mem.rx_desc(0)).hi, (*rig.mem.rx_desc(1)).hi) }, (0, 0), "posted again after it");
    assert_eq!(rig.regs.get(E_RDT), 1);
}

/// The ring restarted while a frame was out: its descriptor is not posted a second time over the new ring's.
#[test]
fn rx_lent_across_a_restart() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<E1000eWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    let rig = bring_up(&NIC, &MEM, None, E1000eWire::IRQ);
    deliver(&rig, 0, &[7; 60]);
    assert_eq!(NIC.reap_rx(1, &mut |_| NIC.relive(rig.mem, false)), 1);
    assert_eq!(rig.regs.get(E_RDT), (N - 1) as u32, "the new ring's first tail stands");
    deliver(&rig, 0, &[8; 60]);
    let mut buf = [0u8; 2048];
    assert_eq!(NIC.recv(&mut buf), Ok(60), "the new ring starts at descriptor 0 and is not held as lent");
}

const STAMP_CLOCK: u64 = 60_000_000_000 << crate::stamp::NS_SHIFT;

/// A 64-bit clock or latch of the controller.
fn set64(regs: &Regs, reg: usize, v: u64) {
    regs.set(reg, v as u32);
    regs.set(reg + 4, (v >> 32) as u32);
}

/// `age_ns` before the controller's clock now.
fn latch(regs: &Regs, reg: usize, age_ns: u64) {
    set64(regs, crate::stamp::REG_SYSTIML, STAMP_CLOCK);
    set64(regs, reg, STAMP_CLOCK - (age_ns << crate::stamp::NS_SHIFT));
}

fn mono_ns() -> u64 {
    azos_time::vdso_ns(azos_time::now())
}

/// `at` is `age_ns` before some moment since `from`.
fn assert_age(at: Option<u64>, age_ns: u64, from: u64) {
    let at = at.expect("a stamp") + age_ns;
    assert!((from..=mono_ns()).contains(&at), "{at} is not between {from} and now");
}

/// A Sync over Ethernet with sequence number `n`.
fn sync(n: u16) -> [u8; 60] {
    let mut f = [0; 60];
    f[12..14].copy_from_slice(&[0x88, 0xf7]);
    f[44..46].copy_from_slice(&n.to_be_bytes());
    f
}

/// As the controller keeps it: the bytes of the frame, above the end of the sender's identity.
fn latch_sequence(regs: &Regs, n: u16) {
    regs.set(crate::stamp::REG_RXSATRH, (n.swap_bytes() as u32) << 16 | 0xbeef);
}

/// A frame the controller stamped comes with that moment on our clock; one it did not has none. A frame that asks for its departure says
/// so in its descriptor, and a controller that latches nothing ends the wait. Canary `nic-stamp-unread-canary`: the latch is never read.
#[test]
fn igb_stamps_reach_our_clock() {
    use crate::stamp::*;
    static MEM: Mem = Mem::new();
    static NIC: KNic<IgcWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    const AGE_NS: u64 = 5_000_000;
    let rig = bring_up(&NIC, &MEM, None, family(Model::Igb).irq);
    assert!(!NIC.stamps(), "nobody started it");
    assert_eq!(NIC.post_stamped(&[0; 60]), Ok(None));
    start(&NIC.regs());
    assert!(NIC.stamps());
    latch(&rig.regs, REG_RXSTMPL, AGE_NS);
    latch_sequence(&rig.regs, 7);

    deliver(&rig, 0, &sync(7));
    deliver(&rig, 1, &[1; 60]);
    // SAFETY: the test is the controller.
    unsafe { (*rig.mem.rx_desc(0)).hi |= crate::igc::RXD_STAT_TS };
    rig.regs.set(REG_TSYNCRXCTL, TSYNC_ENABLED | TSYNC_VALID);
    let (t, mut came) = (mono_ns(), Vec::new());
    assert_eq!(NIC.reap_rx(4, &mut |_| came.push(NIC.rx_came_at(0))), 2);
    assert_age(came[0], AGE_NS, t);
    assert_eq!(came[1], None, "the next frame has the stamp of the one before");

    let ticket = NIC.post_stamped(&[0; 60]).unwrap().expect("the latch is free");
    NIC.ring();
    // SAFETY: reading the test's own ring.
    assert_ne!(unsafe { (*rig.mem.tx_desc(1)).hi } & crate::igc::ADVTXD_MAC_TSTAMP as u64, 0);
    assert_eq!(NIC.tx_left_at(ticket), None);
    latch(&rig.regs, REG_TXSTMPL, AGE_NS);
    rig.regs.set(REG_TSYNCTXCTL, TSYNC_ENABLED | TSYNC_VALID);
    let t = mono_ns();
    assert_age(NIC.tx_left_at(ticket), AGE_NS, t);
    assert_eq!(NIC.tx_left_at(ticket), None, "read twice");
    let old = NIC.post_stamped(&[0; 60]).unwrap().expect("read, so free again");
    latch(&rig.regs, REG_TXSTMPL, 2_000_000_000);
    assert_eq!(NIC.tx_left_at(old), None, "too old to be this frame's");
    assert_eq!(NIC.post(&[0; 60]), Ok(60));
    // SAFETY: as above.
    assert_eq!(unsafe { (*rig.mem.tx_desc(3)).hi } & crate::igc::ADVTXD_MAC_TSTAMP as u64, 0, "a frame that did not ask");
}

/// A received stamp whose sequence number is another frame's is nobody's. Canary `nic-stamp-unmatched-canary`: the frame at hand takes it.
#[test]
fn rx_stamp_goes_by_sequence() {
    use crate::stamp::*;
    static MEM: Mem = Mem::new();
    static NIC: KNic<IgcWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    let rig = bring_up(&NIC, &MEM, None, family(Model::Igb).irq);
    start(&NIC.regs());
    latch(&rig.regs, REG_RXSTMPL, 1_000);
    latch_sequence(&rig.regs, 0x0102);
    rig.regs.set(REG_TSYNCRXCTL, TSYNC_ENABLED | TSYNC_VALID);
    let frames = [sync(0x0201), sync(0x0102), [0; 60]];
    for (i, f) in frames.iter().enumerate() {
        deliver(&rig, i, f);
        // SAFETY: the test is the controller.
        unsafe { (*rig.mem.rx_desc(i)).hi |= crate::igc::RXD_STAT_TS };
    }
    let mut came = Vec::new();
    assert_eq!(NIC.reap_rx(4, &mut |_| came.push(NIC.rx_came_at(0).is_some())), 3);
    assert_eq!(came, [false, true, false]);
}

/// A frame still queued when its sender gave up leaves later, and its stamp is not the following frame's: that one does not ask while the
/// first is due. Once the stamp has come it is let go and the latch is free. A reset forgets who asked.
/// Canary `nic-stamp-latch-shared-canary`: the second frame asks, and gets the first one's stamp.
#[test]
fn late_departure_stamp_is_nobodys() {
    use crate::stamp::*;
    static MEM: Mem = Mem::new();
    static NIC: KNic<IgcWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    let rig = bring_up(&NIC, &MEM, None, family(Model::Igb).irq);
    start(&NIC.regs());
    // SAFETY: reading the test's own ring.
    let asks = |i: usize| unsafe { (*rig.mem.tx_desc(i)).hi } & crate::igc::ADVTXD_MAC_TSTAMP as u64 != 0;
    let first = NIC.post_stamped(&[1; 60]).unwrap().expect("the latch is free");
    NIC.ring();
    assert_eq!(NIC.tx_left_at(first), None, "it has not left");

    let second = NIC.post_stamped(&[2; 60]).unwrap();
    NIC.ring();
    // Now the first one leaves.
    latch(&rig.regs, REG_TXSTMPL, 1_000);
    rig.regs.set(REG_TSYNCTXCTL, TSYNC_ENABLED | TSYNC_VALID);
    assert_eq!(second.and_then(|t| NIC.tx_left_at(t)), None, "the second frame has the first one's stamp");
    assert_eq!((asks(0), asks(1)), (true, false));

    let third = NIC.post_stamped(&[3; 60]).unwrap().expect("the first one's stamp came: the latch is free");
    assert!(asks(2));
    assert_ne!(third, first);
    assert_eq!(NIC.tx_left_at(first), None, "a sender that comes back late");
    assert!(NIC.tx_left_at(third).is_some());

    rig.regs.set(REG_TSYNCTXCTL, TSYNC_ENABLED);
    let lost = NIC.post_stamped(&[4; 60]).unwrap().expect("free");
    NIC.relive(rig.mem, false);
    let after = NIC.post_stamped(&[5; 60]).unwrap().expect("a reset forgets who asked");
    rig.regs.set(REG_TSYNCTXCTL, TSYNC_ENABLED | TSYNC_VALID);
    assert_eq!(NIC.tx_left_at(lost), None);
    assert!(NIC.tx_left_at(after).is_some());
}

/// A bring-up that fails leaves nothing mapped, whether it got every buffer or the last one was refused.
#[test]
fn failed_rings_go_back() {
    static WHOLE: Mem = Mem::new();
    static SHORT: Storage<{ storage_for(N, N) - 4096 }> = Storage::new();
    let whole = KernelDma::new(Dma::fallback(), &WHOLE, u64::MAX).unwrap();
    let rings = Rings::alloc(&whole, N, N).unwrap();
    assert!(Rings::alloc(&whole, N, N).is_err(), "the storage holds one set");
    rings.free(&whole);
    assert!(Rings::alloc(&whole, N, N).is_ok());

    let short = KernelDma::new(Dma::fallback(), &SHORT, u64::MAX).unwrap();
    assert!(Rings::alloc(&short, N, N).is_err());
    assert!(azos_drvkit::Dma::alloc(&short, storage_for(N, N) - 4096, azos_drvkit::Direction::Bidirectional).is_ok(), "what it got before is still out");
}

const QUEUES: usize = 4;
type QNic = Nic<IgcWire, KernelBuf, MsiIrq, N, N, QUEUES>;
type QMem = Storage<{ storage_for(N * QUEUES, N) }>;
const KEY: [u8; 40] = [0xa5; 40];

const fn queued(tx_budget_ms: u64) -> QNic {
    Nic::with_queues(KernelBuf::IDLE, [const { RxQueue::new(KernelBuf::IDLE, MsiIrq::new()) }; QUEUES], tx_budget_ms)
}

/// `nic` live over `mem` with a vector a queue: queue `q`'s is `TOKEN + q`.
fn bring_up_queues(nic: &'static QNic, mem: &'static QMem) -> (Regs, Rings<KernelBuf>) {
    let regs = Regs::new();
    regs.set(REG_STATUS, STATUS_LU);
    nic.set_bar(regs.addr(), family(Model::Igb).irq);
    let rings = Rings::alloc(&KernelDma::new(Dma::fallback(), mem, u64::MAX).unwrap(), N * QUEUES, N).unwrap();
    nic.prime(&rings);
    for q in 0..QUEUES {
        nic.irq(q).bind(TOKEN + q as u32);
    }
    nic.set_queues(QUEUES, TOKEN + QUEUES as u32);
    nic.go_live(rings, MAC, true);
    (regs, rings)
}

/// The controller wrote a frame of `tag`s into descriptor `i` of queue `q`.
fn deliver_on(rings: &Rings<KernelBuf>, q: usize, i: usize, tag: u8) {
    // SAFETY: the test is the controller; the slot is posted and idle.
    unsafe {
        core::ptr::write_bytes(rings.rx_buf(q * N + i), tag, 60);
        (*rings.rx_desc(q * N + i)).hi = writeback_for::<IgcWire>(60);
    }
}

/// Each queue hands out its own frames, posts them on its own ring and has its own vector; vector 0 also brings the link.
#[test]
fn queues_keep_their_own_ring() {
    static MEM: QMem = QMem::new();
    static NIC: QNic = queued(1_000);
    let (regs, rings) = bring_up_queues(&NIC, &MEM);
    for q in 0..QUEUES {
        assert_eq!(regs.get(IgcWire::rx(q).tail), (N - 1) as u32, "queue {q}");
    }
    assert_eq!(regs.get(REG_EIMS), 1, "a queue nobody reads interrupts nobody");
    deliver_on(&rings, 0, 0, 10);
    deliver_on(&rings, 2, 0, 12);
    let read = |q: usize| {
        let mut tags = Vec::new();
        NIC.reap_rx_on(q, 8, &mut |f| tags.push(f[0]));
        tags
    };
    assert_eq!((read(1), read(2), read(0)), (vec![], vec![12], vec![10]));
    assert_eq!(read(QUEUES), vec![], "no such queue");
    assert_eq!((regs.get(IgcWire::rx(1).tail), regs.get(IgcWire::rx(2).tail)), ((N - 1) as u32, 0));
    // SAFETY: reading the test's own ring.
    assert_eq!(unsafe { *rings.rx_desc(2 * N) }.lo, rings.rx_bufs.bus() + (2 * N * BUF) as u64, "its own buffer, again");

    assert_eq!(NIC.msi_irq(TOKEN + 2), Some(2));
    assert_eq!(regs.get(REG_EIMC), 1 << 2, "only its vector is masked");
    assert_eq!(NIC.msi_irq(TOKEN + QUEUES as u32 + 1), None);
    assert_eq!(read(2), vec![]);
    assert_eq!(regs.get(REG_EIMS), 1 << 2, "armed by the pass that found the ring empty");
    regs.set(REG_STATUS, 0);
    regs.set(family(Model::Igb).irq.icr, ICR_LSC);
    assert_eq!(NIC.msi_irq(TOKEN), Some(0));
    assert_eq!(NIC.post(&[0; 60]), Err(NetError::NotReady), "the link went down");
}

/// Vector `q` is queue `q`'s in the table of each model, the one after them the transmit ring's, vector 0 the other causes', and a
/// delivered cause clears itself.
#[test]
fn vectors_follow_the_model() {
    use crate::igc::*;
    static NIC: QNic = queued(1_000);
    let ivars = |model| {
        let regs = Regs::new();
        NIC.set_bar(regs.addr(), family(model).irq);
        start_vectors(&NIC.regs(), model, 4);
        assert_eq!((regs.get(REG_GPIE), regs.get(REG_EIAC), regs.get(REG_IVAR_MISC)), (GPIE_MSIX, 0x1f, 0x8000));
        assert_eq!([12, 16].map(|v| regs.get(REG_EITR0 + v)), [eitr_word(azos_limits::IGC_EITR_US as u32); 2]);
        [0, 1, 2, 3].map(|i| regs.get(REG_IVAR0 + 4 * i))
    };
    assert_eq!(ivars(Model::Igb), [0x8480, 0x81, 0x82, 0x83]);
    assert_eq!(ivars(Model::I225), [0x0081_8480, 0x0083_0082, 0, 0]);
}

/// With a vector a queue, a sender that waits for room is told by the transmit vector: armed by the poller that found the ring full, once,
/// and never while nobody waits. Mutant `nic-room-vector-unarmed`: the cause mask is armed, which this mode does not look at.
#[test]
fn room_has_its_own_vector() {
    static MEM: QMem = QMem::new();
    static NIC: QNic = queued(60_000);
    const ROOM: u32 = 1 << QUEUES;
    let (regs, rings) = bring_up_queues(&NIC, &MEM);
    assert_eq!(regs.get(REG_EIMS) & ROOM, 0, "every frame sent would interrupt");
    for _ in 0..N - 1 {
        assert_eq!(NIC.post(&[0; 60]), Ok(60));
    }
    NIC.ring();
    assert_eq!(NIC.post(&[0; 60]), Err(NetError::QueueFull));
    regs.set(REG_EIMS, 0);
    NIC.reap_tx();
    assert_eq!(regs.get(REG_EIMS), ROOM, "nothing will say when the ring drains");
    assert_eq!(NIC.msi_irq(TOKEN + QUEUES as u32), Some(0), "queue 0's consumer looks for room");
    assert_eq!(regs.get(REG_EIMC), ROOM);
    for i in 0..N - 1 {
        // SAFETY: the test is the controller; every frame left.
        unsafe { (*rings.tx_desc(i)).hi |= (crate::e1000e::TXD_STAT_DD as u64) << 32 };
    }
    regs.set(REG_EIMC, 0);
    NIC.reap_tx();
    assert_eq!((NIC.tx_room(), regs.get(REG_EIMC)), (Some(true), ROOM));
}

/// Flows go only to queues that have a consumer, and still do after a reset. Canary `nic-spread-lost-canary`.
#[test]
fn flows_go_to_joined_queues() {
    use crate::igc::{MRQC_RSS, REG_MRQC, REG_RETA, REG_RSSRK};
    static MEM: QMem = QMem::new();
    static NIC: QNic = queued(1_000);
    let (regs, rings) = bring_up_queues(&NIC, &MEM);
    assert_eq!(regs.get(REG_MRQC), 0, "every frame on queue 0 until another has a consumer");
    NIC.join(3, &KEY);
    NIC.join(1, &[0; 40]);
    NIC.join(QUEUES, &KEY);
    let check = |regs: &Regs| {
        assert_eq!(regs.get(REG_MRQC), MRQC_RSS);
        assert_eq!(regs.get(REG_EIMS), 0b1011);
        assert_eq!(regs.get(REG_RSSRK + 36), 0xa5a5_a5a5, "the first secret stays");
        let table: Vec<u8> = (0..32).flat_map(|i| regs.get(REG_RETA + 4 * i).to_le_bytes()).collect();
        for q in [0, 1, 3] {
            assert!(table.iter().filter(|&&t| t == q).count() >= 128 / 3, "queue {q} has its share");
        }
        assert!(!table.contains(&2), "queue 2 has no consumer");
    };
    check(&regs);
    for reg in [REG_MRQC, REG_EIMS, REG_RSSRK + 36].into_iter().chain((0..32).map(|i| REG_RETA + 4 * i)) {
        regs.set(reg, 0);
    }
    NIC.relive(rings, true);
    check(&regs);
}

/// A reset gives every buffer to the controller, so it waits until no other queue's consumer reads one, and lends none meanwhile.
/// Canary `nic-reset-under-reader-canary`: the frame is posted again under its reader.
#[test]
fn reset_waits_for_other_readers() {
    static MEM: QMem = QMem::new();
    static NIC: QNic = queued(TX_BUDGET_MS);
    static COUNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    fn restart(nic: &QNic) -> bool {
        COUNT.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        let rings = Rings::alloc(&KernelDma::new(Dma::fallback(), &MEM, u64::MAX).unwrap(), N * QUEUES, N).unwrap();
        nic.prime(&rings);
        nic.relive(rings, true);
        true
    }
    let resets = || COUNT.load(core::sync::atomic::Ordering::SeqCst);
    let (_regs, rings) = bring_up_queues(&NIC, &MEM);
    NIC.set_restart(restart);
    assert_eq!(NIC.post(&[0; 60]), Ok(60));
    NIC.ring();
    deliver_on(&rings, 1, 0, 1);
    deliver_on(&rings, 2, 0, 2);
    assert_eq!(NIC.reap_rx_on(1, 1, &mut |f| {
        // The transmit ring is found wedged by queue 0's consumer while this frame is read.
        let t = crate::clint::Instant::now();
        while NIC.reap_tx().is_some() && t.elapsed().as_millis() < 10 * TX_BUDGET_MS as u128 {
            crate::clint::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(resets(), 0, "reset under a reader");
        assert_eq!(NIC.reap_rx_on(2, 1, &mut |_| {}), 0, "lent while a reset waits");
        assert_eq!(f[0], 1);
    }), 1);
    assert_eq!(NIC.reap_tx(), None);
    assert_eq!(resets(), 1, "the reader is done");
    deliver_on(&rings, 2, 0, 3);
    assert_eq!(NIC.reap_rx_on(2, 1, &mut |f| assert_eq!(f[0], 3)), 1, "and lending is on again");
}

/// What a consumer on another CPU reads is stored before the interrupt that wakes it is armed. The host orders it anyway, so the test
/// counts the barriers: mutants `nic-live-unordered`, `nic-join-unordered` and `nic-arm-unordered` each drop one.
#[test]
fn stores_precede_each_arming() {
    use azos_dma::order::trace::{count, Barrier};
    static MEM: QMem = QMem::new();
    static NIC: QNic = queued(1_000);
    let (_regs, rings) = bring_up_queues(&NIC, &MEM);
    let ran = |f: &dyn Fn()| {
        let before = count(Barrier::IoWmb);
        f();
        count(Barrier::IoWmb) - before
    };
    assert_eq!(ran(&|| NIC.join(1, &KEY)), 1, "a queue joins");
    assert_eq!(NIC.msi_irq(TOKEN + 1), Some(1));
    assert_eq!(ran(&|| assert_eq!(NIC.reap_rx_on(1, 8, &mut |_| {}), 0)), 1, "an empty ring is armed again");
    assert_eq!(ran(&|| NIC.relive(rings, true)), 3, "the rings' tails, vector 0, then the joined queues'");
}

/// A queue's interrupt as soon as the controller is live again, while the reset still has things to say: its consumer gets the frame. If it
/// did not, its vector would stay masked and nobody would come back. Canary `nic-lending-late-canary`.
#[test]
fn frame_right_after_a_reset() {
    use core::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    static MEM: QMem = QMem::new();
    static NIC: QNic = queued(TX_BUDGET_MS);
    static CAME: AtomicUsize = AtomicUsize::new(usize::MAX);
    fn restart(nic: &QNic) -> bool {
        let rings = Rings::alloc(&KernelDma::new(Dma::fallback(), &MEM, u64::MAX).unwrap(), N * QUEUES, N).unwrap();
        nic.prime(&rings);
        nic.relive(rings, true);
        deliver_on(&rings, 1, 0, 1);
        assert_eq!(nic.msi_irq(TOKEN + 1), Some(1));
        CAME.store(nic.reap_rx_on(1, 8, &mut |_| {}), SeqCst);
        true
    }
    let _rig = bring_up_queues(&NIC, &MEM);
    NIC.join(1, &KEY);
    NIC.set_restart(restart);
    assert_eq!(NIC.post(&[0; 60]), Ok(60));
    NIC.ring();
    let t = crate::clint::Instant::now();
    while CAME.load(SeqCst) == usize::MAX {
        assert!(t.elapsed().as_secs() < 5, "never reset");
        NIC.reap_tx();
        crate::clint::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(CAME.load(SeqCst), 1);
}

/// One latch, one queue that reads it. Canary `nic-stamp-any-queue-canary`: two CPUs would read it at once.
#[test]
fn only_queue_zero_reads_stamps() {
    use crate::stamp::*;
    static MEM: QMem = QMem::new();
    static NIC: QNic = queued(1_000);
    let (regs, rings) = bring_up_queues(&NIC, &MEM);
    start(&NIC.regs());
    latch(&regs, REG_RXSTMPL, 1_000);
    latch_sequence(&regs, 7);
    regs.set(REG_TSYNCRXCTL, TSYNC_ENABLED | TSYNC_VALID);
    let came = |q: usize| {
        // SAFETY: the test is the controller; the slot is posted and idle.
        unsafe {
            core::ptr::copy_nonoverlapping(sync(7).as_ptr(), rings.rx_buf(q * N), 60);
            (*rings.rx_desc(q * N)).hi = writeback_for::<IgcWire>(60) | crate::igc::RXD_STAT_TS;
        }
        let mut came = None;
        assert_eq!(NIC.reap_rx_on(q, 1, &mut |_| came = NIC.rx_came_at(q)), 1);
        came
    };
    assert_eq!(came(1), None);
    assert!(came(0).is_some());
}

/// One controller a place, until it fails to come up.
#[test]
fn a_place_takes_one_controller() {
    static NICS: [KNic<E1000eWire>; 2] = [const { Nic::new(KernelBuf::IDLE, MsiIrq::new()) }; 2];
    let take = || NICS.iter().position(|n| n.claim());
    assert_eq!((take(), take(), take()), (Some(0), Some(1), None));
    NICS[0].give_back();
    assert_eq!(take(), Some(0));
}

/// The first step of a reset asks the PCIe master to stop, keeps the rest of `CTRL`, and says whether its requests ended.
/// Canary `nic-no-master-stop-canary`: it asks for nothing.
#[test]
fn reset_stops_the_master() {
    static NIC: KNic<E1000eWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    let regs = Regs::new();
    NIC.set_bar(regs.addr(), E1000eWire::IRQ);
    regs.set(REG_CTRL, CTRL_SLU);
    assert!(NIC.regs().stop_master());
    assert_eq!(regs.get(REG_CTRL), CTRL_SLU | CTRL_GIO_MASTER_DISABLE);
    regs.set(REG_STATUS, STATUS_GIO_MASTER_ENABLE);
    assert!(!NIC.regs().stop_master(), "a request still pending");
}

/// A controller's own address has to come back; one the board gave is written again, and an address the NVM shows only now is refused.
#[test]
fn given_station_outlives_reset() {
    let other = [0x02, 0, 0, 0, 0, 1];
    assert_eq!(station_after_reset(Some(MAC), true, MAC), Some(MAC));
    assert_eq!(station_after_reset(None, true, MAC), None, "the NVM load did not finish");
    assert_eq!(station_after_reset(Some(other), true, MAC), None);
    assert_eq!(station_after_reset(None, false, MAC), Some(MAC));
    assert_eq!(station_after_reset(Some(other), false, MAC), None);
}

/// The NIC lets every group in until it is told which, then only those, and holds them across a reset. A stopped NIC is not started by a filter.
/// Canary `nic-filter-lost-canary`: after the reset no multicast frame comes up.
fn filter_scenario<W: Wire>(nic: &'static KNic<W>, mem: &'static Mem) {
    const GROUPS: [[u8; 6]; 3] = [[0x01, 0, 0x5E, 0, 0, 1], [0x33, 0x33, 0, 0, 0, 1], [0x33, 0x33, 0xFF, 0x12, 0x34, 0x56]];
    let regs = Regs::new();
    nic.set_bar(regs.addr(), W::IRQ);
    let rings = Rings::alloc(&KernelDma::new(Dma::fallback(), mem, u64::MAX).unwrap(), N, N).unwrap();
    let table = || (0..MTA_DWORDS).map(|i| regs.get(REG_MTA + 4 * i)).collect::<Vec<u32>>();
    // What `start_queues` leaves, and a reset before it.
    let reset = || {
        (0..MTA_DWORDS).for_each(|i| regs.set(REG_MTA + 4 * i, 0));
        regs.set(REG_RCTL, RCTL_RUN);
    };
    let mut want = vec![0u32; MTA_DWORDS];
    for mac in &GROUPS {
        let (word, bit) = mta_slot(mac);
        want[word] |= bit;
    }

    reset();
    nic.go_live(rings, MAC, false);
    assert_eq!(regs.get(REG_RCTL), RCTL_RUN | RCTL_MPE, "nobody said which groups yet");
    assert!(nic.set_rx_filter(RxFilter::Groups(&GROUPS)));
    assert_eq!((regs.get(REG_RCTL), table()), (RCTL_RUN, want.clone()));

    reset();
    nic.relive(rings, false);
    assert_eq!((regs.get(REG_RCTL), table()), (RCTL_RUN, want), "the reset forgot the groups");

    assert!(nic.set_rx_filter(RxFilter::AllMulticast));
    assert_eq!(regs.get(REG_RCTL), RCTL_RUN | RCTL_MPE);
    nic.stop();
    assert!(nic.set_rx_filter(RxFilter::Groups(&GROUPS[..1])));
    assert_eq!(regs.get(REG_RCTL), 0, "a filter turned a stopped receiver on");
}

#[test]
fn e1000e_filter_survives_a_reset() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<E1000eWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    filter_scenario(&NIC, &MEM);
}

#[test]
fn igc_filter_survives_a_reset() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<IgcWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    filter_scenario(&NIC, &MEM);
}

/// Bring-up and the one after a reset write Kconfig's throttle over whatever the register held. Canary `nic-no-throttle-canary`.
fn throttle_scenario<W: Wire>(nic: &'static KNic<W>, mem: &'static Mem, reg: usize, word: u32) {
    let regs = Regs::new();
    nic.set_bar(regs.addr(), W::IRQ);
    nic.irq(0).bind(TOKEN);
    let rings = Rings::alloc(&KernelDma::new(Dma::fallback(), mem, u64::MAX).unwrap(), N, N).unwrap();
    regs.set(reg, !0);
    nic.go_live(rings, MAC, true);
    assert_eq!(regs.get(reg), word);
    regs.set(reg, !0);
    nic.relive(rings, true);
    assert_eq!(regs.get(reg), word, "after a reset");
}

#[test]
fn e1000e_throttle_from_kconfig() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<E1000eWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    throttle_scenario(&NIC, &MEM, 0xc4, crate::e1000e::itr_word(azos_limits::E1000E_ITR_US as u32));
}

#[test]
fn igc_throttle_from_kconfig() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<IgcWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    throttle_scenario(&NIC, &MEM, 0x1680, crate::igc::eitr_word(azos_limits::IGC_EITR_US as u32));
}

/// Bring-up with no cable ends at once with the NIC up and its frames refused. The link's arrival is read by the next send though
/// its interrupt was not taken yet, and stored by the interrupt. Canary `nic-link-wait-canary`: bring-up waits for the link.
fn no_link_scenario<W: Wire>(nic: &'static KNic<W>, mem: &'static Mem) {
    let regs = Regs::new();
    nic.set_bar(regs.addr(), W::IRQ);
    let rings = Rings::alloc(&KernelDma::new(Dma::fallback(), mem, u64::MAX).unwrap(), N, N).unwrap();
    nic.prime(&rings);
    nic.irq(0).bind(TOKEN);
    let t = crate::clint::Instant::now();
    nic.go_live(rings, MAC, true);
    assert!(t.elapsed() < std::time::Duration::from_millis(500), "bring-up waited {:?} for a link", t.elapsed());
    assert!(nic.is_ready());
    assert_eq!(nic.send(&[0u8; 60]), Err(NetError::NotReady));
    regs.set(REG_STATUS, STATUS_LU);
    assert_eq!(nic.send(&[0u8; 60]), Ok(60), "the link is up and its interrupt still pending");
    regs.set(REG_STATUS, 0);
    assert_eq!(nic.send(&[0u8; 60]), Err(NetError::NotReady), "a send stored a state only the interrupt may");
    regs.set(REG_STATUS, STATUS_LU);
    regs.set(W::IRQ.icr, ICR_LSC);
    assert!(nic.msi_irq(TOKEN).is_some());
    assert_eq!(nic.send(&[0u8; 60]), Ok(60));
}

#[test]
fn e1000e_bring_up_without_link() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<E1000eWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    no_link_scenario(&NIC, &MEM);
}

#[test]
fn igc_bring_up_without_link() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<IgcWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    no_link_scenario(&NIC, &MEM);
}

/// A full ring arms the write-back interrupt from the poller, keeps it masked between that interrupt and the poller's look, and
/// takes frames again at a quarter free, with the interrupt off.
/// Mutants `nic-tx-room-unarmed` (nothing is armed) and `nic-tx-room-forgotten` (a ring that drained unseen stays full).
fn tx_room_scenario<W: Wire>(nic: &'static KNic<W>, mem: &'static Mem) {
    let rig = bring_up(nic, mem, Some(TOKEN), W::IRQ);
    let sent = |i: usize| {
        // SAFETY: the test is the controller: it marks the frame sent.
        unsafe { (*rig.mem.tx_desc(i)).hi |= (crate::e1000e::TXD_STAT_DD as u64) << 32 };
    };
    for _ in 0..N - 1 {
        assert_eq!(nic.send(&[0u8; 60]), Ok(60));
    }
    assert_eq!(nic.tx_room(), Some(true));
    assert_eq!(nic.send(&[0u8; 60]), Err(NetError::QueueFull));
    assert_eq!(nic.tx_room(), Some(false));

    rig.regs.set(W::IRQ.ims, 0);
    assert!(nic.reap_tx().is_some());
    assert_eq!(rig.regs.get(W::IRQ.ims), ICR_TXDW, "nothing will say when the ring drains");
    sent(0);
    rig.regs.set(W::IRQ.icr, ICR_TXDW);
    assert!(nic.msi_irq(TOKEN).is_some());
    assert_eq!(rig.regs.get(W::IRQ.imc), ICR_TXDW, "every frame sent would interrupt");
    rig.regs.set(W::IRQ.ims, 0);
    assert!(nic.reap_tx().is_some());
    assert_eq!(nic.tx_room(), Some(false), "one slot wakes nobody");
    assert_eq!(rig.regs.get(W::IRQ.ims), ICR_TXDW, "armed again for the rest");
    sent(1);
    rig.regs.set(W::IRQ.imc, 0);
    assert!(nic.reap_tx().is_some());
    assert_eq!(nic.tx_room(), Some(true));
    assert_eq!(rig.regs.get(W::IRQ.imc), ICR_TXDW);

    // Full again, and another send reclaims the whole ring before the poller looks.
    for _ in 0..2 {
        assert_eq!(nic.send(&[0u8; 60]), Ok(60));
    }
    assert_eq!(nic.send(&[0u8; 60]), Err(NetError::QueueFull));
    for i in 0..N {
        sent(i);
    }
    assert_eq!(nic.post(&[0u8; 60]), Ok(60));
    assert_eq!(nic.reap_tx(), None, "the ring holds no announced frame");
    assert_eq!(nic.tx_room(), Some(true), "a ring that drained unseen stays full for its waiters");
}

#[test]
fn e1000e_ring_wakes_at_room() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<E1000eWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    tx_room_scenario(&NIC, &MEM);
}

#[test]
fn igc_ring_wakes_at_room() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<IgcWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    tx_room_scenario(&NIC, &MEM);
}

/// Short on purpose: the host clock is real time.
const TX_BUDGET_MS: u64 = 30;

/// What `restart` does after reset: prime the same buffers, go live again, and count it.
fn relive<W: Wire>(nic: &KNic<W>, mem: &'static Mem, count: &core::sync::atomic::AtomicU32) -> bool {
    count.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    let rings = Rings::alloc(&KernelDma::new(Dma::fallback(), mem, u64::MAX).unwrap(), N, N).unwrap();
    nic.prime(&rings);
    nic.relive(rings, false);
    true
}

/// Send until the watch fires. Looks 5 ms apart stay under the stall gap, so the guest counts as running.
fn send_until_wedged<W: Wire>(nic: &KNic<W>) -> std::time::Duration {
    let t0 = crate::clint::Instant::now();
    loop {
        match nic.send(&[0u8; 60]) {
            Err(NetError::NotReady) => return t0.elapsed(),
            Ok(_) | Err(NetError::QueueFull) => {}
            Err(e) => panic!("send answered {e:?}"),
        }
        assert!(t0.elapsed().as_secs() < 5, "a ring that never moves was never declared wedged");
        crate::clint::sleep(std::time::Duration::from_millis(5));
    }
}

/// Frames left untaken for the budget reset the NIC once. A second wedge latches it dead. A ring that keeps draining never fires.
/// Canary: drop the `expired` check in `send` (the first loop's 5-second bound fires), or call `restart` again in the `Latch` arm (the restart count is 2).
fn tx_timeout_scenario<W: Wire>(nic: &'static KNic<W>, mem: &'static Mem, restart: fn(&KNic<W>) -> bool, count: &core::sync::atomic::AtomicU32) {
    use azos_drv_api::recovery::{Action, Class};
    crate::recovery_records::listen();
    let rig = bring_up(nic, mem, None, W::IRQ);
    nic.set_restart(restart);

    // A drained ring must not time out.
    for i in 0..12 {
        assert_eq!(nic.send(&[0u8; 60]), Ok(60));
        // SAFETY: the test is the controller: it marks the frame sent.
        unsafe { (*rig.mem.tx_desc(i % N)).hi |= (crate::e1000e::TXD_STAT_DD as u64) << 32 };
        crate::clint::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(count.load(core::sync::atomic::Ordering::SeqCst), 0, "a moving ring was reset");

    let waited = send_until_wedged(nic);
    assert!(waited.as_millis() as u64 >= TX_BUDGET_MS - 5, "declared wedged after {waited:?}");
    assert_eq!(count.load(core::sync::atomic::Ordering::SeqCst), 0, "the sender ran the reset");
    assert_eq!(nic.reap_tx(), None);
    assert_eq!(count.load(core::sync::atomic::Ordering::SeqCst), 1);
    assert!(nic.is_ready() && !nic.is_dead());
    assert_eq!(nic.resets(), 1);
    assert_eq!(nic.send(&[0u8; 60]), Ok(60), "the NIC did not carry on after its reset");

    send_until_wedged(nic);
    assert!(!nic.is_dead(), "the sender latched the NIC");
    assert_eq!(nic.reap_tx(), None);
    assert_eq!(count.load(core::sync::atomic::Ordering::SeqCst), 1, "reset twice");
    assert!(nic.is_dead() && !nic.is_ready());
    assert_eq!(nic.send(&[0u8; 60]), Err(NetError::NotReady));
    assert_eq!(rig.regs.get(crate::e1000e::REG_TCTL), 0, "the transmit engine still runs");
    let r: Vec<(Class, &str, Action)> = crate::recovery_records::taken().into_iter().map(|(c, d, a, _)| (c, d, a)).collect();
    assert_eq!(r, vec![(Class::Net, W::NAME, Action::Reset), (Class::Net, W::NAME, Action::Latched)]);
}

/// A ring during restart must not publish a stale tail. The fresh ring would fetch zeroed descriptors and wedge again.
/// Canary: `quiesce_paths` not clearing the pending count and `ring` not checking `ready`.
#[test]
fn e1000e_a_ring_during_the_restart_writes_no_tail() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<E1000eWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    let rig = bring_up(&NIC, &MEM, None, E1000eWire::IRQ);
    assert_eq!(NIC.post(&[0u8; 60]), Ok(60));
    NIC.quiesce_paths();
    NIC.ring();
    assert_eq!(rig.regs.get(E_TDT), 0, "the tail was written while the controller restarts");
}

/// A latched-dead NIC writes no tail. `stop` leaves frames posted, and a later doorbell must not touch the stopped controller.
/// Canary: drop the `ready` check from `Nic::ring` and the tail register moves (`quiesce_paths` clearing the pending count covers the restart case too).
#[test]
fn e1000e_a_ring_on_a_stopped_nic_writes_no_tail() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<E1000eWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    let rig = bring_up(&NIC, &MEM, None, E1000eWire::IRQ);
    assert_eq!(NIC.post(&[0u8; 60]), Ok(60));
    NIC.stop();
    NIC.ring();
    assert_eq!(rig.regs.get(E_TDT), 0, "the tail was written to a stopped controller");
}

#[test]
fn e1000e_wedged_transmit_ring_is_reset_once_then_latched() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<E1000eWire> = Nic::with_tx_budget(KernelBuf::IDLE, MsiIrq::new(), TX_BUDGET_MS);
    static COUNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    fn restart(nic: &KNic<E1000eWire>) -> bool {
        relive(nic, &MEM, &COUNT)
    }
    tx_timeout_scenario(&NIC, &MEM, restart, &COUNT);
}

#[test]
fn igc_wedged_transmit_ring_is_reset_once_then_latched() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<IgcWire> = Nic::with_tx_budget(KernelBuf::IDLE, MsiIrq::new(), TX_BUDGET_MS);
    static COUNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    fn restart(nic: &KNic<IgcWire>) -> bool {
        relive(nic, &MEM, &COUNT)
    }
    tx_timeout_scenario(&NIC, &MEM, restart, &COUNT);
}

thread_local! {
    static KICKS: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
}

/// The poller's wake the tests install: counted per test thread, so tests that run side by side do not see each other's.
pub(crate) fn kick() {
    KICKS.with(|k| k.set(k.get() + 1));
}

pub(crate) fn kicks() -> u32 {
    KICKS.with(|k| k.get())
}

/// A send that finds the ring past its budget answers `NotReady` at once and leaves the reset to `reap_tx` (the poller).
/// The controller comes back with its link down and does not wait for it: the link's return is an event the next send samples.
/// Canary `nic-tx-reset-inline-canary`: the sender's call runs the reset.
fn reset_left_to_worker<W: Wire>(nic: &'static KNic<W>, mem: &'static Mem, restart: fn(&KNic<W>) -> bool, count: &core::sync::atomic::AtomicU32) {
    use core::sync::atomic::Ordering::SeqCst;
    use crate::clint::Instant;
    use std::time::Duration;
    crate::net_queue::set_tx_kick(kick);
    let rig = bring_up(nic, mem, None, W::IRQ);
    nic.set_restart(restart);
    assert_eq!(nic.send(&[0u8; 60]), Ok(60));
    // The cable is pulled with a frame in the ring: the controller takes no more.
    rig.regs.set(REG_STATUS, 0);

    let t0 = Instant::now();
    let found = loop {
        let t = Instant::now();
        match nic.send(&[0u8; 60]) {
            Err(NetError::NotReady) => break t.elapsed(),
            Ok(_) | Err(NetError::QueueFull) => {}
            Err(e) => panic!("send answered {e:?}"),
        }
        assert!(t0.elapsed().as_secs() < 5, "a ring that never moves was never declared wedged");
        crate::clint::sleep(Duration::from_millis(5));
    };
    assert_eq!(count.load(SeqCst), 0, "the sender ran the reset");
    assert!(found < Duration::from_millis(500), "the send that found the ring wedged took {found:?}");
    assert!(kicks() >= 1, "the poller was not woken");
    assert_eq!(nic.send(&[0u8; 60]), Err(NetError::NotReady));
    assert_eq!(count.load(SeqCst), 0, "a second sender ran the reset");

    let t = Instant::now();
    assert_eq!(nic.reap_tx(), None);
    let took = t.elapsed();
    assert_eq!(count.load(SeqCst), 1, "the poller did not reset the controller");
    assert!(took < Duration::from_millis(500), "the reset waited {took:?} for a link that is down");
    assert!(nic.is_ready() && !nic.is_dead());
    assert_eq!(nic.send(&[0u8; 60]), Err(NetError::NotReady), "a frame was taken with the link down");
    rig.regs.set(REG_STATUS, STATUS_LU);
    assert_eq!(nic.send(&[0u8; 60]), Ok(60), "the link came back and the NIC did not carry on");

    // The next wedge wakes the poller again, which latches the NIC with its resets spent.
    let before = kicks();
    rig.regs.set(REG_STATUS, 0);
    send_until_wedged(nic);
    assert!(kicks() > before, "the second wedge did not wake the poller");
    assert_eq!(nic.reap_tx(), None);
    assert!(nic.is_dead(), "the poller did not latch the NIC");
}

#[test]
fn e1000e_reset_left_to_worker() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<E1000eWire> = Nic::with_tx_budget(KernelBuf::IDLE, MsiIrq::new(), TX_BUDGET_MS);
    static COUNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    fn restart(nic: &KNic<E1000eWire>) -> bool {
        relive(nic, &MEM, &COUNT)
    }
    reset_left_to_worker(&NIC, &MEM, restart, &COUNT);
}

#[test]
fn igc_reset_left_to_worker() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<IgcWire> = Nic::with_tx_budget(KernelBuf::IDLE, MsiIrq::new(), TX_BUDGET_MS);
    static COUNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    fn restart(nic: &KNic<IgcWire>) -> bool {
        relive(nic, &MEM, &COUNT)
    }
    reset_left_to_worker(&NIC, &MEM, restart, &COUNT);
}

/// A controller that completes a descriptor it was never handed (posted, doorbell not rung) is not following the ring: the NIC goes
/// down for good, the rest of the batch is never rung, and the descriptor is not freed.
/// Canary `nic-tx-announced-canary`: reclaim frees it (the NIC stays up and `post` answers `Ok`).
fn foreign_done_scenario<W: Wire>(nic: &'static KNic<W>, mem: &'static Mem, poll: bool) {
    let rig = bring_up(nic, mem, None, W::IRQ);
    assert_eq!(nic.send(&[1u8; 60]), Ok(60));
    assert_eq!(nic.post(&[2u8; 60]), Ok(60));
    let done = (crate::e1000e::TXD_STAT_DD as u64) << 32;
    // SAFETY: the test is the controller: slot 0 was sent, slot 1 never handed over.
    unsafe {
        (*rig.mem.tx_desc(0)).hi |= done;
        (*rig.mem.tx_desc(1)).hi |= done;
    }
    if poll {
        assert_eq!(nic.reap_tx(), None);
    } else {
        assert_eq!(nic.post(&[3u8; 60]), Err(NetError::NotReady));
    }
    assert!(nic.is_dead() && !nic.is_ready(), "a completion beyond the tail left the NIC up");
    assert_eq!(rig.regs.get(crate::e1000e::REG_TCTL), 0, "the transmit engine still runs");
    let tail = rig.regs.get(W::TX.tail);
    nic.ring();
    assert_eq!(rig.regs.get(W::TX.tail), tail, "the batch was rung on a dead NIC");
    assert_eq!(nic.post(&[4u8; 60]), Err(NetError::NotReady));
}

#[test]
fn e1000e_foreign_done_stops_post() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<E1000eWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    foreign_done_scenario(&NIC, &MEM, false);
}

#[test]
fn e1000e_foreign_done_stops_poller() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<E1000eWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    foreign_done_scenario(&NIC, &MEM, true);
}

#[test]
fn igc_foreign_done_stops_post() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<IgcWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    foreign_done_scenario(&NIC, &MEM, false);
}

#[test]
fn igc_foreign_done_stops_poller() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<IgcWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    foreign_done_scenario(&NIC, &MEM, true);
}

/// Rare sends (one frame per 100 ms) credit the gaps as time the guest did not run. `reap_tx` every 10 ms is what lets the budget elapse.
/// Canary: `reap_tx` answering `None` without a look (the 2-second bound fires: the sends alone never reset it).
#[test]
fn e1000e_a_seldom_sender_is_found_wedged_by_the_poller() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<E1000eWire> = Nic::with_tx_budget(KernelBuf::IDLE, MsiIrq::new(), TX_BUDGET_MS);
    static COUNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    fn restart(nic: &KNic<E1000eWire>) -> bool {
        relive(nic, &MEM, &COUNT)
    }
    crate::recovery_records::listen();
    let _rig = bring_up(&NIC, &MEM, None, E1000eWire::IRQ);
    NIC.set_restart(restart);
    assert_eq!(NIC.send(&[0u8; 60]), Ok(60));
    assert!(NIC.reap_tx().is_some(), "a ring holding a frame asks for no look");
    let t0 = crate::clint::Instant::now();
    let mut last_send = t0;
    while COUNT.load(core::sync::atomic::Ordering::SeqCst) == 0 {
        assert!(t0.elapsed().as_secs() < 2, "a seldom sender's wedged ring was never declared wedged");
        let _ = NIC.reap_tx();
        if last_send.elapsed().as_millis() >= 100 {
            let _ = NIC.send(&[0u8; 60]);
            last_send = crate::clint::Instant::now();
        }
        crate::clint::sleep(std::time::Duration::from_millis(10));
    }
    assert!(NIC.is_ready() && !NIC.is_dead());
    assert_eq!(NIC.reap_tx(), None, "a reset ring still asks for a look");
}

/// Descriptors share cache lines, so DMA that does not snoop is refused before anything is mapped.
#[test]
fn the_rings_are_refused_behind_a_master_that_does_not_snoop() {
    static MEM: Mem = Mem::new();
    assert!(rings_drivable(&KernelDma::new(Dma::fallback(), &MEM, u64::MAX).unwrap()), "a coherent domain is driven");
    const BASE: u64 = 0xD00D_2000;
    azos_dma::registry::declare_mmio(BASE, BASE, azos_dma::registry::MmioView::coherent(false)).expect("declare once");
    assert!(!rings_drivable(&KernelDma::new(Dma::mmio(BASE as usize), &MEM, u64::MAX).unwrap()), "a non-coherent domain must be refused");
    assert!(!rings_drivable(azos_drvkit::fake::FakeDma::new(0, 1 << 20, false)), "the kit's fake reach too");
}

/// A post hands the frame to the device, then its descriptor. A delivered interrupt is acked once. Masked, nothing is reported.
/// A driver that bypassed the kit shows no syncs here and no ack.
#[test]
fn nic_runs_over_kit_fakes() {
    use azos_drvkit::fake::{FakeDma, FakeIrq, Sync};
    let dma = FakeDma::new(0x4000_0000, 1 << 20, true);
    let nic: &'static Nic<E1000eWire, azos_drvkit::fake::FakeBuf, FakeIrq, N, N> =
        Box::leak(Box::new(Nic::new(azos_drvkit::fake::FakeBuf::IDLE, FakeIrq::new())));
    let rig = bring_up_over(nic, dma, true, E1000eWire::IRQ);
    assert_eq!(rig.rx_buf_bus, 0x4000_0000, "the receive buffers are the first buffer");
    let _ = dma.take_syncs();

    assert_eq!(nic.send(&[7u8; 60]), Ok(60));
    let ring = rig.mem.tx_ring.bus();
    assert_eq!(
        dma.take_syncs(),
        vec![
            Sync::ForDevice { bus: rig.tx_buf_bus, off: 0, len: 60 },
            Sync::ForDevice { bus: ring, off: 0, len: 16 },
        ],
        "the frame, then its descriptor, handed to the device"
    );

    rig.regs.set(E1000eWire::IRQ.icr, ICR_RXT0);
    nic.irq(0).deliver();
    assert!(nic.irq(0).wait(1000));
    nic.on_irq();
    assert_eq!((nic.rx_irq_count(), nic.irq(0).acks()), (1, 1));
    nic.stop();
    nic.irq(0).deliver();
    assert!(!nic.irq(0).wait(1000), "a stopped NIC's interrupt is masked");
}
