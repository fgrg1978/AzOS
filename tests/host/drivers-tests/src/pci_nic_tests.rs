// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Shared `Nic` for e1000e and igc. A driver that kept its own ring code would not go through these paths.

use super::e1000e::{
    E1000eWire, EXT, ICR_LSC, ICR_RXT0, REG_RDT as E_RDT, REG_STATUS, REG_TDT as E_TDT, RXD_STAT_DD, RXD_STAT_EOP,
    STATUS_LU,
};
use super::igc::{family, IgcWire, Model};
use super::pci_nic::{rings_drivable, storage_for, IrqRegs, Nic, Rings, Wire};
use azos_drv_api::net::NetError;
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
    // The link is up, so the link wait ends at once.
    regs.set(REG_STATUS, STATUS_LU);
    nic.set_bar(regs.addr(), irq);
    let mem = Rings::alloc(dma, N, N).unwrap();
    nic.prime(&mem);
    nic.go_live(mem, MAC, 0, irq_on);
    Rig { nic, mem, regs, tx_buf_bus: mem.tx_bufs.bus(), rx_buf_bus: mem.rx_bufs.bus() }
}

fn bring_up<W: Wire>(nic: &'static KNic<W>, mem: &'static Mem, msi_token: Option<u32>, irq: IrqRegs) -> Rig<W, KernelBuf, MsiIrq> {
    if let Some(t) = msi_token {
        nic.irq().bind(t);
    }
    bring_up_over(nic, &KernelDma::new(Dma::fallback(), mem), msi_token.is_some(), irq)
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
    assert_eq!(rig.nic.send(&[0u8; 1515]), Err(NetError::BadLength));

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
    assert!(!nic.msi_irq(TOKEN + 1), "another vector's interrupt is not ours");
    assert_eq!(nic.rx_irq_count(), 0);
    rig.regs.set(irq.icr, ICR_RXT0);
    assert!(nic.msi_irq(TOKEN));
    assert_eq!(nic.rx_irq_count(), 1, "the receive cause is read at ICR {:#x}", irq.icr);
    // Link down. With the interrupt armed the cache is the only source, so sends are refused.
    rig.regs.set(REG_STATUS, 0);
    rig.regs.set(irq.icr, ICR_LSC);
    assert!(nic.msi_irq(TOKEN));
    assert_eq!(nic.rx_irq_count(), 1, "a link change is not a receive cause");
    assert_eq!(nic.send(&[0u8; 60]), Err(NetError::NotReady));
    rig.regs.set(REG_STATUS, STATUS_LU);
    rig.regs.set(irq.icr, ICR_LSC);
    assert!(nic.msi_irq(TOKEN));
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

/// Short on purpose: the host clock is real time.
const TX_BUDGET_MS: u64 = 30;

/// What `restart` does after reset: prime the same buffers, go live again, and count it.
fn relive<W: Wire>(nic: &KNic<W>, mem: &'static Mem, count: &core::sync::atomic::AtomicU32) -> bool {
    count.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    let rings = Rings::alloc(&KernelDma::new(Dma::fallback(), mem), N, N).unwrap();
    nic.prime(&rings);
    nic.relive(rings, false);
    true
}

/// Send until the watch fires. Looks 5 ms apart stay under the stall gap, so the guest counts as running.
fn send_until_wedged<W: Wire>(nic: &KNic<W>) -> std::time::Duration {
    let t0 = std::time::Instant::now();
    loop {
        match nic.send(&[0u8; 60]) {
            Err(NetError::NotReady) => return t0.elapsed(),
            Ok(_) | Err(NetError::QueueFull) => {}
            Err(e) => panic!("send answered {e:?}"),
        }
        assert!(t0.elapsed().as_secs() < 5, "a ring that never moves was never declared wedged");
        std::thread::sleep(std::time::Duration::from_millis(5));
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
        std::thread::sleep(std::time::Duration::from_millis(5));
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
    use std::time::{Duration, Instant};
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
        std::thread::sleep(Duration::from_millis(5));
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
    let t0 = std::time::Instant::now();
    let mut last_send = t0;
    while COUNT.load(core::sync::atomic::Ordering::SeqCst) == 0 {
        assert!(t0.elapsed().as_secs() < 2, "a seldom sender's wedged ring was never declared wedged");
        let _ = NIC.reap_tx();
        if last_send.elapsed().as_millis() >= 100 {
            let _ = NIC.send(&[0u8; 60]);
            last_send = std::time::Instant::now();
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(NIC.is_ready() && !NIC.is_dead());
    assert_eq!(NIC.reap_tx(), None, "a reset ring still asks for a look");
}

/// Descriptors share cache lines, so DMA that does not snoop is refused before anything is mapped.
#[test]
fn the_rings_are_refused_behind_a_master_that_does_not_snoop() {
    static MEM: Mem = Mem::new();
    assert!(rings_drivable(&KernelDma::new(Dma::fallback(), &MEM)), "a coherent domain is driven");
    const BASE: u64 = 0xD00D_2000;
    azos_dma::registry::declare_mmio(BASE, BASE, azos_dma::registry::MmioView::coherent(false)).expect("declare once");
    assert!(!rings_drivable(&KernelDma::new(Dma::mmio(BASE as usize), &MEM)), "a non-coherent domain must be refused");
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
    nic.irq().deliver();
    assert!(nic.irq().wait(1000));
    nic.on_irq();
    assert_eq!((nic.rx_irq_count(), nic.irq().acks()), (1, 1));
    nic.stop();
    nic.irq().deliver();
    assert!(!nic.irq().wait(1000), "a stopped NIC's interrupt is masked");
}
