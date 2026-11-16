// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The device half e1000e and igc share (`crates/drivers/net/src/pci_nic.rs`),
//! driven through BOTH drivers' wire maps over a register file in host memory
//! and descriptors the test plays the controller for.
//!
//! One scenario, run once per driver, each with its own `static` NIC: the
//! doorbells must land at that driver's `RDT`/`TDT`/`ICR` and nowhere else,
//! and the descriptors must be that driver's format. A driver whose paths
//! were its own copy of the ring code would not go through `Nic` at all;
//! `Nic` is generic over `Wire`, so these tests are the proof that the two
//! drivers' register maps and encoders plug into the same ring code.
//!
//! Wired by `mod pci_nic_tests;` in `lib.rs`.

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

/// A frame sent the way the table sends one outside a batch: posted, then the
/// doorbell; and the one-frame receive the older tests are written in.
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
/// The storage a test NIC's rings are carved from.
type Mem = Storage<{ storage_for(N, N) }>;
/// A NIC of the kernel host: its DMA reach and its message-signalled vector.
type KNic<W> = Nic<W, KernelBuf, MsiIrq, N, N>;
const BUF: usize = 2048;
const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const TOKEN: u32 = 7;

/// A register file big enough for both maps (the highest offset is igc's
/// `TXDCTL` at 0xe028).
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

/// What the controller writes back for a good single-descriptor frame of
/// `len` bytes, in the format `W` decodes.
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

/// `nic` brought up over `dma`'s buffers, its interrupt unmasked when `irq_on`.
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

/// A kernel NIC brought up over `mem`, its vector `msi_token` when `Some`.
fn bring_up<W: Wire>(nic: &'static KNic<W>, mem: &'static Mem, msi_token: Option<u32>, irq: IrqRegs) -> Rig<W, KernelBuf, MsiIrq> {
    if let Some(t) = msi_token {
        nic.irq().bind(t);
    }
    bring_up_over(nic, &KernelDma::new(Dma::fallback(), mem), msi_token.is_some(), irq)
}

/// The controller delivers one frame in receive descriptor `i`.
fn deliver<W: Wire, B: DmaBuf + 'static, I: Irq + 'static>(rig: &Rig<W, B, I>, i: usize, payload: &[u8]) {
    // SAFETY: the test is the controller; slot `i` is posted and idle.
    unsafe {
        core::ptr::copy_nonoverlapping(payload.as_ptr(), rig.mem.rx_buf(i), payload.len());
        (*rig.mem.rx_desc(i)).hi = writeback_for::<W>(payload.len() as u16);
    }
}

fn scenario<W: Wire, B: DmaBuf + 'static, I: Irq + 'static>(rig: &Rig<W, B, I>) {
    // go_live: ready, the station address published, and the first tail
    // write handed the controller every receive descriptor but one -- at
    // THIS driver's RDT.
    assert!(rig.nic.is_ready());
    assert_eq!(rig.nic.mac(), MAC);
    assert_eq!(rig.regs.get(W::RX.tail), (N - 1) as u32);
    // The posted descriptors carry their own buffers.
    for i in 0..N {
        // SAFETY: reading the test's own ring.
        let d = unsafe { *rig.mem.rx_desc(i) };
        assert_eq!(d.lo, rig.rx_buf_bus + (i * BUF) as u64);
    }

    // Transmit: the frame is copied, the descriptor is this driver's format,
    // and the doorbell is this driver's TDT.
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

    // A post alone rings nothing; one ring announces what several posted.
    assert_eq!(rig.nic.post(&frame), Ok(60));
    assert_eq!(rig.nic.post(&frame), Ok(60));
    assert_eq!(rig.regs.get(W::TX.tail), 2, "the doorbell waits for the ring");
    rig.nic.ring();
    assert_eq!(rig.regs.get(W::TX.tail), 4);
    rig.nic.ring();
    assert_eq!(rig.regs.get(W::TX.tail), 4, "a ring with nothing posted writes nothing");

    // Refusals.
    assert_eq!(rig.nic.send(&[]), Err(NetError::BadLength));
    assert_eq!(rig.nic.send(&[0u8; 1515]), Err(NetError::BadLength));

    // Receive: nothing posted back yet reads as empty ...
    let mut buf = [0u8; 2048];
    assert_eq!(rig.nic.recv(&mut buf), Ok(0));
    // ... a frame the controller wrote is copied out and its descriptor
    // re-posted whole ...
    let payload: Vec<u8> = (0..100u8).map(|b| b ^ 0x5a).collect();
    deliver(rig, 0, &payload);
    assert_eq!(rig.nic.recv(&mut buf), Ok(100));
    assert_eq!(&buf[..100], &payload[..]);
    // SAFETY: reading the test's own ring.
    let d = unsafe { *rig.mem.rx_desc(0) };
    assert_eq!(d.lo, rig.rx_buf_bus);
    assert_eq!(d.hi, 0, "re-posted whole: the write-back is gone");
    // ... and the tail follows the consumed descriptor (batch of one on a
    // ring this small): `clean` is 1, so the tail is 0.
    assert_eq!(rig.regs.get(W::RX.tail), 0);

    // A frame with an error bit is dropped here and the next one delivered.
    // SAFETY: the test is the controller.
    unsafe {
        (*rig.mem.rx_desc(1)).hi = writeback_for::<W>(60) | if W::NAME == "e1000e" && !EXT { 1u64 << 40 } else { 1u64 << 24 };
    }
    deliver(rig, 2, &payload[..64]);
    assert_eq!(rig.nic.recv(&mut buf), Ok(64), "the errored frame is skipped");
}

/// **Discriminates.** e1000e's wire map through the shared paths: its
/// doorbells, its descriptor format. Point the shared code at igc's `RDT`
/// and the tail assertions of the first block fail.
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

/// **Discriminates.** igc's wire map through the same code: advanced
/// descriptors, the queue block at 0xc000/0xe000.
#[test]
fn igc_wire_runs_through_the_shared_rings() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<IgcWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    let rig = bring_up(&NIC, &MEM, None, IgcWire::IRQ);
    scenario(&rig);
    assert_eq!(rig.regs.get(E1000eWire::RX.tail), 0);
    assert_eq!(rig.regs.get(E1000eWire::TX.tail), 0);
}

/// **Discriminates.** The interrupt hook reads the function's own `ICR`,
/// only answers its own vector, counts receive causes and refreshes the
/// cached link on a link-change cause; before `go_live` armed it, it
/// answers nothing. `other` is the interrupt block of the other family:
/// nothing is unmasked there.
fn irq_scenario<W: Wire>(nic: &'static KNic<W>, mem: &'static Mem, irq: IrqRegs, other: IrqRegs) {
    assert!(!nic.irq_driven());
    let rig = bring_up(nic, mem, Some(TOKEN), irq);
    assert!(nic.irq_driven());
    assert!(!nic.msi_irq(TOKEN + 1), "another vector's interrupt is not ours");
    assert_eq!(nic.rx_irq_count(), 0);
    rig.regs.set(irq.icr, ICR_RXT0);
    assert!(nic.msi_irq(TOKEN));
    assert_eq!(nic.rx_irq_count(), 1, "the receive cause is read at ICR {:#x}", irq.icr);
    // Link goes down: the cause refreshes the cache and sends are refused
    // (with the interrupt armed the cache is the only source).
    rig.regs.set(REG_STATUS, 0);
    rig.regs.set(irq.icr, ICR_LSC);
    assert!(nic.msi_irq(TOKEN));
    assert_eq!(nic.rx_irq_count(), 1, "a link change is not a receive cause");
    assert_eq!(nic.send(&[0u8; 60]), Err(NetError::NotReady));
    // Back up.
    rig.regs.set(REG_STATUS, STATUS_LU);
    rig.regs.set(irq.icr, ICR_LSC);
    assert!(nic.msi_irq(TOKEN));
    assert_eq!(nic.send(&[0u8; 60]), Ok(60));
    // The mask was set at this function's IMS, and only there.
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

/// **Discriminates.** The igc driver on QEMU's 82576 (`Model::Igb`): the
/// interrupt block is the one at 0xc0, not the I225's at 0x1500, so the
/// receive cause the model raises is read and the mask is set where the
/// model looks. The previous driver read 0x1500 on every part: here it
/// counts no receive interrupt and the assertion on `rx_irq_count` fails.
#[test]
fn igc_on_an_82576_uses_the_igb_interrupt_block() {
    static MEM: Mem = Mem::new();
    static NIC: KNic<IgcWire> = Nic::new(KernelBuf::IDLE, MsiIrq::new());
    irq_scenario(&NIC, &MEM, family(Model::Igb).irq, family(Model::I225).irq);
}

// ── A wedged transmit ring (`net-timeout`) ───────────────────────────────

/// The transmit budget of the NICs below: short, the host's time is real.
const TX_BUDGET_MS: u64 = 30;

/// What `restart` does on real hardware after `C::reset`, done by the test
/// as the controller: the rings primed again over the same buffers and the
/// NIC live again (`go_live`). Counts the restarts.
fn relive<W: Wire>(nic: &KNic<W>, mem: &'static Mem, count: &core::sync::atomic::AtomicU32) -> bool {
    count.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    let rings = Rings::alloc(&KernelDma::new(Dma::fallback(), mem), N, N).unwrap();
    nic.prime(&rings);
    nic.go_live(rings, MAC, 0, false);
    true
}

/// Send until the watch fires (the controller never takes a frame): looks
/// 5 ms apart, well under the stall gap, so the guest is seen running.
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

/// **Discriminates.** Frames the controller takes none of for the budget
/// make the send that sees it reset the NIC (the restart runs once, the NIC
/// is live again and sends) and record it (`net-timeout` action 2); a second
/// wedge finds the reset spent: the NIC is stopped (its engines off, sends
/// refused) and latched dead, recorded as action 5. A ring the controller
/// keeps draining never fires. Canary: drop the `expired` check in `send`
/// (the first loop's 5-second bound fires), or call `restart` again in the
/// `Latch` arm (the restart count is 2).
fn tx_timeout_scenario<W: Wire>(nic: &'static KNic<W>, mem: &'static Mem, restart: fn(&KNic<W>) -> bool, count: &core::sync::atomic::AtomicU32) {
    use azos_drv_api::recovery::{Action, Class};
    crate::recovery_records::listen();
    let rig = bring_up(nic, mem, None, W::IRQ);
    nic.set_restart(restart);

    // A ring the controller drains: no timeout, however long it runs.
    for i in 0..12 {
        assert_eq!(nic.send(&[0u8; 60]), Ok(60));
        // SAFETY: the test is the controller: it marks the frame sent.
        unsafe { (*rig.mem.tx_desc(i % N)).hi |= (crate::e1000e::TXD_STAT_DD as u64) << 32 };
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(count.load(core::sync::atomic::Ordering::SeqCst), 0, "a moving ring was reset");

    let waited = send_until_wedged(nic);
    assert!(waited.as_millis() as u64 >= TX_BUDGET_MS - 5, "declared wedged after {waited:?}");
    assert_eq!(count.load(core::sync::atomic::Ordering::SeqCst), 1);
    assert!(nic.is_ready() && !nic.is_dead());
    assert_eq!(nic.resets(), 1);
    assert_eq!(nic.send(&[0u8; 60]), Ok(60), "the NIC did not carry on after its reset");

    send_until_wedged(nic);
    assert_eq!(count.load(core::sync::atomic::Ordering::SeqCst), 1, "reset twice");
    assert!(nic.is_dead() && !nic.is_ready());
    assert_eq!(nic.send(&[0u8; 60]), Err(NetError::NotReady));
    assert_eq!(rig.regs.get(crate::e1000e::REG_TCTL), 0, "the transmit engine still runs");
    let r: Vec<(Class, &str, Action)> = crate::recovery_records::taken().into_iter().map(|(c, d, a, _)| (c, d, a)).collect();
    assert_eq!(r, vec![(Class::Net, W::NAME, Action::Reset), (Class::Net, W::NAME, Action::Latched)]);
}

/// **Discriminates.** A doorbell that arrives while the controller restarts
/// writes nothing: frames posted inside a batch, then the reset quiesces the
/// paths, then another hart's batch end rings. The stale tail must not reach
/// the freshly started ring (the controller would fetch zeroed descriptors and
/// the ring would be declared wedged again). Canary: `quiesce_paths` not
/// clearing the pending count and `ring` not checking `ready`.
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

/// **Discriminates.** A NIC the timeout policy latched dead writes no tail
/// either: `stop` leaves frames posted and unannounced, and a later doorbell
/// must not touch the stopped controller. Canary: drop the `ready` check from
/// `Nic::ring` and the tail register moves (the restart row above is covered by
/// `quiesce_paths` clearing the pending count as well).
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

/// **Discriminates.** A sender that sends seldom (a DHCP or TCP retry, here
/// one frame per 100 ms, twice the stall gap) never sees its wedged ring run
/// out of budget by itself: the stall clock credits every gap between two
/// sends as time the guest did not run. The poller's look (`reap_tx`, every
/// 10 ms here, as the network poller does every `TX_LOOK_US`) keeps the gaps
/// short, so the ring is found wedged within its budget and the NIC reset.
/// Canary: `reap_tx` answering `None` without a look (the 2-second bound
/// fires: the sends alone never reset it).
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

/// Descriptors share cache lines, so a function whose DMA does not snoop the
/// CPU's caches is refused before anything is mapped; a coherent one is
/// driven.
#[test]
fn the_rings_are_refused_behind_a_master_that_does_not_snoop() {
    static MEM: Mem = Mem::new();
    assert!(rings_drivable(&KernelDma::new(Dma::fallback(), &MEM)), "a coherent domain is driven");
    const BASE: u64 = 0xD00D_2000;
    azos_dma::registry::declare_mmio(BASE, BASE, azos_dma::registry::MmioView::coherent(false)).expect("declare once");
    assert!(!rings_drivable(&KernelDma::new(Dma::mmio(BASE as usize), &MEM)), "a non-coherent domain must be refused");
    assert!(!rings_drivable(azos_drvkit::fake::FakeDma::new(0, 1 << 20, false)), "the kit's fake reach too");
}

/// **Discriminates.** The same driver over the kit's fakes, as a ring-3 host
/// would run it: its buffers from a DMA reach that logs every sync, its
/// interrupt one the test delivers. A post hands the frame's bytes and then
/// its descriptor to the device; a delivered interrupt is waited for, the
/// handler reads the cause and acks once; masked (`stop`), nothing is
/// reported. A driver that bypassed the kit (its own syncs, its own
/// interrupt state) shows no syncs here and no ack.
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
