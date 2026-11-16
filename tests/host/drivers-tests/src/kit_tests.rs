// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kit's `Irq` and `Dma` contracts, run against every implementer: the
//! fake the driver tests use, the kernel host (`azos_drv_base::kit_irq::MsiIrq`,
//! `azos_drv_virtio::virtio::kit_dma::KernelDma`) and the ring-3 host
//! (`azos_drvkit::ring3`) over a model of the kernel's calls. One contract
//! function per trait: a driver written against the trait sees the same
//! behaviour in either host.
//!
//! Wired by `mod kit_tests;` in `lib.rs`.

use azos_drv_base::kit_irq::MsiIrq;
use azos_drv_virtio::virtio::kit_dma::{KernelDma, Storage};
use azos_drv_virtio::virtio::Dma as Domain;
use azos_drvkit::fake::{FakeDma, FakeIrq};
use azos_drvkit::ring3::{Bound, DmaSys, Event, IrqSys, PortIrq, Ring3Dma};
use azos_drvkit::{Ack, Direction, Dma, DmaBuf, DmaError, Irq};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

// ── Irq ──────────────────────────────────────────────────────────────────

/// What every `Irq` answers. `raise` is the device raising its interrupt (as
/// the host delivers it), `quiet` the handler clearing the device's cause.
fn irq_contract<I: Irq>(irq: &I, raise: &dyn Fn(), quiet: &dyn Fn()) {
    assert!(!irq.wait(200), "nothing delivered: the wait times out");
    raise();
    assert!(irq.wait(100_000), "a delivery before the wait is reported");
    quiet();
    assert_eq!(irq.ack(), Ack::Live);
    assert!(!irq.wait(200), "one delivery, one report");

    irq.mask();
    raise();
    assert!(!irq.wait(200), "masked: a delivery is not reported");
    quiet();
    irq.unmask();
    assert!(!irq.wait(200), "nor after the unmask");

    raise();
    assert!(irq.wait(100_000), "unmasked: reported again");
    quiet();
    assert_eq!(irq.ack(), Ack::Live);
}

#[test]
fn fake_irq_holds_the_contract() {
    let irq = FakeIrq::new();
    irq_contract(&irq, &|| irq.deliver(), &|| {});
}

/// **Discriminates.** The kernel's vector: the entry claims it and notifies.
/// Canary `kit-irq-claims-masked-canary`: a masked vector is still claimed,
/// and the masked delivery is reported.
#[test]
fn kernel_msi_holds_the_contract() {
    let irq = MsiIrq::new();
    irq.bind(9);
    irq.unmask();
    let raise = || {
        if irq.claim(9) {
            irq.notify();
        }
    };
    irq_contract(&irq, &raise, &|| {});
    assert!(!irq.claim(10), "another vector is not this interrupt");
}

/// **Discriminates.** A thread asleep in the kernel's wait is woken by the
/// entry's notify, not by its deadline. Canary `kit-irq-notify-no-wake-canary`:
/// the notify wakes nobody and the wait runs to its 2-second deadline.
#[test]
fn kernel_msi_wait_is_woken() {
    use crate::block_queue_tests::sleep_model;
    static IRQ: MsiIrq = MsiIrq::new();
    let _one = sleep_model::begin();
    IRQ.bind(3);
    IRQ.unmask();
    let sleeper = std::thread::spawn(|| {
        azos_sync::waitqueue::set_caller_tid(4242);
        let t0 = std::time::Instant::now();
        (IRQ.wait(2_000_000), t0.elapsed())
    });
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert!(IRQ.claim(3));
    IRQ.notify();
    let (seen, took) = sleeper.join().unwrap();
    assert!(seen);
    assert!(took < std::time::Duration::from_secs(1), "the wait ran to its deadline ({took:?}): the notify woke nobody");
}

/// A model of what the kernel does with a ring-3 interrupt: each delivery is
/// one event on the port; a wired line is masked at the controller when it is
/// delivered and unmasked by the ACK, and a level line still asserted then is
/// delivered again. A message-signalled slot is never masked.
struct Line {
    wired: bool,
    events: RefCell<VecDeque<Event>>,
    ctrl_masked: Cell<bool>,
    asserted: Cell<bool>,
    held: Cell<bool>,
    now: Cell<u64>,
}

impl Line {
    fn new(wired: bool) -> Line {
        Line {
            wired,
            events: RefCell::new(VecDeque::new()),
            ctrl_masked: Cell::new(false),
            asserted: Cell::new(false),
            held: Cell::new(false),
            now: Cell::new(0),
        }
    }

    fn raise(&self) {
        self.asserted.set(true);
        if !self.wired {
            self.events.borrow_mut().push_back(Event::Irq);
        } else if !self.ctrl_masked.replace(true) {
            self.events.borrow_mut().push_back(Event::Irq);
        }
    }

    fn quiet(&self) {
        self.asserted.set(false);
    }
}

impl IrqSys for &Line {
    fn now_ns(&self) -> u64 {
        self.now.get()
    }
    fn next(&self, deadline_ns: u64) -> Option<Event> {
        let e = self.events.borrow_mut().pop_front();
        if e.is_none() {
            self.now.set(self.now.get().max(deadline_ns));
        }
        e
    }
    fn ack(&self) -> Result<Ack, ()> {
        if self.wired {
            self.ctrl_masked.set(false);
            if self.asserted.get() {
                self.raise();
            }
        }
        Ok(if self.held.get() { Ack::Held } else { Ack::Live })
    }
}

/// **Discriminates.** A ring-3 line and a ring-3 slot. Canary
/// `ring3-masked-reported-canary`: the delivery that came while masked is
/// reported.
#[test]
fn ring3_irq_holds_the_contract() {
    for wired in [true, false] {
        let line = Line::new(wired);
        let irq = PortIrq::new(&line);
        irq_contract(&irq, &|| line.raise(), &|| line.quiet());
    }
}

/// **Discriminates.** Masked, a ring-3 line keeps the kernel's mask (its ACK
/// is held back); the unmask gives the ACK, and a level line that still
/// asserts is delivered again. A spent budget reads as `Held`.
#[test]
fn ring3_line_redelivers_after_unmask() {
    let line = Line::new(true);
    let irq = PortIrq::new(&line);
    irq.mask();
    line.raise();
    assert!(!irq.wait(200));
    assert!(line.ctrl_masked.get(), "the line was acked while masked");
    irq.unmask();
    assert!(irq.wait(200), "a level line still asserted comes again");
    line.quiet();
    line.held.set(true);
    assert_eq!(irq.ack(), Ack::Held);
}

// ── Dma ──────────────────────────────────────────────────────────────────

/// What every `Dma` answers: page-aligned, zeroed buffers that do not
/// overlap, their syncs in bounds, a refusal past the reach's memory (`cap`
/// bytes), and a freed buffer's bytes zeroed again when handed out anew.
fn dma_contract<D: Dma>(dma: &D, cap: usize) {
    let a = dma.alloc(100, Direction::ToDevice).unwrap();
    let b = dma.alloc(5000, Direction::FromDevice).unwrap();
    assert_eq!((a.len(), b.len()), (100, 5000));
    assert_eq!(a.cpu() as usize % 4096, 0);
    assert_eq!(b.cpu() as usize % 4096, 0);
    assert!(a.bus() + 100 <= b.bus() || b.bus() + 5000 <= a.bus(), "the two buffers overlap on the bus");
    // SAFETY: inside the buffers, which are live.
    unsafe {
        assert!(core::slice::from_raw_parts(b.cpu(), 5000).iter().all(|&x| x == 0), "a new buffer is zeroed");
        core::ptr::write_bytes(b.cpu(), 0xaa, 5000);
        a.sync_for_device(0, 100, Direction::ToDevice);
        b.sync_for_cpu(4096, 904, Direction::FromDevice);
    }
    dma.free(b).unwrap();
    let c = dma.alloc(5000, Direction::FromDevice).unwrap();
    // SAFETY: inside the live buffer.
    assert!(unsafe { core::slice::from_raw_parts(c.cpu(), 5000) }.iter().all(|&x| x == 0), "a buffer handed out again is zeroed");
    assert_eq!(dma.alloc(cap, Direction::Bidirectional).err(), Some(DmaError::NoMemory));
    dma.free(c).unwrap();
    dma.free(a).unwrap();
}

#[test]
fn fake_dma_holds_the_contract() {
    dma_contract(FakeDma::new(0x1000_0000, 64 << 10, true), 64 << 10);
}

/// **Discriminates.** The kernel's reach over `.bss` storage and the host's
/// identity domain. Canary `kit-dma-no-zero-canary`: the second buffer over
/// the same bytes still holds what the first one left.
#[test]
fn kernel_dma_holds_the_contract() {
    static MEM: Storage<{ 64 << 10 }> = Storage::new();
    dma_contract(&KernelDma::new(Domain::fallback(), &MEM), 64 << 10);
}

/// A model of the kernel's side of a ring-3 object bound to a device: `cap`
/// pages in all, each object fresh zeroed memory, its bus address its handle's
/// megabyte; whether the device snoops is the model's.
struct Kernel {
    coherent: bool,
    cap: usize,
    out: Cell<usize>,
    live: RefCell<Vec<(u32, usize)>>,
    next: Cell<u32>,
}

impl Kernel {
    fn new(coherent: bool, cap: usize) -> Kernel {
        Kernel { coherent, cap, out: Cell::new(0), live: RefCell::new(Vec::new()), next: Cell::new(1) }
    }
}

impl DmaSys for &Kernel {
    fn page(&self) -> usize {
        4096
    }
    fn bind(&self, pages: usize, _dir: Direction) -> Result<Bound, DmaError> {
        if self.out.get() + pages > self.cap / 4096 {
            return Err(DmaError::NoMemory);
        }
        let mem: &'static mut [u8] = vec![0u8; (pages + 1) * 4096].leak();
        let off = (4096 - (mem.as_ptr() as usize & 4095)) & 4095;
        let handle = self.next.replace(self.next.get() + 1);
        self.out.set(self.out.get() + pages);
        self.live.borrow_mut().push((handle, pages));
        Ok(Bound {
            handle,
            cpu: mem[off..].as_mut_ptr(),
            bus: 0x8000_0000 + handle as u64 * 0x10_0000,
            len: pages * 4096,
            coherent: self.coherent,
        })
    }
    fn unbind(&self, handle: u32) -> Result<(), DmaError> {
        let mut live = self.live.borrow_mut();
        let i = live.iter().position(|&(h, _)| h == handle).ok_or(DmaError::Refused)?;
        self.out.set(self.out.get() - live.remove(i).1);
        Ok(())
    }
}

#[test]
fn ring3_dma_holds_the_contract() {
    let k = Kernel::new(true, 64 << 10);
    dma_contract(&Ring3Dma::new(&k), 64 << 10);
    assert!(k.live.borrow().is_empty(), "every object was unbound");
}

/// **Discriminates.** Ring 3 cannot maintain the CPU's caches, so a device
/// that does not snoop them is refused, and the object it was bound to goes
/// back at once. Canary `ring3-noncoherent-canary`: the buffer is handed out.
#[test]
fn ring3_dma_refuses_noncoherent() {
    let k = Kernel::new(false, 64 << 10);
    let dma = Ring3Dma::new(&k);
    assert_eq!(dma.alloc(4096, Direction::FromDevice).err(), Some(DmaError::NonCoherent));
    assert!(k.live.borrow().is_empty(), "the refused object is still bound");
}
