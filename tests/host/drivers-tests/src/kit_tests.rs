// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One `Irq` contract and one `Dma` contract, each run against every implementer.
//! A driver written against the trait sees the same behaviour in either host.

use azos_drv_base::kit_irq::{MsiIrq, OneVector};
use azos_drv_virtio::virtio::kit_dma::{KernelDma, Storage};
use azos_drv_virtio::virtio::Dma as Domain;
use azos_drvkit::fake::{FakeDma, FakeIrq};
use azos_drvkit::ring3::{Bound, DmaSys, Event, IrqSys, PortIrq, Ring3Dma};
use azos_drvkit::{Ack, Direction, Dma, DmaBuf, DmaError, Irq};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

/// `raise` is the host delivering the device interrupt; `quiet` clears the device's cause.
fn irq_contract<I: Irq>(irq: &I, raise: &dyn Fn(), quiet: &dyn Fn()) {
    assert!(!irq.wait(200), "nothing delivered: the wait times out");
    raise();
    assert!(irq.wait(100_000), "a delivery before the wait is reported");
    quiet();
    assert_eq!(irq.ack(), Ack::Live);
    if irq.wait(200) {
        // The trait permits a second report for an early delivery.
        assert_eq!(irq.ack(), Ack::Live);
        assert!(!irq.wait(200), "a cleared interrupt keeps firing");
    }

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

/// The kernel entry claims its vector and then notifies.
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

/// The driver answers for vector 52 and refuses a second device, whose vector 53 goes back.
/// Canary `one-vector-any-canary`: the first device's vector goes with it.
#[test]
fn refused_device_keeps_the_first() {
    let v = OneVector::new();
    assert!(!v.is(u32::MAX), "polled: no number is its own");
    v.arm(Some(52));
    v.give_back(53);
    assert_eq!((v.token(), v.is(52), v.is(53)), (Some(52), true, false));
    v.give_back(52);
    assert_eq!((v.token(), v.is(52)), (None, false), "its own");
}

/// A thread asleep in the kernel's wait is woken by the entry's notify, not by its deadline.
/// Canary `kit-irq-notify-no-wake-canary`: the notify wakes nobody and the wait runs to its 2-second deadline.
#[test]
fn kernel_msi_wait_is_woken() {
    use crate::block_queue_tests::sleep_model;
    static IRQ: MsiIrq = MsiIrq::new();
    let _one = sleep_model::begin();
    IRQ.bind(3);
    IRQ.unmask();
    let sleeper = std::thread::spawn(|| {
        azos_sync::waitqueue::set_caller_tid(4242);
        let t0 = crate::clint::Instant::now();
        (IRQ.wait(2_000_000), t0.elapsed())
    });
    while sleep_model::BLOCKS.load(std::sync::atomic::Ordering::SeqCst) == 0 && !sleeper.is_finished() {
        std::thread::yield_now();
    }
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
        if self.held.get() {
            return Ok(Ack::Held);
        }
        if self.wired {
            self.ctrl_masked.set(false);
            if self.asserted.get() {
                self.raise();
            }
        }
        Ok(Ack::Live)
    }
}

/// A ring-3 line and a ring-3 slot both hold the `Irq` contract.
/// Canary `ring3-masked-reported-canary`: the delivery that came while masked is reported.
#[test]
fn ring3_irq_holds_the_contract() {
    for wired in [true, false] {
        let line = Line::new(wired);
        let irq = PortIrq::new(&line);
        irq_contract(&irq, &|| line.raise(), &|| line.quiet());
    }
}

/// Masked, a ring-3 line keeps the kernel's mask (its ACK is held back); unmask
/// gives the ACK, and a level line that still asserts is delivered again. A spent budget reads as `Held`.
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
    assert!(line.ctrl_masked.get(), "a held ACK keeps the controller masked");
}

/// Page-aligned, zeroed buffers that do not overlap, with syncs in bounds.
/// An allocation past the reach (`cap` bytes) is refused, and a freed buffer is zeroed when handed out again.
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

/// The kernel's reach is over a run of pages and the host's identity domain.
/// Canary `kit-dma-no-zero-canary`: the second buffer over the same bytes still holds what the first one left.
#[test]
fn kernel_dma_holds_the_contract() {
    static MEM: Storage<{ 64 << 10 }> = Storage::new();
    dma_contract(&KernelDma::new(Domain::fallback(), &MEM, u64::MAX).unwrap(), 64 << 10);
}

/// The run is taken when a device comes up over it, once: the next bring-up has the same bytes.
#[test]
fn storage_takes_its_pages_once() {
    static MEM: Storage<8192> = Storage::new();
    let asked = || azos_mm::pmm::asked_frames().len();
    let before = asked();
    let first = KernelDma::new(Domain::fallback(), &MEM, u64::MAX).unwrap().alloc(64, Direction::Bidirectional).unwrap();
    assert_eq!(azos_mm::pmm::asked_frames()[before..], [2]);
    let again = KernelDma::new(Domain::fallback(), &MEM, u64::MAX).unwrap().alloc(64, Direction::Bidirectional).unwrap();
    assert_eq!((asked(), again.cpu()), (before + 1, first.cpu()));
}

/// A device gets no memory past the bus address it reaches: neither at the first bring-up nor pages another device was given.
/// Mutants `kit-dma-mask-ignored` (new pages) and `kit-dma-kept-pages-anywhere` (kept ones).
#[test]
fn storage_stays_in_reach() {
    static FAR: Storage<8192> = Storage::new();
    static MEM: Storage<8192> = Storage::new();
    const LOW: u64 = 0xffff;
    assert_eq!(KernelDma::new(Domain::fallback(), &FAR, LOW).err(), Some(DmaError::NoMemory));
    let top = KernelDma::new(Domain::fallback(), &MEM, u64::MAX).unwrap().alloc(8192, Direction::Bidirectional).unwrap().bus() + 8191;
    assert!(KernelDma::new(Domain::fallback(), &MEM, top).is_ok());
    assert_eq!(KernelDma::new(Domain::fallback(), &MEM, top - 1).err(), Some(DmaError::Refused));
}

/// A domain that does not confirm the flush its unmaps owe, or refuses the unmap itself.
struct Holds {
    unmap: Result<(), azos_dma::DmaError>,
    settle: Result<(), azos_dma::DmaError>,
}

impl azos_dma::DmaDomain for Holds {
    fn map(&self, pa: u64, _len: usize, _dir: Direction) -> Result<azos_dma::DmaAddr, azos_dma::DmaError> {
        Ok(azos_dma::DmaAddr(pa))
    }
    fn unmap(&self, _bus: azos_dma::DmaAddr, _len: usize) -> Result<(), azos_dma::DmaError> {
        self.unmap
    }
    fn settle(&self) -> Result<(), azos_dma::DmaError> {
        self.settle
    }
    fn coherent(&self) -> bool {
        true
    }
    fn kind(&self) -> azos_dma::DomainKind {
        azos_dma::DomainKind::Identity
    }
    fn enable(&self) -> Result<(), azos_dma::DmaError> {
        Ok(())
    }
    fn allow_msi(&self, _doorbell: u64) -> Result<(), azos_dma::DmaError> {
        Ok(())
    }
}

/// Memory the domain may still map is not let go, so a controller's place is not given to another over it.
/// Mutant `kit-dma-refused-unmap-forgotten`.
#[test]
fn refused_unmap_keeps_storage() {
    static MEM: Storage<8192> = Storage::new();
    let no = Err(azos_dma::DmaError::Iommu);
    for (unmap, settle, gone) in [(Ok(()), Ok(()), true), (no, Ok(()), false), (Ok(()), no, false)] {
        let domain: &'static Holds = Box::leak(Box::new(Holds { unmap, settle }));
        let dma = KernelDma::new(Domain::over(domain), &MEM, u64::MAX).unwrap();
        let b = dma.alloc(64, Direction::Bidirectional).unwrap();
        let _ = dma.free(b);
        assert_eq!(dma.let_go(), gone, "{unmap:?} {settle:?}");
    }
}

/// A model of the kernel's side of a ring-3 object bound to a device: `cap` bytes in all, each
/// object fresh zeroed memory, its bus address its handle's megabyte; `coherent` is whether the device snoops.
struct Kernel {
    coherent: bool,
    cap: usize,
    out: Cell<usize>,
    live: RefCell<Vec<(usize, usize)>>,
    next: Cell<usize>,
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
    fn unbind(&self, handle: usize) -> Result<(), DmaError> {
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

/// Ring 3 cannot maintain the CPU's caches, so a device that does not snoop
/// is refused and its object is unbound at once. Canary `ring3-noncoherent-canary`: the buffer is handed out.
#[test]
fn ring3_dma_refuses_noncoherent() {
    let k = Kernel::new(false, 64 << 10);
    let dma = Ring3Dma::new(&k);
    assert_eq!(dma.alloc(4096, Direction::FromDevice).err(), Some(DmaError::NonCoherent));
    assert!(k.live.borrow().is_empty(), "the refused object is still bound");
}
