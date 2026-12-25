// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The queues of a virtio-iommu function (`azos_iommu::virtio`). The unit is behind no unit, so its buffers are at physical addresses. Polled: whoever
//! maps or unmaps waits for the answer.

use azos_dma::Direction;
use azos_drvkit::Ticks as _;
use azos_iommu::virtio::{config, Limits, Queues, Request, FAULT_BYTES, F_BYPASS_CONFIG, REQUEST_MAX, TAIL, WANTED};

use super::pci::msix_selftest::{open, KernelBar};
use super::pci::VirtioPciDevice;
use super::{
    begin, dma_page_ptr, virtq_alloc_desc, virtq_init_sized, virtq_link, virtq_poll, virtq_poll_with_len, virtq_publish, virtq_reclaim_chain, Dma,
    Transport, Virtq, VIRTQ_DESC_F_WRITE,
};

const PAGE: usize = azos_arch::PAGE_SIZE;
const REQUEST_QUEUE: u32 = 0;
const EVENT_QUEUE: u32 = 1;
/// Requests of one batch.
const BATCH: usize = 64;
/// One buffer alone in its cache lines, whichever side writes it.
const STRIDE: usize = 128;
const FAULTS: usize = 16;
/// A device that answers a batch later than this is taken for dead: its caller holds the domain's lock.
const ANSWER_US: u64 = 1_000_000;

const _: () = assert!(REQUEST_MAX <= STRIDE && FAULT_BYTES <= STRIDE && FAULTS * STRIDE <= PAGE);

/// Whole pages of the driver's, for as long as the kernel runs.
struct Buffers {
    va: usize,
    bus: u64,
}

impl Buffers {
    fn new(dma: &Dma, bytes: usize, dir: Direction) -> Result<Self, &'static str> {
        let pages = bytes.div_ceil(PAGE);
        let pa = azos_dma::PageSource::alloc(&azos_mm::dma_pages::DmaPages, pages * PAGE).ok_or("no memory")? as usize;
        let va = dma_page_ptr(pa);
        // SAFETY: the pages were just taken from the allocator and are mapped in the kernel's window.
        unsafe { core::ptr::write_bytes(va as *mut u8, 0, pages * PAGE) };
        let bus = dma.map_phys(pa as u64, pages * PAGE, dir).map_err(|_| "a buffer was not mapped")?;
        Ok(Buffers { va, bus })
    }
    fn at(&self, i: usize) -> *mut u8 {
        (self.va + i * STRIDE) as *mut u8
    }
    fn bus_at(&self, i: usize) -> u64 {
        self.bus + (i * STRIDE) as u64
    }
}

pub struct UnitQueues {
    dev: VirtioPciDevice<KernelBar>,
    dma: Dma,
    requests: Virtq,
    events: Virtq,
    asked: Buffers,
    answers: Buffers,
    faults: Buffers,
    /// Requests handed over since the last [`Queues::finish`]; request `i` is in buffer `i`.
    posted: usize,
}

// SAFETY: the rings and buffers the pointers name are this value's alone, and reached through `&mut self`.
unsafe impl Send for UnitQueues {}

impl UnitQueues {
    /// Reset the function, agree on the features and start both queues. The device refuses an endpoint in no domain from then on, one it was
    /// never told of too.
    pub fn start<C: azos_pci::ConfigSpace>(
        cfg: &mut C, info: &azos_pci::FunctionInfo, window: &mut azos_pci::BarWindow,
    ) -> Result<(Self, Limits), &'static str> {
        let mut dev = open(cfg, info, window).map_err(|_| "its registers are not usable")?.dev;
        if !dev.keep_doorbells(2) {
            return Err("a doorbell lies outside its window");
        }
        let dma = Dma::fallback();
        let agreed = begin(&dev, WANTED, false).map_err(|_| "it refused the features")?;
        let limits = Limits::read(agreed.accepted, |at| dev.config32(at)).ok_or("it does not map pages of 4 KiB, or has too few domains")?;
        let mut q = UnitQueues {
            asked: Buffers::new(&dma, BATCH * STRIDE, Direction::ToDevice)?,
            answers: Buffers::new(&dma, BATCH * STRIDE, Direction::FromDevice)?,
            faults: Buffers::new(&dma, FAULTS * STRIDE, Direction::FromDevice)?,
            requests: Virtq::zeroed(),
            events: Virtq::zeroed(),
            dev,
            dma,
            posted: 0,
        };
        // SAFETY: a device that was just reset, and the queues are this value's.
        unsafe {
            virtq_init_sized(&q.dev, REQUEST_QUEUE, &mut q.requests, super::VIRTIO_QUEUE_SIZE, &dma).map_err(|()| "no request queue")?;
            virtq_init_sized(&q.dev, EVENT_QUEUE, &mut q.events, FAULTS, &dma).map_err(|()| "no event queue")?;
        }
        if agreed.accepted & F_BYPASS_CONFIG != 0 && !q.dev.config_write8(config::BYPASS, 0) {
            return Err("its configuration is too short");
        }
        while q.offer_fault_buffer() {}
        q.dev.driver_ok();
        q.dev.notify(EVENT_QUEUE);
        Ok((q, limits))
    }

    /// Give the device one more buffer for a fault. Descriptor `i` owns buffer `i`.
    fn offer_fault_buffer(&mut self) -> bool {
        // SAFETY: the descriptor was just allocated and its buffer is `FAULT_BYTES` of `self.faults`, which the device has not got.
        unsafe {
            let Some(i) = virtq_alloc_desc(&mut self.events) else { return false };
            self.dma.sync_for_device(self.faults.at(i), FAULT_BYTES, Direction::FromDevice);
            let d = self.events.desc.add(i);
            (*d).addr = self.faults.bus_at(i);
            (*d).len = FAULT_BYTES as u32;
            (*d).flags = VIRTQ_DESC_F_WRITE;
            virtq_publish(&mut self.events, i)
        }
    }

    fn room(&self) -> usize {
        (self.requests.num as usize / 2).min(BATCH)
    }
}

impl Queues for UnitQueues {
    fn post(&mut self, request: &Request) -> bool {
        let (i, bytes) = (self.posted, request.as_bytes());
        if i >= self.room() {
            return false;
        }
        // SAFETY: buffers `i` are free until `posted` counts them, and two descriptors are for each: `room` is half the queue.
        unsafe {
            let Some(ask) = virtq_alloc_desc(&mut self.requests) else { return false };
            let Some(answer) = virtq_alloc_desc(&mut self.requests) else {
                super::virtq_free_desc(&mut self.requests, ask);
                return false;
            };
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.asked.at(i), bytes.len());
            self.dma.sync_for_device(self.asked.at(i), bytes.len(), Direction::ToDevice);
            // An answer the device does not write is no OK.
            self.answers.at(i).write_volatile(0xFF);
            self.dma.sync_for_device(self.answers.at(i), TAIL, Direction::FromDevice);
            for (d, bus, len, flags) in [
                (ask, self.asked.bus_at(i), bytes.len(), 0),
                (answer, self.answers.bus_at(i), TAIL, VIRTQ_DESC_F_WRITE),
            ] {
                let d = self.requests.desc.add(d);
                (*d).addr = bus;
                (*d).len = len as u32;
                (*d).flags = flags;
            }
            virtq_link(&mut self.requests, ask, answer);
            if !virtq_publish(&mut self.requests, ask) {
                return false;
            }
        }
        self.posted += 1;
        true
    }

    fn finish(&mut self, status: &mut dyn FnMut(u8)) -> bool {
        if self.posted == 0 {
            return true;
        }
        self.dev.notify(REQUEST_QUEUE);
        let (mut left, vq) = (self.posted, &mut self.requests);
        let done = azos_time::Timebase.wait_us(ANSWER_US, || {
            // SAFETY: the queue is this value's; a head that was not published is not reclaimed and not counted.
            while let Some(head) = unsafe { virtq_poll(vq) } {
                left -= usize::from(unsafe { virtq_reclaim_chain(vq, head) });
            }
            left == 0
        });
        if !done {
            return false;
        }
        for i in 0..self.posted {
            // SAFETY: the device gave every request back, so it writes no answer any more.
            unsafe {
                self.dma.sync_for_cpu(self.answers.at(i), TAIL, Direction::FromDevice);
                status(self.answers.at(i).read_volatile());
            }
        }
        self.posted = 0;
        true
    }

    fn fault(&mut self) -> Option<[u8; FAULT_BYTES]> {
        // SAFETY: the queue is this value's, and a reclaimed buffer is the driver's again until it is offered.
        unsafe {
            let (i, len) = virtq_poll_with_len(&mut self.events)?;
            if !virtq_reclaim_chain(&mut self.events, i) {
                return None;
            }
            let mut out = [0; FAULT_BYTES];
            self.dma.sync_for_cpu(self.faults.at(i), FAULT_BYTES, Direction::FromDevice);
            for (at, b) in out.iter_mut().enumerate().take(len) {
                *b = self.faults.at(i).add(at).read_volatile();
            }
            self.offer_fault_buffer();
            self.dev.notify(EVENT_QUEUE);
            Some(out)
        }
    }
}
