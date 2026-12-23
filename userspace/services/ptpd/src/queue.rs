// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! NIC queue the row may grant (`nicq.eth<N>.0`, Kconfig `PTPD_NIC_QUEUE`). The daemon builds two rings and attaches them, which takes the queue off the kernel stack (`azos_abi::nic_queue`). Ethernet send and receive run there.
//! Each frame carries a stamp taken where it crossed the driver, or the NIC's own stamp when the driver reads that. The daemon's poll period stays out of the measurement. A send asks for a departure stamp. The kick transmits the frame and posts that stamp on the receive ring before it returns, behind any frame that arrived in between. Those frames wait in [`Stash`] until the next drain.

use azos_abi::nic_queue::{self as nq, Desc};
use azos_abi::syscall_nr::{SHM_CREATE_KIND_SHIFT, SHM_KIND_CONTIG};
use azos_libsys as sys;
use sys::{BytesProducer, Publish, RingSleep, RingStep, SpscBytes};

/// Longest frame read or sent: a PTP message, its Ethernet header, and a VLAN tag.
pub const FRAME_MAX: usize = crate::RX_MAX + crate::l2::HDR + 4;
/// Frames held while a send waits on its stamp.
const STASH: usize = 4;

/// Frames popped while a send hunted for its stamp. Oldest first.
struct Stash {
    frames: [[u8; FRAME_MAX]; STASH],
    lens: [usize; STASH],
    stamps: [u64; STASH],
    head: usize,
    n: usize,
}

impl Stash {
    const fn new() -> Self {
        Stash { frames: [[0; FRAME_MAX]; STASH], lens: [0; STASH], stamps: [0; STASH], head: 0, n: 0 }
    }

    /// Hold the frame. A full stash drops it, same as the receive ring.
    fn put(&mut self, f: &[u8], stamp: u64) {
        if self.n == STASH {
            return;
        }
        let i = (self.head + self.n) % STASH;
        let k = f.len().min(FRAME_MAX);
        self.frames[i][..k].copy_from_slice(&f[..k]);
        self.lens[i] = k;
        self.stamps[i] = stamp;
        self.n += 1;
    }

    fn take(&mut self, out: &mut [u8]) -> Option<(usize, u64)> {
        if self.n == 0 {
            return None;
        }
        let i = self.head;
        let k = self.lens[i].min(out.len());
        out[..k].copy_from_slice(&self.frames[i][..k]);
        self.head = (self.head + 1) % STASH;
        self.n -= 1;
        Some((k, self.stamps[i]))
    }
}

enum Item {
    Frame(usize, u64),
    Done(Desc, u64),
}

pub struct Queue {
    rings: sys::device::NicRings,
    rx: SpscBytes,
    tx: BytesProducer,
    /// Interface MAC. Source of every frame sent.
    pub mac: [u8; 6],
    stash: &'static mut Stash,
    slot: &'static mut [u8; nq::SLOT_PAYLOAD],
}

/// Why the row's queue stays unused.
pub enum Unused {
    /// The row grants no queue.
    NotGranted,
    /// A ring region could not be created or mapped.
    NoMemory,
    /// The kernel refused the attach.
    Refused(sys::call_error::DeviceError),
}

fn region_bytes(slots: u32) -> usize {
    nq::ring_bytes(slots).div_ceil(sys::PAGE_SIZE) * sys::PAGE_SIZE
}

/// Read-write contiguous ring region, `bytes` long. The NIC queue requires both.
fn region(bytes: usize) -> Option<sys::Cap<sys::targets::Shm>> {
    sys::mem::create((bytes / sys::PAGE_SIZE) as u64, sys::SHM_RW | SHM_KIND_CONTIG << SHM_CREATE_KIND_SHIFT).ok()
}

impl Queue {
    /// Attach queue 0 on the first interface the row grants, using two rings of `slots` frames.
    pub fn open(slots: u32) -> Result<Queue, Unused> {
        let queue = (1..=azos_limits::NET_MAX_INTERFACES as u8)
            .find_map(|ifx| sys::device::nicq(nq::resource(ifx, 0)).ok())
            .ok_or(Unused::NotGranted)?;
        let bytes = region_bytes(slots);
        let (Some(rx), Some(tx)) = (region(bytes), region(bytes)) else { return Err(Unused::NoMemory) };
        let rings = sys::device::nicq_attach(queue, rx, tx, bytes).map_err(Unused::Refused)?;
        let (rx, tx, mac) = (rings.rx(), BytesProducer::new(rings.tx()), rings.mac());
        // The daemon opens one queue and owns its buffers until exit.
        static STASHED: sys::Claim<Stash> = sys::Claim::new(Stash::new());
        static SLOT: sys::Claim<[u8; nq::SLOT_PAYLOAD]> = sys::Claim::new([0; nq::SLOT_PAYLOAD]);
        let (Some(stash), Some(slot)) = (STASHED.take(), SLOT.take()) else { return Err(Unused::NoMemory) };
        Ok(Queue { rings, rx, tx, mac, stash, slot })
    }

    /// One receive-ring item. A frame is copied into `out`; a completion comes back as its descriptor. `None` if the ring is empty.
    fn pop(&mut self, out: &mut [u8]) -> Option<Item> {
        let (step, info) = self.rx.try_pop(self.slot);
        if step == RingStep::Blocked {
            return None;
        }
        let n = (info.len as usize).min(nq::SLOT_PAYLOAD);
        let d = Desc::decode(&self.slot[..n]).unwrap_or_default();
        if d.kind != nq::DESC_RX {
            return Some(Item::Done(d, info.acq_ns));
        }
        let f = &self.slot[nq::DESC_BYTES.min(n)..n];
        let k = f.len().min(out.len());
        out[..k].copy_from_slice(&f[..k]);
        Some(Item::Frame(k, info.acq_ns))
    }

    /// Send `msg` to the PTP group. Departure stamp in monotonic ns, or `None` if the frame did not leave.
    pub fn send(&mut self, msg: &[u8]) -> Option<u64> {
        let mut item = [0u8; nq::DESC_BYTES + FRAME_MAX];
        item[..nq::DESC_BYTES].copy_from_slice(&Desc { kind: nq::DESC_TX, flags: nq::TX_STAMP, tx_seq: 0 }.encode());
        let n = crate::l2::frame(self.mac, msg, &mut item[nq::DESC_BYTES..])?;
        let seq = self.tx.seq();
        if self.tx.push(0, &item[..nq::DESC_BYTES + n]) == Publish::Dropped {
            return None;
        }
        if sys::device::nicq_kick(self.rings.queue()).is_err() {
            return None;
        }
        // Kick posts our completion on the receive ring before it returns. Frames that arrived meanwhile sit ahead of it; hold them for the drain.
        let mut f = [0u8; FRAME_MAX];
        loop {
            match self.pop(&mut f)? {
                Item::Frame(k, stamp) => self.stash.put(&f[..k], stamp),
                Item::Done(d, stamp) if d.kind == nq::DESC_TX_DONE && d.tx_seq == seq => {
                    let stamped = d.flags & (nq::STAMP_HW | nq::STAMP_SW) != 0 && d.flags & nq::TX_REFUSED == 0;
                    return stamped.then_some(stamp);
                }
                Item::Done(..) => {}
            }
        }
    }

    /// Next arrived frame, written to `out`: length and arrival stamp (monotonic ns).
    pub fn recv(&mut self, out: &mut [u8]) -> Option<(usize, u64)> {
        if let Some(f) = self.stash.take(out) {
            return Some(f);
        }
        loop {
            match self.pop(out)? {
                Item::Frame(k, stamp) => return Some((k, stamp)),
                // A completion with no waiter left.
                Item::Done(..) => {}
            }
        }
    }

    /// Sleep until a frame is waiting, or `ms` milliseconds pass. A stashed frame returns at once.
    pub fn wait(&mut self, ms: u64) {
        if self.stash.n != 0 {
            return;
        }
        if let RingSleep::Wait { addr, expected } = self.rx.consumer_sleep() {
            let _ = sys::futex::wait(addr, expected, ms * 1_000_000);
        }
        self.rx.consumer_woke();
    }
}
