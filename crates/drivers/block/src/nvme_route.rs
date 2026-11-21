// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which MSI-X vector belongs to which NVMe queue, how many I/O pairs fit,
//! which queue a command slot prefers, and whether a completion belongs to
//! the queue it was read from. No registers or allocation; `nvme.rs` is the
//! driver.

use azos_drv_virtio::virtio::blk_proto::queue_of;

/// I/O queue pairs at most (Kconfig `NVME_QUEUES`).
pub const MAXQ: usize = azos_limits::NVME_QUEUES as usize;

/// The admin pair is queue 0 on MSI-X vector 0; I/O queue index `i` is queue
/// id `i + 1` on vector `i + 1`.
pub const VEC_ADMIN: u16 = 0;
pub const fn qid_of(index: usize) -> u16 {
    index as u16 + 1
}

/// One CPU's MSI vectors: deliverable range, `(address, data)`, and the
/// token the kernel passes to `msi_irq`.
pub trait CpuVectors {
    /// Make vectors `0..n` deliverable. `false`: the caller does without all of them.
    fn prepare(&mut self, n: u16) -> bool;
    /// `(address, data)` for vector `vec`.
    fn target(&self, vec: u16) -> (u64, u32);
    /// The number the kernel passes to `msi_irq` for `vec`.
    fn isr_token(&self, vec: u16) -> u32;
}

/// Where the controller's MSI-X vectors go: vector 0 is the admin queue,
/// vector `q` (1-based) is I/O queue `q` on CPU `q - 1`.
pub trait QueueRoute {
    /// Make the admin vector and up to `queues` I/O vectors deliverable.
    /// Returns how many I/O vectors work (`<= queues`); 0 means poll.
    fn prepare(&mut self, queues: u16) -> u16;
    /// `(address, data)` for MSI-X table entry `vec`.
    fn target(&self, vec: u16) -> (u64, u32);
    /// The number the kernel passes to `msi_irq` for `vec`.
    fn isr_token(&self, vec: u16) -> u32;
    /// `true`: queue `q`'s interrupt lands on CPU `q - 1`, and only while that
    /// CPU runs. `false`: every vector lands on the boot CPU.
    fn per_cpu(&self) -> bool;
}

/// One [`CpuVectors`] route per CPU. `make(cpu)` builds CPU `cpu`'s; CPU 0
/// also carries the admin vector.
pub struct PerCpuRoute<R: CpuVectors, F: FnMut(usize) -> R> {
    make: F,
    routes: [Option<R>; MAXQ],
}

impl<R: CpuVectors, F: FnMut(usize) -> R> PerCpuRoute<R, F> {
    pub fn new(make: F) -> Self {
        PerCpuRoute { make, routes: [const { None }; MAXQ] }
    }

    /// Which route carries MSI-X vector `vec`, and its number in that route.
    pub const fn locate(vec: u16) -> (usize, u16) {
        match vec {
            VEC_ADMIN => (0, 0),
            1 => (0, 1),
            v => (v as usize - 1, 0),
        }
    }
}

impl<R: CpuVectors, F: FnMut(usize) -> R> QueueRoute for PerCpuRoute<R, F> {
    fn prepare(&mut self, queues: u16) -> u16 {
        let mut routed = 0;
        for cpu in 0..(queues as usize).min(MAXQ) {
            let mut r = (self.make)(cpu);
            // A CPU whose route cannot be made ends the run: queues are counted
            // from the first CPU, and one without a vector would only be polled.
            if !r.prepare(if cpu == 0 { 2 } else { 1 }) {
                break;
            }
            self.routes[cpu] = Some(r);
            routed += 1;
        }
        routed
    }

    fn target(&self, vec: u16) -> (u64, u32) {
        let (route, local) = Self::locate(vec);
        self.routes.get(route).and_then(Option::as_ref).map_or((0, 0), |r| r.target(local))
    }

    fn isr_token(&self, vec: u16) -> u32 {
        let (route, local) = Self::locate(vec);
        self.routes.get(route).and_then(Option::as_ref).map_or(u32::MAX, |r| r.isr_token(local))
    }

    fn per_cpu(&self) -> bool {
        true
    }
}

/// Queue pairs: the minimum of Kconfig `maxq`, command slots and CPUs, at least one.
pub fn queues_wanted(maxq: usize, slots: usize, cpus: usize) -> usize {
    maxq.min(slots).min(cpus).max(1)
}

/// MSI-X vectors to ask for: one per I/O queue, and the table also holds the
/// admin vector. Caller has checked `table_size >= 2`.
pub fn vectors_wanted(queues: usize, table_size: u16) -> u16 {
    (queues as u16).min(table_size - 1)
}

/// Queue pairs after the route answers. With interrupts a queue without a
/// vector would only be polled, so `routed` caps them.
pub fn queues_routed(queues: usize, routed: usize, irq: bool) -> usize {
    if irq { queues.min(routed) } else { queues }
}

/// Queue pairs the controller granted. Submission and completion queues are
/// granted separately; a pair needs one of each.
pub fn queues_granted(queues: usize, nsq: u16, ncq: u16) -> usize {
    queues.min(nsq as usize).min(ncq as usize)
}

/// Bit `qi` set when queue `qi`'s completions are taken: every queue when
/// polled or when every vector lands on the boot CPU, else those whose CPU runs.
pub fn served_queues(queues: usize, irq: bool, per_cpu: bool, online: impl Fn(usize) -> bool) -> u32 {
    (0..queues).fold(0, |m, qi| if !irq || !per_cpu || online(qi) { m | 1 << qi } else { m })
}

/// Rank of command slot `t` for a CPU that prefers queue `pref`: 0 its own
/// queue, 1 another served queue, 2 a queue only polling completes.
pub fn slot_rank(t: usize, queues: usize, pref: usize, served: u32) -> usize {
    let qi = queue_of(t, queues);
    if served & (1 << qi) == 0 {
        2
    } else if qi == pref {
        0
    } else {
        1
    }
}

/// The command slot a completion names, if it came from queue `qi`'s id and
/// names a slot on that queue (`t` is on queue `t mod queues`). Otherwise the
/// controller broke the protocol.
pub fn completion_slot(qi: usize, queues: usize, sq_id: u16, cid: u16, slots: usize) -> Option<usize> {
    let slot = cid as usize;
    (sq_id == qid_of(qi) && slot < slots && queue_of(slot, queues) == qi).then_some(slot)
}
