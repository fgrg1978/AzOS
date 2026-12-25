// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! IPIs and remote fences by a store to the target hart's IMSIC file (Kconfig `RV_IPI_IMSIC`), without the firmware.
//!
//! One identity says only "look at your mailbox"; [`WAKE`] and [`PENDING`] say what for. A device that reaches a file and
//! raises the identity finds an empty mailbox, and a wake costs no `sfence.vma`.
//!
//! The firmware's fence runs in M-mode on a hart whose `sstatus.SIE` is 0. This one does not, so a masked hart answers from
//! its own waits ([`serve_waiting`], from `SpinWait::wait_service`), the rule x86_64's shootdown already sets for shared code.

#[cfg(target_arch = "riscv64")]
use core::sync::atomic::{fence, AtomicU64};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use azos_percpu::{AtomicCpuSet, CpuSet};
#[cfg(target_arch = "riscv64")]
use azos_percpu::{AtomicCpuMask, CpuMask};

/// The IPI identity of every supervisor file. 0: none is reserved.
static ID: AtomicU32 = AtomicU32::new(0);
/// The files are mapped and every CPU has one.
static ON: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "riscv64")]
static WAKE: AtomicCpuMask = AtomicCpuMask::new();
#[cfg(target_arch = "riscv64")]
static PENDING: AtomicCpuMask = AtomicCpuMask::new();

/// Take `next`, the first identity no wired source has, of files that hold identities below `limit`. How many were taken:
/// device MSIs start after them. Boot hart, before the MSI pool opens.
pub fn reserve(next: u32, limit: u32) -> u32 {
    let id = if azos_arch_api::isa::riscv64::IPI_IMSIC.allowed() { identity(next, limit) } else { 0 };
    ID.store(id, Ordering::Relaxed);
    u32::from(id != 0)
}

/// `next` when the files hold it; 0 when the wired sources take them all.
pub const fn identity(next: u32, limit: u32) -> u32 {
    if next < limit { next } else { 0 }
}

/// Is an identity reserved?
pub fn reserved() -> bool {
    ID.load(Ordering::Relaxed) != 0
}

/// Do IPIs and remote fences go through the files?
#[inline(always)]
pub fn on() -> bool {
    azos_arch_api::isa::riscv64::IPI_IMSIC.allowed() && ON.load(Ordering::Relaxed)
}

#[inline(always)]
pub fn is_ipi(id: u32) -> bool {
    azos_arch_api::isa::riscv64::IPI_IMSIC.allowed() && id != 0 && id == ID.load(Ordering::Relaxed)
}

/// What the targets of a request do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Remote {
    /// `sfence.vma` of `[va, va + len)` for the space at `root`; `asid` as `tlb::shootdown` read it.
    Space { root: usize, va: usize, len: usize, asid: u16 },
    /// `sfence.vma` of one kernel page, every ASID.
    KernelPage(usize),
    /// `fence.i`.
    Fetch,
}

const KIND_SPACE: usize = 0;
const KIND_PAGE: usize = 1;
const KIND_FETCH: usize = 2;

/// The request in flight, written by the holder of the request lock.
pub struct Request {
    kind: AtomicUsize,
    root: AtomicUsize,
    va: AtomicUsize,
    len: AtomicUsize,
}

impl Request {
    pub const fn new() -> Self {
        Request { kind: AtomicUsize::new(0), root: AtomicUsize::new(0), va: AtomicUsize::new(0), len: AtomicUsize::new(0) }
    }

    /// Write the request, then name its targets: a target that reads its bit reads the request.
    pub fn post<const W: usize, const N: usize>(&self, pending: &AtomicCpuSet<W, N>, targets: &CpuSet<W, N>, r: Remote) {
        let (kind, root, va, len) = match r {
            Remote::Space { root, va, len, asid } => (KIND_SPACE | (asid as usize) << 8, root, va, len),
            Remote::KernelPage(va) => (KIND_PAGE, 0, va, 0),
            Remote::Fetch => (KIND_FETCH, 0, 0, 0),
        };
        self.kind.store(kind, Ordering::Relaxed);
        self.root.store(root, Ordering::Relaxed);
        self.va.store(va, Ordering::Relaxed);
        self.len.store(len, Ordering::Relaxed);
        pending.store(targets);
    }

    /// Answer for `cpu`, the calling one, interrupts masked: `run`, then the acknowledgement. Nothing when it is not named.
    pub fn serve<const W: usize, const N: usize>(&self, pending: &AtomicCpuSet<W, N>, cpu: usize, run: impl FnOnce(Remote)) -> bool {
        if !pending.test(cpu) {
            return false;
        }
        let (kind, va) = (self.kind.load(Ordering::Relaxed), self.va.load(Ordering::Relaxed));
        run(match kind & 0xff {
            KIND_SPACE => Remote::Space {
                root: self.root.load(Ordering::Relaxed),
                va,
                len: self.len.load(Ordering::Relaxed),
                asid: (kind >> 8) as u16,
            },
            KIND_PAGE => Remote::KernelPage(va),
            _ => Remote::Fetch,
        });
        pending.clear(cpu);
        true
    }
}

/// Take `cpu`'s wake, if it has one. What the sender did before it set the bit is visible after.
pub fn take_wake<const W: usize, const N: usize>(wake: &AtomicCpuSet<W, N>, cpu: usize) -> bool {
    if !wake.test(cpu) {
        return false;
    }
    wake.clear(cpu);
    core::sync::atomic::fence(Ordering::SeqCst);
    true
}

#[cfg(target_arch = "riscv64")]
static REQUEST: Request = Request::new();
#[cfg(target_arch = "riscv64")]
static REQUEST_LOCK: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "riscv64")]
static FILE: [AtomicU64; azos_limits::NR_CPUS] = [const { AtomicU64::new(0) }; azos_limits::NR_CPUS];
/// Firmware IPIs and remote fences asked for since boot (ktest `rv_ipis_leave_the_firmware`).
#[cfg(target_arch = "riscv64")]
pub static FIRMWARE_CALLS: AtomicU64 = AtomicU64::new(0);

/// Send through the files from here on, if `cpus` CPUs each have one that `mapped` says the kernel can write. Boot hart,
/// before the secondaries start.
#[cfg(target_arch = "riscv64")]
pub fn open(cpus: usize, mapped: impl Fn(usize) -> bool) -> bool {
    if !reserved() {
        return false;
    }
    for cpu in 0..cpus.min(azos_limits::NR_CPUS) {
        let Some(f) = crate::irq::imsic_file(cpu as u32).filter(|f| mapped(f.addr as usize)) else { return false };
        FILE[cpu].store(f.addr, Ordering::Relaxed);
    }
    ON.store(true, Ordering::Release);
    true
}

/// This hart's file takes the identity. Every start and resume (`imsic::init`); an IPI sent before stays pending in it.
#[cfg(target_arch = "riscv64")]
pub fn hart_init() {
    crate::irq::imsic::enable(ID.load(Ordering::Relaxed));
    if on() {
        // Code patched before this hart published a root: no request named it.
        run_here(Remote::Fetch);
        serve_waiting();
    }
}

#[cfg(target_arch = "riscv64")]
fn ring(cpu: usize) {
    let file = FILE[cpu].load(Ordering::Relaxed);
    if file == 0 {
        return;
    }
    // The mailbox before the store that says to read it: `fence rw, w` does not order memory against I/O.
    azos_arch_api::mmio::wmb();
    // SAFETY: `seteipnum_le`, the first word of an interrupt file `open` found mapped.
    unsafe { azos_arch_api::mmio::write32(file as usize, ID.load(Ordering::Relaxed)) }
}

/// Wake `cpu`.
#[cfg(target_arch = "riscv64")]
pub fn wake(cpu: usize) {
    if WAKE.set(cpu) {
        ring(cpu);
    }
}

/// The IPI identity was claimed on `cpu`, this hart. True when it was a wake.
#[cfg(target_arch = "riscv64")]
pub fn handle(cpu: usize) -> bool {
    REQUEST.serve(&PENDING, cpu, run_here);
    take_wake(&WAKE, cpu)
}

#[cfg(target_arch = "riscv64")]
fn run_here(r: Remote) {
    match r {
        Remote::Space { root, va, len, asid } => crate::tlb::flush_here(root, va, len, asid),
        Remote::KernelPage(va) => crate::cpu::sfence_vma_addr(va),
        // SAFETY: memory and instruction-fetch fences only.
        Remote::Fetch => unsafe { core::arch::asm!("fence.i", options(nostack, preserves_flags)) },
    }
}

/// For a wait that may run with interrupts masked: the hart it waits for may be waiting for this one's answer.
#[cfg(target_arch = "riscv64")]
#[inline(always)]
pub fn serve_waiting() {
    if on() && !PENDING.is_empty() {
        serve_here();
    }
}

#[cfg(target_arch = "riscv64")]
#[cold]
#[inline(never)]
fn serve_here() {
    use azos_arch_api::Interrupts as _;
    let irq = crate::api_impl::RISCV64.disable_all();
    REQUEST.serve(&PENDING, crate::cpu::hart_id(), run_here);
    crate::api_impl::RISCV64.restore(irq);
}

/// `r` on every CPU of `cpus` that still publishes a root, this one included. Returns when all have done it.
///
/// Interrupts stay masked from the lock to the last answer, as they do in the firmware's fence: the holder is never switched out.
#[cfg(target_arch = "riscv64")]
pub fn request(cpus: &CpuMask, r: Remote) {
    use azos_arch_api::{Interrupts as _, SpinWait as _};
    use azos_arch_api::tlb_req::request_in;
    let published = |c: usize| crate::tlb::AZOS_HART_SATP[c].load(Ordering::Relaxed);
    loop {
        let irq = crate::api_impl::RISCV64.disable_all();
        let done = request_in(&REQUEST_LOCK, cpus, published, |there| run_request(there, r));
        crate::api_impl::RISCV64.restore(irq);
        if done {
            return;
        }
        serve_waiting();
        crate::api_impl::RISCV64.cpu_relax();
    }
}

#[cfg(target_arch = "riscv64")]
fn run_request(there: &CpuMask, r: Remote) {
    use azos_arch_api::SpinWait as _;
    // The page-table or code stores before a target can act on the request.
    fence(Ordering::SeqCst);
    REQUEST.post(&PENDING, there, r);
    there.iter().for_each(ring);
    let ticks = crate::timer::counter_hz() / 1000 * azos_limits::RV_IPI_ACK_TIMEOUT_MS as u64;
    let mut patience = azos_arch_api::tlb_req::Patience::new(ticks, crate::timer::counter());
    while !PENDING.is_empty() {
        serve_waiting();
        crate::api_impl::RISCV64.cpu_relax();
        if patience.over(crate::timer::counter()) {
            unanswered(r);
        }
    }
}

/// Without the answer the caller would free a frame a hart still translates to. In a panic the silent harts are the ones it
/// stopped, and the firmware's fence reaches them.
#[cfg(target_arch = "riscv64")]
#[cold]
#[inline(never)]
fn unanswered(r: Remote) {
    let silent = PENDING.load();
    let Some(first) = silent.iter().next() else { return };
    if !azos_common::is_panicked() {
        panic!("[TLB] CPU {first} has not answered a remote fence for {} ms: interrupts off or gone (silent CPUs, by word: {:x?})",
            azos_limits::RV_IPI_ACK_TIMEOUT_MS, silent.words());
    }
    let _ = match r {
        Remote::Fetch => crate::firmware::remote_fence_i(0, usize::MAX),
        _ => crate::firmware::remote_sfence_vma(0, usize::MAX, 0, usize::MAX),
    };
    PENDING.store(&CpuMask::EMPTY);
}

/// This hart is about to stop: no request waits for it from here on. Returns the root it had published.
#[cfg(target_arch = "riscv64")]
pub fn leave(cpu: usize) -> usize {
    let old = azos_arch_api::tlb_req::leave_in(&crate::tlb::AZOS_HART_SATP[cpu], &REQUEST_LOCK, serve_waiting);
    // `satp` is still loaded: the store is seen before anything this hart does next.
    fence(Ordering::SeqCst);
    old
}

/// Every CPU that publishes a root, the caller's included: it may have moved since it last fenced.
#[cfg(target_arch = "riscv64")]
pub fn everyone() -> CpuMask {
    let mut m = CpuMask::EMPTY;
    for c in 0..crate::tlb::hart_bound() {
        if crate::tlb::AZOS_HART_SATP[c].load(Ordering::Relaxed) != 0 {
            m.set(c);
        }
    }
    m
}
