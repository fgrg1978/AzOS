// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! When [`shootdown`] returns, no CPU holds a pre-store translation of `[va, va + len)` under `root_phys`.
//! Shooter: store PTE, mfence, load `AZOS_HART_CR3`. Switcher: store, mfence, `mov cr3`. INVLPGB covers every PCID. The PCID-valid bit stays clear: a stale hart is treated as holding nothing.

use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicUsize, Ordering};

use super::mmu;
#[cfg(target_arch = "x86_64")]
use azos_arch_api::Interrupts as _;
use azos_percpu::{AtomicCpuMask, AtomicCpuSet, CpuMask, CpuSet};
pub use azos_arch_api::tlb_req::{leave_in, request_in, Patience};

pub const TLB_MAX_HARTS: usize = azos_limits::NR_CPUS;

/// `len` for the whole address space.
pub const ALL: usize = usize::MAX;

/// Past this many pages a ranged flush drops the whole PCID instead of one `invlpg` per page.
pub const FLUSH_CEILING_PAGES: usize = azos_limits::TLB_FLUSH_CEILING_PAGES as usize;

/// Every CPU, whatever its CR3.
const ANY_ROOT: usize = usize::MAX;

/// Owning CPU writes it. Zero means not online and matches no root, the kernel's included.
#[no_mangle]
pub static AZOS_HART_CR3: [AtomicUsize; TLB_MAX_HARTS] =
    [const { AtomicUsize::new(0) }; TLB_MAX_HARTS];

/// One past the highest CPU id that has run. A bound, not a count.
static TLB_HART_BOUND: AtomicUsize = AtomicUsize::new(0);

/// False if `cpu` cannot be tracked and must be refused.
#[inline]
pub fn note_hart_online(cpu: usize) -> bool {
    if cpu >= TLB_MAX_HARTS {
        return false;
    }
    TLB_HART_BOUND.fetch_max(cpu + 1, Ordering::SeqCst);
    true
}

#[inline]
pub fn hart_bound() -> usize {
    TLB_HART_BOUND.load(Ordering::Relaxed)
}

/// PCID bits are ignored. `ANY_ROOT` is every other online CPU: a kernel-only CPU can still hold global entries. A zero word takes no interrupt.
/// The scan stops at the set's own bound `N`: `published` is only asked for ids below it.
pub fn remote_mask<const W: usize, const N: usize>(
    published: impl Fn(usize) -> usize,
    cpus: usize,
    self_cpu: usize,
    root_phys: usize,
) -> CpuSet<W, N> {
    let mut mask = CpuSet::EMPTY;
    let any = root_phys == ANY_ROOT;
    let want = mmu::cr3_root(root_phys as u64);
    if want == 0 && !any {
        return mask;
    }
    let n = if cpus < N { cpus } else { N };
    for c in 0..n {
        let p = mmu::cr3_root(published(c) as u64);
        if c != self_cpu && p != 0 && (any || p == want) {
            mask.set(c);
        }
    }
    mask
}

/// Empty means nobody can walk it. A CPU publishes before it installs, so this can only over-count.
pub fn holders(root_phys: usize) -> CpuMask {
    // The caller's stores that moved every user off the table, before these loads.
    fence(Ordering::SeqCst);
    remote_mask(|c| AZOS_HART_CR3[c].load(Ordering::Relaxed), hart_bound(), usize::MAX, root_phys)
}

/// Online CPUs other than `self_cpu` that a kernel-wide shootdown would skip: at or past `bound`, or with no CR3 published.
/// `published` is only asked for ids below `bound`.
pub fn unreachable_online<const W: usize, const N: usize>(
    online: &CpuSet<W, N>,
    self_cpu: usize,
    bound: usize,
    published: impl Fn(usize) -> bool,
) -> CpuSet<W, N> {
    let mut missing = CpuSet::EMPTY;
    for c in online.iter().filter(|&c| c != self_cpu) {
        if c >= bound || !published(c) {
            missing.set(c);
        }
    }
    missing
}

/// Publish, then flush. Call with interrupts masked, after the LAPIC accepts the shootdown vector: an earlier request can be refused by a disabled LAPIC and waited on forever.
#[cfg(target_arch = "x86_64")]
pub fn join(cpu: usize) -> bool {
    if !note_hart_online(cpu) {
        return false;
    }
    publish(cpu, mmu::cpu::read_cr3() as usize);
    mmu::cpu::flush_all();
    true
}

/// Before the CR3 write, but after it on the way out of a root that ends.
#[inline(always)]
pub fn publish(cpu: usize, cr3: usize) {
    if cpu < TLB_MAX_HARTS {
        AZOS_HART_CR3[cpu].store(cr3, Ordering::Relaxed);
        // The publication before the CR3 write and its walks.
        fence(Ordering::SeqCst);
    }
}

/// [`leave_in`] for the calling CPU, which is about to stop. Interrupts masked until it has.
pub fn leave(cpu: usize) -> usize {
    leave_in(&AZOS_HART_CR3[cpu], &REQUEST_LOCK, || {
        #[cfg(target_arch = "x86_64")]
        serve_waiting();
    })
}

/// Undo [`leave`] on a CPU that did not stop. Requests skipped it meanwhile: nothing it holds is trusted. Interrupts masked, the LAPIC on as before.
pub fn stay(cpu: usize, cr3: usize) {
    publish(cpu, cr3);
    #[cfg(target_arch = "x86_64")]
    mmu::cpu::flush_all();
}

/// 0 means the IPI path. Set once at boot.
static INVLPGB_PAGES: AtomicU32 = AtomicU32::new(0);

/// INVLPGB when policy allows it, CPUID.0x80000008:EBX[3] is set, and `max_pages` (EDX[15:0] plus one) is at least 1. Boot CPU, before any other shootdown.
pub fn invlpgb_select(policy_allows: bool, present: bool, max_pages: u32) -> bool {
    let on = policy_allows && present && max_pages != 0;
    INVLPGB_PAGES.store(if on { max_pages } else { 0 }, Ordering::Release);
    on
}

#[inline]
pub fn invlpgb_on() -> bool {
    INVLPGB_PAGES.load(Ordering::Acquire) != 0
}

/// RAX bit 0 of INVLPGB: the address (RAX[63:12]) and the count are valid.
pub const INVLPGB_VALID_VA: u64 = 1 << 0;
/// RAX bit 3: global entries are invalidated too.
pub const INVLPGB_INCLUDE_GLOBAL: u64 = 1 << 3;

/// AMD APM Vol. 3, INVLPGB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvlpgbOperands {
    pub rax: u64,
    pub ecx: u32,
    pub edx: u32,
}

/// `va = None` names every page. ECX is additional pages, stride bit 31 clear. RAX bits 1 and 2 (PCID-valid, ASID-valid) stay clear, so EDX is 0: every PCID.
pub const fn invlpgb_operands(va: Option<usize>, pages: u32, global: bool) -> InvlpgbOperands {
    let mut rax = 0u64;
    let mut ecx = 0u32;
    if let Some(a) = va {
        rax |= (a as u64 & !0xFFF) | INVLPGB_VALID_VA;
        ecx = pages.saturating_sub(1);
    }
    if global {
        rax |= INVLPGB_INCLUDE_GLOBAL;
    }
    InvlpgbOperands { rax, ecx, edx: 0 }
}

/// A page run is cut at `max_pages`. No address means every PCID. `Everything` includes global entries.
pub fn invlpgb_plan(
    f: LocalFlush,
    global: bool,
    max_pages: u32,
    mut issue: impl FnMut(InvlpgbOperands),
) {
    match f {
        LocalFlush::Pages { start, pages } => {
            let max = if max_pages == 0 { 1 } else { max_pages } as usize;
            let (mut va, mut left) = (start, pages);
            while left != 0 {
                let n = if left < max { left } else { max };
                issue(invlpgb_operands(Some(va), n as u32, global));
                va = va.wrapping_add(n * mmu::PAGE_SIZE);
                left -= n;
            }
        }
        LocalFlush::Context => issue(invlpgb_operands(None, 0, global)),
        LocalFlush::Everything => issue(invlpgb_operands(None, 0, true)),
    }
}

/// An empty range is `icache_sync_all`: every CPU must take an interrupt, which INVLPGB cannot deliver.
pub const fn kernel_uses_invlpgb(on: bool, len: usize) -> bool {
    on && len != 0
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn invlpgb(ops: InvlpgbOperands) {
    // SAFETY: invalidation only. `invlpgb_select` ran after the CPUID probe. Not `nomem`: ordered against the PTE stores around it.
    unsafe {
        core::arch::asm!("invlpgb", in("rax") ops.rax, in("ecx") ops.ecx, in("edx") ops.edx,
                         options(nostack, preserves_flags));
    }
}

/// Wait for every INVLPGB this CPU issued to finish everywhere.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn tlbsync() {
    // SAFETY: waits only.
    unsafe { core::arch::asm!("tlbsync", options(nostack, preserves_flags)) };
}

/// Interrupts stay off so TLBSYNC runs on the CPU that issued the INVLPGBs.
#[cfg(target_arch = "x86_64")]
fn broadcast(f: LocalFlush, global: bool) {
    let max = INVLPGB_PAGES.load(Ordering::Acquire);
    let saved: u64;
    // SAFETY: saves RFLAGS and masks interrupts; restored below.
    unsafe { core::arch::asm!("pushfq", "pop {f}", "cli", f = out(reg) saved, options(preserves_flags)) };
    invlpgb_plan(f, global, max, invlpgb);
    tlbsync();
    if saved & (1 << 9) != 0 {
        crate::cpu::sti();
    }
}

struct Request {
    root: AtomicUsize,
    va: AtomicUsize,
    len: AtomicUsize,
}

static REQUEST: Request = Request {
    root: AtomicUsize::new(0),
    va: AtomicUsize::new(0),
    len: AtomicUsize::new(0),
};

static PENDING: AtomicCpuMask = AtomicCpuMask::new();
/// Held by the CPU whose request is posted, and for a moment by one that leaves.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code, reason = "only the x86_64 build sends shootdown IPIs"))]
static REQUEST_LOCK: AtomicBool = AtomicBool::new(false);
azos_common::ro_hook! {
    /// Unset means no sender yet.
    static IPI_SENDER: fn(&CpuMask);
}
azos_common::ro_hook! {
    /// Runs the closure with preemption off. This crate sits below the scheduler.
    static NO_PREEMPT: fn(&mut dyn FnMut());
}
azos_common::ro_hook! {
    /// Ktests' window record only.
    static PREEMPT_OFF: fn() -> bool;
}

/// Once the ICR works, before any secondary CPU starts.
pub fn register_ipi_sender(
    send: fn(&CpuMask),
    no_preempt: fn(&mut dyn FnMut()),
    preempt_off: fn() -> bool,
) {
    IPI_SENDER.set(send);
    NO_PREEMPT.set(no_preempt);
    PREEMPT_OFF.set(preempt_off);
}

#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code, reason = "only the x86_64 build sends shootdown IPIs"))]
fn ipi_sender() -> Option<fn(&CpuMask)> {
    IPI_SENDER.get()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalFlush {
    Pages { start: usize, pages: usize },
    /// The current PCID's non-global entries.
    Context,
    /// Global entries included.
    Everything,
}

pub fn local_flush_for(va: usize, len: usize, kernel: bool, ceiling_pages: usize) -> LocalFlush {
    if len == ALL {
        return if kernel { LocalFlush::Everything } else { LocalFlush::Context };
    }
    let start = va & !(mmu::PAGE_SIZE - 1);
    let end = va.saturating_add(len);
    let pages = (end.saturating_sub(start)).div_ceil(mmu::PAGE_SIZE);
    if pages > ceiling_pages {
        // `invlpg` is the only per-VA form that drops a global entry. Past the ceiling a kernel request flushes everything.
        if kernel { LocalFlush::Everything } else { LocalFlush::Context }
    } else {
        LocalFlush::Pages { start, pages }
    }
}

/// [`local_flush_for`] a kernel range. Without G every PCID caches its own copy of a kernel translation, and `invlpg`
/// reaches the live PCID only. An empty range stays one: it is the request of `icache_sync_all`.
pub fn kernel_flush_for(va: usize, len: usize, global: bool, pcid: bool, ceiling_pages: usize) -> LocalFlush {
    match local_flush_for(va, len, true, ceiling_pages) {
        LocalFlush::Pages { pages, .. } if pages != 0 && pcid && !global => LocalFlush::Everything,
        f => f,
    }
}

fn kernel_flush(va: usize, len: usize) -> LocalFlush {
    kernel_flush_for(va, len, mmu::kernel_global(), mmu::pcid_on(), FLUSH_CEILING_PAGES)
}

/// This CPU only. A retained PCID of a user space drops the page at its hart's next user switch.
#[cfg(target_arch = "x86_64")]
pub fn flush_page(va: usize) {
    if mmu::kernel_global() || mmu::is_user_va(va, mmu::levels()) {
        mmu::cpu::invlpg(va);
    } else {
        do_local(kernel_flush(va, mmu::PAGE_SIZE));
    }
    azos_arch_api::tlb_gen::mark_all_stale(usize::MAX);
}

#[cfg(target_arch = "x86_64")]
fn do_local(f: LocalFlush) {
    match f {
        LocalFlush::Pages { start, pages } => {
            let mut a = start;
            for _ in 0..pages {
                mmu::cpu::invlpg(a);
                a = a.wrapping_add(mmu::PAGE_SIZE);
            }
        }
        LocalFlush::Context => mmu::cpu::flush_current(),
        LocalFlush::Everything => mmu::cpu::flush_all(),
    }
}

/// `invpcid` type 0 per page, type 1 for the context. Reaches the PCID even when this CPU is not in it.
#[cfg(target_arch = "x86_64")]
fn do_local_pcid(f: LocalFlush, pcid: u16) {
    match f {
        LocalFlush::Pages { start, pages } => {
            let mut a = start;
            for _ in 0..pages {
                mmu::cpu::invpcid(mmu::cpu::INVPCID_ADDR, pcid, a);
                if let Some(user) = mmu::user_pcid(pcid) {
                    mmu::cpu::invpcid(mmu::cpu::INVPCID_ADDR, user, a);
                }
                a = a.wrapping_add(mmu::PAGE_SIZE);
            }
        }
        LocalFlush::Context => {
            mmu::cpu::invpcid(mmu::cpu::INVPCID_SINGLE, pcid, 0);
            if let Some(user) = mmu::user_pcid(pcid) {
                mmu::cpu::invpcid(mmu::cpu::INVPCID_SINGLE, user, 0);
            }
        }
        LocalFlush::Everything => mmu::cpu::flush_all(),
    }
}

pub fn post(mask: &CpuMask, root: usize, va: usize, len: usize) {
    post_in(&PENDING, mask, root, va, len);
}

/// `pending` is generic so host tests can post to CPU ids past this build's `NR_CPUS`.
pub fn post_in<const W: usize, const N: usize>(
    pending: &AtomicCpuSet<W, N>,
    mask: &CpuSet<W, N>,
    root: usize,
    va: usize,
    len: usize,
) {
    REQUEST.root.store(root, Ordering::Relaxed);
    REQUEST.va.store(va, Ordering::Relaxed);
    REQUEST.len.store(len, Ordering::Relaxed);
    // Each word's Release publishes the request to the targets that read that word with Acquire.
    pending.store(mask);
}

/// Empty: every target has acked.
#[inline]
pub fn pending() -> CpuMask {
    PENDING.load()
}

/// Interrupts masked on `cpu` itself. A vector in the middle could ack this request and clear the next one's bit unflushed.
pub fn serve_with(cpu: usize, flush: impl FnOnce(LocalFlush)) -> Option<LocalFlush> {
    serve_in(&PENDING, cpu, flush)
}

pub fn serve_in<const W: usize, const N: usize>(
    pending: &AtomicCpuSet<W, N>,
    cpu: usize,
    flush: impl FnOnce(LocalFlush),
) -> Option<LocalFlush> {
    if !pending.test(cpu) {
        return None;
    }
    // The shooter wrote the request before the Release that set our bit.
    let root = REQUEST.root.load(Ordering::Relaxed);
    let va = REQUEST.va.load(Ordering::Relaxed);
    let len = REQUEST.len.load(Ordering::Relaxed);
    let f = if root == ANY_ROOT { kernel_flush(va, len) } else { local_flush_for(va, len, false, FLUSH_CEILING_PAGES) };
    flush(f);
    pending.clear(cpu);
    Some(f)
}

/// An interrupt gate. `iretq` serializes, which an empty `icache_sync_all` request needs.
#[cfg(target_arch = "x86_64")]
pub fn handle_ipi(cpu: usize) {
    if cpu < TLB_MAX_HARTS {
        serve_with(cpu, do_local);
    }
}

/// The CPU id, the flush, and the ack share one masked window. No `iretq` follows, so an empty request is answered by `cpuid`.
#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn serve_here() {
    let irq = crate::X86_64.disable_all();
    let here = crate::cpu::percpu_id();
    if here < TLB_MAX_HARTS {
        if let Some(LocalFlush::Pages { pages: 0, .. }) = serve_with(here, do_local) {
            let _ = crate::firmware::platform::cpuid(0, 0);
        }
    }
    crate::X86_64.restore(irq);
}

/// A waiter may have interrupts masked. Its bit would otherwise wait until it got the lock, possibly from the shooter.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn serve_waiting() {
    if !PENDING.is_empty() {
        serve_here();
    }
}

#[cfg(target_arch = "x86_64")]
fn remote(mask: &CpuMask, root: usize, va: usize, len: usize) {
    let Some(send) = ipi_sender() else {
        // Another online CPU may still translate the frame, and nothing can reach it.
        panic!("x86_64 tlb: shootdown to {} CPUs (mask words {:?}) with no IPI sender registered",
               mask.weight(), mask.words());
    };
    let no_preempt = NO_PREEMPT.get().expect("registered with the sender");
    let done = core::cell::Cell::new(false);
    let mut attempt = || {
        done.set(request_in(
            &REQUEST_LOCK,
            mask,
            |c| AZOS_HART_CR3[c].load(Ordering::Relaxed),
            |there| run_request(there, root, va, len, send),
        ));
    };
    // Preemptible between attempts, so waiting on another shooter costs no scheduling latency.
    while !done.get() {
        if azos_limits::CANARY_RUNTIME && CANARY_REQUEST_PREEMPTIBLE.load(Ordering::Relaxed) {
            attempt();
        } else {
            no_preempt(&mut attempt);
        }
        if !done.get() {
            // The other shooter may be waiting on this CPU. `me` may have moved since the last flush.
            serve_waiting();
            core::hint::spin_loop();
        }
    }
}

/// The CPUs of `mask` that have to be asked. The rest are off their processor, and the host has taken the flush over: it does it
/// before they run. An empty range asks for a serializing answer, not a flush, and goes to every one.
pub fn to_ask<const W: usize, const N: usize>(mask: &CpuSet<W, N>, len: usize, host_flushes: impl Fn(usize) -> bool) -> CpuSet<W, N> {
    let mut ask = *mask;
    if len != 0 {
        for c in mask.iter().filter(|&c| host_flushes(c)) {
            ask.clear(c);
        }
    }
    ask
}

/// Without its answer the frame cannot be freed, and every later shootdown waits behind this one. Going on would be memory in two hands.
#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn unanswered() {
    let silent = PENDING.load();
    let Some(first) = silent.iter().next() else { return };
    panic!("[TLB] CPU {first} has not answered a shootdown for {} ms: interrupts off or gone (silent CPUs, by word: {:x?})",
           azos_limits::X86_TLB_ACK_TIMEOUT_MS, silent.words());
}

#[cfg(target_arch = "x86_64")]
fn run_request(mask: &CpuMask, root: usize, va: usize, len: usize, send: fn(&CpuMask)) {
    let mask = &to_ask(mask, len, crate::ext::pv::flushed_on_entry);
    if mask.is_empty() {
        return;
    }
    // An xAPIC ICR write is two registers. A handler on this CPU may send an IPI of its own.
    let irq = crate::X86_64.disable_all();
    post(mask, root, va, len);
    send(mask);
    crate::X86_64.restore(irq);
    let held = if azos_limits::CANARY_RUNTIME {
        canary_note_window()
    } else {
        None
    };
    // The task may now be on a CPU in `mask`, with that CPU's vector held back. Bits only fall until the next post, which needs the lock this CPU holds, so a word-by-word empty read is a true empty.
    let mut patience = Patience::new(crate::timer::us_to_tsc(azos_limits::X86_TLB_ACK_TIMEOUT_MS * 1000), crate::cpu::rdtsc());
    while !PENDING.is_empty() {
        serve_waiting();
        core::hint::spin_loop();
        // A panic has its own report, and stops the CPUs this one waits for.
        if patience.over(crate::cpu::rdtsc()) && !azos_common::is_panicked() {
            unanswered();
        }
    }
    if let Some(irq) = held {
        crate::X86_64.restore(irq);
    }
}

/// Runtime canary `tlb-request-preemptible`: the lock's holder can be switched out.
#[cfg(target_arch = "x86_64")]
static CANARY_REQUEST_PREEMPTIBLE: AtomicBool = AtomicBool::new(false);
/// Runtime canary `tlb-request-wait-masked`: the ack wait runs masked.
#[cfg(target_arch = "x86_64")]
static CANARY_REQUEST_WAIT_MASKED: AtomicBool = AtomicBool::new(false);
/// A request's wait began with preemption on (`CANARY_RUNTIME` builds).
#[cfg(target_arch = "x86_64")]
static REQUEST_WINDOW_PREEMPTIBLE: AtomicBool = AtomicBool::new(false);
/// A request's wait began with interrupts open (`CANARY_RUNTIME` builds).
#[cfg(target_arch = "x86_64")]
static REQUEST_WAIT_OPEN: AtomicBool = AtomicBool::new(false);

/// `Some` when the canary masked interrupts, to restore after the wait.
#[cfg(target_arch = "x86_64")]
fn canary_note_window() -> Option<azos_arch_api::InterruptState> {
    let held = CANARY_REQUEST_WAIT_MASKED.load(Ordering::Relaxed).then(|| crate::X86_64.disable_all());
    if !PREEMPT_OFF.get().is_some_and(|off| off()) {
        REQUEST_WINDOW_PREEMPTIBLE.store(true, Ordering::Relaxed);
    }
    if crate::X86_64.interrupts_enabled() {
        REQUEST_WAIT_OPEN.store(true, Ordering::Relaxed);
    }
    held
}

#[cfg(target_arch = "x86_64")]
pub fn canary_request_preemptible() {
    CANARY_REQUEST_PREEMPTIBLE.store(true, Ordering::Relaxed);
}

#[cfg(target_arch = "x86_64")]
pub fn canary_request_wait_masked() {
    CANARY_REQUEST_WAIT_MASKED.store(true, Ordering::Relaxed);
}

/// `(preemption was off, interrupts were open)` at the start of the wait.
#[cfg(target_arch = "x86_64")]
pub fn ktest_request_window(mask: &CpuMask) -> (bool, bool) {
    REQUEST_WINDOW_PREEMPTIBLE.store(false, Ordering::Relaxed);
    REQUEST_WAIT_OPEN.store(false, Ordering::Relaxed);
    remote(mask, ANY_ROOT, 0, 0x1000);
    (!REQUEST_WINDOW_PREEMPTIBLE.load(Ordering::Relaxed), REQUEST_WAIT_OPEN.load(Ordering::Relaxed))
}

/// `me` is read in the same masked window as the local flush. A tick between them would leave out the CPU that never flushed. Frames may be freed after this returns.
/// Returns how many remote CPUs were sent the request: 0 on the INVLPGB path.
#[cfg(target_arch = "x86_64")]
pub fn shootdown(root_phys: usize, va: usize, len: usize) -> usize {
    // `tlb-local-only` (gate canary) keeps the IPI path's local-only shape on a CPU with INVLPGB too, so the stale-access probe still has to fail.
    if invlpgb_on() && !cfg!(feature = "tlb-local-only") {
        // PTE stores before the first INVLPGB.
        fence(Ordering::SeqCst);
        broadcast(local_flush_for(va, len, false, FLUSH_CEILING_PAGES), false);
        return 0;
    }
    // With PCIDE, INVPCID and `TLB_ASID_SCOPED`, this generation's PCID is named directly, so this CPU need not be marked stale. `invlpg` and CR3 reach only the live PCID.
    let irq = crate::X86_64.disable_all();
    let me = crate::cpu::percpu_id();
    let pcid = if azos_arch_api::tlb_gen::ASID_SCOPED && mmu::pcid_on() && mmu::invpcid_on() {
        azos_arch_api::tlb_gen::self_scope_asid(root_phys >> 12, me) & mmu::CR3_PCID_MASK as u16
    } else {
        0
    };
    let f = local_flush_for(va, len, false, FLUSH_CEILING_PAGES);
    if pcid != 0 { do_local_pcid(f, pcid) } else { do_local(f) }
    crate::X86_64.restore(irq);
    // `TLB_RETAIN`: IPIs hit only CPUs on the root now. Everyone else flushes at the next user switch. The mark is stored before the fence.
    azos_arch_api::tlb_gen::mark_space_stale(root_phys, me, pcid == 0);
    // PTE stores before the loads of the published roots.
    fence(Ordering::SeqCst);
    let mask: CpuMask = remote_mask(|c| AZOS_HART_CR3[c].load(Ordering::Relaxed), hart_bound(), me, root_phys);
    // `tlb-local-only` (gate canary): the mask is kept, the IPIs are not sent, so a CPU on the root keeps its stale entry.
    #[cfg(not(feature = "tlb-local-only"))]
    if !mask.is_empty() {
        remote(&mask, root_phys, va, len);
    }
    mask.weight()
}

/// Global entries included. `len == 0` is `icache_sync_all` and stays on the IPI.
#[cfg(target_arch = "x86_64")]
pub fn shootdown_kernel(va: usize, len: usize) -> CpuMask {
    // An empty range stays on the IPI.
    if kernel_uses_invlpgb(invlpgb_on(), len) {
        fence(Ordering::SeqCst);
        broadcast(local_flush_for(va, len, true, FLUSH_CEILING_PAGES), true);
        return CpuMask::EMPTY;
    }
    let irq = crate::X86_64.disable_all();
    let me = crate::cpu::percpu_id();
    do_local(kernel_flush(va, len));
    crate::X86_64.restore(irq);
    azos_arch_api::tlb_gen::mark_all_stale(usize::MAX);
    fence(Ordering::SeqCst);
    let mask: CpuMask = remote_mask(|c| AZOS_HART_CR3[c].load(Ordering::Relaxed), hart_bound(), me, ANY_ROOT);
    if !mask.is_empty() {
        remote(&mask, ANY_ROOT, va, len);
    }
    mask
}

/// The CR3 write clears no-flush, so the incoming PCID drops its non-global entries. That is the full flush the shootdown rule rests on.
#[cfg(target_arch = "x86_64")]
#[inline]
pub fn switch_root(me: usize, root_phys: usize, asid: u16) {
    install_word(me, mmu::make_cr3(root_phys, asid, mmu::pcid_on()));
}

#[cfg(target_arch = "x86_64")]
#[inline]
pub fn install_word(me: usize, cr3: u64) {
    publish(me, cr3 as usize);
    mmu::cpu::load_flushed(cr3);
}

/// [`install_word`] for a root whose tables end (`tlb_gen::leave_root`). Its PCID's entries stay until the flush of the
/// next user switch, which the mark asks for.
#[cfg(target_arch = "x86_64")]
#[inline]
pub fn leave_word(me: usize, cr3: u64) {
    azos_arch_api::tlb_gen::leave_root(|| mmu::cpu::write_cr3(cr3 & !mmu::CR3_NOFLUSH), || {
        azos_arch_api::tlb_gen::mark_stale(me);
        publish(me, cr3 as usize);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    type Wide = CpuSet<3, 192>;

    fn set(ids: &[usize]) -> Wide {
        let mut m = Wide::EMPTY;
        for &c in ids {
            m.set(c);
        }
        m
    }

    #[test]
    fn unpublished_found_in_every_word() {
        let m = unreachable_online(&set(&[1, 64, 130]), 0, 192, |c| c == 1);
        assert_eq!(m, set(&[64, 130]), "a CPU past the first word with no CR3 is not ready");
    }

    #[test]
    fn a_silent_cpu_runs_out() {
        let mut p = Patience::new(1000, 50);
        assert!((1..100).all(|k| !p.over(50 + k * 10)), "990 of 1000 cycles");
        assert!(p.over(50 + 1000));
    }

    /// **Mutation.** Count the whole gap: a virtual machine resumed after a pause panics, red.
    #[test]
    fn a_pause_is_not_silence() {
        let mut p = Patience::new(1000, 0);
        assert!(!p.over(1_000_000), "one look, however late");
        assert!(!p.over(900_000), "a counter that went back takes nothing");
        assert!((1..200).any(|k| p.over(900_000 + k * 10)), "it still ends");
    }

    #[test]
    fn all_published_none_missing() {
        assert_eq!(unreachable_online(&set(&[1, 64, 130]), 0, 192, |_| true), Wide::EMPTY);
    }

    /// **Mutation.** Drop the `len` test, or keep the CPU the host flushes: red.
    #[test]
    fn preempted_cpus_are_not_asked() {
        let off = |c: usize| c == 64 || c == 130;
        let mask = set(&[3, 64, 130]);
        assert_eq!(to_ask(&mask, 4096, off), set(&[3]));
        assert_eq!(to_ask(&mask, ALL, off), set(&[3]));
        assert_eq!(to_ask(&mask, 0, off), mask, "the caller wants each CPU to serialize");
    }

    /// The holder waits for the leaving CPU, whose interrupts are off: it has to answer from the wait for the lock.
    /// **Mutation.** Leave without the lock: the request stays pending, red.
    #[test]
    fn leaving_cpu_answers_first() {
        let (slot, lock) = (AtomicUsize::new(0x5000), AtomicBool::new(true));
        let pending = AtomicCpuSet::<3, 192>::new();
        pending.store(&set(&[130]));
        let old = leave_in(&slot, &lock, || {
            assert_eq!(slot.load(Ordering::SeqCst), 0, "out of the scan before it waits");
            pending.clear(130);
            lock.store(false, Ordering::Release);
        });
        assert_eq!(old, 0x5000);
        assert!(pending.is_empty(), "it stopped with a request unanswered");
        assert!(!lock.load(Ordering::SeqCst), "the lock is free for the next request");
    }

    /// The other order: the targets are chosen, the CPU leaves, the request is posted.
    /// **Mutation.** Post to the targets as chosen: red.
    #[test]
    fn cpu_that_left_is_dropped() {
        let (slot, lock) = (AtomicUsize::new(0x5000), AtomicBool::new(false));
        let published = |c: usize| match c {
            64 => 0x5000,
            130 => slot.load(Ordering::SeqCst),
            _ => 0,
        };
        let chosen: Wide = remote_mask(published, 192, 0, ANY_ROOT);
        assert_eq!(chosen, set(&[64, 130]));
        assert_eq!(leave_in(&slot, &lock, || ()), 0x5000);
        let mut posted = Vec::new();
        while !request_in(&lock, &chosen, published, |m| posted.push(m.iter().collect::<Vec<_>>())) {}
        assert_eq!(posted, [vec![64]]);
        while !request_in(&lock, &set(&[130]), published, |_| panic!("nobody is left to answer")) {}
        assert!(!lock.load(Ordering::SeqCst));
    }

    #[test]
    fn past_the_bound_is_missing() {
        let m = unreachable_online(&set(&[1, 64, 130]), 0, 100, |c| {
            assert!(c < 100, "published asked past the bound");
            true
        });
        assert_eq!(m, set(&[130]));
    }

    #[test]
    fn the_shooter_is_never_missing() {
        assert_eq!(unreachable_online(&set(&[1, 64, 130]), 130, 192, |c| c != 130), Wide::EMPTY);
        assert_eq!(unreachable_online(&set(&[1, 64, 130]), 130, 100, |_| true), Wide::EMPTY, "self past the bound");
    }
}
