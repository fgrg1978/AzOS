// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Cross-hart TLB shootdown.
//!
//! When [`shootdown`] returns, no hart still holds a translation of
//! `[va, va + len)` (`len == `[`ALL`]`: anything) under `root_phys` that
//! was cached before the caller's PTE change.
//!
//! `TLB_RETAIN` off: every `satp` write is followed by `sfence.vma`, so a
//! hart holds exactly the root it publishes in [`AZOS_HART_SATP`] *before*
//! the `csrw`. `TLB_RETAIN` on: a hart that switched away may still hold
//! entries; it is marked stale and flushes at its next user switch. A switch
//! that keeps the TLB has no `sfence.vma` after the `csrw`: a hart's first
//! entry to a space runs one for its ASID before it (`order_root_walks_local`).
//!
//! Ordering, fenced on both sides:
//! shooter:  store PTE; fence rw,rw; load AZOS_HART_SATP[h]
//! switcher: store AZOS_HART_SATP[h]; fence rw,rw; csrw satp; sfence.vma; walk
//! Either the shooter sees the new root, or the walk after `sfence.vma`
//! sees the PTE. A hart that has published the next root but not yet
//! switched is in the switch path (no user access) and flushes before it
//! runs anything else.
//!
//! The remote fence is SBI `remote_sfence_vma`, or an IPI by IMSIC store (`crate::ipi`, Kconfig `RV_IPI_IMSIC`). OpenSBI waits for every
//! target; the spec does not require that. Targets fence in M-mode, so
//! `SIE` does not delay them. There is no TLB broadcast: at most two RFENCE
//! calls (recorded ASID, then the rest). Svinval (`RV_SVINVAL`), from
//! [`SVINVAL_MIN_PAGES`] pages, is one `sfence.w.inval; sinval.vma*;
//! sfence.inval.ir` instead of `sfence.vma` per page. The device tree is
//! not trusted; [`svinval_probe`] executes it.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use azos_percpu::CpuSet;

/// Size of [`AZOS_HART_SATP`]: Kconfig `NR_CPUS`, also `MAX_HARTS` and
/// `boot.S`'s range check. The context-switch assembly takes it as
/// `{tlb_max_harts}` and skips publication at or above it.
pub const TLB_MAX_HARTS: usize = azos_limits::NR_CPUS;

/// `len` value meaning "the whole address space".
pub const ALL: usize = usize::MAX;

/// Sv39 `satp.PPN` field (bits 43:0).
const SATP_PPN_MASK: usize = (1usize << 44) - 1;

/// The `satp` value each hart has installed, or is about to install. Written
/// by the owning hart only (`cpu::write_satp`, `sret_to_user*` in the sched
/// crate, and the two context-switch assembly files, by symbol name;
/// `trap_entry.S`'s exec hand-off only re-writes the root `write_satp`
/// already published); read by any hart in [`shootdown`] and [`holders`].
/// Zero means "never published" and matches no user root.
#[no_mangle]
pub static AZOS_HART_SATP: [AtomicUsize; TLB_MAX_HARTS] =
    [const { AtomicUsize::new(0) }; TLB_MAX_HARTS];

/// One past the highest hart id that has run, or been started to run, this
/// kernel: the bound [`shootdown`] scans [`AZOS_HART_SATP`] up to. Raised by
/// [`note_hart_online`] and never lowered. A hart at or above it has never
/// executed a context switch, so its slot is still 0 and matches no root.
///
/// Why not `TLB_MAX_HARTS`: at `-smp 1` every shootdown scanned 8 slots to
/// find nothing (~65 instructions a call). Why not the scheduler's
/// `NUM_ONLINE_CPUS`: that is a prefix COUNT, and the harts this kernel runs
/// on need not be a prefix — the VF2 enumerates its U74s as harts 1..4 and the
/// boot hart can sit outside the online prefix — so a count would leave the
/// highest-numbered hart unscanned.
///
/// Ordering: a hart raises the bound before it can publish a root (the boot
/// hart before it wakes any other; each secondary on entry, before it enables
/// the timer, and its waker before `hart_start`). `shootdown` loads the bound
/// after its `SeqCst` fence, the same fence that orders its PTE store before
/// the root loads, so either it sees the raised bound or the new hart's first
/// walk sees the PTE store.
static TLB_HART_BOUND: AtomicUsize = AtomicUsize::new(0);

/// Record that `hart` runs (or is about to be started to run) this kernel.
/// False for ids at or above [`TLB_MAX_HARTS`]: the caller must refuse the hart.
#[inline]
pub fn note_hart_online(hart: usize) -> bool {
    if hart >= TLB_MAX_HARTS {
        return false;
    }
    TLB_HART_BOUND.fetch_max(hart + 1, Ordering::SeqCst);
    true
}

/// The current scan bound (see [`TLB_HART_BOUND`]).
#[inline]
pub fn hart_bound() -> usize {
    TLB_HART_BOUND.load(Ordering::Relaxed)
}

/// Gate canary `tlb-bound-canary`: while the cross-hart probe holds it armed, the shootdown's scan covers nobody and the probe
/// must read stale data. Only that window: a scan cut for the whole run breaks every later shootdown, not the probe's alone.
static SCAN_CANARY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn canary_scan_nobody(armed: bool) {
    SCAN_CANARY.store(armed, Ordering::SeqCst);
}

/// The harts a shootdown scans: [`hart_bound`], or none while the canary is armed.
#[inline]
pub fn scan_bound() -> usize {
    if cfg!(feature = "tlb-bound-canary") && SCAN_CANARY.load(Ordering::Relaxed) { 0 } else { hart_bound() }
}

/// Logical harts below `harts` (and the set's `N`), `self_hart` excluded,
/// whose published `satp` names the table rooted at `root_phys`. Pure:
/// `published(h)` is the value hart `h` published. MODE and ASID bits are
/// ignored — only the root PPN identifies an address space.
pub fn remote_mask<const W: usize, const N: usize>(
    published: impl Fn(usize) -> usize,
    harts: usize,
    self_hart: usize,
    root_phys: usize,
) -> CpuSet<W, N> {
    let mut on_root = CpuSet::EMPTY;
    let want = (root_phys >> 12) & SATP_PPN_MASK;
    if want == 0 {
        return on_root;
    }
    for h in 0..harts.min(N) {
        if h != self_hart && (published(h) & SATP_PPN_MASK) == want {
            on_root.set(h);
        }
    }
    on_root
}

/// [`remote_mask`] split for an ASID-scoped shootdown (Kconfig
/// `TLB_ASID_SCOPED`): `(scoped, full)`. A hart on the root whose published
/// ASID is `asid` (the space's ASID this generation, nonzero) holds the
/// space's entries under `asid` only (one ASID per address space,
/// `azos_sched::asid`), so `sfence.vma ..., asid` covers it; any other hart
/// on the root (still on an older generation's ASID, or `asid` is 0:
/// unknown) gets the all-ASID form. Pure.
pub fn scoped_split<const W: usize, const N: usize>(
    published: impl Fn(usize) -> usize,
    harts: usize,
    self_hart: usize,
    root_phys: usize,
    asid: u16,
) -> (CpuSet<W, N>, CpuSet<W, N>) {
    let on_root: CpuSet<W, N> = remote_mask(&published, harts, self_hart, root_phys);
    if asid == 0 {
        return (CpuSet::EMPTY, on_root);
    }
    let mut scoped = CpuSet::EMPTY;
    let mut full = CpuSet::EMPTY;
    for h in on_root.iter() {
        if ((published(h) >> SATP_ASID_SHIFT) & 0xFFFF) as u16 == asid {
            scoped.set(h);
        } else {
            full.set(h);
        }
    }
    (scoped, full)
}

/// `satp.ASID`'s position.
const SATP_ASID_SHIFT: usize = 44;

/// Kconfig `TLB_ASID_SCOPED` (needs `TLB_RETAIN`).
pub const ASID_SCOPED: bool = azos_limits::TLB_RETAIN && azos_limits::TLB_ASID_SCOPED;

/// Harts, this one included, whose published `satp` names the table rooted at
/// `root_phys` (see [`remote_mask`]; `usize::MAX` excludes nobody). What a
/// page-table free checks before it releases a single frame of that table.
///
/// Sound because the publication is conservative in the direction that
/// matters: a hart publishes a root BEFORE its `csrw satp` installs it, so it
/// is never live and unpublished. The one hart that is live and already
/// published elsewhere is the one in the few instructions between publishing
/// the next root and its `csrw` away from this one — and it is leaving: the
/// table's owner has already stopped naming it (`task_satp`), which is what
/// makes the free legal in the first place.
pub fn holders(root_phys: usize) -> azos_percpu::CpuMask {
    // The caller's stores that moved every user off the table, before the
    // loads of the published roots.
    core::sync::atomic::fence(Ordering::SeqCst);
    remote_mask(
        |h| AZOS_HART_SATP[h].load(Ordering::Relaxed),
        hart_bound(), usize::MAX, root_phys,
    )
}

/// Publish `satp` as this hart's translation root. Called before the `csrw`, but after it on the way out of a root that ends.
#[inline(always)]
pub fn publish(hart: usize, satp: usize) {
    if hart < TLB_MAX_HARTS {
        AZOS_HART_SATP[hart].store(satp, Ordering::Relaxed);
        // Order the publication before the `csrw satp` + walk that follows
        // (see the module doc's ordering argument).
        core::sync::atomic::fence(Ordering::SeqCst);
    }
}

/// Does a ranged local flush use the Svinval bracket? Set once at boot by
/// [`svinval_select`].
static SVINVAL_ON: AtomicBool = AtomicBool::new(false);

/// A run of fewer pages than this keeps `sfence.vma` per page: the bracket
/// is two fences around the run, worth it from the second page.
pub const SVINVAL_MIN_PAGES: usize = 2;

/// `sfence.w.inval`: order earlier stores (the PTE writes) before later
/// `sinval.vma` (Svinval, RISC-V privileged spec, encoding 0x18000073).
pub const SFENCE_W_INVAL: u32 = 0x1800_0073;
/// `sfence.inval.ir`: order earlier `sinval.vma` before later implicit
/// references, the page-table walks (0x18100073).
pub const SFENCE_INVAL_IR: u32 = 0x1810_0073;

/// `sinval.vma rs1, rs2` (funct7 0001011, the `sfence.vma` format with
/// funct7 0001001). `rs2 == 0` (x0) is every address space, as for
/// `sfence.vma`; any other register selects the ASID it holds, zero
/// included.
pub const fn sinval_vma_word(rs1: u32, rs2: u32) -> u32 {
    (0x0B << 25) | (rs2 << 20) | (rs1 << 15) | 0x73
}

/// `sinval.vma a0, zero`: the page in a0, every ASID.
pub const SINVAL_VMA_A0: u32 = sinval_vma_word(10, 0);
/// `sinval.vma a0, a1`: the page in a0, the ASID in a1.
pub const SINVAL_VMA_A0_A1: u32 = sinval_vma_word(10, 11);

/// Pure: does a local flush of `pages` pages use the bracket?
pub const fn use_svinval(on: bool, pages: usize) -> bool {
    on && pages >= SVINVAL_MIN_PAGES
}

/// Decide the Svinval path: `policy_allows` (Kconfig not `n`) and the
/// execution probe (called only when allowed, so `n` executes nothing).
/// Boot hart, before any other hart runs a shootdown. Returns the decision.
pub fn svinval_select(policy_allows: bool, probe: impl FnOnce() -> bool) -> bool {
    let on = policy_allows && probe();
    SVINVAL_ON.store(on, Ordering::Release);
    on
}

/// Is the Svinval bracket in use (see [`svinval_select`])?
#[inline]
pub fn svinval_on() -> bool {
    SVINVAL_ON.load(Ordering::Acquire)
}

#[cfg(target_arch = "riscv64")]
mod probe {
    use super::{SFENCE_INVAL_IR, SFENCE_W_INVAL};

    // `azos_svinval_probe() -> usize`: `sfence.w.inval` and `sfence.inval.ir`
    // (an empty bracket: no mapping changes). 1: no trap; 0: trapped (the
    // hart lacks Svinval). The `cache::probe` shape: interrupts off, a
    // private `stvec` that turns the trap into a 0 result, both restored.
    // Clobbers t0-t3, a1 (caller-saved); a0 carries the result out.
    core::arch::global_asm!(
        ".pushsection .text.azos_svinval_probe, \"ax\"",
        ".globl azos_svinval_probe",
        ".p2align 2",
        "azos_svinval_probe:",
        "    csrrci t3, sstatus, 2",
        "    csrr   t1, stvec",
        "    la     t0, 1f",
        "    csrw   stvec, t0",
        "    li     a1, 1",
        "    .word  {w_inval}",
        "    .word  {inval_ir}",
        "2:",
        "    csrw   stvec, t1",
        "    andi   t3, t3, 2",
        "    csrs   sstatus, t3",
        "    mv     a0, a1",
        "    ret",
        ".p2align 2",
        "1:",
        "    li     a1, 0",
        "    la     t0, 2b",
        "    csrw   sepc, t0",
        "    sret",
        ".popsection",
        w_inval = const SFENCE_W_INVAL,
        inval_ir = const SFENCE_INVAL_IR,
    );

    unsafe extern "C" {
        pub(super) fn azos_svinval_probe() -> usize;
    }
}

/// Does this hart execute Svinval's fences? One run under a private trap
/// vector; an illegal-instruction trap reads as absent.
#[cfg(target_arch = "riscv64")]
pub fn svinval_probe() -> bool {
    // SAFETY: no memory operand; stvec and sstatus.SIE are restored.
    unsafe { probe::azos_svinval_probe() == 1 }
}

/// Invalidate the `pages` pages from `start` on this hart, `asid` = 0: every
/// ASID. With Svinval (and [`SVINVAL_MIN_PAGES`] or more pages) as one
/// `sfence.w.inval; sinval.vma ...; sfence.inval.ir` bracket, else
/// `sfence.vma` per page.
#[cfg(target_arch = "riscv64")]
fn flush_local_pages(start: usize, pages: usize, asid: usize) {
    let mut a = start;
    if use_svinval(svinval_on(), pages) {
        // SAFETY: `svinval_select` probed the instructions on this kernel's
        // harts; invalidation only.
        unsafe {
            core::arch::asm!(".word {w}", w = const SFENCE_W_INVAL, options(nostack));
            for _ in 0..pages {
                if asid != 0 {
                    core::arch::asm!(".word {w}", w = const SINVAL_VMA_A0_A1,
                        in("a0") a, in("a1") asid, options(nostack));
                } else {
                    core::arch::asm!(".word {w}", w = const SINVAL_VMA_A0,
                        in("a0") a, options(nostack));
                }
                a = a.wrapping_add(0x1000);
            }
            core::arch::asm!(".word {w}", w = const SFENCE_INVAL_IR, options(nostack));
        }
        return;
    }
    for _ in 0..pages {
        if asid != 0 {
            crate::cpu::sfence_vma_addr_asid(a, asid);
        } else {
            crate::cpu::sfence_vma_addr(a);
        }
        a = a.wrapping_add(0x1000);
    }
}


/// A remote fence that the firmware refused is not done: the caller frees the
/// frames the old PTEs named right after, and a hart still holding a
/// translation to one would read or write it as its next owner's. `first` is
/// the SBI answer of the ranged, ASID-scoped fence; on failure `retry` runs
/// the broadest form (whole space, every ASID) once, and a second failure is
/// the caller's to stop on: nothing else in this kernel can reach a remote
/// hart's TLB.
pub fn settle_remote_fence(first: isize, retry: impl FnOnce() -> isize) -> Result<(), isize> {
    if first == 0 {
        return Ok(());
    }
    match retry() {
        0 => Ok(()),
        e => Err(e),
    }
}

/// Invalidate `[va, va + len)` of the space rooted at `root_phys` on this hart, interrupts masked. Scoped to `asid`
/// (0: unknown) only when the hart runs the space under it: a hart not on the root may hold the space's entries under
/// any older ASID.
#[cfg(target_arch = "riscv64")]
pub fn flush_here(root_phys: usize, va: usize, len: usize, asid: u16) {
    let live = crate::cpu::read_satp();
    let local_asid = if asid != 0
        && (live & SATP_PPN_MASK) == ((root_phys >> 12) & SATP_PPN_MASK)
        && ((live >> SATP_ASID_SHIFT) & 0xFFFF) as u16 == asid
    {
        asid as usize
    } else {
        0
    };
    let a = va & !0xfff;
    let end = va.saturating_add(len);
    let pages = if end > a { (end - a).div_ceil(0x1000) } else { 0 };
    // Above `TLB_FLUSH_CEILING_PAGES` the range is one full flush: the page loop
    // runs with interrupts masked, and its length is the caller's (a munmap of a
    // gigabyte).
    if len == ALL || pages > azos_limits::TLB_FLUSH_CEILING_PAGES as usize {
        if local_asid != 0 { crate::cpu::sfence_vma_asid(local_asid) } else { crate::cpu::sfence_vma() }
    } else {
        flush_local_pages(a, pages, local_asid);
    }
}

/// Invalidate `[va, va + len)` (or everything, `len == ALL`) for the address
/// space rooted at `root_phys`, on this hart and on every hart that may hold
/// it. Returns the number of remote harts signalled (0: no IPI was sent).
///
/// The caller has already written the PTE(s). Frames the old PTEs pointed at
/// may be freed only after this returns.
#[cfg(target_arch = "riscv64")]
pub fn shootdown(root_phys: usize, va: usize, len: usize) -> usize {
    // The space's ASID this generation (Kconfig `TLB_ASID_SCOPED`; 0: none
    // recorded, every invalidation below takes the all-ASID form).
    let asid = if ASID_SCOPED {
        azos_arch_api::tlb_gen::SPACES.asid_of((root_phys >> 12) & SATP_PPN_MASK)
    } else {
        0
    };
    // Local part first.
    //
    // One masked window from the flush through the hart id: the flush is
    // the executing hart's, and `me` below is left out of the remote part as
    // the hart that has flushed. A tick between the flush and the id read (a
    // task context) would move the task, name a hart that has not flushed,
    // and leave it out of the remote part with its stale entries. The remote
    // part uses this `me` whatever hart the task is on by then: `me` did flush.
    use azos_arch_api::Interrupts as _;
    let irq = crate::api_impl::Riscv64.disable_all();
    flush_here(root_phys, va, len, asid);
    let me = crate::cpu::hart_id();
    crate::api_impl::Riscv64.restore(irq);
    // A hart that ran this space and switched away keeps its entries under
    // a retained ASID (Kconfig `TLB_RETAIN`) and is not in the set below:
    // it flushes at its next user switch (`azos_arch_api::tlb_gen`). Only
    // the harts that ran this space are marked with `TLB_SPACE_MASK`, every
    // hart without. Stored before the fence, so a hart switching in
    // concurrently either sees the mark or is seen in `AZOS_HART_SATP`.
    azos_arch_api::tlb_gen::mark_space_stale(root_phys, me, false);
    // PTE store(s) before the loads of the published roots.
    core::sync::atomic::fence(Ordering::SeqCst);
    let (scoped, full): (azos_percpu::CpuMask, azos_percpu::CpuMask) = scoped_split(
        |h| AZOS_HART_SATP[h].load(Ordering::Relaxed),
        scan_bound(), me, root_phys, asid,
    );
    let signalled = scoped.weight() + full.weight();
    // `tlb-local-only` is the gate canary: it keeps the set computation (so
    // the probe can still print who SHOULD have been signalled) and drops the
    // remote fence, which must make the stale-access probe read stale data.
    #[cfg(not(feature = "tlb-local-only"))]
    if crate::ipi::on() {
        let mut cpus = full;
        cpus.or_assign(&scoped);
        if signalled != 0 {
            crate::ipi::request(&cpus, crate::ipi::Remote::Space { root: root_phys, va, len, asid });
        }
    } else {
        let (start, size) = if len == ALL { (0, usize::MAX) } else { (va & !0xfff, len) };
        let mut rc = 0;
        if !scoped.is_empty() {
            rc = crate::firmware::remote_sfence_vma_asid_cpus(&scoped, start, size, asid as usize);
        }
        if !full.is_empty() && rc == 0 {
            rc = crate::firmware::remote_sfence_vma_cpus(&full, start, size);
        }
        let union = || {
            let mut all = full;
            all.or_assign(&scoped);
            all
        };
        if let Err(e) = settle_remote_fence(rc, || crate::firmware::remote_sfence_vma_cpus(&union(), 0, usize::MAX)) {
            let all = union();
            panic!("tlb shootdown: remote sfence.vma failed (SBI error {e}) on {signalled} harts {:?}", all.words());
        }
    }
    signalled
}
