// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The one write path into kernel text (static keys, `KTRACE_STATIC_KEYS`):
//! one aligned 32-bit instruction, through a temporary RW, never-X alias.
//!
//! The text mapping stays RX. Before a write the text PTE must be execute and
//! not write, so the alias is the only writable view; it is unmapped when
//! idle. Every CPU's TLB for the alias VA is shot down once a batch is done.
//!
//! Both the old and the new instruction are complete and correct (the branch
//! target re-tests the runtime mask), so a CPU that runs the site mid-write
//! only needs to see one word or the other.
//!
//! * aarch64: NOP and B may be modified while another PE executes them
//!   (ARM ARM B2.2.5). After the write: clean to the point of unification,
//!   then `IC IALLUIS` + `DSB ISH` + `ISB`.
//! * riscv64: no such list. An aligned 32-bit store is seen as the old word
//!   or the new one, never a tear; sites are 4-byte, 4-aligned, and
//!   unrelaxed. After: `fence rw,rw`, `fence.i`, and the SBI remote `fence.i`.
//!
//! The lock is taken interrupts-masked, but waited for with the waiter's own
//! interrupt state ([`lock_text`]). On x86_64 the holder waits, interrupts
//! masked, for every CPU's serialising IPI; a CPU spinning masked would never
//! take it.
//!
//! Livepatch uses the same alias: [`write_bytes`] for a body nothing runs
//! yet, and [`write_bp5`] on x86_64. The five entry bytes become `int3`, then
//! the other four, then the first byte, each followed by `icache_sync_all`.
//! A fetch in between takes `#BP`; [`bp_resume`] continues as if the new
//! instruction were already there.

use crate::vmm;
use azos_arch::{ArchPlatform, ARCH};
use azos_arch_api::{Mmu, PagePerms, PAGE_SIZE};
use azos_sync::{IrqSaveGuard, SpinLock};
use core::sync::atomic::{AtomicUsize, Ordering};

// The blob format, the checks that admit it, the relocations and the entry
// redirects of each ISA: the half that touches no memory, which the host
// suite runs (tests/host/mm-tests/src/livepatch.rs).
#[path = "livepatch_fmt.rs"]
pub mod patch;

/// The alias VA (0: not set up, the patcher is unavailable).
static ALIAS: AtomicUsize = AtomicUsize::new(0);
/// The kernel text `[start, end)` a write may target.
static TEXT_START: AtomicUsize = AtomicUsize::new(0);
static TEXT_END: AtomicUsize = AtomicUsize::new(0);
static LOCK: SpinLock<()> = SpinLock::new(());

/// Why a write was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PokeError {
    /// [`init`] did not run or found no free alias slot.
    Unavailable,
    /// Not a 4-aligned address inside the kernel text.
    OutOfText,
    /// The text page is not mapped by a 4 KiB leaf.
    NotLeaf,
    /// The text page's mapping is not execute-only-readable: either not
    /// executable (not code) or WRITABLE (W^X is already broken; refuse).
    NotRx,
    /// The alias could not be mapped.
    Map,
    /// The word read back through the alias is not the word written.
    Readback,
    /// The resident monitor refused the word (VIRT_SPLIT): not a site it
    /// was given at the image lock, or not one of that site's two forms.
    Refused,
    /// A 2-byte-aligned instruction ([`write_insns_boot`]) that straddles a
    /// page is written through two alias pages, both mapped before either half.
    CrossesPage,
}

/// Take `l` interrupts-masked, but wait with the caller's interrupt state.
/// On x86_64 the holder waits, masked, for every CPU's shootdown and
/// instruction-fetch IPI ([`sync_all`]); a spinner that was also masked would
/// never take them.
pub fn lock_text<T>(l: &SpinLock<T>) -> IrqSaveGuard<'_, T> {
    loop {
        if let Some(g) = l.try_lock_irqsave() {
            return g;
        }
        core::hint::spin_loop();
    }
}

/// Candidate alias slots tried above the RAM map (2 MiB apart).
const ALIAS_TRIES: usize = 8;
const SLOT: usize = 2 << 20;

/// Pick an unmapped kernel VA above the RAM map and build its page-table
/// path now, before any user table copies the kernel's upper levels (riscv64
/// shares them by reference from then on). Returns the alias VA.
pub fn init(text_start: usize, text_end: usize) -> Option<usize> {
    let kpt = vmm::kernel_pagetable();
    let ram_end = vmm::ram_end();
    if kpt == 0 || ram_end == 0 || text_start >= text_end {
        return None;
    }
    let base = (crate::addr::phys_to_virt(ram_end) + SLOT - 1) & !(SLOT - 1);
    let probe_pa = crate::addr::virt_to_phys(text_start & !(PAGE_SIZE - 1));
    for i in 1..=ALIAS_TRIES {
        let va = base + i * SLOT;
        if vmm::translate(kpt, va).is_some() || vmm::va_is_kernel_mapped(va) {
            continue;
        }
        // Map once (allocating the tables), then unmap: the path stays.
        if vmm::map(kpt, va, probe_pa, PagePerms::KERNEL_RW).is_err() {
            continue;
        }
        vmm::unmap_kernel(kpt, va);
        ARCH.flush_tlb_page(va);
        TEXT_START.store(text_start, Ordering::Relaxed);
        TEXT_END.store(text_end, Ordering::Relaxed);
        ALIAS.store(va, Ordering::Release);
        return Some(va);
    }
    None
}

/// The alias VA, if the patcher is set up.
pub fn alias() -> Option<usize> {
    let a = ALIAS.load(Ordering::Acquire);
    (a != 0).then_some(a)
}

/// Is the alias mapped right now? (It must not be, outside [`write_words`].)
pub fn alias_mapped() -> bool {
    alias().is_some_and(|a| vmm::translate(vmm::kernel_pagetable(), a).is_some())
}

/// Is the kernel text page holding `va` mapped read-execute and not
/// writable? The precondition of every write, exported for the boot
/// readback.
pub fn text_is_rx(va: usize) -> Result<(), PokeError> {
    let kpt = vmm::kernel_pagetable();
    if vmm::leaf_level(kpt, va) != Some(0) {
        return Err(PokeError::NotLeaf);
    }
    let pte = vmm::walk(kpt, va, false).map_err(|_| PokeError::NotLeaf)?;
    // SAFETY: a valid leaf entry of the kernel's own table.
    let perms = ARCH.pte_perms(unsafe { core::ptr::read_volatile(pte) });
    if perms.exec && !perms.write { Ok(()) } else { Err(PokeError::NotRx) }
}

/// Write each `(text VA, word)` through the alias, then make every CPU's
/// instruction fetch see them. Stops at the first refusal; returns how many
/// were written. Rare and slow by design: a TLB shootdown and an icache
/// synchronisation of every CPU per call.
pub fn write_words(words: &[(usize, u32)]) -> Result<usize, PokeError> {
    write_impl(words, false)
}

/// [`write_words`] for boot-once sites, which may sit at 2 mod 4 on riscv64
/// (a 4-byte instruction in compressed code). Written as two halves, low then
/// high, through one alias or two adjacent alias pages when it straddles
/// (both mapped before the first half, so only the stores run between them).
/// No other CPU runs kernel text yet, and the caller is not on the site.
pub fn write_insns_boot(words: &[(usize, u32)]) -> Result<usize, PokeError> {
    write_impl(words, true)
}

/// Where a 4-aligned word goes once the kernel image is locked at stage 2
/// (VIRT_SPLIT): the monitor writes it, at its physical address.
pub type WordHook = fn(pa: usize, word: u32) -> bool;

azos_common::ro_hook! {
    static WORD_HOOK: WordHook;
}

/// Route every later [`write_words`] through the monitor. Before the seal.
pub fn set_word_hook(f: WordHook) {
    WORD_HOOK.set(f);
}

fn write_impl(words: &[(usize, u32)], halves: bool) -> Result<usize, PokeError> {
    let alias = alias().ok_or(PokeError::Unavailable)?;
    let (ts, te) = (TEXT_START.load(Ordering::Relaxed), TEXT_END.load(Ordering::Relaxed));
    let kpt = vmm::kernel_pagetable();
    let _g = lock_text(&LOCK);
    let mut done = 0;
    let mut res = Ok(());
    for &(va, w) in words {
        if va & if halves { 1 } else { 3 } != 0 || va < ts || va + 4 > te {
            res = Err(PokeError::OutOfText);
            break;
        }
        // Only a 2-aligned word (`halves`) can reach into the next page.
        let straddles = va & 3 != 0 && (va & (PAGE_SIZE - 1)) > PAGE_SIZE - 4;
        let next = (va & !(PAGE_SIZE - 1)) + PAGE_SIZE;
        if let Err(e) = text_is_rx(va).and_then(|()| if straddles { text_is_rx(next) } else { Ok(()) }) {
            res = Err(e);
            break;
        }
        let Some(pa) = vmm::translate(kpt, va & !(PAGE_SIZE - 1)) else {
            res = Err(PokeError::NotLeaf);
            break;
        };
        if !halves {
            if let Some(f) = WORD_HOOK.get() {
                if !f((pa & !(PAGE_SIZE - 1)) + (va & (PAGE_SIZE - 1)), w) {
                    res = Err(PokeError::Refused);
                    break;
                }
                done += 1;
                continue;
            }
        }
        let pa_next = if straddles {
            let Some(pa) = vmm::translate(kpt, next) else {
                res = Err(PokeError::NotLeaf);
                break;
            };
            Some(pa)
        } else {
            None
        };
        if vmm::map(kpt, alias, pa & !(PAGE_SIZE - 1), PagePerms::KERNEL_RW).is_err() {
            res = Err(PokeError::Map);
            break;
        }
        // The straddling half: the next text page at the next alias page,
        // in the same leaf table `init` built (2 MiB-aligned slot).
        if let Some(pn) = pa_next {
            if vmm::map(kpt, alias + PAGE_SIZE, pn & !(PAGE_SIZE - 1), PagePerms::KERNEL_RW).is_err() {
                vmm::unmap_kernel(kpt, alias);
                ARCH.flush_tlb_page(alias);
                res = Err(PokeError::Map);
                break;
            }
            ARCH.flush_tlb_page(alias + PAGE_SIZE);
        }
        ARCH.flush_tlb_page(alias);
        let off = alias + (va & (PAGE_SIZE - 1));
        let back = if va & 3 == 0 {
            let p = off as *mut u32;
            // SAFETY: `p` is inside the alias page just mapped read-write.
            unsafe {
                core::ptr::write_volatile(p, w);
                core::ptr::read_volatile(p)
            }
        } else {
            let p = off as *mut u16;
            // SAFETY: `p` and `p + 1` are 2-aligned and mapped read-write:
            // inside the alias page, or (straddling) its last halfword and
            // the first of the next alias page, mapped above.
            unsafe {
                core::ptr::write_volatile(p, w as u16);
                core::ptr::write_volatile(p.add(1), (w >> 16) as u16);
                core::ptr::read_volatile(p) as u32 | (core::ptr::read_volatile(p.add(1)) as u32) << 16
            }
        };
        let p = off as *mut u32;
        // SAFETY: the alias line is mapped. A no-op where fetch is coherent
        // with data writes (riscv64).
        unsafe { ARCH.dcache_clean(p as usize, 4) };
        vmm::unmap_kernel(kpt, alias);
        ARCH.flush_tlb_page(alias);
        if straddles {
            vmm::unmap_kernel(kpt, alias + PAGE_SIZE);
            ARCH.flush_tlb_page(alias + PAGE_SIZE);
        }
        if back != w {
            res = Err(PokeError::Readback);
            break;
        }
        done += 1;
    }
    sync_all(alias);
    res.map(|()| done)
}

/// Write `bytes` at `va`, one alias mapping per page, then sync instruction
/// fetch. No instruction-at-a-time guarantee: a body nothing runs yet, or the
/// single bytes of [`write_bp5`]. Stops at the first refusal.
pub fn write_bytes(va: usize, bytes: &[u8]) -> Result<usize, PokeError> {
    let alias = alias().ok_or(PokeError::Unavailable)?;
    let (ts, te) = (TEXT_START.load(Ordering::Relaxed), TEXT_END.load(Ordering::Relaxed));
    if bytes.is_empty() || va < ts || va.checked_add(bytes.len()).is_none_or(|e| e > te) {
        return Err(PokeError::OutOfText);
    }
    let kpt = vmm::kernel_pagetable();
    let _g = lock_text(&LOCK);
    let mut done = 0;
    let mut res = Ok(());
    while done < bytes.len() {
        let cur = va + done;
        let page = cur & !(PAGE_SIZE - 1);
        let n = (PAGE_SIZE - (cur - page)).min(bytes.len() - done);
        if let Err(e) = text_is_rx(page) {
            res = Err(e);
            break;
        }
        let Some(pa) = vmm::translate(kpt, page) else {
            res = Err(PokeError::NotLeaf);
            break;
        };
        if vmm::map(kpt, alias, pa & !(PAGE_SIZE - 1), PagePerms::KERNEL_RW).is_err() {
            res = Err(PokeError::Map);
            break;
        }
        ARCH.flush_tlb_page(alias);
        let dst = (alias + (cur - page)) as *mut u8;
        let src = &bytes[done..done + n];
        // SAFETY: `dst..dst+n` is inside the alias page just mapped
        // read-write (`n` stops at the page end); `src` is a separate slice.
        let same = unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), dst, n);
            ARCH.dcache_clean(dst as usize, n);
            src.iter().enumerate().all(|(i, &b)| core::ptr::read_volatile(dst.add(i)) == b)
        };
        vmm::unmap_kernel(kpt, alias);
        ARCH.flush_tlb_page(alias);
        if !same {
            res = Err(PokeError::Readback);
            break;
        }
        done += n;
    }
    sync_all(alias);
    res.map(|()| done)
}

/// The site of the `int3` sequence in progress (0: none), where a CPU that
/// takes the breakpoint continues, and how many are inside [`bp_resume`].
static BP_SITE: AtomicUsize = AtomicUsize::new(0);
static BP_RESUME: AtomicUsize = AtomicUsize::new(0);
static BP_REFS: AtomicUsize = AtomicUsize::new(0);
/// One `int3` sequence at a time (taken before [`LOCK`], which each step
/// takes in turn).
static BP_LOCK: SpinLock<()> = SpinLock::new(());

/// Replace five bytes `old` at `site` with `new` by the `int3` sequence.
/// On refusal `old` is put back tail-first while the `int3` and [`BP_SITE`]
/// are still in place, so a fetch continues as the old instruction. If that
/// also fails the site stays armed and later calls are refused.
pub fn write_bp5(site: usize, old: &[u8; 5], new: &[u8; 5]) -> Result<(), PokeError> {
    let _g = lock_text(&BP_LOCK);
    if BP_SITE.load(Ordering::SeqCst) != 0 {
        // A previous sequence could not put its site back.
        return Err(PokeError::Unavailable);
    }
    BP_SITE.store(site, Ordering::SeqCst);
    let out = patch::x86_bp_sequence(
        site as u64,
        old,
        new,
        &mut |r| BP_RESUME.store(r as usize, Ordering::Relaxed),
        &mut |va, b| write_bytes(va as usize, b).map(|_| ()),
    );
    if let patch::BpOutcome::Stuck(e) = out {
        return Err(e);
    }
    // Every CPU is past the last step's serialising IPI; one still inside
    // `bp_resume` has not finished reading the two words above.
    BP_SITE.store(0, Ordering::SeqCst);
    while BP_REFS.load(Ordering::SeqCst) != 0 {
        core::hint::spin_loop();
    }
    match out {
        patch::BpOutcome::Done => Ok(()),
        patch::BpOutcome::Undone(e) | patch::BpOutcome::Stuck(e) => Err(e),
    }
}

/// The kernel `#BP` arm: `rip` is the address after the `int3`. Returns the
/// address to continue at if the breakpoint is the sequence of [`write_bp5`]
/// (the CPU then runs as if the new instruction were in place), `None` for
/// any other breakpoint.
pub fn bp_resume(rip: usize) -> Option<usize> {
    BP_REFS.fetch_add(1, Ordering::SeqCst);
    let site = BP_SITE.load(Ordering::SeqCst);
    let r = (site != 0 && rip == site + 1).then(|| BP_RESUME.load(Ordering::Relaxed));
    BP_REFS.fetch_sub(1, Ordering::SeqCst);
    r
}

/// The alias's TLB entries gone from every CPU, and every CPU's instruction
/// fetch synchronised with the text writes (module doc).
fn sync_all(alias: usize) {
    // riscv64: SBI `remote_sfence_vma` of the alias page to every hart (the
    // local `sfence.vma` too); aarch64: `TLBI VAAE1IS`, already broadcast.
    ARCH.flush_tlb_page_all(alias);
    // riscv64: local `fence rw, rw; fence.i`, then SBI remote fence.i;
    // aarch64: the broadcast I-cache invalidate.
    ARCH.icache_sync_all();
}
