// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `mmu` is the real Sv39 arithmetic. `firmware` is `todo!()`.

#[path = "../../../../../../arch/riscv/src/mmu.rs"]
mod sv39;
pub mod mmu {
    pub use crate::sv39::*;

    /// `arch/x86_64/src/mmu.rs`'s form of a shadow-stack page, as an Sv39 word can say it: ring 3's data, read only and dirty.
    pub fn is_shadow(word: u64) -> bool {
        let f = Pte(word).flags();
        f.contains(PteFlags::USER | PteFlags::DIRTY) && !f.intersects(PteFlags::WRITE | PteFlags::EXEC)
    }
}

/// The real places of x86_64's shadow stacks.
#[path = "../../../../../../arch/x86_64/src/cpu/shstk.rs"]
pub mod x86_shstk;

/// The real Svnapot encoding, so a run's words are the ones riscv64 writes.
#[path = "../../../../../../arch/riscv/src/ext/napot.rs"]
pub mod napot;

/// A first-touch page is zeroed. No Zicboz, so this is the board's scalar branch.
pub mod cache {
    /// # Safety
    /// Same contract as `core::ptr::write_bytes(addr, 0, len)`.
    pub unsafe fn zero_memory(addr: usize, len: usize) {
        unsafe { core::ptr::write_bytes(addr as *mut u8, 0, len) };
    }
}

/// Host stand-in for the S-mode CSR accessors, needed because
/// `tests/host/syscall-tests/shims/mm` pulls the **real** `vmm.rs`/`cow.rs`/
/// `pager.rs`, and those call `sfence.vma` and touch `satp`.
///
/// **These are the only faked things on the mmap/munmap path, and faking
/// them cannot make a wrong answer look right.** `sfence.vma` invalidates
/// TLB entries; nothing on a host reads memory *through* a translation, and
/// every walker in `vmm.rs` reads the PTE array directly with
/// `read_volatile`, so a skipped shootdown is unobservable here. `satp` is
/// recorded rather than dropped so `vmm::switch_pagetable` remains
/// inspectable, and `read_satp` returns what was last written instead of a
/// constant — a stub returning 0 would make `kernel_pagetable()` claim the
/// kernel root is page 0.
///
/// Everything else in the real `cpu.rs` (stvec/sie/sstatus/sscratch/…) is
/// trap-delivery state that no `handlers.rs` path under test reaches; those
/// are `todo!()` rather than no-ops so a future test that does reach one
/// fails loudly instead of silently observing a fabricated CSR.
pub mod cpu {
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub use crate::x86_shstk as shstk;

    /// The two words of a ring-3 thread's control-flow checks on x86_64, which a test sets.
    pub mod cfi {
        pub const U_CET_SHSTK: u64 = 1 << 0;
        static USER_WORDS: std::sync::Mutex<[u64; 2]> = std::sync::Mutex::new([0; 2]);

        pub fn user_words() -> [u64; 2] {
            *USER_WORDS.lock().unwrap_or_else(|e| e.into_inner())
        }
        pub fn shim_set_user_words(words: [u64; 2]) {
            *USER_WORDS.lock().unwrap_or_else(|e| e.into_inner()) = words;
        }
    }

    static SATP: AtomicUsize = AtomicUsize::new(0);

    pub fn read_satp() -> usize {
        SATP.load(Ordering::SeqCst)
    }
    pub fn write_satp(val: usize) {
        SATP.store(val, Ordering::SeqCst);
    }
    static FLUSH_ALL: AtomicUsize = AtomicUsize::new(0);
    static FLUSH_PAGE: AtomicUsize = AtomicUsize::new(0);

    /// Counts the call; flushes nothing (see the module doc).
    pub fn sfence_vma() {
        FLUSH_ALL.fetch_add(1, Ordering::SeqCst);
    }
    /// Counts the call; flushes nothing (see the module doc).
    pub fn sfence_vma_addr(_vaddr: usize) {
        FLUSH_PAGE.fetch_add(1, Ordering::SeqCst);
    }
    /// (whole-TLB flushes, single-page flushes) so far.
    pub fn tlb_flushes() -> (usize, usize) {
        (FLUSH_ALL.load(Ordering::SeqCst), FLUSH_PAGE.load(Ordering::SeqCst))
    }

    pub fn read_sstatus() -> usize {
        todo!("CSR stand-in: not reached by any test in this crate")
    }
    pub fn write_sstatus(_val: usize) {
        todo!("CSR stand-in: not reached by any test in this crate")
    }
    pub fn read_stvec() -> usize {
        todo!("CSR stand-in: not reached by any test in this crate")
    }
    pub fn write_stvec(_val: usize) {
        todo!("CSR stand-in: not reached by any test in this crate")
    }
    pub fn read_sie() -> usize {
        todo!("CSR stand-in: not reached by any test in this crate")
    }
    pub fn write_sie(_val: usize) {
        todo!("CSR stand-in: not reached by any test in this crate")
    }
    pub fn write_sscratch(_val: usize) {
        todo!("CSR stand-in: not reached by any test in this crate")
    }
    pub fn write_scounteren(_val: usize) {
        todo!("CSR stand-in: not reached by any test in this crate")
    }
    pub fn clear_sip_ssip() {
        todo!("CSR stand-in: not reached by any test in this crate")
    }
}

pub mod firmware {
    pub fn reboot() -> ! {
        todo!("SBI stand-in: not reached by any test in this crate")
    }
    pub fn shutdown() -> ! {
        todo!("SBI stand-in: not reached by any test in this crate")
    }
}

// ── `Mmu` singleton ──────────────────────────────────────────────────────
//
// `vmm.rs`/`cow.rs`/`pager.rs` (pulled by path into `shims/mm`) reach the
// active ISA through `azos_arch::ARCH` + `azos_arch_api::Mmu`, not
// through the free-function `mmu`/`cpu` modules above directly any more —
// see `crates/core/mm/src/vmm.rs`'s module doc (page-table abstraction, B2).
// This is the same body as `arch/riscv/src/api_impl.rs`'s `impl Mmu for
// Riscv64`, over this shim's own `mmu`/`cpu` modules (both real,
// path-pulled above) instead of `crate::mmu`/`crate::cpu` in that crate —
// intentionally duplicated rather than path-pulled, because `api_impl.rs`
// also implements `Cpu`/`Interrupts`/`Boot`/`Vector` over `crate::cpu`/
// `crate::firmware`/`crate::fp`, none of which this shim has or needs (no test
// here reaches them). If `arch-riscv64::api_impl`'s `Mmu` body changes,
// this one must change with it — same obligation the module doc above
// already states for `mmu`/`cpu`.
use azos_arch_api::{MemType, Mmu, MmuError, PagePerms};

pub struct Arch;
pub static ARCH: Arch = Arch;
/// Stand-in for `azos_arch::ArchImpl`, for the contract's associated consts.
pub type ArchImpl = Arch;

/// The page-table root whose shootdowns [`SHOOTDOWNS_ON_WATCHED_ROOT`] counts
/// (0: none). Per root, so a test running beside others counts only its own.
pub static SHOOTDOWN_WATCH_ROOT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
/// `tlb_shootdown` calls made against [`SHOOTDOWN_WATCH_ROOT`].
pub static SHOOTDOWNS_ON_WATCHED_ROOT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
/// A root the shim reports as still live on "hart 2" (0: none), so a test can
/// drive the page-table free into its refusal.
pub static LIVE_ROOT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Answer of `user_root_is_pair`, and the roots `user_root_init` was given: false like riscv64's own impl.
pub static USER_ROOT_PAIR: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static PAIRS_MADE: std::sync::Mutex<Vec<usize>> = std::sync::Mutex::new(Vec::new());

/// Answer of `block_change_needs_bbm`: false like riscv64's own impl; a test
/// of the break-before-make sequence (`thp_bbm.rs`) turns it on.
pub static NEEDS_BBM: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Pages in one contiguous run the shim writes, 0 (the default) for none, as
/// an ISA without the feature. A test of a run member's take turns it on: the
/// members then carry [`CONTIG_HINT`] and each names its own frame, as
/// aarch64's contiguous hint does. With [`napot::select`] on instead, the run
/// is riscv64's Svnapot: sixteen identical words that name the run's base.
pub static CONTIG_RUN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
/// The shim's contiguous-run bit: PTE bit 9, the upper RSW bit, which nothing
/// else in this shim writes.
pub const CONTIG_HINT: u64 = 1 << 9;

/// Called by `pte_is_contig` with the word it was asked about, when set: lets a
/// test change a page-table word the way the MMU's accessed/dirty update does,
/// between a walker's load of it and its compare-and-swap. Copied out of the
/// lock before the call.
pub static CONTIG_PROBE_HOOK: std::sync::Mutex<Option<fn(u64)>> = std::sync::Mutex::new(None);

/// Called by `pte_make_leaf` with `(pa, level)` when set: lets a test change a page-table word between a rewrite's load of it and its store, the way the MMU or another thread does. Copied out of the lock before the call.
pub static MAKE_LEAF_HOOK: std::sync::Mutex<Option<fn(usize, usize)>> = std::sync::Mutex::new(None);
pub static NO_GIGAPAGES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Called by `tlb_shootdown` with `(root_phys, va, len)` before it counts,
/// when set: lets a test look at the page table at the instant the real
/// shootdown would run. Copied out of the lock before the call.
pub static SHOOTDOWN_HOOK: std::sync::Mutex<Option<fn(usize, usize, usize)>> = std::sync::Mutex::new(None);

impl Mmu for Arch {
    const PAGE_SIZE: usize = mmu::PAGE_SIZE;

    fn block_change_needs_bbm(&self) -> bool {
        NEEDS_BBM.load(core::sync::atomic::Ordering::SeqCst)
    }

    fn user_root_is_pair(&self) -> bool {
        USER_ROOT_PAIR.load(core::sync::atomic::Ordering::SeqCst)
    }

    fn user_root_init(&self, root_phys: usize) {
        PAIRS_MADE.lock().unwrap().push(root_phys);
    }

    /// The host has no MMU state for the probe to depend on.
    fn asid_bits_readable(&self) -> bool { true }

    /// Host page tables live at their own address: identity layout, as riscv64.
    fn table_word(&self, pa: usize) -> *const core::sync::atomic::AtomicU64 {
        pa as *const core::sync::atomic::AtomicU64
    }

    fn levels(&self) -> usize { 3 }
    fn entries_per_table(&self) -> usize { mmu::PT_ENTRIES }

    fn vpn(&self, va: usize, level: usize) -> usize {
        match level {
            0 => mmu::vpn0(va),
            1 => mmu::vpn1(va),
            _ => mmu::vpn2(va),
        }
    }

    fn pte_empty(&self) -> u64 { mmu::Pte::empty().0 }
    fn pte_is_valid(&self, word: u64) -> bool { mmu::Pte(word).is_valid() }
    fn pte_is_table(&self, word: u64, _level: usize) -> bool {
        let p = mmu::Pte(word);
        p.is_valid() && !p.is_leaf()
    }
    fn pte_is_leaf(&self, word: u64, _level: usize) -> bool { mmu::Pte(word).is_leaf() }
    fn pte_phys(&self, word: u64) -> usize { mmu::Pte(word).phys_addr() }
    fn pte_make_table(&self, pa: usize) -> u64 {
        mmu::Pte::new(pa, mmu::PteFlags::VALID).0
    }

    fn pte_make_leaf(&self, pa: usize, perms: PagePerms, level: usize) -> Result<u64, MmuError> {
        if level == 2 && NO_GIGAPAGES.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(MmuError::UnrepresentablePerms);
        }
        let probe = *MAKE_LEAF_HOOK.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = probe {
            f(pa, level);
        }
        if pa & (Self::PAGE_SIZE - 1) != 0 { return Err(MmuError::NotAligned); }
        Ok(mmu::Pte::new(pa, leaf_flags(perms)).0)
    }

    fn pte_perms(&self, word: u64) -> PagePerms {
        let f = mmu::Pte(word).flags();
        PagePerms {
            read: f.contains(mmu::PteFlags::READ),
            write: f.contains(mmu::PteFlags::WRITE),
            exec: f.contains(mmu::PteFlags::EXEC),
            user: f.contains(mmu::PteFlags::USER),
            mem: mem_of(f),
            accessed: f.contains(mmu::PteFlags::ACCESSED),
            dirty: f.contains(mmu::PteFlags::DIRTY),
            guarded: false,
        }
    }

    fn contig_run_pages(&self) -> usize {
        CONTIG_RUN.load(core::sync::atomic::Ordering::SeqCst)
    }

    fn pte_make_contig_leaf(&self, run_pa: usize, index: usize, perms: PagePerms) -> Result<u64, MmuError> {
        let run = self.contig_run_pages();
        if run == 0 {
            return Err(MmuError::UnrepresentablePerms);
        }
        if run_pa & (run * Self::PAGE_SIZE - 1) != 0 {
            return Err(MmuError::NotAligned);
        }
        if napot::on() {
            if run != napot::NAPOT_PAGES {
                return Err(MmuError::UnrepresentablePerms);
            }
            self.pte_make_leaf(run_pa, perms, 0)?;
            return Ok(napot::make_64k(run_pa, leaf_flags(perms)));
        }
        Ok(self.pte_make_leaf(run_pa + index * Self::PAGE_SIZE, perms, 0)? | CONTIG_HINT)
    }

    fn pte_is_contig(&self, word: u64) -> bool {
        let probe = *CONTIG_PROBE_HOOK.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = probe {
            f(word);
        }
        mmu::Pte(word).is_valid() && (word & CONTIG_HINT != 0 || napot::is_napot(word))
    }

    fn pte_contig_member(&self, word: u64, index: usize) -> u64 {
        if napot::is_napot(word) {
            return napot::member(word, index);
        }
        word & !CONTIG_HINT
    }

    fn pte_leaf0_span(&self, word: u64) -> usize {
        if napot::is_napot(word) { napot::NAPOT_SIZE } else { Self::PAGE_SIZE }
    }

    fn pte_is_cow(&self, word: u64) -> bool {
        mmu::Pte(word).flags().contains(mmu::PteFlags::COW)
    }
    fn pte_share_cow(&self, word: u64) -> u64 {
        let p = mmu::Pte(word);
        let flags = (p.flags() - mmu::PteFlags::WRITE) | mmu::PteFlags::COW;
        mmu::Pte::new(p.phys_addr(), flags).0
    }
    fn pte_break_cow(&self, word: u64) -> u64 {
        let p = mmu::Pte(word);
        let flags = (p.flags() - mmu::PteFlags::COW) | mmu::PteFlags::WRITE | mmu::PteFlags::DIRTY;
        mmu::Pte::new(p.phys_addr(), flags).0
    }

    fn switch_pt(&self, root_phys: usize, asid: u16) {
        cpu::write_satp(mmu::make_satp(root_phys, asid));
    }
    /// Mirrors the riscv64 implementation: one register for both halves.
    fn switch_kernel_pt(&self, root_phys: usize) {
        self.switch_pt(root_phys, 0);
    }

    fn flush_tlb_all(&self) { cpu::sfence_vma(); }
    fn flush_tlb_page(&self, va: usize) { cpu::sfence_vma_addr(va); }
    /// No remote harts on the host: the local part is the no-op above. Counts
    /// the calls against [`SHOOTDOWN_WATCH_ROOT`] so a test can pin how many
    /// shootdowns an operation costs.
    fn tlb_shootdown(&self, root_phys: usize, va: usize, len: usize) -> usize {
        use core::sync::atomic::Ordering;
        let hook = *SHOOTDOWN_HOOK.lock().unwrap();
        if let Some(f) = hook {
            f(root_phys, va, len);
        }
        if root_phys != 0 && SHOOTDOWN_WATCH_ROOT.load(Ordering::SeqCst) == root_phys {
            SHOOTDOWNS_ON_WATCHED_ROOT.fetch_add(1, Ordering::SeqCst);
        }
        0
    }
    fn root_holders(&self, root_phys: usize) -> azos_arch_api::CpuMask {
        use core::sync::atomic::Ordering;
        let mut m = azos_arch_api::CpuMask::EMPTY;
        if root_phys != 0 && LIVE_ROOT.load(Ordering::SeqCst) == root_phys {
            m.set(2);
        }
        m
    }
}

fn leaf_flags_no_valid(perms: PagePerms) -> u64 {
    let mut flags = mmu::PteFlags::empty();
    if perms.read  { flags |= mmu::PteFlags::READ; }
    if perms.write { flags |= mmu::PteFlags::WRITE; }
    if perms.exec  { flags |= mmu::PteFlags::EXEC; }
    if perms.user  { flags |= mmu::PteFlags::USER; }
    if perms.accessed { flags |= mmu::PteFlags::ACCESSED; }
    if perms.dirty     { flags |= mmu::PteFlags::DIRTY; }
    flags.bits()
        | mmu::pbmt_bits(
            matches!(perms.mem, MemType::WC | MemType::NC),
            matches!(perms.mem, MemType::Device),
        )
}

/// The memory type a leaf's Svpbmt field names (`api_impl.rs`'s `mem_of`).
fn mem_of(f: mmu::PteFlags) -> MemType {
    if f.contains(mmu::PteFlags::PBMT_IO) { MemType::Device }
    else if f.contains(mmu::PteFlags::PBMT_NC) { MemType::NC }
    else { MemType::WB }
}

fn leaf_flags(perms: PagePerms) -> mmu::PteFlags {
    mmu::PteFlags::VALID | mmu::PteFlags::from_bits_truncate(leaf_flags_no_valid(perms))
}

// `Interrupts`: the real `vdso.rs` (pulled by path into `shims/mm`) masks
// interrupts around its seqlock write (RT7). The host has no
// interrupts, so the enable bit is a per-thread flag: `disable_all` clears it
// and returns the previous value, `restore` puts that value back. Modelled
// rather than no-op'd so a test could still see an unbalanced pair.
pub use azos_arch_api::{InterruptState, Interrupts};

std::thread_local! {
    static IRQ_ON: core::cell::Cell<bool> = const { core::cell::Cell::new(true) };
}

impl Interrupts for Arch {
    fn disable_all(&self) -> InterruptState {
        InterruptState(IRQ_ON.with(|on| on.replace(false)) as u64)
    }
    fn restore(&self, prev: InterruptState) {
        IRQ_ON.with(|on| on.set(prev.0 != 0));
    }
    fn enable_all(&self) {
        IRQ_ON.with(|on| on.set(true));
    }
    fn interrupts_enabled(&self) -> bool {
        IRQ_ON.with(|on| on.get())
    }
    fn set_timer_deadline(&self, _deadline_ticks: u64) {
        todo!("timer stand-in: not reached by any test in this crate")
    }
    fn send_ipi(&self, _target_hart: usize) {
        todo!("IPI stand-in: not reached by any test in this crate")
    }
}

pub use azos_arch_api::ArchPlatform;
pub use mmu::{PAGE_SHIFT, PAGE_SIZE};

/// No user FP file on the host.
impl azos_arch_api::UserFp for Arch {
    type State = ();
    const ZERO_STATE: () = ();
    const FIRST_USE: azos_arch_api::FpFirstUse = azos_arch_api::FpFirstUse::Trap;
    fn fp_init(&self, _s: &mut ()) {}
    unsafe fn fp_save(&self, _s: *mut ()) {}
    unsafe fn fp_load(&self, _s: *const ()) {}
    fn fp_live(&self, _cpu: usize) -> usize { 0 }
    fn fp_set_live(&self, _cpu: usize, _area: usize) {}
    fn fp_user_enable(&self, _frame: usize) {}
    fn fp_user_disable(&self, _frame: usize) {}
    fn fp_scrub(&self) {}
    fn fp_dirty(&self, _frame: usize) -> bool { true }
    fn fp_without_task(&self) -> bool { false }
}

/// The address of a byte whose memory has an error: [`user_copy`](azos_arch_api::ArchPlatform::user_copy) ends there. 0: none.
pub static BAD_BYTE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The arch contract's `ArchPlatform`, host bodies: plain stores for zeroing,
/// no caches or TLBs to maintain. Shared files call these through `ARCH`
/// rather than an ISA module, so this stand-in implements the contract.
impl azos_arch_api::ArchPlatform for Arch {
    fn icache_needs_dcache_clean(&self) -> bool { false }
    unsafe fn dcache_clean(&self, _va: usize, _len: usize) {}
    fn icache_sync_all(&self) {}
    /// riscv64's entry: the host suites run the riscv64 kernel's logic.
    fn vdso_syscall_entry(&self) -> azos_arch_api::VdsoSyscallEntry {
        azos_arch_api::VdsoSyscallEntry { code: [0x73, 0, 0, 0, 0x67, 0x80, 0, 0], fill: 0, trap_pc: 0 }
    }
    fn flush_tlb_page_all(&self, _va: usize) {}
    unsafe fn zero_memory(&self, va: usize, len: usize) {
        unsafe { core::ptr::write_bytes(va as *mut u8, 0, len) };
    }
    fn cpu_seed(&self, _out: &mut [u8]) -> azos_arch_api::entropy::CpuSeed {
        azos_arch_api::entropy::CpuSeed::NONE
    }
    fn user_root_word(&self, root_phys: usize, asid: u16) -> usize { mmu::make_satp(root_phys, asid) }
    fn install_user_root_local(&self, _word: usize) {}
    fn leave_user_root_local(&self, _word: usize, _published: usize) {}
    const KERNEL_PHYS_TO_VIRT_OFFSET: usize = 0;
    const KERNEL_IMAGE_OFFSET: usize = 0;
    fn image_is_separate(&self) -> bool { false }
    fn is_image_va(&self, _va: usize) -> bool { false }
    fn image_to_phys(&self, va: usize) -> usize { va }
    const KERNEL_HALF_IN_USER_ROOT: bool = false;
    const KERNEL_ROOT_SEPARATE: bool = false;
    // The arena is the host heap, which starts past 256 GiB.
    const DEVICE_REACH: usize = 1 << 47;
    const RAM_MAP_REACH: usize = 1 << 47;
    const ELF_MACHINE: u16 = 0xf3;
    fn store_then_fault(_: u32) -> [u32; 6] { [0; 6] }
    /// Compressed instructions only, as a hart without F and D.
    fn user_elf_flags(&self) -> u32 { 1 }
    fn syscall_resume_pc(&self, trap_pc: u64) -> u64 { trap_pc + 4 }
    fn tlb_join(&self, _cpu: usize) {}
    fn tlb_leave(&self, _cpu: usize) -> usize { 0 }
    fn tlb_return(&self, _cpu: usize, _word: usize) {}
    fn cpu_stop_available(&self, _cpu: usize) -> bool { false }
    unsafe fn cpu_stop_current(&self) -> isize { -1 }
    unsafe fn restart_stack(&self, _top: usize, _f: extern "C" fn() -> !) -> ! { unreachable!("no task has a kernel stack here") }
    fn cpu_stop_resumed(&self, _r: isize) -> bool { false }
    fn cpu_confirm_stopped(&self, _cpu: usize) -> bool { false }
    fn irq_token_enabled(&self, token: u64) -> bool { token != 0 }
    fn irq_mask(&self) -> usize { self.disable_all().0 as usize }
    fn irq_unmask(&self, token: usize) { self.restore(InterruptState(token as u64)) }
    // A task context and a fork register file of the riscv64 shape the
    // host's ISA-neutral code is written against: no callee-saved words.
    type CalleeSaved = ();
    type ForkRegs = [u64; 32];
    fn fork_regs_clear_clobbers(&self, _r: &mut [u64; 32]) {}
    fn fork_regs_spawn_start(&self, r: &mut [u64; 32], user_sp: u64, startup: u64, seed_word: u64) {
        r[2] = user_sp;
        r[11] = startup;
        r[12] = seed_word;
    }
    fn fork_regs_thread_start(&self, r: &mut [u64; 32], stack: u64, tls: Option<u64>, arg: Option<u64>) {
        r[2] = stack;
        if let Some(t) = tls {
            r[4] = t;
        }
        if let Some(a) = arg {
            r[12] = a;
        }
    }
    fn kernel_task_root(&self, _kernel_pt: usize) -> u64 { 0 }
    const TASK_ENTRY_SP_BIAS: usize = 0;
    const KERNEL_BELOW_USER_CEILING: bool = false;
    const USER_FRAME_TAG_OFF: isize = 0;
    // No thread pointer to switch: the host runs no task.
    const THREAD_POINTER: azos_arch_api::ThreadPointer = azos_arch_api::ThreadPointer::InFrame;
    fn user_tp_read(&self) -> u64 { 0 }
    fn user_tp_write(&self, _v: u64) {}
    fn user_tp_clear(&self) {}
    fn user_tp_to_load(&self, _have: u64, _want: u64) -> Option<u64> { None }
    fn user_tp_forget_selectors(&self) {}
    type UserAccess = ();
    fn user_access(&self) {}
    fn user_access_open(&self) -> bool { false }
    unsafe fn user_copy(&self, dst: *mut u8, src: *const u8, n: usize) -> bool {
        let bad = BAD_BYTE.load(std::sync::atomic::Ordering::Relaxed).wrapping_sub(src as usize);
        // SAFETY: the caller's contract; at most `n` bytes.
        unsafe { core::ptr::copy_nonoverlapping(src, dst, bad.min(n)) };
        bad >= n
    }
    fn user_copy_recovery(&self, _pc: usize) -> Option<usize> { None }
}

/// `Boot` for the host: nothing to power off. `power_off_orderly` /
/// `reboot_orderly` name it; no test reaches them.
impl azos_arch_api::Boot for Arch {
    fn shutdown(&self) -> ! { todo!("host shim: shutdown") }
    fn reboot(&self) -> ! { todo!("host shim: reboot") }
    fn hart_start(&self, _hart_id: usize, _start_pc: usize, _opaque: usize) -> Result<(), azos_arch_api::HartStartError> {
        todo!("host shim: hart_start")
    }
}
pub use azos_arch_api::Boot;
