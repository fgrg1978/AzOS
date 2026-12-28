// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! x86_64 per-CPU tables: the GS-relative areas (`X86_64_PERCPU`), each
//! CPU's GDT and TSS (inside its area), the IST stacks, the shared IDT,
//! and the `syscall` MSRs. [`init_cpu`] runs once per CPU: the boot CPU
//! from `trap_init` (before the banner), a secondary from its bring-up
//! path before it enables interrupts.
//!
//! **Stacks.** Each CPU's interrupt stack (`INTERRUPT_STACK_SIZE_KB`,
//! `AZOS_IRQ_STACK_BASE[cpu]`) is split: the top five
//! `X86_IST_STACK_SIZE_KB` slices are the IST stacks of #DF, NMI, #MC, #DB and #MC again;
//! below them, device interrupt handlers run, switched to in software by
//! `trap_entry.S` exactly as on riscv64 and aarch64. The magic word at the
//! base still catches an overflow of the handler stack.
//!
//! **IST top word.** The 16 bytes above each IST stack's initial RSP hold
//! this CPU's `PerCpu` address: the IST entry path (`ist_common` in
//! `trap_entry.S`) cannot trust GS (an NMI can land between `syscall` and
//! its `swapgs`), so it saves the live GS base, loads this one, and puts
//! the saved one back on the way out (Linux's paranoid entry).
//!
//! **Isolated** (`mmu::isolate`), the TSS names each CPU's small entry stacks instead, which ring 3's root maps, and
//! `isolate_entry.S` moves the frame to the stacks above.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, Ordering};

use azos_arch::cpu::{self, PerCpu};
use azos_arch::mmu::isolate;
use azos_arch::trap::{gdt, idt};

use crate::{IRQ_STACK_SIZE, MAX_HARTS};

/// One IST stack, bytes (Kconfig `X86_IST_STACK_SIZE_KB`).
pub(crate) const IST_STACK_SIZE: usize = azos_limits::X86_IST_STACK_SIZE_KB * 1024;
/// The IST slices carved from the top of the interrupt stack.
pub(crate) const IST_TOTAL: usize = IST_STACK_SIZE * idt::IST_USED;
/// What is left below them for device interrupt handlers.
pub(crate) const IRQ_HANDLER_STACK: usize = IRQ_STACK_SIZE - IST_TOTAL;
/// Bytes reserved above each IST stack's initial RSP: the `PerCpu` address and
/// a word that stays 0, then with the isolation built the two words of
/// `isolate_entry.S` (`IST_GO_BACK` is the second). The RSP stays 16-byte aligned.
pub(crate) const IST_TOP_RESERVED: usize = if isolate::BUILT { 32 } else { 16 };

const _: () = assert!(
    IRQ_HANDLER_STACK >= 4096,
    "INTERRUPT_STACK_SIZE_KB must leave at least 4 KiB below the five X86_IST_STACK_SIZE_KB stacks",
);
const _: () = assert!(IST_STACK_SIZE % 16 == 0 && IRQ_STACK_SIZE % 16 == 0);

/// The per-CPU areas; `IA32_GS_BASE` points at this CPU's element.
/// `boot.S` points the boot CPU's GS at element 0 before Rust runs.
///
/// Page-aligned: ring 3's root may map a part of each element, whole pages of it.
#[repr(C, align(4096))]
pub struct PerCpuAreas(pub [UnsafeCell<PerCpu>; MAX_HARTS]);
// SAFETY: each element is written only by its own CPU (init, the entry asm
// through GS) once that CPU runs; the boot CPU writes element `cpu` before
// starting CPU `cpu`.
unsafe impl Sync for PerCpuAreas {}

#[unsafe(no_mangle)]
pub static X86_64_PERCPU: PerCpuAreas = PerCpuAreas([const { UnsafeCell::new(PerCpu::new()) }; MAX_HARTS]);

/// Set (to 1) by whoever sets CR4.SMAP on the boot CPU, before interrupts
/// are enabled: from then on every trap entry runs `clac` (`trap_entry.S`).
#[unsafe(no_mangle)]
pub static X86_64_SMAP_ON: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// The IDT every CPU loads (`[low, high]` quadwords per vector).
///
/// Exactly one page, page-aligned, in `.data.ro_after_init`: the boot seals
/// that section read-only (`azos_mm::vmm::seal_ro_after_init`) once the table
/// is built, so no later write can redirect a vector.
#[repr(C, align(4096))]
struct Idt(UnsafeCell<[[u64; 2]; idt::VECTORS]>);
const _: () = assert!(core::mem::size_of::<Idt>() == 4096, "the IDT is one page");
// SAFETY: written once by the boot CPU in `init_cpu(0)`, before any other
// CPU runs and before the seal; read only by the CPUs (`lidt`) afterwards.
unsafe impl Sync for Idt {}
#[link_section = ".data.ro_after_init"]
static IDT: Idt = Idt(UnsafeCell::new([[0; 2]; idt::VECTORS]));

unsafe extern "C" {
    /// The 256 entry stubs (`trap_entry.S`), one address per vector.
    static x86_64_vector_stubs: [u64; idt::VECTORS];
    /// The `IA32_LSTAR` target (`trap_entry.S`).
    fn syscall_entry();
    /// The same two of `isolate_entry.S`, and the pages they are in.
    static x86_iso_vector_stubs: [u64; idt::VECTORS];
    fn x86_iso_syscall_entry();
    static x86_entry_text_start: u8;
    static x86_entry_text_end: u8;
}

/// The isolation is live: `isolate::on` says it was decided, the published template that the pages ring 3 needs are mapped.
fn isolated() -> bool {
    isolate::on() && isolate::template() != 0
}

/// Fill the shared IDT from the stub table: every vector an interrupt gate
/// through the kernel code selector, #DF/NMI/#MC/#DB on their IST stacks,
/// `int3`/`into` reachable from ring 3.
fn build_idt() {
    // SAFETY: boot CPU only, before any other CPU loads the table.
    let table = unsafe { &mut *IDT.0.get() };
    for (v, entry) in table.iter_mut().enumerate() {
        *entry = idt::kernel_gate(v, vector_stub(v), gdt::KERNEL_CS);
    }
}

/// The address vector `v` enters at.
pub(crate) fn vector_stub(v: usize) -> u64 {
    assert!(v < idt::VECTORS);
    let stubs = if isolated() { &raw const x86_iso_vector_stubs } else { &raw const x86_64_vector_stubs };
    // SAFETY: both stub tables are 256 initialised addresses in .rodata.
    unsafe { stubs.cast::<u64>().add(v).read() }
}

fn syscall_target() -> u64 {
    if isolated() { x86_iso_syscall_entry as *const () as u64 } else { syscall_entry as *const () as u64 }
}

/// The first RSP of `cpu`'s IST stack `k` (0 is #DF's).
fn ist_stack(cpu: usize, k: usize) -> usize {
    crate::boot::irq_stack_base(cpu) + IRQ_STACK_SIZE - k * IST_STACK_SIZE - IST_TOP_RESERVED
}

/// What the TSS names for it: the stack, or the entry stack on the way to it.
fn ist_gate_stack(cpu: usize, k: usize) -> usize {
    if isolated() {
        X86_64_PERCPU.0[cpu].get() as usize + cpu::entry_stack_end(k + 1) - cpu::ENTRY_IST_TOP
    } else {
        ist_stack(cpu, k)
    }
}

/// CPU `cpu`'s entry stacks and flip word, and its TSS onto them. Each word is one store, and until the TSS has the new address a
/// frame on the old one is taken as it is (`iso_ist`).
///
/// # Safety
/// `cpu` is the calling CPU, or one not started. The IDT holds the stubs of `isolate_entry.S`, or `cpu` has not loaded it. No ring 3 on it yet.
unsafe fn arm_isolation(cpu: usize) {
    let area = X86_64_PERCPU.0[cpu].get();
    let flip = isolate::cr3_flip(azos_arch::mmu::pcid_on());
    // SAFETY: the caller's contract: nobody else touches this area but the CPU's entry code, which reads whole words. The TSS fields are
    // inside a packed struct.
    unsafe {
        let word = |at: *mut u64| AtomicU64::from_ptr(at);
        for k in 0..idt::IST_USED {
            word((&raw mut (*area).ist).cast::<u64>().add(k)).store(ist_stack(cpu, k) as u64, Ordering::Relaxed);
            let top = ist_gate_stack(cpu, k) as *mut u64;
            word(top).store(area as u64, Ordering::Relaxed);
            word(top.add(1)).store(k as u64 + 1, Ordering::Relaxed);
        }
        word((&raw mut (*area).entry_words).cast::<u64>()).store(flip, Ordering::Relaxed);
        // The TSS stores are plain: an NMI between them must find the words above written.
        core::sync::atomic::compiler_fence(Ordering::Release);
        for k in 0..idt::IST_USED {
            (&raw mut (*area).tss.ist).cast::<u64>().add(k).write_unaligned(ist_gate_stack(cpu, k) as u64);
        }
        (&raw mut (*area).tss.rsp).cast::<u64>().write_unaligned(area as u64 + cpu::entry_stack_end(0) as u64);
        // Last: a return to ring 3 on it changes CR3 from here on.
        word(&raw mut (*area).cr3_flip).store(flip, Ordering::Release);
    }
}

/// Everything ring 3's root maps in the kernel half ([`isolate::Stays`] says why): the area of every CPU this kernel can run, started or not.
fn stays_mapped() -> impl Iterator<Item = isolate::Span> {
    use isolate::{Span, Stays};
    let span = |what, va: usize, bytes| Span { what, va, pa: azos_mm::addr::virt_to_phys(va), bytes };
    let text = &raw const x86_entry_text_start as usize;
    let entry = move |cpu: usize| X86_64_PERCPU.0[cpu].get() as usize + cpu::PERCPU_ENTRY;
    [span(Stays::EntryText, text, &raw const x86_entry_text_end as usize - text),
     span(Stays::Idt, IDT.0.get() as usize, core::mem::size_of::<Idt>())]
        .into_iter()
        .chain((0..MAX_HARTS).map(move |c| span(Stays::CpuEntry, entry(c), core::mem::size_of::<PerCpu>() - cpu::PERCPU_ENTRY)))
}

/// Boot CPU, after the kernel's tables are final and before the first user root, any other CPU and the seal of the IDT: ring 3 will run
/// on roots without the kernel. False when there is no memory for the few tables of it.
pub fn isolate_ring3(tables: &mut impl azos_arch::mmu::TableMem) -> bool {
    assert!(azos_mm::vmm::kernel_pagetable() & isolate::USER_ROOT == 0, "the kernel's root has the bit that marks ring 3's");
    let Ok(root) = isolate::build(tables, azos_arch::mmu::levels(), stays_mapped()) else { return false };
    isolate::publish(root);
    // An NMI between two gates takes either stub: the new ones know a frame that is on its IST stack already.
    build_idt();
    // SAFETY: the calling CPU, no ring 3 yet, and the IDT was just filled with the stubs of `isolate_entry.S`.
    unsafe { arm_isolation(0) };
    cpu::enable_syscall(syscall_target());
    true
}

/// Is `rip` in the code ring 3's root maps? Nothing is, in a kernel built without it.
#[cfg(feature = "ktest")]
pub(crate) fn in_entry_text(rip: usize) -> bool {
    (&raw const x86_entry_text_start as usize..&raw const x86_entry_text_end as usize).contains(&rip)
}

/// The kernel-half leaves of `root` as ring 3 walks them that no span of [`stays_mapped`] covers, and those it covers.
#[cfg(feature = "ktest")]
pub(crate) fn user_root_leaves(tables: &impl azos_arch::mmu::TableMem, root: usize) -> (usize, usize) {
    use azos_arch::mmu as m;
    let (mut other, mut known) = (0, 0);
    m::for_each_leaf(tables, root + isolate::USER_ROOT, m::levels(), m::KERNEL_HALF_FIRST_SLOT..m::PT_ENTRIES, &mut |va, leaf| {
        let mine = leaf.level == 0 && leaf.word & m::US == 0
            && stays_mapped().any(|s| (s.va..s.va + s.bytes).contains(&va) && s.pa + (va - s.va) == leaf.phys);
        if mine { known += 1 } else { other += 1 }
    });
    (other, known)
}

/// Bring up CPU `cpu`'s tables: GS base, GDT + TSS (RSP0 later, IST now),
/// the IDT (built by CPU 0), the `syscall` MSRs, `IA32_TSC_AUX`, and the
/// FP/SIMD state ring 3 will use. `AZOS_IRQ_STACK_BASE[cpu]` must be armed.
pub fn init_cpu(cpu: usize) {
    assert!(cpu < MAX_HARTS, "x86_64: CPU {cpu} >= NR_CPUS");
    // GS first (K1 L2): everything after may read `%gs:0`, the panic path of
    // the assert below included (`current_cpu_id()`). The range assert above
    // cannot fire on a secondary (`_secondary_start` parks an id past
    // NR_CPUS), and CPU 0 is in range.
    cpu::set_percpu(cpu);
    let irq_base = crate::boot::irq_stack_base(cpu);
    assert!(irq_base != 0, "x86_64: CPU {cpu} has no interrupt stack for its IST slices");
    let area = X86_64_PERCPU.0[cpu].get();

    // SAFETY: this CPU's own area, not yet loaded into any descriptor
    // register; nothing else touches it.
    unsafe {
        for k in 0..idt::IST_USED {
            let rsp = ist_stack(cpu, k);
            // The paranoid entry's GS: [rsp] = PerCpu address, [rsp+8] = 0.
            (rsp as *mut u64).write(area as u64);
            ((rsp + 8) as *mut u64).write(0);
            // IST index k+1 (1 = #DF, 2 = NMI, 3 = #MC, 4 = #DB, `idt::ist_for`; 5 = #MC's second).
            (*area).tss.ist[k] = rsp as u64;
        }
        let tss_base = (&raw const (*area).tss) as u64;
        (*area).gdt = gdt::table(tss_base);
        if isolated() {
            arm_isolation(cpu);
        }
    }

    if cpu == 0 {
        build_idt();
    }
    // SAFETY: the GDT is in this CPU's static area and never moves; its
    // layout is `gdt::table`'s. The IDT is static and complete.
    unsafe {
        cpu::load_gdt_and_tss(&raw const (*area).gdt);
        cpu::load_idt(IDT.0.get());
    }
    // After the IDT: with `DR7.GD` left set, the first access is itself a #DB.
    cpu::debug::reset_this_cpu();
    // `ltr` and the far return leave GS alone, but reassert the base: the
    // trap entry depends on it from the first interrupt on.
    cpu::set_percpu(cpu);
    cpu::enable_syscall(syscall_target());
    // The #MC gate and its IST stack are loaded: from here a machine check
    // reaches the handler instead of shutting the CPU down. Gate canary
    // `mce-cr4-canary`: left clear.
    if !cfg!(feature = "mce-cr4-canary") {
        azos_arch::ext::mce::enable_this_cpu();
    }
    // The firmware's choice of what the banks report does not stay.
    if azos_limits::X86_MCA {
        azos_arch::ext::mce::banks_on();
    }
    // IA32_TSC_AUX, which ring 3 reads with `rdtscp` and `rdpid`: this CPU's
    // number (`cpu::tsc_aux_value`). Gate canary `el0-state-canary`: not
    // written, the firmware's value (QEMU's 0) stays, and the ktest
    // `user_visible_state_is_set_on_every_cpu` sees it on every CPU but 0.
    cpu::init_tsc_aux(cpu, !cfg!(feature = "el0-state-canary") && azos_arch::cpu::features::detect().tsc_aux);
    crate::entry::x86_64::fp::init_cpu(cpu);
}

/// The IST slices of #MC's two stacks.
const CHECK_SLICES: [usize; 2] = [idt::IST_MACHINE_CHECK as usize - 1, idt::IST_CHECK_SPARE as usize - 1];

/// Which of `cpu`'s #MC stacks holds `addr`. `None`: a frame that `off_ist_entry` moved to the task's stack.
pub(crate) fn check_stack_of(cpu: usize, addr: usize) -> Option<usize> {
    let below = (crate::boot::irq_stack_base(cpu) + IRQ_STACK_SIZE).checked_sub(addr)?;
    CHECK_SLICES.iter().position(|&k| below > k * IST_STACK_SIZE && below <= (k + 1) * IST_STACK_SIZE)
}

/// Where the frame of `cpu`'s next machine check will be.
#[cfg(feature = "ktest")]
pub(crate) fn check_frame(cpu: usize) -> *mut super::super::TrapFrame {
    // SAFETY: a plain read of this CPU's own TSS.
    let gate = unsafe { (&raw const (*X86_64_PERCPU.0[cpu].get()).tss.ist[CHECK_SLICES[0]]).read_unaligned() } as usize;
    let slice = if gate == ist_gate_stack(cpu, CHECK_SLICES[1]) { CHECK_SLICES[1] } else { CHECK_SLICES[0] };
    (ist_stack(cpu, slice) - core::mem::size_of::<super::super::TrapFrame>()) as *mut _
}

/// The calling CPU's next machine check starts on its stack `which`.
pub(crate) fn next_check_stack(cpu: usize, which: usize) {
    let top = ist_gate_stack(cpu, CHECK_SLICES[which]);
    // SAFETY: a field of this CPU's own TSS, which the processor reads as it delivers and nothing else writes after `init_cpu`.
    unsafe { (&raw mut (*X86_64_PERCPU.0[cpu].get()).tss.ist[CHECK_SLICES[0]]).write_unaligned(top as u64) };
}

/// The boot CPU's half of `ArchEntry::trap_init`: arm its interrupt stack
/// (the static `boot_irq_stack`, as riscv64's `irq_stacks_arm` does), then
/// [`init_cpu`]. Interrupts stay masked; nothing is routed yet.
pub fn init_boot_cpu() {
    crate::boot::arm_irq_stack(0, crate::boot::boot_irq_stack_base());
    init_cpu(0);
}
