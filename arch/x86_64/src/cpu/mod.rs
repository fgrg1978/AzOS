// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel GS base is this CPU's [`PerCpu`]. The id is the first word: `mov %gs:0`.
//! `swapgs` exchanges it with `IA32_KERNEL_GS_BASE`. Entry code looks at the saved CS, never at the GS base currently loaded.

pub mod features;

pub mod guards;

pub mod idle;

pub mod cfi;

pub mod shstk;

pub mod debug;

pub mod pstate;

pub mod ucode;

pub mod errata;

use crate::trap::gdt::{Tss, GDT_ENTRIES};
use crate::trap::idt::IST_USED;
use azos_arch_api::PAGE_SIZE;

/// As `mmu::isolate::BUILT`, which the host tests of this file do not have.
const ISOLATE: bool = azos_arch_api::isa::x86_64::ISOLATE_KERNEL.allowed();

/// Entry stacks of a CPU: ring 3's traps, then one for each IST stack. A frame is on one only while the entry and the exit code changes CR3.
/// None in a kernel built without `X86_ISOLATE_KERNEL`.
pub const ENTRY_STACKS: usize = if ISOLATE { 1 + IST_USED } else { 0 };
/// Ring 3's `iretq` frame, one saved register, and below them the frame of a #GP at that `iretq`.
pub const ENTRY_STACK_BYTES: usize = 256;
/// Above the first frame of an IST entry stack: the address of this [`PerCpu`], then the number of the IST stack, from 1.
pub const ENTRY_IST_TOP: usize = 16;

#[repr(C, align(16))]
pub struct EntryStack(pub [u64; ENTRY_STACK_BYTES / 8]);

/// What [`PerCpu`] keeps to itself, up to the page ring 3's root maps.
const HIDDEN_BYTES: usize = 8 * 8;
const HIDDEN_PAD: usize = if ISOLATE { PAGE_SIZE - HIDDEN_BYTES - 8 * IST_USED } else { 0 };
const ENTRY_WORDS: usize = if ISOLATE { 2 } else { 0 };
const ENTRY_USED: usize = ENTRY_STACKS * ENTRY_STACK_BYTES + 8 * ENTRY_WORDS + 8 * GDT_ENTRIES + core::mem::size_of::<Tss>();
const TAIL_PAD: usize = if ISOLATE { ENTRY_USED.next_multiple_of(PAGE_SIZE) - ENTRY_USED } else { 0 };

/// With the kernel isolated the first page is the kernel's alone, and the rest ([`PERCPU_ENTRY`] on) stays mapped while ring 3 runs, on every CPU.
#[repr(C, align(64))]
pub struct PerCpu {
    /// At offset 0, so `mov %gs:0` reads it.
    pub cpu_id: u64,
    /// Address of this block, for code that has only GS.
    pub self_ptr: u64,
    pub kernel_rsp: u64,
    pub user_rsp: u64,
    pub fp_live: u64,
    /// `mmu::isolate::cr3_flip` once ring 3 runs on roots of its own. 0: it does not.
    pub cr3_flip: u64,
    /// Padding so `gdt` stays 64-byte aligned. The live CR3 is `tlb::AZOS_HART_CR3`, not a field here.
    pub _reserved: [u64; 2],
    /// Where a frame on an IST entry stack goes: the first RSP of each IST stack.
    pub ist: [u64; if ISOLATE { IST_USED } else { 0 }],
    _hidden: [u8; HIDDEN_PAD],
    /// First in the mapped part: one that overflows meets a page ring 3's root has not.
    pub entry_stacks: [EntryStack; ENTRY_STACKS],
    /// `cr3_flip` again, and ring 3's RSP while `syscall` has no stack.
    pub entry_words: [u64; ENTRY_WORDS],
    pub gdt: [u64; GDT_ENTRIES],
    pub tss: Tss,
    _tail: [u8; TAIL_PAD],
}

impl PerCpu {
    pub const fn new() -> Self {
        PerCpu {
            cpu_id: 0,
            self_ptr: 0,
            kernel_rsp: 0,
            user_rsp: 0,
            fp_live: 0,
            cr3_flip: 0,
            _reserved: [0; 2],
            ist: [0; if ISOLATE { IST_USED } else { 0 }],
            _hidden: [0; HIDDEN_PAD],
            entry_stacks: [const { EntryStack([0; ENTRY_STACK_BYTES / 8]) }; ENTRY_STACKS],
            entry_words: [0; ENTRY_WORDS],
            gdt: [0; GDT_ENTRIES],
            tss: Tss::new(),
            _tail: [0; TAIL_PAD],
        }
    }
}

impl Default for PerCpu {
    fn default() -> Self {
        Self::new()
    }
}

pub const PERCPU_CPU_ID: usize = core::mem::offset_of!(PerCpu, cpu_id);
pub const PERCPU_KERNEL_RSP: usize = core::mem::offset_of!(PerCpu, kernel_rsp);
pub const PERCPU_USER_RSP: usize = core::mem::offset_of!(PerCpu, user_rsp);
pub const PERCPU_FP_LIVE: usize = core::mem::offset_of!(PerCpu, fp_live);
pub const PERCPU_TSS_RSP0: usize = core::mem::offset_of!(PerCpu, tss) + crate::trap::gdt::TSS_RSP0;

pub const PERCPU_SELF: usize = core::mem::offset_of!(PerCpu, self_ptr);
pub const PERCPU_CR3_FLIP: usize = core::mem::offset_of!(PerCpu, cr3_flip);
pub const PERCPU_IST: usize = core::mem::offset_of!(PerCpu, ist);
/// The part ring 3's root maps, to the end of the area.
pub const PERCPU_ENTRY: usize = core::mem::offset_of!(PerCpu, entry_stacks);
pub const PERCPU_ENTRY_FLIP: usize = core::mem::offset_of!(PerCpu, entry_words);
pub const PERCPU_ENTRY_RSP: usize = PERCPU_ENTRY_FLIP + 8;

/// The byte past entry stack `k`.
pub const fn entry_stack_end(k: usize) -> usize {
    PERCPU_ENTRY + (k + 1) * ENTRY_STACK_BYTES
}

const _: () = assert!(!ISOLATE || (PERCPU_ENTRY == PAGE_SIZE && core::mem::size_of::<PerCpu>() % PAGE_SIZE == 0),
    "ring 3's root maps whole pages: nothing the kernel keeps may share one");
const _: () = assert!(PERCPU_CPU_ID == 0, "hart_id is `mov %gs:0`");
const _: () = assert!(core::mem::offset_of!(PerCpu, gdt) % 8 == 0);

pub const IA32_EFER: u32 = 0xC000_0080;
pub const IA32_STAR: u32 = 0xC000_0081;
pub const IA32_LSTAR: u32 = 0xC000_0082;
pub const IA32_FMASK: u32 = 0xC000_0084;
pub const IA32_FS_BASE: u32 = 0xC000_0100;
pub const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;
/// Value `rdtscp` returns in ECX, and the value `rdpid` returns. With neither instruction, the MSR raises #GP.
pub const IA32_TSC_AUX: u32 = 0xC000_0103;

pub const EFER_SCE: u64 = 1 << 0;

pub const RFLAGS_IF: u64 = 1 << 9;
pub const RFLAGS_TF: u64 = 1 << 8;
pub const RFLAGS_DF: u64 = 1 << 10;
pub const RFLAGS_IOPL: u64 = 3 << 12;
pub const RFLAGS_NT: u64 = 1 << 14;
pub const RFLAGS_RF: u64 = 1 << 16;
pub const RFLAGS_AC: u64 = 1 << 18;
/// Bit 1 of RFLAGS reads as 1.
pub const RFLAGS_FIXED: u64 = 1 << 1;

/// IF stays masked across entry. TF is cleared so a single-step cannot trap the first instruction. DF matches the C ABI.
/// AC is cleared so ring 3 cannot open the SMAP window. NT, IOPL and RF stay out of ring 0.
pub const SYSCALL_RFLAGS_MASK: u64 =
    RFLAGS_IF | RFLAGS_TF | RFLAGS_DF | RFLAGS_IOPL | RFLAGS_NT | RFLAGS_RF | RFLAGS_AC;

pub const USER_RFLAGS_INIT: u64 = RFLAGS_IF | RFLAGS_FIXED;

/// Bits 63:47 are equal. On Intel, `sysretq` to a non-canonical RIP faults in ring 0 after the user RSP is already loaded (CVE-2012-0217).
pub const fn is_canonical_user(va: u64) -> bool {
    va < (1 << 47)
}

#[cfg(target_arch = "x86_64")]
unsafe extern "C" {
    static X86_64_PERCPU: PerCpu;
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn percpu_id() -> usize {
    let id: usize;
    // SAFETY: the kernel GS base is this CPU's `PerCpu` from boot.S on (and in the kernel half of every swapgs pair); its first word is the id.
    unsafe {
        core::arch::asm!("mov {}, qword ptr gs:[0]", out(reg) id,
            options(nostack, readonly, preserves_flags));
    }
    id
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn percpu_area(id: usize) -> *mut PerCpu {
    // SAFETY: only the address is formed; the array has NR_CPUS elements and callers pass a CPU id below it.
    unsafe { ((&raw const X86_64_PERCPU) as *mut PerCpu).add(id) }
}

#[cfg(target_arch = "x86_64")]
pub fn set_percpu(id: usize) {
    let area = percpu_area(id);
    // SAFETY: the area belongs to the calling CPU (boot and secondary bring-up, before anything else reads it here); plain stores.
    unsafe {
        (&raw mut (*area).cpu_id).write_volatile(id as u64);
        (&raw mut (*area).self_ptr).write_volatile(area as u64);
    }
    wrmsr(IA32_GS_BASE, area as u64);
}

/// `lldt` of a null selector. While an LDT is loaded, a DPL-3 FS or GS selector can name a base other than 0.
/// FS and GS are not reloaded: loading a selector resets their bases.
///
/// # Safety
/// `gdt` must stay mapped and unchanged for as long as the CPU runs, and
/// must have this module's layout ([`crate::trap::gdt::table`]).
#[cfg(target_arch = "x86_64")]
pub unsafe fn load_gdt_and_tss(gdt: *const [u64; GDT_ENTRIES]) {
    use crate::trap::gdt::{DescriptorPointer, KERNEL_CS, KERNEL_DS, TSS_SEL};
    let ptr = DescriptorPointer { limit: (core::mem::size_of::<[u64; GDT_ENTRIES]>() - 1) as u16, base: gdt as u64 };
    // SAFETY: per the caller; the far return reloads CS with the same kernel code selector boot.S used, so execution continues here.
    unsafe {
        core::arch::asm!(
            "lgdt [{ptr}]",
            "push {cs}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov ds, {ds:x}",
            "mov es, {ds:x}",
            "mov ss, {ds:x}",
            "ltr {tss:x}",
            "lldt {null:x}",
            ptr = in(reg) &ptr,
            null = in(reg) 0u64,
            cs = in(reg) KERNEL_CS as u64,
            ds = in(reg) KERNEL_DS as u64,
            tss = in(reg) TSS_SEL as u64,
            tmp = out(reg) _,
        );
    }
}

/// Reload `TR` from `gdt`, using the descriptor's full limit. `ltr` refuses a busy descriptor, so the busy bit is cleared first.
///
/// # Safety
/// `gdt` is the calling CPU's live GDT, loaded by [`load_gdt_and_tss`]; interrupts are off.
#[cfg(target_arch = "x86_64")]
pub unsafe fn reload_tr(gdt: *mut [u64; GDT_ENTRIES]) {
    use crate::trap::gdt::{TSS_BUSY, TSS_SEL};
    // SAFETY: per the caller; the slot is the TSS descriptor `load_gdt_and_tss` loaded.
    unsafe {
        *(gdt as *mut u64).add(TSS_SEL as usize / 8) &= !TSS_BUSY;
        core::arch::asm!("ltr {0:x}", in(reg) TSS_SEL as u64, options(nostack, preserves_flags));
    }
}

/// # Safety
/// `idt` must stay mapped and valid for as long as the CPU runs.
#[cfg(target_arch = "x86_64")]
pub unsafe fn load_idt(idt: *const [[u64; 2]; crate::trap::idt::VECTORS]) {
    let ptr = crate::trap::gdt::DescriptorPointer {
        limit: (core::mem::size_of::<[[u64; 2]; crate::trap::idt::VECTORS]>() - 1) as u16,
        base: idt as u64,
    };
    // SAFETY: per the caller.
    unsafe { core::arch::asm!("lidt [{}]", in(reg) &ptr, options(readonly, nostack, preserves_flags)) };
}

/// Zero FS base: firmware's value is nobody's, and a CPU that has run no task must hold 0.
#[cfg(target_arch = "x86_64")]
pub fn enable_syscall(entry: u64) {
    wrmsr(IA32_STAR, crate::trap::gdt::STAR);
    wrmsr(IA32_LSTAR, entry);
    wrmsr(IA32_FMASK, SYSCALL_RFLAGS_MASK);
    wrmsr(IA32_KERNEL_GS_BASE, 0);
    wrmsr(IA32_FS_BASE, 0);
    wrmsr(IA32_EFER, rdmsr(IA32_EFER) | EFER_SCE);
}

/// Only the low 12 bits are stored. No NUMA node sits above them.
pub const fn tsc_aux_value(cpu: usize) -> u64 {
    cpu as u64
}
const _: () = assert!(azos_limits::NR_CPUS <= 1 << 12, "a CPU number must fit Linux's 12-bit TSC_AUX field");

#[cfg(target_arch = "x86_64")]
pub fn init_tsc_aux(cpu: usize, present: bool) {
    if present {
        wrmsr(IA32_TSC_AUX, tsc_aux_value(cpu));
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn read_cr3() -> u64 {
    let v: u64;
    // SAFETY: reading CR3 at CPL0 has no side effect.
    unsafe { core::arch::asm!("mov {}, cr3", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn read_cr2() -> u64 {
    let v: u64;
    // SAFETY: reading CR2 at CPL0 has no side effect.
    unsafe { core::arch::asm!("mov {}, cr2", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

pub const IA32_GS_BASE: u32 = 0xC000_0101;
/// QEMU's debug-exit device. A real PC does not implement it at this port.
pub const DEBUG_EXIT_PORT: u16 = 0xF4;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn qemu_debug_exit(v: u32) {
    if azos_limits::X86_QEMU_DEBUG_EXIT && crate::firmware::platform::cpuid(1, 0).2 & (1 << 31) != 0 {
        outl(DEBUG_EXIT_PORT, v);
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: reading an architectural MSR at CPL0.
    unsafe { core::arch::asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) };
    ((hi as u64) << 32) | lo as u64
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) fn wrmsr(msr: u32, v: u64) {
    // SAFETY: writing an architectural MSR at CPL0. Not `nomem`: an MSR such as IA32_PKRS, PAT or GS_BASE changes what the accesses around it mean.
    unsafe { core::arch::asm!("wrmsr", in("ecx") msr, in("eax") v as u32, in("edx") (v >> 32) as u32, options(nostack, preserves_flags)) };
}

/// The MSRs code outside this crate may write: performance requests (IA32_PM_ENABLE, IA32_HWP_REQUEST, AMD CPPC enable and
/// request) and the status, address and misc words of the machine-check banks with IA32_MCG_STATUS. Translation, the
/// system-call entry, segment bases, PAT, protection keys, the APIC and a bank's control are not among them.
pub const fn msr_writable_outside(msr: u32) -> bool {
    const MC0_CTL: u32 = 0x400;
    matches!(msr, 0x770 | 0x774 | 0xC001_02B1 | 0xC001_02B3 | 0x17A)
        || (msr > MC0_CTL && msr < MC0_CTL + 4 * crate::ext::mce::MAX_BANKS && msr % 4 != 0)
}

/// `false`, and nothing written, for an MSR [`msr_writable_outside`] does not list.
#[cfg(target_arch = "x86_64")]
pub fn wrmsr_listed(msr: u32, v: u64) -> bool {
    if !msr_writable_outside(msr) {
        return false;
    }
    wrmsr(msr, v);
    true
}

/// A user GS base that is not a canonical user address becomes 0: `swapgs` would hand ring 3 a base that faults or names the kernel half.
pub const fn user_gs_base_word(v: u64) -> u64 {
    if is_canonical_user(v) { v } else { 0 }
}

/// The GS base ring 3 gets at its next `swapgs`. Kernel code runs with its own base loaded, so this is the user's word.
#[cfg(target_arch = "x86_64")]
pub fn set_user_gs_base(v: u64) {
    wrmsr(IA32_KERNEL_GS_BASE, user_gs_base_word(v));
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn rdtsc() -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: rdtsc has no side effect.
    unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) };
    ((hi as u64) << 32) | lo as u64
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn rflags() -> u64 {
    let f: u64;
    // SAFETY: reads RFLAGS through the stack.
    unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) f, options(nomem, preserves_flags)) };
    f
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn cli() {
    // A compiler barrier (no `nomem`): no memory access may move across an interrupt-mask change. The `irq-nomem-canary` arm exists only
    // for the gate's `irq order` canary.
    // SAFETY: masks maskable interrupts.
    #[cfg(not(feature = "irq-nomem-canary"))]
    unsafe { core::arch::asm!("cli", options(nostack)) };
    // SAFETY: as above.
    #[cfg(feature = "irq-nomem-canary")]
    unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn sti() {
    // SAFETY: unmasks maskable interrupts. A barrier, as `cli`.
    #[cfg(not(feature = "irq-nomem-canary"))]
    unsafe { core::arch::asm!("sti", options(nostack)) };
    // SAFETY: as above.
    #[cfg(feature = "irq-nomem-canary")]
    unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn hlt() {
    // SAFETY: waits for the next interrupt (forever with IF clear).
    unsafe { core::arch::asm!("hlt", options(nomem, nostack, preserves_flags)) };
}

pub const COM1: u16 = 0x3F8;

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn outb(port: u16, v: u8) {
    // SAFETY: a port write; callers name the device's port.
    unsafe { core::arch::asm!("out dx, al", in("dx") port, in("al") v, options(nomem, nostack, preserves_flags)) };
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn inb(port: u16) -> u8 {
    let v: u8;
    // SAFETY: a port read; callers name the device's port.
    unsafe { core::arch::asm!("in al, dx", in("dx") port, out("al") v, options(nomem, nostack, preserves_flags)) };
    v
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn outw(port: u16, v: u16) {
    // SAFETY: a port write; callers name the device's port.
    unsafe { core::arch::asm!("out dx, ax", in("dx") port, in("ax") v, options(nomem, nostack, preserves_flags)) };
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn inw(port: u16) -> u16 {
    let v: u16;
    // SAFETY: a port read; callers name the device's port.
    unsafe { core::arch::asm!("in ax, dx", in("dx") port, out("ax") v, options(nomem, nostack, preserves_flags)) };
    v
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn outl(port: u16, v: u32) {
    // SAFETY: a port write; callers name the device's port.
    unsafe { core::arch::asm!("out dx, eax", in("dx") port, in("eax") v, options(nomem, nostack, preserves_flags)) };
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn inl(port: u16) -> u32 {
    let v: u32;
    // SAFETY: a port read; callers name the device's port.
    unsafe { core::arch::asm!("in eax, dx", in("dx") port, out("eax") v, options(nomem, nostack, preserves_flags)) };
    v
}

#[cfg(target_arch = "x86_64")]
pub fn halt_forever() -> ! {
    loop {
        cli();
        hlt();
    }
}

/// Load an empty IDT and raise an exception. The CPU cannot deliver it, nor the #DF that follows.
#[cfg(target_arch = "x86_64")]
pub fn triple_fault() -> ! {
    let idtr = [0u16; 5];
    // SAFETY: the end of this machine's life; nothing runs after the `int3`.
    unsafe { core::arch::asm!("lidt [{}]", "int3", in(reg) idtr.as_ptr(), options(nostack)) };
    halt_forever()
}

/// Only 0 is known to stick: a null selector zeroes the base on Intel (and QEMU) and leaves it on AMD (`X86_BUG_NULL_SEG`).
pub const fn fs_base_to_load(prev: u64, next: u64) -> Option<u64> {
    if prev == 0 && next == 0 { None } else { Some(next) }
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn user_selectors() -> u32 {
    let (fs, gs): (u16, u16);
    // SAFETY: reading segment selectors has no side effect.
    unsafe { core::arch::asm!("mov {0:x}, fs", "mov {1:x}, gs", out(reg) fs, out(reg) gs, options(nomem, nostack, preserves_flags)) };
    fs as u32 | (gs as u32) << 16
}

/// Interrupts stay off. GS is loaded between two `swapgs`, so a null load clears the user's base, not the kernel's.
#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
pub fn null_user_selectors() {
    // SAFETY: per the doc; the caller has interrupts off.
    unsafe {
        core::arch::asm!("mov fs, {0:x}", "swapgs", "mov gs, {0:x}", "swapgs",
            in(reg) 0u64, options(nomem, nostack, preserves_flags))
    };
}

/// The canonical lower half under both 4- and 5-level paging. A non-canonical value `#GP`s on `wrmsr` of `IA32_FS_BASE`.
pub const fn is_user_tls_base(base: u64) -> bool {
    base < (1 << 47)
}
