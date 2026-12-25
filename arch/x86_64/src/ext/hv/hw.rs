// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `VMRUN` does not switch FP state. The kernel is soft-float: [`with_guest_fp`] parks the task's live state and moves the guest's XSAVE area in and out.

use core::arch::{asm, global_asm};

use super::probe::{EFER_SVME, MSR_VM_HSAVE_PA};
use super::svm::GuestRegs;
use crate::cpu::{rdmsr, wrmsr, IA32_EFER};

pub fn svm_enabled_this_cpu() -> bool {
    rdmsr(IA32_EFER) & EFER_SVME != 0
}

/// `VM_CR.SVMDIS` makes this write `#GP`.
pub fn svm_enable_this_cpu(hsave_pa: u64) {
    wrmsr(IA32_EFER, rdmsr(IA32_EFER) | EFER_SVME);
    wrmsr(MSR_VM_HSAVE_PA, hsave_pa);
}

pub fn svm_disable_this_cpu() {
    wrmsr(MSR_VM_HSAVE_PA, 0);
    wrmsr(IA32_EFER, rdmsr(IA32_EFER) & !EFER_SVME);
}

// FS/GS/TR/LDTR/KernelGSBase and the syscall MSRs are not in what `VMRUN` saves.
// GIF stays clear so no interrupt runs on the guest GS. Args sit on the stack: nothing survives the guest.
global_asm!(
    ".section .text.azos_svm_run,\"ax\",@progbits",
    ".global azos_svm_run",
    ".type azos_svm_run,@function",
    "azos_svm_run:",
    "push rbp",
    "push rbx",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "push rdx",
    "push rsi",
    "push rdi",
    "mov rax, rsi",
    "vmsave rax",
    "mov rax, [rsp]",
    "vmload rax",
    "mov rax, [rsp + 16]",
    "mov rbx, [rax + 0]",
    "mov rcx, [rax + 8]",
    "mov rdx, [rax + 16]",
    "mov rsi, [rax + 24]",
    "mov rdi, [rax + 32]",
    "mov rbp, [rax + 40]",
    "mov r8,  [rax + 48]",
    "mov r9,  [rax + 56]",
    "mov r10, [rax + 64]",
    "mov r11, [rax + 72]",
    "mov r12, [rax + 80]",
    "mov r13, [rax + 88]",
    "mov r14, [rax + 96]",
    "mov r15, [rax + 104]",
    "mov rax, [rsp]",
    "vmrun rax",
    "mov rax, [rsp + 16]",
    "mov [rax + 0], rbx",
    "mov [rax + 8], rcx",
    "mov [rax + 16], rdx",
    "mov [rax + 24], rsi",
    "mov [rax + 32], rdi",
    "mov [rax + 40], rbp",
    "mov [rax + 48], r8",
    "mov [rax + 56], r9",
    "mov [rax + 64], r10",
    "mov [rax + 72], r11",
    "mov [rax + 80], r12",
    "mov [rax + 88], r13",
    "mov [rax + 96], r14",
    "mov [rax + 104], r15",
    clear_guest_gprs_after_exit!(),
    "mov rax, [rsp]",
    "vmsave rax",
    "mov rax, [rsp + 8]",
    "vmload rax",
    rsb_fill_after_exit!(),
    bhb_clear_after_exit!(),
    "add rsp, 24",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "pop rbp",
    "ret",
    ".size azos_svm_run, . - azos_svm_run",
    clear_gprs = const super::CLEAR_GPRS_ON_EXIT,
    mit_rsb = const super::RSB_ON_EXIT,
    mit_bhb = const super::BHB_ON_EXIT,
    user_mit = sym crate::ext::mitigations::X86_USER_MIT,
);

unsafe extern "C" {
    pub fn azos_svm_run(guest_vmcb_pa: u64, host_save_pa: u64, regs: *mut GuestRegs);
}

/// Enter the guest described by the VMCB at `guest_vmcb_pa` and return when
/// it exits; the exit code and information are then in that VMCB
/// (`svm::off::EXIT_CODE`, ...), the guest's general registers in `regs`.
/// `host_save_pa` is a page the host's FS/GS/TR state is parked in. A machine-check exit runs the host's #MC handler.
///
/// # Safety
/// SVM is enabled on this CPU ([`svm_enable_this_cpu`]); `guest_vmcb_pa` and
/// `host_save_pa` are physical addresses of distinct, page-aligned, owned
/// pages (the first a VMCB that passes `Vmcb::check` with every nested page
/// table it names alive); the caller does not migrate to another CPU. The
/// guest runs on the FP/SIMD registers as they are ([`with_guest_fp`]).
pub unsafe fn svm_run(guest_vmcb_pa: u64, host_save_pa: u64, regs: &mut GuestRegs) {
    // SAFETY: GIF stays clear across the stub so no handler runs on the guest GS; the VMCB is RAM in the direct map.
    let exit = unsafe {
        asm!("clgi", options(nostack));
        azos_svm_run(guest_vmcb_pa, host_save_pa, regs);
        asm!("stgi", options(nostack));
        ((guest_vmcb_pa + crate::mmu::DIRECT_MAP_BASE) as *const u64).add(super::svm::off::EXIT_CODE / 8).read_volatile()
    };
    if exit == super::svm::code::MC {
        raise_host_machine_check();
    }
}

/// A machine check the guest's run took exited instead of reaching the host's handler.
pub(super) fn raise_host_machine_check() {
    // SAFETY: vector 18 is the kernel's #MC gate on its own IST stack.
    unsafe { asm!("int 18", options(nostack)) };
}

use core::sync::atomic::{AtomicU64, Ordering};

use super::cpuid::Leaf;
use super::probe::{self, SvmCaps};
use super::vcpu::{Claim, Machine, Ran, VcpuMem, VmHost};
use crate::cpu::{self, RFLAGS_IF};
use crate::mmu::{DIRECT_MAP_BASE, DIRECT_MAP_BYTES};

static HSAVE: [AtomicU64; azos_limits::NR_CPUS] = [const { AtomicU64::new(0) }; azos_limits::NR_CPUS];

static CAPS: AtomicU64 = AtomicU64::new(u64::MAX);

pub struct Hw<'a>(pub &'a dyn VmHost);

fn xsetbv(xcr0: u64) {
    // SAFETY: CPL 0 with CR4.OSXSAVE set. `xcr0` is the host mask or a value `cpuid::xcr0_valid` accepted.
    unsafe {
        asm!("xsetbv", in("ecx") 0u32, in("eax") xcr0 as u32, in("edx") (xcr0 >> 32) as u32,
            options(nomem, nostack, preserves_flags));
    }
}

/// Runs `enter` on the vCPU's FP state and `XCR0`. The task state live on `cpu` goes to its area first, so the return
/// to ring 3 reloads it instead of handing the task the guest's registers.
///
/// # Safety
/// Interrupts are off on `cpu`, this CPU; `fp` is the vCPU's 64-aligned area of `fp::area_bytes()` bytes, holding
/// `init_area`'s image or a state saved here; `guest_xcr0` passed `cpuid::xcr0_valid`.
pub unsafe fn with_guest_fp(fp: *mut u8, guest_xcr0: u64, cpu: usize, enter: impl FnOnce()) {
    use azos_arch_api::UserFp;
    let host_xcr0 = crate::fp::xcr0();
    let live = crate::X86_64.fp_live(cpu);
    // SAFETY: `live` is this CPU's `fp_live`, a task area the switch code saves into the same way.
    unsafe {
        if live != 0 {
            crate::X86_64.fp_set_live(cpu, 0);
            crate::X86_64.fp_save(live as *mut crate::user_fp::XsaveImage);
        }
        crate::fp::restore_eager(fp);
        if guest_xcr0 != host_xcr0 {
            xsetbv(guest_xcr0);
        }
        enter();
        if guest_xcr0 != host_xcr0 {
            xsetbv(host_xcr0);
        }
        crate::fp::save_eager(fp);
        crate::X86_64.fp_scrub();
    }
}

impl Hw<'_> {
    /// The host-save page is allocated with interrupts on. The allocator never runs with them off.
    fn irqs_off_with_svm(&self) -> Option<u64> {
        for _ in 0..4 {
            let flags = cpu::rflags();
            cpu::cli();
            let me = cpu::percpu_id();
            if me >= HSAVE.len() {
                if flags & RFLAGS_IF != 0 {
                    cpu::sti();
                }
                return None;
            }
            if svm_enabled_this_cpu() {
                return Some(flags);
            }
            let pa = HSAVE[me].load(Ordering::Acquire);
            if pa != 0 {
                svm_enable_this_cpu(pa);
                return Some(flags);
            }
            if flags & RFLAGS_IF != 0 {
                cpu::sti();
            }
            let pa = self.0.alloc_pages(1)?;
            if HSAVE[me].compare_exchange(0, pa, Ordering::AcqRel, Ordering::Acquire).is_err() {
                self.0.free_pages(pa, 1);
            }
        }
        None
    }
}

impl Machine for Hw<'_> {
    fn cpu(&self) -> usize {
        // percpu-hint: the caller re-checks it after `cli` (vmrun returns Ran::Moved when the thread moved)
        cpu::percpu_id()
    }

    fn host_tsc(&self) -> u64 {
        cpu::rdtsc()
    }

    fn ticks_to_tsc(&self, ticks: u64) -> u64 {
        // A span, not an absolute conversion: subtract the base's TSC.
        let (base_tsc, base_ticks, _) = crate::timer::counter_scale();
        crate::timer::ticks_to_tsc(base_ticks.saturating_add(ticks)).wrapping_sub(base_tsc)
    }

    /// Leaf `0xD` subleaf 0 is cut to the kernel `XCR0`. The guest FP area is the host's size.
    fn host_cpuid(&self, leaf: u32, sub: u32) -> Leaf {
        let (eax, ebx, ecx, edx) = crate::firmware::platform::cpuid(leaf, sub);
        if leaf == 0xD && sub == 0 {
            let mask = crate::fp::xcr0();
            return Leaf { eax: eax & mask as u32, ebx, ecx, edx: edx & (mask >> 32) as u32 };
        }
        Leaf { eax, ebx, ecx, edx }
    }

    fn svm_caps(&self) -> SvmCaps {
        let c = CAPS.load(Ordering::Relaxed);
        if c != u64::MAX {
            return SvmCaps { nasid: c as u32, nrips: c >> 32 & 1 != 0, flush_by_asid: c >> 33 & 1 != 0, ..SvmCaps::default() };
        }
        let caps = probe::svm_caps_now();
        CAPS.store(caps.nasid as u64 | (caps.nrips as u64) << 32 | (caps.flush_by_asid as u64) << 33, Ordering::Relaxed);
        caps
    }

    fn fp_bytes(&self) -> usize {
        crate::fp::area_bytes()
    }

    fn read_phys(&self, pa: u64, buf: &mut [u8]) -> bool {
        let Some(end) = pa.checked_add(buf.len() as u64) else { return false };
        if end > DIRECT_MAP_BYTES {
            return false;
        }
        // SAFETY: inside the direct map, which maps RAM. The caller names a guest frame.
        unsafe { core::ptr::copy_nonoverlapping((pa + DIRECT_MAP_BASE) as *const u8, buf.as_mut_ptr(), buf.len()) };
        true
    }

    fn map(&self, pa: u64) -> *mut u8 {
        (pa + DIRECT_MAP_BASE) as *mut u8
    }

    fn vmrun(&mut self, v: &mut VcpuMem, fp: *mut u8, guest_xcr0: u64, cpu: usize, claim: &Claim) -> Ran {
        let Some(flags) = self.irqs_off_with_svm() else { return Ran::NoSvm };
        // percpu-hint: compared after `cli` (irqs_off_with_svm): a move is Ran::Moved
        if cpu::percpu_id() != cpu {
            if flags & RFLAGS_IF != 0 {
                cpu::sti();
            }
            return Ran::Moved;
        }
        let (vmcb_pa, save_pa) = (v.vmcb_pa(), v.host_save_pa());
        // SAFETY: interrupts are off on a CPU with SVM enabled; `fp` is the
        // vCPU's own area (it follows the page-aligned `VcpuMem`); both pages
        // are owned and distinct; the thread does not migrate with interrupts off.
        unsafe {
            with_guest_fp(fp, guest_xcr0, cpu, || {
                claim.enter(v, cpu);
                svm_run(vmcb_pa, save_pa, &mut v.run.regs);
                claim.leave_saving(&mut v.run.dr, cpu);
            });
        }
        if flags & RFLAGS_IF != 0 {
            cpu::sti();
        }
        Ran::Done
    }
}
