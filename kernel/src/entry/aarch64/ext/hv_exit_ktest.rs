// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A guest whose general registers hold a pattern stops at its first instruction, an `HVC`; the host stores x0-x30 the
//! instruction after the entry's `HVC` returns. The guest runs the kernel's own text with its MMU and stage 2 off.
//! Canary `a64-guest-exit-canary`: not ok.

use azos_arch::cpu::features::read_id_regs;
use azos_arch::ext::hv::{self, world};
use azos_arch_api::Interrupts;
use azos_mm::{addr, pmm};
use core::mem::size_of;

const PATTERN: u64 = 0xa5a5_5a5a_0bad_f000;
/// No VM holds it while the tests run, and the host is 0.
const VMID: u16 = 255;
const EC_HVC64: u64 = 0x16;

const fn pattern(r: usize) -> u64 {
    PATTERN + r as u64
}

core::arch::global_asm!(
    ".pushsection .text.a64_hv_exit_probe, \"ax\"",
    ".balign 4",
    ".globl a64_hv_exit_guest",
    "a64_hv_exit_guest:",
    "    hvc     #0",
    "    b       a64_hv_exit_guest",
    // a64_hv_exit_probe(x0 = the block's physical address, x1 = &mut [u64; 31]).
    ".globl a64_hv_exit_probe",
    "a64_hv_exit_probe:",
    "    stp     x29, x30, [sp, #-112]!",
    "    stp     x27, x28, [sp, #16]",
    "    stp     x25, x26, [sp, #32]",
    "    stp     x23, x24, [sp, #48]",
    "    stp     x21, x22, [sp, #64]",
    "    stp     x19, x20, [sp, #80]",
    "    stp     x18, x1, [sp, #96]",
    "    mov     x1, x0",
    "    movz    x0, #{enter_hi}, lsl #16",
    "    movk    x0, #{enter_lo}",
    "    hvc     #0",
    "    stp     x0, x1, [sp, #-16]!",
    "    ldr     x0, [sp, #120]",
    "    stp     x2, x3, [x0, #16]",
    "    stp     x4, x5, [x0, #32]",
    "    stp     x6, x7, [x0, #48]",
    "    stp     x8, x9, [x0, #64]",
    "    stp     x10, x11, [x0, #80]",
    "    stp     x12, x13, [x0, #96]",
    "    stp     x14, x15, [x0, #112]",
    "    stp     x16, x17, [x0, #128]",
    "    stp     x18, x19, [x0, #144]",
    "    stp     x20, x21, [x0, #160]",
    "    stp     x22, x23, [x0, #176]",
    "    stp     x24, x25, [x0, #192]",
    "    stp     x26, x27, [x0, #208]",
    "    stp     x28, x29, [x0, #224]",
    "    str     x30, [x0, #240]",
    "    ldp     x1, x2, [sp], #16",
    "    stp     x1, x2, [x0]",
    "    movz    x0, #{flush_hi}, lsl #16",
    "    movk    x0, #{flush_lo}",
    "    mov     x1, #{vmid}",
    "    hvc     #0",
    "    ldr     x18, [sp, #96]",
    "    ldp     x19, x20, [sp, #80]",
    "    ldp     x21, x22, [sp, #64]",
    "    ldp     x23, x24, [sp, #48]",
    "    ldp     x25, x26, [sp, #32]",
    "    ldp     x27, x28, [sp, #16]",
    "    ldp     x29, x30, [sp], #112",
    "    ret",
    ".popsection",
    enter_hi = const (hv::HVC_ENTER >> 16) as u16,
    enter_lo = const (hv::HVC_ENTER & 0xFFFF) as u16,
    flush_hi = const (hv::HVC_FLUSH >> 16) as u16,
    flush_lo = const (hv::HVC_FLUSH & 0xFFFF) as u16,
    vmid = const VMID,
);

unsafe extern "C" {
    fn a64_hv_exit_guest();
    fn a64_hv_exit_probe(block_pa: u64, out: *mut [u64; 31]);
}

azos_ktest::ktest_late! {
    fn a64_guest_exit_hides_guest_regs() {
        let id = read_id_regs();
        if hv::probe().is_none() || !world::gic_v3_sysregs(id.pfr0) {
            return azos_ktest::skip!("needs an EL2 the boot kept and a GICv3 CPU interface");
        }
        let entry_pc = azos_arch::mmu::kaslr::kva_to_pa(a64_hv_exit_guest as *const () as u64);
        let page = pmm::alloc_page().map_err(|_| "no frame")?;
        let block = addr::phys_to_virt(page.as_usize()) as *mut world::Block;
        let mut seen = [0u64; 31];
        let irq = azos_arch::ARCH.disable_all();
        let bhb = azos_arch::ext::mitigations::guest_exit_word();
        let mut stop = None;
        if let Some(bhb) = bhb {
            // SAFETY: a zeroed frame this test holds, larger than the block, of which every bit pattern is a value. EL2 is resident and
            // interrupts stay off, so the state the stub saves and puts back is this CPU's. The guest runs one `HVC` of the kernel's
            // text. The stub reads and writes the block by its physical address, so the cache lets go of it on both sides.
            unsafe {
                let b = &mut *block;
                b.start(&world::Start {
                    vcpu: 0,
                    entry_pc,
                    entry_arg: 0,
                    vttbr: (VMID as u64) << 48,
                    vtcr: 1 << 31,
                    cntvoff: 0,
                    nlr: 1,
                    prebits: 4,
                    features: world::features_from_ids(id.isar1, id.isar2, id.pfr0, id.pfr1),
                });
                // No stage 2, and no interrupt routed to EL2: one that is pending stays so, masked, until the host is back.
                b.hcr = world::hcr::HOST;
                b.bhb = bhb;
                for (r, g) in b.gpr[..seen.len()].iter_mut().enumerate() {
                    *g = pattern(r);
                }
                azos_arch::cache::dcache_clean_and_invalidate(block as usize, size_of::<world::Block>());
                a64_hv_exit_probe(page.as_usize() as u64, &mut seen);
                azos_arch::cache::dcache_clean_and_invalidate(block as usize, size_of::<world::Block>());
                stop = Some(((*block).esr, (*block).gpr));
            }
        }
        azos_arch::ARCH.restore(irq);
        pmm::free_page(page);
        let Some((esr, gpr)) = stop else {
            return Err("this CPU has no word for its guest exits, so no guest may run on it");
        };
        if esr >> 26 & 0x3f != EC_HVC64 {
            return Err("the guest did not stop at its HVC");
        }
        if (0..seen.len()).any(|r| gpr[r] != pattern(r)) {
            return Err("the exit did not save the guest's registers");
        }
        if seen.iter().any(|&v| (0..seen.len()).any(|r| v == pattern(r))) {
            return Err("a guest register reached the host after the exit");
        }
        Ok(())
    }
}
