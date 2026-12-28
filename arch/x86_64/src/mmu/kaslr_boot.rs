// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Once, on the boot CPU, while the PC is still the image's physical address.
//! `boot.S` gave every relocated word its link address, which the boot map reaches. `relocate_image` slides them to where nothing is mapped
//! yet: nothing after it may load one, so no `panic!` here (it loads its `Location`).

use azos_arch_api::kaslr::{self as shared, Failure, SEED_HW};

use super::kaslr::{fill_image_pd, first_block, recorded_slide, set_boot_result, LAYOUT, BOOT_SEED};
use super::{set_image_slide, KERNEL_VA_OFFSET};

const P: u64 = 1;
const RW: u64 = 1 << 1;

/// CPUID.1:ECX[30] RDRAND.
fn has_rdrand() -> bool {
    // CPUID leaf 1 exists on every CPU that reaches long mode.
    core::arch::x86_64::__cpuid_count(1, 0).ecx & (1 << 30) != 0
}

/// CPUID.(7,0):EBX[18] RDSEED.
fn has_rdseed() -> bool {
    // The leaf-count check comes first; CPUID itself is always legal.
    core::arch::x86_64::__cpuid_count(0, 0).eax >= 7 && core::arch::x86_64::__cpuid_count(7, 0).ebx & (1 << 18) != 0
}

/// Up to `RETRIES + 1` tries. CF=0 means no data.
macro_rules! try_draw {
    ($insn:literal) => {{
        let mut tries = 0u32;
        let mut got = None;
        loop {
            let (v, ok): (u64, u8);
            // SAFETY: only expanded after CPUID reported the instruction.
            unsafe {
                core::arch::asm!(
                    concat!($insn, " {v}"),
                    "setc {ok}",
                    v = out(reg) v, ok = out(reg_byte) ok,
                    options(nostack, nomem),
                );
            }
            if ok != 0 {
                got = Some(v);
                break;
            }
            if tries >= azos_arch_api::entropy::RETRIES {
                break;
            }
            tries += 1;
            core::hint::spin_loop();
        }
        got
    }};
}

fn hw_word() -> Option<u64> {
    let seed = if azos_arch_api::isa::x86_64::RDSEED.allowed() && has_rdseed() { try_draw!("rdseed") } else { None };
    let rand = if azos_arch_api::isa::x86_64::RDRAND.allowed() && has_rdrand() { try_draw!("rdrand") } else { None };
    shared::mix(seed, rand)
}

/// Hang the image page directory after the relocations. `pdpt_hi` is the top 2 GiB, `pd_img` an empty directory, both physical.
///
/// # Safety
/// Boot CPU, long mode on the boot map, PC at the physical address, before the image has been slid. `pdpt_hi` and `pd_img` are the boot stage's writable tables.
pub unsafe fn boot(
    img: u64,
    img_end: u64,
    rela: u64,
    rela_end: u64,
    pdpt_hi: *mut u64,
    pd_img: *mut u64,
) -> Result<(), Failure> {
    let entropy = hw_word();
    let sources = if entropy.is_some() { SEED_HW } else { 0 };
    let bytes = img_end.wrapping_sub(img);
    let link_va = KERNEL_VA_OFFSET.wrapping_add(img);
    // Refused before the walk: the refusal's text may be reached through a relocated word.
    let plan = match shared::plan(&LAYOUT, link_va, img, bytes, entropy) {
        Ok(p) => p,
        Err(c) => return Err(Failure::Refused(c)),
    };
    // SAFETY: `rela..rela_end` lies inside the image (checked), which the boot
    // map maps writable at its physical address; nothing else runs.
    let applied =
        unsafe { shared::relocate_image(img, img_end, rela, rela_end, link_va, plan.delta, shared::R_X86_64_RELATIVE) };
    if let Err(e) = applied {
        return Err(Failure::Relocation(e));
    }
    BOOT_SEED.keep(entropy);
    if plan.bits == 0 {
        // `probe` with no seed: the image stays at its link address.
        set_boot_result(0, sources);
        return Ok(());
    }

    // 2 MiB blocks in the first GiB of the top 2 GiB. The second GiB's entry is dropped: nothing runs from it.
    let (first, pa_block) = first_block(plan.image_va, img);
    let (_, _, blocks) = shared::image_blocks(&LAYOUT, plan.image_va, img, bytes);
    // SAFETY: the caller's contract.
    unsafe {
        fill_image_pd(&mut *(pd_img as *mut [u64; 512]), first, pa_block, blocks);
        let slot = ((KERNEL_VA_OFFSET >> 30) & 511) as usize;
        pdpt_hi.add(slot).write_volatile((pd_img as u64) | P | RW);
        pdpt_hi.add(slot + 1).write_volatile(0);
        // The PC runs on the 1:1 half, which this reload does not touch.
        core::arch::asm!("mov {t}, cr3", "mov cr3, {t}", t = out(reg) _, options(nostack));
    }
    set_image_slide(recorded_slide(plan.image_va.wrapping_sub(link_va)));
    set_boot_result(plan.bits, sources);
    Ok(())
}

/// A failure prints on COM1 and stops. No kernel console exists yet.
///
/// # Safety
/// As [`boot`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn x86_64_early_kaslr(
    img: u64,
    img_end: u64,
    rela: u64,
    rela_end: u64,
    pdpt_hi: *mut u64,
    pd_img: *mut u64,
) {
    // SAFETY: this function's contract.
    if let Err(f) = unsafe { boot(img, img_end, rela, rela_end, pdpt_hi, pd_img) } {
        early_say(f.text());
        loop {
            // SAFETY: stops this CPU; interrupts are off.
            unsafe { core::arch::asm!("cli", "hlt", options(nomem, nostack)) };
        }
    }
}

fn outb(port: u16, v: u8) {
    // SAFETY: a byte to a legacy I/O port at CPL0.
    unsafe { core::arch::asm!("out dx, al", in("dx") port, in("al") v, options(nomem, nostack, preserves_flags)) };
}

fn inb(port: u16) -> u8 {
    let v: u8;
    // SAFETY: as above.
    unsafe { core::arch::asm!("in al, dx", in("dx") port, out("al") v, options(nomem, nostack, preserves_flags)) };
    v
}

/// 8N1, 115200, the same divisor boot.S uses. This runs before the console exists.
fn early_say(msg: &[u8]) {
    use crate::cpu::COM1;
    outb(COM1 + 3, 0x80);
    outb(COM1, 1);
    outb(COM1 + 1, 0);
    outb(COM1 + 3, 0x03);
    let mut i = 0usize;
    while i < msg.len() {
        // SAFETY: i < len.
        let c = unsafe { *msg.as_ptr().add(i) };
        let mut spins = 0u32;
        while inb(COM1 + 5) & 0x20 == 0 && spins < 1_000_000 {
            spins += 1;
        }
        outb(COM1, c);
        i += 1;
    }
}
