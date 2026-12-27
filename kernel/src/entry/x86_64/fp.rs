// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One XSAVE area per task. Save and scrub when a switch leaves it live, restore on the way back to ring 3. Never a #NM (LazyFP).
//! The kernel is soft-float, so nothing touches the registers between those points.

use core::sync::atomic::{AtomicU64, Ordering};

use azos_arch::cpu::cfi;
use azos_arch::fp;
use azos_arch::ARCH;
use azos_arch::user_fp::{build_initial_image, XsaveImage, AREA_BYTES};
use azos_sched::fp::USER_FP;

pub static RESTORES: AtomicU64 = AtomicU64::new(0);

struct IrqMask(azos_arch::InterruptState);
impl IrqMask {
    fn new() -> Self {
        use azos_arch::Interrupts;
        IrqMask(azos_arch::ARCH.disable_all())
    }
}
impl Drop for IrqMask {
    fn drop(&mut self) {
        use azos_arch::Interrupts;
        azos_arch::ARCH.restore(self.0);
    }
}

fn cpu() -> usize {
    azos_arch::cpu::percpu_id()
}

fn current() -> Option<(usize, u32)> {
    azos_sched::current_task_slot()
}

pub fn init_cpu(cpu: usize) {
    use azos_arch_api::isa::x86_64 as p;
    let allowed = fp::allowed_xcr0(p::XSAVE.allowed(), p::AVX.allowed(), p::AVX512F.allowed());
    match fp::init_cpu(AREA_BYTES, allowed, p::XSAVEOPT.allowed(), cpu == 0) {
        Ok(mode) if cpu == 0 => azos_records::kprintln!(
            "[FPU] {:?}, XCR0 {:#x}, {} of {} B per task (X86_XSAVE_AREA_BYTES)",
            mode, fp::xcr0(), fp::area_bytes(), AREA_BYTES),
        Ok(_) => {}
        Err(e) => panic!("x86_64: FP/SIMD state cannot be saved: {e:?}"),
    }
    if cpu == 0 {
        build_initial_image();
    }
}

/// `context_switch` with a state live here. `old` null: the slot was freed, so nothing is written to its area.
#[unsafe(no_mangle)]
pub extern "C" fn x86_64_fp_release(old: *const u8) {
    // SAFETY: the switch runs with interrupts masked; the live area is the leaving task's.
    unsafe { USER_FP.release(&ARCH, cpu(), !old.is_null()) };
}

#[unsafe(no_mangle)]
pub extern "C" fn x86_64_fp_restore() {
    // SAFETY: the caller's `cli`; the task running on this CPU.
    if unsafe { USER_FP.make_live(&ARCH, cpu(), current(), 0) } {
        RESTORES.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn discard_current() {
    let _m = IrqMask::new();
    // SAFETY: IRQs masked.
    unsafe { USER_FP.discard(&ARCH, cpu(), current()) };
}

/// The current task enters a fresh image at `entry` of the space `root` (a CR3 word), with no state of the last one.
pub fn start_image(root: u64, entry: u64) {
    discard_current();
    if azos_limits::X86_CET_USER_SHSTK {
        super::ext::shstk::forget();
    }
    hold_to_marks(root, entry);
}

/// The first entry into ring 3 of a spawned image, a thread or a forked child, after [`adopt`] of `state`. A thread of an image that
/// is held to its marks inherits the check with the state; its shadow stack cannot be its creator's.
pub fn start_child(root: u64, entry: u64, state: &[u8; AREA_BYTES]) {
    let word = azos_arch::user_fp::cfi_word_of(state);
    if word == 0 {
        hold_to_marks(root, entry);
    } else if word & cfi::U_CET_SHSTK != 0 {
        own_words(root, word, true);
    }
}

/// An image the loader marked is held to its landing pads from here on, and keeps a shadow stack when it asks for one, with every
/// thread it makes. A foreign program is not: the mark is its loader's, and what that maps later may have none.
///
/// Canary `canary=x86-user-ibt-off`: the mark is not acted on.
fn hold_to_marks(root: u64, entry: u64) {
    use azos_arch_api::Mmu;
    if !cfi::user_ibt() || azos_sched::scheduler::current_is_foreign() || canary!("x86-user-ibt-off") {
        return;
    }
    let leaf = azos_mm::vmm::running_leaf(azos_arch::mmu::phys_addr(root), entry as usize);
    let Some(text) = leaf.map(|word| ARCH.pte_perms(word)).filter(|p| p.guarded) else { return };
    own_words(root, cfi::U_CET_PADS, text.dirty && cfi::user_shadow_stack());
}

/// Give the current task `word`, and a shadow stack of its own. One that gets none ends here: it was promised the check.
fn own_words(root: u64, word: u64, shadow: bool) {
    let words = if shadow {
        let Some(ssp) = super::ext::shstk::take(azos_arch::mmu::phys_addr(root)) else {
            azos_records::kwarn!("[CFI] tid {}: no page for its shadow stack", azos_sched::current_task_tid());
            crate::trap::kernel::end_task(azos_abi::exit_note::ExitNote::Limit(azos_abi::exit_note::LimitKind::Pages).code())
        };
        [word | cfi::U_CET_SHSTK, ssp]
    } else {
        [word, 0]
    };
    let _m = IrqMask::new();
    // SAFETY: IRQs masked. The words are this task's from here, and a switch saves them.
    unsafe { USER_FP.make_live(&ARCH, cpu(), current(), 0) };
    cfi::load_user_words(words);
}

pub fn snapshot_current(out: &mut [u8; AREA_BYTES]) {
    // `ForkRegs::fp` sits at offset 0 of an align(64) struct.
    debug_assert!(out.as_ptr() as usize % 64 == 0);
    // SAFETY: `XsaveImage` is `[u8; AREA_BYTES]` at 64-byte alignment, which `out` has there.
    let img = unsafe { &mut *(out.as_mut_ptr() as *mut XsaveImage) };
    // Runtime canary: the child starts from the initial image instead.
    if canary!("x86-fork-fp-skip") {
        fp::init_area(&mut img.0);
        return;
    }
    let _m = IrqMask::new();
    // SAFETY: IRQs masked.
    unsafe { USER_FP.snapshot(&ARCH, cpu(), current(), false, img) };
}

pub fn adopt(state: &[u8; AREA_BYTES]) {
    let _m = IrqMask::new();
    debug_assert!(state.as_ptr() as usize % 64 == 0);
    // SAFETY: as `snapshot_current`: the same layout, read.
    let img = unsafe { &*(state.as_ptr() as *const XsaveImage) };
    // SAFETY: IRQs masked.
    unsafe { USER_FP.adopt(&ARCH, cpu(), current(), img) };
}

#[cfg(feature = "ktest")]
mod scrub_test {
    use super::*;
    use azos_arch_api::UserFp;

    const XMM: core::ops::Range<usize> = 160..416;
    const XSTATE_BV: usize = 512;
    const SSE: u8 = 1 << 1;

    /// One image, reused: `X86_XSAVE_AREA_BYTES` may be half a kernel stack.
    fn body() -> Result<(), &'static str> {
        let mut img = XsaveImage([0; AREA_BYTES]);
        fp::init_area(&mut img.0);
        img.0[XMM].fill(0xA5);
        img.0[XSTATE_BV] = SSE;
        {
            let _m = IrqMask::new();
            // SAFETY: IRQs masked; the task running on this CPU; `img` is an initial image with an SSE part.
            unsafe {
                USER_FP.make_live(&ARCH, cpu(), current(), 0);
                fp::restore_eager(img.0.as_ptr());
            }
        }
        azos_syscall::sleep::sleep_ms(20);
        // A component in its initial state is not written: the image must start at zero.
        img.0.fill(0);
        let m = IrqMask::new();
        let live = ARCH.fp_live(cpu());
        // SAFETY: IRQs masked; `img` is a 64-byte aligned area.
        unsafe { fp::save_eager(img.0.as_mut_ptr()) };
        let left = img.0[XMM].iter().any(|&b| b != 0);
        // SAFETY: IRQs masked; the task running on this CPU, whose test state ends here.
        unsafe {
            USER_FP.snapshot(&ARCH, cpu(), current(), false, &mut img);
            USER_FP.discard(&ARCH, cpu(), current());
        }
        drop(m);
        if live != 0 {
            return Err("the sleeping task's state is still live");
        }
        if left {
            return Err("the switch left the task's registers readable by the next one");
        }
        if img.0[XMM].iter().any(|&b| b != 0xA5) {
            return Err("the switch did not save the task's registers");
        }
        Ok(())
    }

    // Canary `lazy-fp-scrub-canary`: this test alone goes not ok.
    azos_ktest::ktest_late! {
        fn x86_task_switch_scrubs_fp() {
            body()
        }
    }
}
