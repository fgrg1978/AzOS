// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A hart that loses its context comes back through `_secondary_start`.
//! It arrives on the kernel root (boot.S). Publish the saved root before `csrw satp`; the stack it restores must be mapped in that root.

use azos_arch::firmware::SaveArea;
use core::mem::offset_of;

/// The path is built: a build with neither option never asks for a slot and
/// links no slot table.
const WANTED: bool = azos_limits::CPU_HOTPLUG || azos_limits::CPU_IDLE_POWERDOWN;

/// One slot per possible hart. Referenced only from [`install`], so not linked
/// when [`WANTED`] is false.
static mut CPU_SAVE: [SaveArea; crate::MAX_HARTS] = [const { SaveArea::EMPTY }; crate::MAX_HARTS];

core::arch::global_asm!(
    r#"
.pushsection .text.azos_cpu_resume, "ax"
.p2align 2
.globl azos_cpu_save_run
azos_cpu_save_run:                       # a0 = area, a1 = finisher, a2 = arg
    sd   ra, {ra}(a0)
    sd   sp, {sp}(a0)
    sd   gp, {gp}(a0)
    sd   tp, {tp}(a0)
    addi t1, a0, {s}
    sd   s0,  0(t1)
    sd   s1,  8(t1)
    sd   s2,  16(t1)
    sd   s3,  24(t1)
    sd   s4,  32(t1)
    sd   s5,  40(t1)
    sd   s6,  48(t1)
    sd   s7,  56(t1)
    sd   s8,  64(t1)
    sd   s9,  72(t1)
    sd   s10, 80(t1)
    sd   s11, 88(t1)
    csrr t0, satp
    sd   t0, {satp}(a0)
    csrr t0, stvec
    sd   t0, {stvec}(a0)
    csrr t0, sscratch
    sd   t0, {sscratch}(a0)
    csrr t0, sstatus
    sd   t0, {sstatus}(a0)
    fence rw, rw
    addi sp, sp, -16
    sd   ra, 8(sp)
    mv   t0, a1
    mv   a0, a2
    jalr t0                              # finisher(arg): returns only on failure
    ld   ra, 8(sp)
    addi sp, sp, 16
    ret

.globl azos_cpu_resume_restore
azos_cpu_resume_restore:                 # a0 = area; on the kernel root and the boot stack
    ld   tp, {tp}(a0)
    ld   t0, {satp}(a0)
    li   t1, {max_harts}
    bgeu tp, t1, 1f
    la   t1, AZOS_HART_SATP              # publish before the csrw (tlb.rs)
    slli t2, tp, 3
    add  t1, t1, t2
    sd   t0, 0(t1)
    fence rw, rw
1:  csrw satp, t0
    sfence.vma zero, zero
    ld   t0, {stvec}(a0)
    csrw stvec, t0
    ld   t0, {sscratch}(a0)
    csrw sscratch, t0
    ld   t0, {sstatus}(a0)
    csrw sstatus, t0
    ld   ra, {ra}(a0)
    ld   sp, {sp}(a0)
    ld   gp, {gp}(a0)
    addi t1, a0, {s}
    ld   s0,  0(t1)
    ld   s1,  8(t1)
    ld   s2,  16(t1)
    ld   s3,  24(t1)
    ld   s4,  32(t1)
    ld   s5,  40(t1)
    ld   s6,  48(t1)
    ld   s7,  56(t1)
    ld   s8,  64(t1)
    ld   s9,  72(t1)
    ld   s10, 80(t1)
    ld   s11, 88(t1)
    li   a0, -1
    srli a0, a0, 1                       # RESUMED = isize::MAX
    ret
.popsection
"#,
    ra = const offset_of!(SaveArea, ra),
    sp = const offset_of!(SaveArea, sp),
    gp = const offset_of!(SaveArea, gp),
    tp = const offset_of!(SaveArea, tp),
    s = const offset_of!(SaveArea, s),
    satp = const offset_of!(SaveArea, satp),
    stvec = const offset_of!(SaveArea, stvec),
    sscratch = const offset_of!(SaveArea, sscratch),
    sstatus = const offset_of!(SaveArea, sstatus),
    max_harts = const crate::MAX_HARTS,
);

// `RESUMED` is built in the asm as `isize::MAX`.
const _: () = assert!(azos_arch::firmware::RESUMED == isize::MAX);

/// boot.S's question: the slot `hart` must restore, or null.
#[unsafe(no_mangle)]
pub extern "C" fn azos_cpu_resume_check(hart: usize) -> *mut SaveArea {
    super::smp::note_entry_satp(hart);
    if WANTED { azos_arch::firmware::resume_area(hart) } else { core::ptr::null_mut() }
}

/// A hart is back: its interrupt controller state and its timer, as at secondary
/// start (`crate::boot::smp::secondary_hw_init`).
fn resume_hook(hart: usize) {
    crate::boot::smp::secondary_hw_init(hart);
}

/// Run `off`, which may power the hart down, with the calling task's F/D and vector registers in the task's own areas, and
/// load them back after it. [`SaveArea`] holds none of them: a hart that goes idle or stops has switched to a task that
/// has none, but a system suspend powers down under the task that asked for it.
#[cfg(any(feature = "system-suspend", feature = "ktest"))]
pub(crate) fn keep_user_state<R>(off: impl FnOnce() -> R) -> R {
    use azos_arch::{Interrupts, ARCH};
    let irq = ARCH.disable_all();
    // The order of a switch: F/D, then V.
    azos_sched::fp::park();
    #[cfg(feature = "rvv")]
    super::fp::park_current(false);
    let r = off();
    if !canary!("suspend-fp-dropped") {
        azos_sched::fp::unpark();
        #[cfg(feature = "rvv")]
        super::fp::park_current(true);
    }
    ARCH.restore(irq);
    r
}

// The registers a task has loaded are zero while the hart may be off, and its own again after. Canary
// `canary=suspend-fp-dropped`: they stay zero.
#[cfg(feature = "ktest")]
azos_ktest::ktest_late! {
    fn rv_suspend_keeps_user_registers() {
        use azos_arch::user_fp::{fd_load, fd_save, FdState, SSTATUS_FS_DIRTY};
        use azos_arch::{Interrupts, ARCH};
        if !azos_arch::ext::user_isa::has_fd() {
            return azos_ktest::skip!("no F and D on this hart");
        }
        let want = FdState(core::array::from_fn(|i| if i < 32 { 0x4000_0000_0000_0001 + i as u64 } else { 0x1f }));
        let (mut off, mut back) = (want, FdState([0; 33]));
        // SAFETY: a trap frame is integers: zero is one.
        let mut frame: azos_arch::trap::TrapFrame = unsafe { core::mem::zeroed() };
        let irq = ARCH.disable_all();
        // The task takes the file as ring 3 does; the frame lives until it is given up below, with interrupts off.
        let at = &raw mut frame;
        let took = azos_sched::fp::first_use(at as usize, 0);
        if took {
            // SAFETY: F and D exist; aligned states of 33 words.
            unsafe { fd_load(want.0.as_ptr()) };
            // SAFETY: `frame` lives, and the scheduler reads it through this same pointer.
            unsafe { (&raw mut (*at).sstatus).write_volatile((*at).sstatus | SSTATUS_FS_DIRTY) };
            // SAFETY: as the load.
            keep_user_state(|| unsafe { fd_save(off.0.as_mut_ptr()) });
            // SAFETY: as above.
            unsafe { fd_save(back.0.as_mut_ptr()) };
            azos_sched::fp::exec_reset();
        }
        ARCH.restore(irq);
        if !took {
            return Err("the running task did not get the F/D file");
        }
        if off.0 != [0; 33] {
            return Err("the registers were not saved and cleared before the hart could go off");
        }
        if back.0 != want.0 {
            return Err("the F/D registers did not come back");
        }
        #[cfg(feature = "rvv")]
        vector_comes_back()?;
        Ok(())
    }
}

#[cfg(all(feature = "ktest", feature = "rvv"))]
fn vector_comes_back() -> Result<(), &'static str> {
    use azos_arch::fp;
    if fp::area_layout().0 == 0 {
        return Ok(());
    }
    if !super::fp::attach_current(true) {
        return Err("the running task got no vector area");
    }
    let mut buf = alloc::vec![0u8; 2 * fp::probe_len()];
    let Some(on) = fp::VectorAccess::enable() else { return Err("no region with an area") };
    if !fp::probe_fill_pattern(&on, 0x5A, &mut buf) {
        return Err("the probe buffer is short");
    }
    keep_user_state(|| ());
    if !fp::probe_check_pattern(&on, 0x5A, &mut buf) {
        return Err("the vector registers did not come back");
    }
    Ok(())
}

/// Give the arch crate the resume entry (the secondary entry), the hook and the
/// slots. Boot CPU, before the idle states are used and before a hart can be
/// taken offline.
pub(crate) fn install() {
    if !WANTED {
        return;
    }
    unsafe extern "C" {
        fn _secondary_start();
    }
    let entry = _secondary_start as *const () as usize;
    // SAFETY: the table is ours for the life of the kernel and only the arch
    // crate and the asm above touch it.
    unsafe {
        azos_arch::firmware::set_resume(entry, resume_hook, &raw mut CPU_SAVE as *mut SaveArea, crate::MAX_HARTS)
    };
}
