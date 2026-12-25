// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The vector unit. The kernel runs with `sstatus.VS` and `FS` Off outside a region, and the trap entry keeps the
//! user's VS, so at a switch VS says whose registers the hart holds: the task's ring-3 state or its open region.
//! Each task that uses V has one area (header, then `32 * vlenb` bytes) that the kernel allocates on first use.

use core::arch::asm;

pub mod vinsn;
pub use vinsn::MAX_VLEN_BYTES;

#[cfg(feature = "rvv")]
use crate::cpu::{SSTATUS_VS_CLEAN, SSTATUS_VS_INITIAL, SSTATUS_VS_MASK};
#[cfg(feature = "rvv")]
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

#[cfg(feature = "rvv")]
const UNIT_FIELDS: usize = SSTATUS_VS_MASK | crate::user_fp::SSTATUS_FS_MASK as usize;

#[inline(always)]
pub fn rdcycle() -> u64 {
    let c: u64;
    // SAFETY: reads a counter CSR; touches no memory.
    unsafe { asm!("rdcycle {0}", out(reg) c, options(nomem, nostack)) }
    c
}

pub fn dot_f32_scalar(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let mut acc = 0.0f32;
    for i in 0..n { acc += a[i] * b[i]; }
    acc
}

pub fn matmul_f32_scalar(
    c: &mut [f32], a: &[f32], b: &[f32], m: usize, k: usize, n: usize,
) {
    for i in 0..m {
        for j in 0..n {
            let mut acc = 0.0f32;
            for l in 0..k { acc += a[i*k+l] * b[l*n+j]; }
            c[i*n+j] = acc;
        }
    }
}

#[cfg(feature = "rvv")]
const MATMUL_K_CHUNK: usize = 64;

/// `.option arch, +v,+f,+d` is local: this target has neither F nor V.
/// `vse32.v` stores the result: the ABI has no `freg`. `vfredusum.vs` with vd = vs1 is legal (RVV 1.0 §5.1.1).
#[cfg(feature = "rvv")]
pub fn dot_f32_rvv(a: &[f32], b: &[f32]) -> f32 {
    VectorFpAccess::enable().map_or_else(|| dot_f32_scalar(a, b), |on| dot(&on, a, b))
}

#[cfg(feature = "rvv")]
fn dot(_: &VectorFpAccess, a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    if n == 0 { return 0.0; }

    let mut result_bits: u32 = 0;
    let rp = &mut result_bits as *mut u32;
    let ap  = a.as_ptr() as usize;
    let bp  = b.as_ptr() as usize;
    let rem = n;

    // SAFETY: `VectorFpAccess` turned V and F on; the loads stay inside `a` and `b` (`n` elements), the store writes `result_bits`.
    unsafe {
        asm!(
            ".option arch, +v, +f, +d",
            "vsetivli zero, 1, e32, m1, ta, ma",
            "vmv.v.i  v16, 0",

            "1:",
            "beqz    {rem}, 2f",
            "vsetvli {vl}, {rem}, e32, m4, ta, ma",
            "vle32.v v0,  ({ap})",
            "vle32.v v4,  ({bp})",
            "vfmul.vv v8, v0, v4",
            "vfredusum.vs v16, v8, v16",
            "slli    {tmp}, {vl}, 2",
            "add     {ap}, {ap}, {tmp}",
            "add     {bp}, {bp}, {tmp}",
            "sub     {rem}, {rem}, {vl}",
            "j       1b",

            "2:",
            "vsetivli zero, 1, e32, m1, ta, ma",
            "vse32.v v16, ({rp})",

            ap  = inout(reg) ap  => _,
            bp  = inout(reg) bp  => _,
            rem = inout(reg) rem => _,
            vl  = out(reg)  _,
            tmp = out(reg)  _,
            rp  = in(reg)   rp,
        );
    }

    f32::from_bits(result_bits)
}

#[cfg(feature = "rvv")]
pub fn matmul_f32_rvv(
    c: &mut [f32], a: &[f32], b: &[f32], m: usize, k: usize, n: usize,
) {
    let Some(on) = VectorFpAccess::enable() else {
        return matmul_f32_scalar(c, a, b, m, k, n);
    };
    let mut b_col = [0.0f32; MATMUL_K_CHUNK];
    for i in 0..m {
        let row = &a[i*k..(i+1)*k];
        for j in 0..n {
            let mut acc = 0.0f32;
            for (chunk, part) in row.chunks(MATMUL_K_CHUNK).enumerate() {
                let col = &mut b_col[..part.len()];
                for (l, x) in col.iter_mut().enumerate() { *x = b[(chunk * MATMUL_K_CHUNK + l) * n + j]; }
                acc += dot(&on, part, col);
            }
            c[i*n+j] = acc;
        }
    }
}

/// The header of a task's area; the registers follow at [`vinsn::AREA_HEADER`].
#[cfg(feature = "rvv")]
#[repr(C, align(64))]
struct Area {
    /// 0: no task (TID 0 never names one).
    tid: u32,
    _pad0: u32,
    /// VS and FS as the task left the hart.
    sstatus: u64,
    vl: u64,
    vtype: u64,
    vstart: u64,
    vcsr: u64,
    _pad: [u64; 2],
}

#[cfg(feature = "rvv")]
const _: () = assert!(core::mem::size_of::<Area>() == vinsn::AREA_HEADER && core::mem::align_of::<Area>() == vinsn::AREA_ALIGN);

#[cfg(feature = "rvv")]
impl Area {
    fn regs(a: *mut Area) -> *mut u8 {
        a.cast::<u8>().wrapping_add(vinsn::AREA_HEADER)
    }
}

/// One area per task slot, kept for the next task in the slot; the tag says whose it is.
#[cfg(feature = "rvv")]
static AREAS: [AtomicPtr<Area>; azos_limits::MAX_TASKS] = [const { AtomicPtr::new(core::ptr::null_mut()) }; azos_limits::MAX_TASKS];
/// The running task's area on each hart, or null: a region needs one to survive a switch.
#[cfg(feature = "rvv")]
static CUR: [AtomicPtr<Area>; azos_percpu::NR_CPUS] = [const { AtomicPtr::new(core::ptr::null_mut()) }; azos_percpu::NR_CPUS];

/// 0 means unset or refused (RVV 1.0: VLEN >= 32, so a real hart never reports 0). Save and restore no-op on 0.
#[cfg(feature = "rvv")]
static VLEN_BYTES: AtomicU32 = AtomicU32::new(0);

#[cfg(feature = "rvv")]
fn tagged(slot: usize, tid: u32) -> *mut Area {
    let a = AREAS.get(slot).map_or(core::ptr::null_mut(), |p| p.load(Ordering::Relaxed));
    // SAFETY: a non-null entry is an area `install` took, never freed.
    if a.is_null() || tid == 0 || unsafe { (*a).tid } != tid { core::ptr::null_mut() } else { a }
}

#[cfg(feature = "rvv")]
fn cur() -> *mut Area {
    CUR.get(crate::cpu::hart_id()).map_or(core::ptr::null_mut(), |p| p.load(Ordering::Relaxed))
}

#[cfg(feature = "rvv")]
fn set_cur(a: *mut Area) {
    if let Some(p) = CUR.get(crate::cpu::hart_id()) {
        p.store(a, Ordering::Relaxed);
    }
}

#[cfg(feature = "rvv")]
#[inline(always)]
fn sstatus_now() -> usize {
    let s: usize;
    // SAFETY: reads sstatus.
    unsafe { asm!("csrr {0}, sstatus", out(reg) s, options(nomem, nostack)) };
    s
}

#[cfg(feature = "rvv")]
#[inline(always)]
fn vs_now() -> usize {
    sstatus_now() & SSTATUS_VS_MASK
}

/// Interrupts masked for `f`: VS on without an area must not meet a switch, which would turn it Off under `f`.
#[cfg(feature = "rvv")]
fn masked<R>(f: impl FnOnce() -> R) -> R {
    let sie: usize;
    // SAFETY: clears sstatus.SIE; the old bit is put back below.
    unsafe { asm!("csrrci {0}, sstatus, 2", out(reg) sie, options(nostack)) };
    let r = f();
    // SAFETY: sets SIE only if it was set.
    unsafe { asm!("csrs sstatus, {0}", in(reg) sie & 2, options(nostack)) };
    r
}

/// A vector instruction is a method of this or takes it. Drop zeroes the registers it opened and turns Off only what
/// was Off, so kernel data never stays in the vector file.
#[cfg(feature = "rvv")]
pub struct VectorAccess {
    off: usize,
}

#[cfg(feature = "rvv")]
impl VectorAccess {
    /// `None` without an area for the running task, or with VS already on (ring 3's state is in the registers).
    #[inline(always)]
    pub fn enable() -> Option<Self> {
        (!cur().is_null() && vs_now() == 0).then(|| Self::with(SSTATUS_VS_MASK).0)
    }

    #[inline(always)]
    fn with(fields: usize) -> (Self, usize) {
        // Initial is the low bit of each field.
        let initial = fields & (fields >> 1);
        let prev: usize;
        // SAFETY: only moves Off VS/FS fields to Initial; the guard turns them Off again.
        unsafe {
            asm!("csrrs {0}, sstatus, {1}", out(reg) prev, in(reg) initial, options(nostack));
        }
        // A field was Off when both its bits were clear.
        let clear = !prev & fields;
        let off = clear & (clear >> 1) & initial;
        (VectorAccess { off: off | off << 1 }, prev)
    }

    #[inline(always)]
    fn hand_over(self, state: usize) {
        core::mem::forget(self);
        // SAFETY: sets VS/FS to the incoming task's saved fields, or Off when nothing was restored.
        unsafe {
            asm!("csrc sstatus, {0}", "csrs sstatus, {1}", in(reg) UNIT_FIELDS, in(reg) state, options(nostack));
        }
    }

    /// Off again without zeroing: for a guard that wrote no register.
    #[inline(always)]
    fn close_unwritten(self) {
        let off = self.off;
        core::mem::forget(self);
        // SAFETY: clears only the fields `with` found Off.
        unsafe { asm!("csrc sstatus, {0}", in(reg) off, options(nostack)) };
    }

    #[inline(always)]
    fn vlenb(&self) -> usize {
        let v: usize;
        // SAFETY: `self` proves VS is on; vlenb is a read-only CSR.
        unsafe {
            asm!(".option arch, +v", "csrr {0}, vlenb", out(reg) v, options(nomem, nostack));
        }
        v
    }

    /// Every vector register and CSR to zero, `vtype` included (e8, m1, vl 0).
    #[inline(always)]
    fn zero(&self) {
        // SAFETY: VS is on; writes vector state only. rd != x0 with rs1 = x0 is vl = VLMAX.
        unsafe {
            asm!(
                ".option arch, +v",
                "vsetvli {t}, zero, e8, m8, ta, ma",
                "vmv.v.i v0, 0",
                "vmv.v.i v8, 0",
                "vmv.v.i v16, 0",
                "vmv.v.i v24, 0",
                "vsetivli zero, 0, e8, m1, tu, mu",
                "csrw vcsr, zero",
                "csrw vstart, zero",
                t = out(reg) _,
                options(nomem, nostack),
            );
        }
    }

    /// Whole-register moves ignore `vl`/`vtype` and honour `vstart`.
    ///
    /// # Safety
    /// `buf` has `32 * vlen_bytes()` writable bytes.
    #[inline(always)]
    unsafe fn store_vregs(&self, buf: *mut u8) {
        let stride = vlen_bytes() * 8;
        if stride == 0 { return; }
        // SAFETY: VS is on; the four stores cover 4 * stride bytes from `buf`, which the caller provides.
        unsafe {
            asm!(
                ".option arch, +v",
                "vs8r.v v0,  ({b})",
                "add    {t}, {b}, {stride}",
                "vs8r.v v8,  ({t})",
                "add    {t}, {t}, {stride}",
                "vs8r.v v16, ({t})",
                "add    {t}, {t}, {stride}",
                "vs8r.v v24, ({t})",
                b      = in(reg)  buf,
                t      = out(reg) _,
                stride = in(reg)  stride,
            );
        }
    }

    /// # Safety
    /// `buf` has `32 * vlen_bytes()` readable bytes.
    #[inline(always)]
    unsafe fn load_vregs(&self, buf: *const u8) {
        let stride = vlen_bytes() * 8;
        if stride == 0 { return; }
        // SAFETY: as `store_vregs`; the loads only read `buf`.
        unsafe {
            asm!(
                ".option arch, +v",
                "vl8r.v v0,  ({b})",
                "add    {t}, {b}, {stride}",
                "vl8r.v v8,  ({t})",
                "add    {t}, {t}, {stride}",
                "vl8r.v v16, ({t})",
                "add    {t}, {t}, {stride}",
                "vl8r.v v24, ({t})",
                b      = in(reg) buf,
                t      = out(reg) _,
                stride = in(reg) stride,
            );
        }
    }
}

#[cfg(feature = "rvv")]
impl Drop for VectorAccess {
    #[inline(always)]
    fn drop(&mut self) {
        // Gate canary `rvv-scrub-canary`: what the region wrote stays in the registers.
        if self.off & SSTATUS_VS_MASK != 0 && !cfg!(feature = "rvv-scrub-canary") {
            self.zero();
        }
        // SAFETY: clears only the fields `with` found Off.
        unsafe {
            asm!("csrc sstatus, {0}", in(reg) self.off, options(nostack));
        }
    }
}

/// `None` while this hart's F/D registers hold a task's state: vector FP would change that state's `fcsr`.
#[cfg(feature = "rvv")]
pub struct VectorFpAccess {
    _on: VectorAccess,
}

#[cfg(feature = "rvv")]
impl VectorFpAccess {
    #[inline(always)]
    pub fn enable() -> Option<Self> {
        let cpu = crate::cpu::hart_id();
        if azos_arch_api::UserFp::fp_live(&crate::api_impl::Riscv64, cpu) != 0 || cur().is_null() || vs_now() != 0 {
            return None;
        }
        let on = VectorAccess::with(UNIT_FIELDS).0;
        // SAFETY: FS is on and no task's F state is live on this hart (checked above).
        unsafe {
            asm!(".option arch, +f", "csrw fcsr, zero", options(nostack));
        }
        Some(VectorFpAccess { _on: on })
    }
}

#[cfg(feature = "rvv")]
#[inline(always)]
pub fn read_vlenb() -> usize {
    masked(|| {
        let (on, _) = VectorAccess::with(SSTATUS_VS_MASK);
        let v = on.vlenb();
        on.close_unwritten();
        v
    })
}

#[cfg(feature = "rvv")]
static V_USABLE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(feature = "rvv")]
pub fn set_usable(on: bool) {
    V_USABLE.store(on, Ordering::Release);
}

#[cfg(feature = "rvv")]
#[inline(always)]
pub fn usable() -> bool {
    V_USABLE.load(Ordering::Relaxed)
}

/// Ring 3 may be told it has V: the hart has it, Kconfig allows it and every task's area can hold the width.
#[cfg(feature = "rvv")]
pub fn user_v_ready() -> bool {
    usable() && vinsn::vlenb_ok(read_vlenb())
}

#[cfg(not(feature = "rvv"))]
pub fn user_v_ready() -> bool {
    false
}

/// `Err` (not a width RVV 1.0 allows) leaves save/restore disabled. The returned width is what the caller prints.
#[cfg(feature = "rvv")]
pub fn init_vector_state() -> Result<usize, usize> {
    let vlenb = read_vlenb();
    if vinsn::vlenb_ok(vlenb) {
        VLEN_BYTES.store(vlenb as u32, Ordering::SeqCst);
        Ok(vlenb)
    } else {
        VLEN_BYTES.store(0, Ordering::SeqCst);
        Err(vlenb)
    }
}

/// 0 on a mismatch: that width would overrun the areas or restore the wrong one.
#[cfg(feature = "rvv")]
pub fn vlen_commitment() -> usize {
    if VLEN_BYTES.load(Ordering::SeqCst) == 0 {
        return 0;
    }
    read_vlenb()
}

#[cfg(not(feature = "rvv"))]
pub fn vlen_commitment() -> usize {
    0
}

#[cfg(feature = "rvv")]
#[inline(always)]
fn vlen_bytes() -> usize {
    VLEN_BYTES.load(Ordering::Relaxed) as usize
}

/// Size and alignment of one area; size 0 while the save is off.
#[cfg(feature = "rvv")]
pub fn area_layout() -> (usize, usize) {
    (vinsn::area_bytes(vlen_bytes()), vinsn::AREA_ALIGN)
}

#[cfg(feature = "rvv")]
pub fn has_area(slot: usize) -> bool {
    AREAS.get(slot).is_some_and(|p| !p.load(Ordering::Relaxed).is_null())
}

/// # Safety
/// `area` is a zeroed allocation of [`area_layout`] that is never freed, `slot` is the caller's own and has none.
#[cfg(feature = "rvv")]
pub unsafe fn install(slot: usize, area: *mut u8) {
    // SAFETY: the caller's allocation, which holds an `Area`.
    debug_assert_eq!(unsafe { (*area.cast::<Area>()).tid }, 0, "an area that is not zeroed");
    if let Some(p) = AREAS.get(slot) {
        p.store(area.cast(), Ordering::Relaxed);
    }
}

/// Makes `slot`'s area the running task's. `fresh`, or an area another TID left: every byte zero first.
///
/// # Safety
/// Interrupts masked; `(slot, tid)` is the task running on this hart.
#[cfg(feature = "rvv")]
pub unsafe fn claim(slot: usize, tid: u32, fresh: bool) -> bool {
    let a = AREAS.get(slot).map_or(core::ptr::null_mut(), |p| p.load(Ordering::Relaxed));
    if a.is_null() || tid == 0 || vlen_bytes() == 0 {
        return false;
    }
    // SAFETY: the slot's area, `area_layout` bytes, touched only by the task running in the slot.
    unsafe {
        if fresh || (*a).tid != tid {
            a.write(Area { tid, _pad0: 0, sstatus: 0, vl: 0, vtype: 0, vstart: 0, vcsr: 0, _pad: [0; 2] });
            core::ptr::write_bytes(Area::regs(a), 0, 32 * vlen_bytes());
        }
    }
    set_cur(a);
    true
}

/// Ring 3's first vector instruction: every vector register and CSR zero, VS Initial. The caller sets the trap
/// frame's VS to [`SSTATUS_VS_INITIAL`]: this sets the live field, which the switch reads.
///
/// # Safety
/// Interrupts masked; [`claim`] with `fresh` just ran for the running task, whose user VS is Off.
#[cfg(feature = "rvv")]
pub unsafe fn user_first_use() -> bool {
    let a = cur();
    if a.is_null() {
        return false;
    }
    let (on, _) = VectorAccess::with(SSTATUS_VS_MASK);
    // Gate canary `rvv-scrub-canary`: the task starts with whatever the hart held.
    if !cfg!(feature = "rvv-scrub-canary") {
        on.zero();
    }
    // SAFETY: the running task's area.
    unsafe { (*a).sstatus = SSTATUS_VS_INITIAL as u64 };
    on.hand_over(SSTATUS_VS_INITIAL | sstatus_now() & crate::user_fp::SSTATUS_FS_MASK as usize);
    true
}

/// The context switch's vector half. The first switch on a hart passes `usize::MAX` as `old_slot`. Afterwards the
/// registers hold the incoming task's state, or zero once anything was live.
///
/// # Safety
/// Only from `context_switch_rvv.S`, with each task's `stack_idx` and `tid`; no other hart touches either slot meanwhile.
#[cfg(feature = "rvv")]
#[no_mangle]
pub unsafe extern "C" fn rvv_ctx_switch(old_slot: usize, old_tid: u32, new_slot: usize, new_tid: u32) {
    if vlen_bytes() == 0 { return; }
    let (on, prev) = VectorAccess::with(SSTATUS_VS_MASK);
    let old = tagged(old_slot, old_tid);
    let new = tagged(new_slot, new_tid);
    let mut next = 0;
    // SAFETY: `tagged` bounds the slot and the caller owns both slots, so each access is unique.
    unsafe {
        if !old.is_null() {
            (*old).sstatus = (prev & UNIT_FIELDS) as u64;
            if prev & SSTATUS_VS_MASK == SSTATUS_VS_MASK {
                rvv_ctx_save(&on, old);
            }
        }
        if !new.is_null() && (*new).sstatus as usize & SSTATUS_VS_MASK != 0 {
            rvv_ctx_restore(&on, new);
            next = (*new).sstatus as usize & !SSTATUS_VS_MASK | SSTATUS_VS_CLEAN;
        } else {
            if !new.is_null() {
                next = (*new).sstatus as usize;
            }
            // A leaver with an area may have left data with VS already Off (an exec writes the new image's sstatus).
            // Gate canary `rvv-scrub-canary`: the leaver's registers stay for the next task.
            if (prev & SSTATUS_VS_MASK != 0 || !old.is_null()) && !cfg!(feature = "rvv-scrub-canary") {
                on.zero();
            }
        }
    }
    set_cur(new);
    on.hand_over(next);
}

/// `vstart` is read and zeroed first: the stores would skip the elements below it and then reset it.
///
/// # Safety
/// `a` is a tagged area of [`area_layout`] bytes.
#[cfg(feature = "rvv")]
unsafe fn rvv_ctx_save(on: &VectorAccess, a: *mut Area) {
    let (vl, vtype, vstart, vcsr): (u64, u64, u64, u64);
    // SAFETY: `on` proves VS is on; reads vector CSRs and zeroes vstart, no memory.
    unsafe {
        asm!(
            ".option arch, +v",
            "csrr {vl},     vl",
            "csrr {vtype},  vtype",
            "csrr {vstart}, vstart",
            "csrr {vcsr},   vcsr",
            "csrw vstart,   zero",
            vl     = out(reg) vl,
            vtype  = out(reg) vtype,
            vstart = out(reg) vstart,
            vcsr   = out(reg) vcsr,
            options(nostack),
        );
        on.store_vregs(Area::regs(a));
        (*a).vl = vl;
        (*a).vtype = vtype;
        (*a).vstart = vstart;
        (*a).vcsr = vcsr;
    }
}

/// `vstart` last: every vector instruction, `vsetvl` included, resets it.
///
/// # Safety
/// As [`rvv_ctx_save`].
#[cfg(feature = "rvv")]
unsafe fn rvv_ctx_restore(on: &VectorAccess, a: *mut Area) {
    // SAFETY: `on` proves VS is on; the asm writes vector CSRs only, rd = x0 writes no GPR.
    unsafe {
        asm!(".option arch, +v", "vsetvl zero, {vl}, {vtype}", "csrw vcsr, {vcsr}",
             vl = in(reg) (*a).vl, vtype = in(reg) (*a).vtype, vcsr = in(reg) (*a).vcsr, options(nostack));
        on.load_vregs(Area::regs(a));
        asm!(".option arch, +v", "csrw vstart, {0}", in(reg) (*a).vstart, options(nostack));
    }
}

// Isolation probe (canary): the context switch's own whole-register moves, inside one region the caller holds across
// its switches. Kernel side is `rvv-isolation-probe`. `buf` is the caller's, `probe_len` bytes.

#[cfg(feature = "rvv")]
pub fn probe_len() -> usize {
    32 * vlen_bytes()
}

/// Each register gets its own byte, so a wrong stride or order shows too.
#[cfg(feature = "rvv")]
fn probe_bytes(buf: &mut [u8], pattern: u8) {
    let vlenb = vlen_bytes().max(1);
    for (i, b) in buf.iter_mut().enumerate() {
        *b = pattern ^ (i / vlenb) as u8;
    }
}

#[cfg(feature = "rvv")]
pub fn probe_fill_pattern(on: &VectorAccess, pattern: u8, buf: &mut [u8]) -> bool {
    if buf.len() < probe_len() || probe_len() == 0 { return false; }
    probe_bytes(buf, pattern);
    // SAFETY: `buf` holds `probe_len` bytes.
    unsafe { on.load_vregs(buf.as_ptr()) };
    true
}

#[cfg(feature = "rvv")]
pub fn probe_check_pattern(on: &VectorAccess, pattern: u8, buf: &mut [u8]) -> bool {
    let n = probe_len();
    if buf.len() < 2 * n || n == 0 { return false; }
    let (got, want) = buf.split_at_mut(n);
    // SAFETY: `got` holds `probe_len` bytes.
    unsafe { on.store_vregs(got.as_mut_ptr()) };
    probe_bytes(&mut want[..n], pattern);
    got[..] == want[..n]
}

/// Reads the registers as the running task finds them, with no region of its own: all zero, or what another task left.
#[cfg(feature = "rvv")]
pub fn probe_regs_zero(buf: &mut [u8]) -> bool {
    let n = probe_len();
    if buf.len() < n || n == 0 { return false; }
    masked(|| {
        let (on, _) = VectorAccess::with(SSTATUS_VS_MASK);
        // SAFETY: `buf` holds `probe_len` bytes.
        unsafe { on.store_vregs(buf.as_mut_ptr()) };
        on.close_unwritten();
    });
    buf[..n].iter().all(|&b| b == 0)
}

#[cfg(feature = "rvv")]
pub fn bench_dot(a: &[f32], b: &[f32]) -> (u64, u64, f32, f32) {
    let t0 = rdcycle();
    let s  = dot_f32_scalar(a, b);
    let t1 = rdcycle();
    let v  = dot_f32_rvv(a, b);
    let t2 = rdcycle();
    (t1 - t0, t2 - t1, s, v)
}

#[cfg(feature = "rvv")]
pub fn bench_matmul(
    cs: &mut [f32], cv: &mut [f32],
    a: &[f32], b: &[f32], m: usize, k: usize, n: usize,
) -> (u64, u64) {
    let t0 = rdcycle();
    matmul_f32_scalar(cs, a, b, m, k, n);
    let t1 = rdcycle();
    matmul_f32_rvv(cv, a, b, m, k, n);
    let t2 = rdcycle();
    (t1 - t0, t2 - t1)
}
