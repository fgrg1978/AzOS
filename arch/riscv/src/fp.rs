// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `vs8r.v` / `vl8r.v` move `8 * vlenb` bytes, so a hart wider than [`MAX_VLEN_BYTES`] is refused.
//! The kernel runs with `sstatus.VS` and `FS` Off.

use core::arch::asm;

#[cfg(feature = "rvv")]
use crate::cpu::{SSTATUS_VS_CLEAN, SSTATUS_VS_MASK};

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

/// Widest `vlenb` (CSR 0xC22) `VecState` holds: 32 bytes, VLEN=256.
#[cfg(feature = "rvv")]
pub const MAX_VLEN_BYTES: usize = 32;

#[cfg(feature = "rvv")]
const VREGS_BYTES: usize = 32 * MAX_VLEN_BYTES;

#[cfg(feature = "rvv")]
const VEC_STATE_CORE_BYTES: usize = VREGS_BYTES + 48;

#[cfg(feature = "rvv")]
const VEC_STATE_PAD: usize = (64 - VEC_STATE_CORE_BYTES % 64) % 64;

#[cfg(feature = "rvv")]
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct VecState {
    pub vregs:  [u8; VREGS_BYTES],
    pub vl:     u64,
    pub vtype:  u64,
    pub vstart: u64,
    pub vcsr:   u64,
    /// Saved only when VS was Dirty.
    pub sstatus: u64,
    /// Another TID in the slot finds the record empty.
    pub tid:    u64,
    _pad: [u8; VEC_STATE_PAD],
}

#[cfg(feature = "rvv")]
const ZERO_VEC_STATE: VecState = VecState {
    vregs: [0u8; VREGS_BYTES], vl: 0, vtype: 0, vstart: 0, vcsr: 0, sstatus: 0, tid: 0, _pad: [0u8; VEC_STATE_PAD],
};

#[cfg(feature = "rvv")]
static mut VEC_STATES: [VecState; azos_limits::MAX_TASKS] = [ZERO_VEC_STATE; azos_limits::MAX_TASKS];

/// 0 means unset or refused (RVV 1.0: VLEN >= 32, so a real hart never reports 0). Save and restore no-op on 0.
#[cfg(feature = "rvv")]
static VLEN_BYTES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The kernel runs with VS Off, so a vector instruction is a method of this or takes it. Drop turns Off only what was Off.
#[cfg(feature = "rvv")]
pub struct VectorAccess {
    off: usize,
}

#[cfg(feature = "rvv")]
impl VectorAccess {
    #[inline(always)]
    pub fn enable() -> Self {
        Self::with(SSTATUS_VS_MASK).0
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

    #[inline(always)]
    fn vlenb(&self) -> usize {
        let v: usize;
        // SAFETY: `self` proves VS is on; vlenb is a read-only CSR.
        unsafe {
            asm!(".option arch, +v", "csrr {0}, vlenb", out(reg) v, options(nomem, nostack));
        }
        v
    }

    /// Whole-register moves ignore `vl`/`vtype` and honour `vstart`. No-op while the width is unchecked.
    #[inline(always)]
    fn store_vregs(&self, buf: &mut [u8; VREGS_BYTES]) {
        let stride = vlen_bytes() * 8;
        if stride == 0 { return; }
        // SAFETY: VS is on; vlen_bytes <= MAX_VLEN_BYTES and a hart of another vlenb stays offline (vlen_commitment), so 4 * stride bytes fit in `buf`.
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
                b      = in(reg)  buf.as_mut_ptr(),
                t      = out(reg) _,
                stride = in(reg)  stride,
            );
        }
    }

    #[inline(always)]
    fn load_vregs(&self, buf: &[u8; VREGS_BYTES]) {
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
                b      = in(reg) buf.as_ptr(),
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
        if azos_arch_api::UserFp::fp_live(&crate::api_impl::Riscv64, cpu) != 0 {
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
    VectorAccess::enable().vlenb()
}

#[cfg(feature = "rvv")]
static V_USABLE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(feature = "rvv")]
pub fn set_usable(on: bool) {
    V_USABLE.store(on, core::sync::atomic::Ordering::Release);
}

#[cfg(feature = "rvv")]
#[inline(always)]
pub fn usable() -> bool {
    V_USABLE.load(core::sync::atomic::Ordering::Relaxed)
}

/// `Err` (0, or above [`MAX_VLEN_BYTES`]) leaves save/restore disabled. The returned width is what the caller prints.
#[cfg(feature = "rvv")]
pub fn init_vector_state() -> Result<usize, usize> {
    let vlenb = read_vlenb();
    if vlenb == 0 || vlenb > MAX_VLEN_BYTES {
        VLEN_BYTES.store(0, core::sync::atomic::Ordering::SeqCst);
        Err(vlenb)
    } else {
        VLEN_BYTES.store(vlenb as u32, core::sync::atomic::Ordering::SeqCst);
        Ok(vlenb)
    }
}

/// 0 on a mismatch: that width would overrun `VecState` or restore the wrong one.
#[cfg(feature = "rvv")]
pub fn vlen_commitment() -> usize {
    if VLEN_BYTES.load(core::sync::atomic::Ordering::SeqCst) == 0 {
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
    VLEN_BYTES.load(core::sync::atomic::Ordering::Relaxed) as usize
}

/// The context switch's vector half. The first switch on a hart passes `usize::MAX` as `old_slot`.
///
/// # Safety
/// Only from `context_switch_rvv.S`, with each task's `stack_idx` and `tid`; no other hart touches either slot meanwhile.
#[cfg(feature = "rvv")]
#[no_mangle]
pub unsafe extern "C" fn rvv_ctx_switch(old_slot: usize, old_tid: u32, new_slot: usize, new_tid: u32) {
    let vlenb = vlen_bytes();
    if vlenb == 0 { return; }
    let (on, prev) = VectorAccess::with(SSTATUS_VS_MASK);
    let mut next = 0;
    // SAFETY: `vec_state` bounds the slot and the caller owns both slots, so each `&mut` is unique.
    unsafe {
        if let Some(s) = vec_state(old_slot).map(|s| &mut *s) {
            s.tid = old_tid as u64;
            s.sstatus = (prev & UNIT_FIELDS) as u64;
            if prev & SSTATUS_VS_MASK == SSTATUS_VS_MASK {
                rvv_ctx_save(&on, s);
            }
        }
        if let Some(s) = vec_state(new_slot).map(|s| &*s).filter(|s| s.tid == new_tid as u64) {
            next = s.sstatus as usize;
            if next & SSTATUS_VS_CLEAN != 0 {
                rvv_ctx_restore(&on, s);
                next = next & !SSTATUS_VS_MASK | SSTATUS_VS_CLEAN;
            }
        }
    }
    on.hand_over(next);
}

#[cfg(feature = "rvv")]
fn vec_state(slot: usize) -> Option<*mut VecState> {
    (slot < azos_limits::MAX_TASKS).then(|| (&raw mut VEC_STATES).cast::<VecState>().wrapping_add(slot))
}

/// `vstart` is read and zeroed first: the stores would skip the elements
/// below it and then reset it.
#[cfg(feature = "rvv")]
fn rvv_ctx_save(on: &VectorAccess, s: &mut VecState) {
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
    }
    on.store_vregs(&mut s.vregs);
    s.vl = vl;
    s.vtype = vtype;
    s.vstart = vstart;
    s.vcsr = vcsr;
}

/// `vstart` last: every vector instruction, `vsetvl` included, resets it.
#[cfg(feature = "rvv")]
fn rvv_ctx_restore(on: &VectorAccess, s: &VecState) {
    // SAFETY: `on` proves VS is on; the asm writes vector CSRs only, rd = x0 writes no GPR.
    unsafe {
        asm!(".option arch, +v", "vsetvl zero, {vl}, {vtype}", "csrw vcsr, {vcsr}",
             vl = in(reg) s.vl, vtype = in(reg) s.vtype, vcsr = in(reg) s.vcsr, options(nostack));
        on.load_vregs(&s.vregs);
        asm!(".option arch, +v", "csrw vstart, {0}", in(reg) s.vstart, options(nostack));
    }
}

// Isolation probe (canary): the context switch's own whole-register moves, inside one region the caller holds across its switches. Kernel side is `rvv-isolation-probe`.


#[cfg(feature = "rvv")]
pub fn probe_fill_pattern(on: &VectorAccess, pattern: u8) {
    on.load_vregs(&probe_bytes(pattern, vlen_bytes()));
}

/// Each register gets its own byte, so a wrong stride or order shows too.
#[cfg(feature = "rvv")]
fn probe_bytes(pattern: u8, vlenb: usize) -> [u8; VREGS_BYTES] {
    core::array::from_fn(|i| pattern ^ (i / vlenb.max(1)) as u8)
}

#[cfg(feature = "rvv")]
pub fn probe_check_pattern(on: &VectorAccess, pattern: u8) -> bool {
    let vlenb = vlen_bytes();
    if vlenb == 0 { return true; }
    let mut buf = [0u8; VREGS_BYTES];
    on.store_vregs(&mut buf);
    // The tail out to MAX_VLEN_BYTES was not written.
    buf[..32 * vlenb] == probe_bytes(pattern, vlenb)[..32 * vlenb]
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
