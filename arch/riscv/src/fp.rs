// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! RVV 1.0 float32 kernels (`rvv`) and per-task vector context.
//!
//! `VecState` is sized for [`MAX_VLEN_BYTES`] (32, VLEN=256). [`init_vector_state`]
//! reads `vlenb` and refuses a wider hart: `vs8r.v` / `vl8r.v` move `8 * vlenb`
//! bytes, so a buffer sized for a narrower VLEN overruns. Once that has run,
//! every context switch saves v0–v31, `vl`, `vtype`, and `vstart`.

use core::arch::asm;

/// `rdcycle`.
#[inline(always)]
pub fn rdcycle() -> u64 {
    let c: u64;
    unsafe { asm!("rdcycle {0}", out(reg) c, options(nomem, nostack)) }
    c
}

/// Scalar `a · b`.
pub fn dot_f32_scalar(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let mut acc = 0.0f32;
    for i in 0..n { acc += a[i] * b[i]; }
    acc
}

/// Scalar row-major `C[m×n] = A[m×k] × B[k×n]`.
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

/// Max K of the stack column buffer in `matmul_f32_rvv`.
pub const MATMUL_MAX_K: usize = 64;

/// LMUL=m4 dot product.
///
/// `.option arch, +v,+f,+d` is local: this target has neither F nor V.
/// The result is stored with `vse32.v` because the ABI has no `freg`.
/// `vfredusum.vs` with vd = vs1 is legal (RVV 1.0 §5.1.1).
/// v0–v3, v4–v7, v8–v11 are the m4 chunks; v16 is the scalar accumulator.
#[cfg(feature = "rvv")]
pub fn dot_f32_rvv(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    if n == 0 { return 0.0; }

    let mut result_bits: u32 = 0;
    let rp = &mut result_bits as *mut u32;
    let ap  = a.as_ptr() as usize;
    let bp  = b.as_ptr() as usize;
    let rem = n;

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

/// Row-major multiply. Each B column is gathered (k ≤ [`MATMUL_MAX_K`])
/// and reduced with [`dot_f32_rvv`].
#[cfg(feature = "rvv")]
pub fn matmul_f32_rvv(
    c: &mut [f32], a: &[f32], b: &[f32], m: usize, k: usize, n: usize,
) {
    let kk = k.min(MATMUL_MAX_K);
    let mut b_col = [0.0f32; MATMUL_MAX_K];
    for i in 0..m {
        for j in 0..n {
            for l in 0..kk { b_col[l] = b[l*n+j]; }
            c[i*n+j] = dot_f32_rvv(&a[i*k..(i+1)*k], &b_col[..kk]);
        }
    }
}

// One `VecState` per TID, passed in from `context_switch_rvv.S` (the
// offset comes from `offset_of!`, not a literal into `Task`).
// Sized for [`MAX_VLEN_BYTES`], the widest `vlenb` this build allows.
// A narrower hart uses a prefix of each 8-register group. `vs8r.v` /
// `vl8r.v` move `8 * vlenb` bytes, so a wider hart is refused at boot
// rather than overrun the buffer.

/// Tasks with a vector-state slot.
#[cfg(feature = "rvv")]
const MAX_VEC_TASKS: usize = 64;

/// Widest `vlenb` (CSR 0xC22) `VecState` holds: 32 bytes, VLEN=256.
/// A wider hart must raise this before `rvv` is enabled on it.
#[cfg(feature = "rvv")]
pub const MAX_VLEN_BYTES: usize = 32;

/// 32 registers at [`MAX_VLEN_BYTES`].
#[cfg(feature = "rvv")]
const VREGS_BYTES: usize = 32 * MAX_VLEN_BYTES;

/// vregs plus `vl` / `vtype` / `vstart`, before the `align(64)` pad.
#[cfg(feature = "rvv")]
const VEC_STATE_CORE_BYTES: usize = VREGS_BYTES + 24;

/// Pad so the core is a multiple of 64.
#[cfg(feature = "rvv")]
const VEC_STATE_PAD: usize = (64 - VEC_STATE_CORE_BYTES % 64) % 64;

/// One task's vector file, sized for [`MAX_VLEN_BYTES`], not the live `vlenb`.
#[cfg(feature = "rvv")]
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct VecState {
    /// v0–v31, [`MAX_VLEN_BYTES`] each. Four `vs8r` groups.
    pub vregs:  [u8; VREGS_BYTES],
    /// `vl` at save.
    pub vl:     u64,
    /// `vtype` at save.
    pub vtype:  u64,
    /// `vstart` at save.
    pub vstart: u64,
    /// Up to a multiple of 64.
    _pad: [u8; VEC_STATE_PAD],
}

#[cfg(feature = "rvv")]
const ZERO_VEC_STATE: VecState = VecState {
    vregs: [0u8; VREGS_BYTES], vl: 0, vtype: 0, vstart: 0, _pad: [0u8; VEC_STATE_PAD],
};

#[cfg(feature = "rvv")]
static mut VEC_STATES: [VecState; MAX_VEC_TASKS] = [ZERO_VEC_STATE; MAX_VEC_TASKS];

/// Cached `vlenb`. 0 means unset or refused (RVV 1.0: VLEN >= 32, so a
/// real hart never reports 0). Save and restore no-op on 0.
#[cfg(feature = "rvv")]
static VLEN_BYTES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// This hart's `vlenb` (CSR 0xC22).
#[cfg(feature = "rvv")]
#[inline(always)]
pub fn read_vlenb() -> usize {
    let v: usize;
    unsafe {
        asm!(".option arch, +v", "csrr {0}, vlenb", out(reg) v, options(nomem, nostack));
    }
    v
}

/// Boot's verdict on V. Probe-off leaves save/restore as no-ops.
#[cfg(feature = "rvv")]
static V_USABLE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Record the boot's verdict on V, before the first task.
#[cfg(feature = "rvv")]
pub fn set_usable(on: bool) {
    V_USABLE.store(on, core::sync::atomic::Ordering::Release);
}

/// Vector kernels may run on this boot.
#[cfg(feature = "rvv")]
#[inline(always)]
pub fn usable() -> bool {
    V_USABLE.load(core::sync::atomic::Ordering::Relaxed)
}

/// Once, before any task runs. `Ok(vlenb)` enables save/restore.
/// `Err(vlenb)` (0, or above [`MAX_VLEN_BYTES`]) leaves it disabled:
/// the returned width is what the caller prints.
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

/// This hart's `vlenb` if it matches the boot hart's sizing, else 0.
/// A mismatch would overrun `VecState` or restore the wrong width.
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

/// Cached `vlenb`, or 0 if disabled.
#[cfg(feature = "rvv")]
#[inline(always)]
fn vlen_bytes() -> usize {
    VLEN_BYTES.load(core::sync::atomic::Ordering::Relaxed) as usize
}

/// Save v0–v31 and `vl` / `vtype` / `vstart` for `tid`.
///
/// # Safety
/// `tid` is `Task.tid` from `context_switch_rvv.S` (`offset_of!`, not a literal).
#[cfg(feature = "rvv")]
#[no_mangle]
pub unsafe extern "C" fn rvv_ctx_save(tid: u32) {
    let tid = tid as usize;
    if tid >= MAX_VEC_TASKS { return; }

    let vlenb = vlen_bytes();
    if vlenb == 0 { return; }
    let stride = vlenb * 8; // one vs8r.v: 8 registers

    let base = (&raw mut VEC_STATES[tid]) as *mut u8;
    let mut vl:     u64 = 0;
    let mut vtype:  u64 = 0;
    let mut vstart: u64 = 0;

    asm!(
        ".option arch, +v",
        // vs8r.v ignores vl/vtype. Stride is this hart's vlenb*8.
        "vs8r.v v0,  ({b})",
        "add    {t}, {b}, {stride}",
        "vs8r.v v8,  ({t})",
        "add    {t}, {t}, {stride}",
        "vs8r.v v16, ({t})",
        "add    {t}, {t}, {stride}",
        "vs8r.v v24, ({t})",
        "csrr {vl},     vl",
        "csrr {vtype},  vtype",
        "csrr {vstart}, vstart",
        b      = in(reg)  base,
        t      = out(reg) _,
        stride = in(reg)  stride,
        vl     = out(reg) vl,
        vtype  = out(reg) vtype,
        vstart = out(reg) vstart,
    );

    (base.add(VREGS_BYTES) as *mut u64).write(vl);
    (base.add(VREGS_BYTES + 8) as *mut u64).write(vtype);
    (base.add(VREGS_BYTES + 16) as *mut u64).write(vstart);
}

/// Restore v0–v31 and `vl` / `vtype` / `vstart` for `tid`.
///
/// # Safety
/// As [`rvv_ctx_save`].
#[cfg(feature = "rvv")]
#[no_mangle]
pub unsafe extern "C" fn rvv_ctx_restore(tid: u32) {
    let tid = tid as usize;
    if tid >= MAX_VEC_TASKS { return; }

    let vlenb = vlen_bytes();
    if vlenb == 0 { return; }
    let stride = vlenb * 8; // one vl8r.v: 8 registers

    let base   = (&raw const VEC_STATES[tid]) as *const u8;
    let vl:     u64 = (base.add(VREGS_BYTES) as *const u64).read();
    let vtype:  u64 = (base.add(VREGS_BYTES + 8) as *const u64).read();
    let vstart: u64 = (base.add(VREGS_BYTES + 16) as *const u64).read();

    asm!(
        ".option arch, +v",
        // rd = x0: set vl/vtype, write no GPR. vl8r.v ignores them.
        "vsetvl zero, {vl}, {vtype}",
        "vl8r.v v0,  ({b})",
        "add    {t}, {b}, {stride}",
        "vl8r.v v8,  ({t})",
        "add    {t}, {t}, {stride}",
        "vl8r.v v16, ({t})",
        "add    {t}, {t}, {stride}",
        "vl8r.v v24, ({t})",
        "csrw vstart, {vstart}",
        b      = in(reg) base,
        t      = out(reg) _,
        stride = in(reg) stride,
        vl     = in(reg) vl,
        vtype  = in(reg) vtype,
        vstart = in(reg) vstart,
    );
}

// Isolation probe (canary): the same whole-register moves as save/restore.
// Kernel side is `rvv-isolation-probe`.

/// Fill v0–v31 with `pattern`, `vlenb` bytes each. No-op when vector state is off.
///
/// # Safety
/// `+v` is available (`rvv`).
#[cfg(feature = "rvv")]
pub unsafe fn probe_fill_pattern(pattern: u8) {
    let vlenb = vlen_bytes();
    if vlenb == 0 { return; }
    let stride = vlenb * 8;

    let buf = [pattern; VREGS_BYTES];
    let base = buf.as_ptr();
    asm!(
        ".option arch, +v",
        "vl8r.v v0,  ({b})",
        "add    {t}, {b}, {stride}",
        "vl8r.v v8,  ({t})",
        "add    {t}, {t}, {stride}",
        "vl8r.v v16, ({t})",
        "add    {t}, {t}, {stride}",
        "vl8r.v v24, ({t})",
        b      = in(reg) base,
        t      = out(reg) _,
        stride = in(reg) stride,
    );
}

/// Every byte `vs8r.v` wrote still equals `pattern`. `true` if vector state is off.
///
/// # Safety
/// As [`probe_fill_pattern`].
#[cfg(feature = "rvv")]
pub unsafe fn probe_check_pattern(pattern: u8) -> bool {
    let vlenb = vlen_bytes();
    if vlenb == 0 { return true; }
    let stride = vlenb * 8;

    let mut buf = [0u8; VREGS_BYTES];
    let base = buf.as_mut_ptr();
    asm!(
        ".option arch, +v",
        "vs8r.v v0,  ({b})",
        "add    {t}, {b}, {stride}",
        "vs8r.v v8,  ({t})",
        "add    {t}, {t}, {stride}",
        "vs8r.v v16, ({t})",
        "add    {t}, {t}, {stride}",
        "vs8r.v v24, ({t})",
        b      = in(reg) base,
        t      = out(reg) _,
        stride = in(reg) stride,
    );
    // The tail out to MAX_VLEN_BYTES was not written.
    buf[..32 * vlenb].iter().all(|&byte| byte == pattern)
}

/// `(scalar_cycles, rvv_cycles, scalar, rvv)`. `a` and `b` are the same length.
#[cfg(feature = "rvv")]
pub fn bench_dot(a: &[f32], b: &[f32]) -> (u64, u64, f32, f32) {
    let t0 = rdcycle();
    let s  = dot_f32_scalar(a, b);
    let t1 = rdcycle();
    let v  = dot_f32_rvv(a, b);
    let t2 = rdcycle();
    (t1 - t0, t2 - t1, s, v)
}

/// `(scalar_cycles, rvv_cycles)`. `cs` and `cv` are each `m * n`.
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
