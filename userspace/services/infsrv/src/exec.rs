// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Two ways to run a GGUF variant in process.
//!
//! `cpu-ggml` is `azos_ml::ggml_nano` with a sequential dot product, on every
//! ISA. `rvv` keeps the same layers, the same dequantisers, and the same loop
//! over output rows. The dot product runs on the RISC-V vector unit, 16 floats
//! at a time at VLEN 128. Only riscv64, only when the vDSO capability word says
//! the hart implements V (`azos_libsys::hwcap::HWCAP_RV_V`: the CPU has it and
//! ring 3 may use it), and only after [`Exec::probe`] sees the vector result
//! match the sequential one. A mismatch stays on `cpu-ggml`, and the startup
//! line says so.
//!
//! Both are the bundle's `BACKEND_GGUF`: a file the CPU runs. This machine
//! picks the kernel. The vector kernel only makes a run shorter than the
//! signed worst case. Without the vector unit a run can be slower than the
//! publisher measured, and that overrun is charged back ([`crate::broker`]).
//!
//! A tensor is `f32`, little-endian, `n * 4` bytes, `n <= MAX_WIDTH`.

use azos_ml::ggml_nano::{gguf_mlp_infer, gguf_mlp_infer_with, MAX_WIDTH};
use azos_ml::gguf::GgufFile;

/// Largest tensor either backend accepts, in elements.
pub const MAX_ELEMS: usize = MAX_WIDTH;

/// Dot product a run uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kernel {
    /// Sequential loop (`cpu-ggml`).
    Scalar,
    /// Vector unit (`rvv`).
    Rvv,
}

/// Backend this service runs its variants on.
#[derive(Clone, Copy, Debug)]
pub struct Exec {
    kernel: Kernel,
}

/// Why the vector kernel is on or off. Printed at startup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RvvVerdict {
    /// Vector kernel selected.
    On,
    /// This ISA has no vector unit.
    NotThisIsa,
    /// The hart lacks V, or ring 3 may not use it.
    NoHardware,
    /// Vector and sequential results disagreed, so the vector kernel stays off.
    Mismatch,
}

impl Exec {
    /// Scalar backend. Every ISA has one.
    pub const fn scalar() -> Exec {
        Exec { kernel: Kernel::Scalar }
    }

    /// Best backend on this hart. `hart_has_v` is the capability word's V bit,
    /// ignored off riscv64. Also returns why the vector kernel is on or off.
    pub fn probe(hart_has_v: bool) -> (Exec, RvvVerdict) {
        #[cfg(target_arch = "riscv64")]
        {
            if !hart_has_v {
                return (Exec::scalar(), RvvVerdict::NoHardware);
            }
            if !agrees(rvv::dot) {
                return (Exec::scalar(), RvvVerdict::Mismatch);
            }
            (Exec { kernel: Kernel::Rvv }, RvvVerdict::On)
        }
        #[cfg(not(target_arch = "riscv64"))]
        {
            let _ = hart_has_v;
            (Exec::scalar(), RvvVerdict::NotThisIsa)
        }
    }

    /// Kernel selected for runs.
    pub const fn kernel(&self) -> Kernel {
        self.kernel
    }

    /// Run GGUF `blob` on `input` into `output`. Both are little-endian `f32`
    /// tensors. `false` when `blob` is not a two-layer MLP of these sizes.
    /// Load already rejected that shape, so `false` here is the service
    /// failing, not the caller.
    pub fn run(&self, blob: &[u8], input: &[u8], output: &mut [u8]) -> bool {
        match self.kernel {
            Kernel::Scalar => run_with(dot_seq, blob, input, output),
            #[cfg(target_arch = "riscv64")]
            Kernel::Rvv => run_with(rvv::dot, blob, input, output),
            #[cfg(not(target_arch = "riscv64"))]
            Kernel::Rvv => false,
        }
    }
}

/// Sequential dot product for `cpu-ggml`. Same arithmetic as
/// `azos_ml::gguf_mlp_infer`, written out so [`run_with`] can take it as a value.
pub fn dot_seq(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let mut acc = 0.0f32;
    for i in 0..n {
        acc += a[i] * b[i];
    }
    acc
}

/// [`Exec::run`] with the dot product passed in. Tests use this to show which
/// kernel ran, and the vector kernel plugs in here.
pub fn run_with(dot: impl Fn(&[f32], &[f32]) -> f32 + Copy, blob: &[u8], input: &[u8], output: &mut [u8]) -> bool {
    let (n_in, n_out) = (input.len() / 4, output.len() / 4);
    if input.len() % 4 != 0 || output.len() % 4 != 0 || n_in > MAX_ELEMS || n_out > MAX_ELEMS {
        return false;
    }
    let Some(gguf) = GgufFile::parse(blob) else { return false };
    let mut x = [0.0f32; MAX_ELEMS];
    for (i, c) in input.chunks_exact(4).enumerate() {
        x[i] = f32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    let mut y = [0.0f32; MAX_ELEMS];
    if !gguf_mlp_infer_with(dot, &gguf, &x[..n_in], &mut y[..n_out]) {
        return false;
    }
    for (i, c) in output.chunks_exact_mut(4).enumerate() {
        c.copy_from_slice(&y[i].to_le_bytes());
    }
    true
}

/// Whether `blob` is what the bundle claims: a two-layer `f32` MLP from
/// `in_bytes` to `out_bytes`. Checked once at load, on zeros, with the
/// sequential kernel. The dimension checks live in `gguf_mlp_infer`, so a
/// call never meets a model of the wrong shape.
pub fn fits(blob: &[u8], in_bytes: u32, out_bytes: u32) -> bool {
    let (n_in, n_out) = ((in_bytes / 4) as usize, (out_bytes / 4) as usize);
    if in_bytes % 4 != 0 || out_bytes % 4 != 0 || n_in == 0 || n_out == 0 || n_in > MAX_ELEMS || n_out > MAX_ELEMS {
        return false;
    }
    let Some(gguf) = GgufFile::parse(blob) else { return false };
    let x = [0.0f32; MAX_ELEMS];
    let mut y = [0.0f32; MAX_ELEMS];
    gguf_mlp_infer(&gguf, &x[..n_in], &mut y[..n_out])
}

/// Probe of 37 non-integer products of mixed sign, so a lost term or a dropped
/// carry changes the sum. The length is not a multiple of the vector register.
/// A different order of addition may round differently from the sequential
/// one, within the bound every order of `f32` additions keeps.
pub fn agrees(dot: impl Fn(&[f32], &[f32]) -> f32) -> bool {
    const N: usize = 37;
    let (mut a, mut b) = ([0.0f32; N], [0.0f32; N]);
    let mut seed = 0x9E37_79B9u32;
    let mut next = || {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (seed >> 8) as f32 / (1u32 << 24) as f32 + 0.5
    };
    let mut magnitude = 0.0f32;
    for i in 0..N {
        a[i] = next();
        b[i] = if i % 2 == 0 { next() } else { -next() };
        magnitude += (a[i] * b[i]).abs();
    }
    (dot(&a, &b) - dot_seq(&a, &b)).abs() <= N as f32 * f32::EPSILON * magnitude
}

// arch-only: the RISC-V vector unit has no counterpart in this program on other ISAs (they run the sequential kernel)
/// RISC-V vector dot product. Same instructions as the kernel's `dot_f32_rvv`
/// in `arch/riscv/src/fp.rs`: LMUL 4, `vfredusum` into element 0 of v16.
#[cfg(target_arch = "riscv64")]
mod rvv {
    use core::arch::asm;

    pub fn dot(a: &[f32], b: &[f32]) -> f32 {
        let n = a.len().min(b.len());
        if n == 0 {
            return 0.0;
        }
        let mut result_bits: u32 = 0;
        let rp = &mut result_bits as *mut u32;
        let (ap, bp) = (a.as_ptr() as usize, b.as_ptr() as usize);
        // SAFETY: the loop reads `n` floats from each slice and stores one 32-bit
        // word at `rp`; `.option arch` enables the vector and float mnemonics
        // inside the block only (this target has neither type-level), and the
        // caller runs it only when the hart implements V and ring 3 may use it
        // (`Exec::probe`).
        unsafe {
            asm!(
                ".option push",
                ".option arch, +v, +f, +d",
                "vsetivli zero, 1, e32, m1, ta, ma",
                "vmv.v.i  v16, 0",
                "1:",
                "beqz     {rem}, 2f",
                "vsetvli  {vl}, {rem}, e32, m4, ta, ma",
                "vle32.v  v0, ({ap})",
                "vle32.v  v4, ({bp})",
                "vfmul.vv v8, v0, v4",
                "vfredusum.vs v16, v8, v16",
                "slli     {tmp}, {vl}, 2",
                "add      {ap}, {ap}, {tmp}",
                "add      {bp}, {bp}, {tmp}",
                "sub      {rem}, {rem}, {vl}",
                "j        1b",
                "2:",
                "vsetivli zero, 1, e32, m1, ta, ma",
                "vse32.v  v16, ({rp})",
                ".option pop",
                ap = inout(reg) ap => _,
                bp = inout(reg) bp => _,
                rem = inout(reg) n => _,
                vl = out(reg) _,
                tmp = out(reg) _,
                rp = in(reg) rp,
            );
        }
        f32::from_bits(result_bits)
    }
}
