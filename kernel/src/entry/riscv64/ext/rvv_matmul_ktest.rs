// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_arch::fp;

// Late: a vector region needs the running task's area, so the vector path runs only in a task that has one.
azos_ktest::ktest_late! {
    fn rvv_matmul_matches_scalar_at_every_k() {
        const M: usize = 2;
        const N: usize = 3;
        if !fp::usable() {
            return azos_ktest::skip!("no V on this hart");
        }
        if !crate::entry::riscv64::fp::attach_current(false) {
            return Err("the ktest task got no vector area, so matmul_f32_rvv would run the scalar path");
        }
        for k in [1usize, 63, 64, 65, 200] {
            // Small integers: every partial sum is exact, so any order of summing gives the same bits.
            let a: alloc::vec::Vec<f32> = (0..M * k).map(|i| (i % 7) as f32 - 3.0).collect();
            let b: alloc::vec::Vec<f32> = (0..k * N).map(|i| (i % 5) as f32 - 2.0).collect();
            let (mut scalar, mut vector) = ([0.0f32; M * N], [0.0f32; M * N]);
            fp::matmul_f32_scalar(&mut scalar, &a, &b, M, k, N);
            fp::matmul_f32_rvv(&mut vector, &a, &b, M, k, N);
            if scalar != vector {
                return Err("matmul_f32_rvv differs from matmul_f32_scalar");
            }
        }
        Ok(())
    }
}
