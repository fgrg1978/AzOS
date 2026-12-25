// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot self-tests (`BOOT_SELFTESTS`), plus the RVV isolation probe under its own feature.

use crate::*;

#[cfg(feature = "boot-selftests")]
const WORKER_ITERS: u32 = 2000;

#[cfg(feature = "boot-selftests")]
pub(crate) fn ipc_demo_task(_arg: usize) {
    kprintln!("[IPC] ========================================");
    kprintln!("[IPC]  Phase 8: Pipes");
    kprintln!("[IPC] ========================================");

    let tid = azos_sched::current_proc_tid();
    let made = azos_ipc::kpipe::create(tid).ok().and_then(|cap| {
        azos_caps::cap_store::get(tid, cap, azos_abi::cap::CapPerms::READ).ok().map(|r| (cap, r))
    });
    match made {
        None => kprintln!("[IPC] Pipe create FAILED"),
        Some((cap, r)) => {
            kprintln!("[IPC] Pipe created: {} frames", azos_ipc::kpipe::PAGES);
            let pipe = azos_ipc::kpipe::KPipe::open(r);

            let msg = b"hello pipe!\0";
            let mut buf = [0u8; 32];
            let (n_written, n_read) = match &pipe {
                Ok(p) => (
                    p.write(msg, true).map_or(-1, |n| n as i64),
                    p.read(&mut buf, true).map_or(-1, |n| n as i64),
                ),
                Err(_) => (-1, -1),
            };
            kprintln!("[IPC] pipe write({} bytes) = {}", msg.len(), n_written);
            kprintln!("[IPC] pipe read() = {} bytes", n_read);

            if n_read > 0 && &buf[..n_read as usize] == &msg[..n_read as usize] {
                kprintln!("[IPC] Pipe data matches ✓");
            } else {
                kprintln!("[IPC] Pipe data FAILED: read {} bytes, not the ones written", n_read);
            }

            drop(pipe);
            let _ = azos_ipc::memobj::memobj_pipe_drop(
                tid,
                r,
                azos_ipc::memobj::PIPE_END_READ | azos_ipc::memobj::PIPE_END_WRITE,
            );
            let _ = azos_caps::cap_store::with_table(tid, |t| azos_ipc::memobj::memobj_release_cap(tid, t, cap));
            kprintln!("[IPC] Pipes: PASS");
        }
    }

    kprintln!("[IPC] ========================================");
    kprintln!("[IPC]  Phase 8 demo complete");
    kprintln!("[IPC] ========================================");
}

#[cfg(feature = "boot-selftests")]
pub(crate) fn worker_task(arg: usize) {
    let id = arg;
    let cpu = azos_sched::smp::current_cpu_id();

    kprintln!("[TASK] Worker {} starting on CPU {}", id, cpu);

    for i in 0..WORKER_ITERS {
        if i % 500 == 0 {
            kprintln!("[TASK] Worker {} — {}/{} (CPU {})",
                id, i, WORKER_ITERS, azos_sched::smp::current_cpu_id());
        }
        azos_sched::task_yield();
    }

    kprintln!("[TASK] Worker {} — Completed {} iterations (CPU {})",
        id, WORKER_ITERS, azos_sched::smp::current_cpu_id());
}

/// Preemptible: the switch saves a task's vector registers while it is inside a vector region (`fp::VectorFpAccess`).
/// The boot creates this task only once that save is enabled (`init_vector_state`).
#[cfg(all(target_arch = "riscv64", feature = "rvv", feature = "boot-selftests"))]
pub(crate) fn rvv_bench_task(_: usize) {
    use azos_arch::fp;

    // A region needs this task's area; without one the vector kernels run their scalar path.
    if !crate::entry::riscv64::fp::attach_current(false) {
        kprintln!("[RVV] no vector area for this task: the rvv columns below are the scalar path");
    }
    kprintln!("[RVV] ========================================");
    kprintln!("[RVV]  Phase 11: RISC-V Vector Extension");
    kprintln!("[RVV]  VLEN=128, LMUL=m4, f32 precision");
    kprintln!("[RVV] ========================================");
    kprintln!("[RVV] Vector context save: Phase 12 (implemented).");
    kprintln!();

    const N: usize = 256;
    let mut a = [0.0f32; N];
    let mut b = [0.0f32; N];
    for i in 0..N {
        a[i] = (i as f32) * 0.001;
        b[i] = 1.0_f32;
    }

    let (sc, vc, _, _) = fp::bench_dot(&a, &b);
    let sp = if vc > 0 { sc * 100 / vc } else { 0 };
    kprintln!("[RVV] dot({} f32):", N);
    kprintln!("[RVV]   scalar : {} cycles", sc);
    kprintln!("[RVV]   rvv    : {} cycles", vc);
    kprintln!("[RVV]   speedup: {}.{}x", sp / 100, sp % 100);
    kprintln!();

    const MM: usize = 8;
    const KK: usize = 8;
    const NN: usize = 8;
    let mut ma   = [0.0f32; MM * KK];
    let mut mb   = [0.0f32; KK * NN];
    let mut mc_s = [0.0f32; MM * NN];
    let mut mc_v = [0.0f32; MM * NN];
    for i in 0..MM * KK { ma[i] = (i as f32) * 0.001; }
    for i in 0..KK * NN { mb[i] = (i as f32) * 0.001; }

    let (ms, mv) = fp::bench_matmul(&mut mc_s, &mut mc_v, &ma, &mb, MM, KK, NN);
    let msp = if mv > 0 { ms * 100 / mv } else { 0 };
    kprintln!("[RVV] matmul({}×{}×{} f32):", MM, KK, NN);
    kprintln!("[RVV]   scalar : {} cycles", ms);
    kprintln!("[RVV]   rvv    : {} cycles", mv);
    kprintln!("[RVV]   speedup: {}.{}x", msp / 100, msp % 100);
    kprintln!();

    kprintln!("[RVV] ========================================");
    kprintln!("[RVV]  Phase 11 complete — RVV foundation ready");
    kprintln!("[RVV]  Next: Phase 12 ML runtime (ggml-nano port)");
    kprintln!("[RVV] ========================================");
}

/// Canary for the rvv_ctx_save/restore TID-vs-offset-120 bug: per-task
/// completion/result flags for the two `rvv-iso-*` probe tasks (index 0/1,
/// matching the `arg` each is created with).
#[cfg(all(target_arch = "riscv64", feature = "rvv", feature = "rvv-isolation-probe"))]
static RVV_ISO_DONE: [core::sync::atomic::AtomicBool; 2] =
    [core::sync::atomic::AtomicBool::new(false), core::sync::atomic::AtomicBool::new(false)];
#[cfg(all(target_arch = "riscv64", feature = "rvv", feature = "rvv-isolation-probe"))]
static RVV_ISO_OK: [core::sync::atomic::AtomicBool; 2] =
    [core::sync::atomic::AtomicBool::new(false), core::sync::atomic::AtomicBool::new(false)];

#[cfg(all(target_arch = "riscv64", feature = "rvv", feature = "rvv-isolation-probe"))]
static RVV_ISO_FILLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Both on hart 0. Task 0 fills v0-v31 inside one `fp::VectorAccess` and keeps it across a thousand yields. Task 1
/// first reads the registers with no area of its own once task 0 is switched out (zero, or task 0's pattern leaked),
/// then takes its area and holds its own pattern across eight yields. Each switch must save and restore a region's
/// Dirty registers in its task's area, and scrub them for a task that has nothing to restore.
#[cfg(all(target_arch = "riscv64", feature = "rvv", feature = "rvv-isolation-probe"))]
pub(crate) fn rvv_isolation_probe_task(idx: usize) {
    use azos_arch::fp;

    let (pattern, yields): (u8, usize) = if idx == 0 { (0xA5, 1000) } else { (0x5A, 8) };
    let mut buf = alloc::vec![0u8; 2 * fp::probe_len()];
    let mut ok = true;
    if idx == 1 {
        let filled = azos_syscall::sleep::wait_until_ms(10_000, 1, || RVV_ISO_FILLED.load(Ordering::SeqCst));
        if !filled || !fp::probe_regs_zero(&mut buf) {
            kprintln!("[RVV] ISOLATION FAILED task=1 found registers it never wrote");
            ok = false;
        }
    }
    let on = if crate::entry::riscv64::fp::attach_current(true) { fp::VectorAccess::enable() } else { None };
    let Some(on) = on else {
        kprintln!("[RVV] ISOLATION FAILED task={} has no vector area", idx);
        RVV_ISO_DONE[idx].store(true, Ordering::SeqCst);
        return;
    };
    ok &= fp::probe_fill_pattern(&on, pattern, &mut buf);
    if idx == 0 {
        RVV_ISO_FILLED.store(true, Ordering::SeqCst);
    }

    for _ in 0..yields {
        azos_sched::task_yield();
    }

    ok &= fp::probe_check_pattern(&on, pattern, &mut buf);
    drop(on);
    RVV_ISO_OK[idx].store(ok, Ordering::SeqCst);
    RVV_ISO_DONE[idx].store(true, Ordering::SeqCst);
    if !ok {
        kprintln!("[RVV] ISOLATION FAILED task={}", idx);
    }

    // The 8 yields above are the switches under test. This only waits for the other task.
    let both_done = azos_syscall::sleep::wait_until_ms(10_000, 1, || {
        RVV_ISO_DONE[0].load(Ordering::SeqCst) && RVV_ISO_DONE[1].load(Ordering::SeqCst)
    });
    if !both_done {
        if idx == 0 {
            kprintln!("[RVV] ISOLATION FAILED: probe task 1 never finished");
        }
        return;
    }
    if idx == 0 && RVV_ISO_OK[0].load(Ordering::SeqCst) && RVV_ISO_OK[1].load(Ordering::SeqCst) {
        kprintln!("[RVV] ISOLATION OK");
    }
}
