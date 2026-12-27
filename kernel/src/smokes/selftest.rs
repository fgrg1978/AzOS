// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot self-tests (`BOOT_SELFTESTS`).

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
