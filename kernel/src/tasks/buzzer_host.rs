// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! In-kernel buzzer host, for as long as the driver lives in the kernel. Callers play directly.
//! This task only steps the timer. It parks until the current step is due, or until a call wakes it.

fn wake_host(tid: u32) {
    azos_sched::scheduler::wake_task_by_tid(
        tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
}

/// Longest park with nothing timed: a lost wake costs at most this.
const IDLE_PARK_MS: u64 = 1_000;

/// Started when the buzzer comes up in the kernel, and again if it moves into the kernel.
pub(crate) fn buzzer_host_task(_: usize) {
    use crate::kprintln;
    use azos_devhost::buzzer_host::{host_step, SOURCE_MARKER};
    use azos_time::{now, TIMER_FREQ};
    let tid = azos_sched::current_task_tid();
    let place = crate::buzzer::place();
    let mut park = host_step(tid, wake_host, &place);
    kprintln!("[BUZZER] kernel host tid={}: serving ({})",
              tid, core::str::from_utf8(SOURCE_MARKER).unwrap_or("?"));
    loop {
        let ms = if park == 0 { IDLE_PARK_MS } else { park as u64 };
        let until = now() + ms * (TIMER_FREQ / 1000);
        // A call wakes this early on purpose. The new sound may be due sooner, and `host_step` reads the park again.
        if now() < until {
            azos_sched::task_block(azos_sched::WaitReason::Timer(until));
        }
        // Smoke panic in the host. It holds no lock here.
        #[cfg(feature = "drv-contain-smoke")]
        if crate::smokes::drv_contain_smoke::take_panic_request() {
            panic!("drv-contain-smoke: deliberate panic in the buzzer's kernel host");
        }
        park = host_step(tid, wake_host, &place);
    }
}
