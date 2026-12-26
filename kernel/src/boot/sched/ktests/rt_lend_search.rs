// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// The search for who pays for lent servers, at its worst, against the bound of a lock hold: it runs under the wait graph's lock with
// interrupts off. A search made again because another CPU ended the server's lend meanwhile is not in it. The time fails the test where hold times are enforced, which is where one tick is one instruction.

use azos_arch::Interrupts;
use azos_sched::rt;

/// The shortest of these is taken: the host stops the CPU in some.
const ROUNDS: usize = 32;

azos_ktest::ktest_late! {
    fn lend_search_fits_a_lock_hold() {
        let mut best = u64::MAX;
        let mut reads = 0;
        for _ in 0..ROUNDS {
            let irq = azos_arch::ARCH.disable_all();
            let from = azos_time::now();
            let hold = rt::ktest_worst_hold();
            let took = azos_time::now().saturating_sub(from);
            azos_arch::ARCH.restore(irq);
            let (made, most) = hold.ok_or("a search found a payer among callers that wait elsewhere")?;
            if made != most {
                return Err("the searches of one hold do not read what their bound says");
            }
            best = best.min(took);
            reads = made;
        }
        let ns = best.saturating_mul(1_000_000_000) / azos_time::TIMER_FREQ;
        azos_records::kprintln!("# lend search: reads={} worst_hold_ns={}", reads, ns);
        if azos_sync::lockdep::HOLD_ENFORCE && ns > azos_sync::lockdep::MAX_HOLD_US * 1_000 {
            return Err("the searches of one hold take past LOCK_MAX_HOLD_US");
        }
        Ok(())
    }
}
