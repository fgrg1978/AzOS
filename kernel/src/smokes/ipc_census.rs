// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The periodic fast-IPC census task (`ipc-census`).

use crate::*;

#[cfg(feature = "ipc-census")]
const IPC_CENSUS_INTERVAL: u64 = 20_000_000; // 2 s at the 10 MHz CLINT

/// Rising `accepted` means a server stopped replying. Rising `pending` means it stopped being woken. A per-exchange trace moves that race.
#[cfg(feature = "ipc-census")]
pub(crate) fn ipc_census_task(_arg: usize) {
    let mut last = (0u32, 0u32, 0u32, 0u32);
    loop {
        let now = azos_ipc::fastcall::census();
        // A steady state prints nothing, so a wedge is the last line before silence.
        if now != last {
            let (ready, blocked, running, per_cpu, ready_unq, blk_q, by_rsn) =
                azos_sched::task_census();
            kprintln!(
                "[IPC-CENSUS] pending={} accepted={} replied={} used={} (suma={}) | ready={} blocked={} running={} | rq={:?} | LOST ready_unqueued={} blocked_queued={}",
                now.0, now.1, now.2, now.3, now.0 + now.1 + now.2, ready, blocked, running, per_cpu,
                ready_unq, blk_q);
            kprintln!("[IPC-CENSUS] blocked_on: fastclient={} fastserver={} timer={} waitq={} otros={}",
                by_rsn[0], by_rsn[1], by_rsn[2], by_rsn[3], by_rsn[4]);
            let (ft, fr, fw, fg, fe, fns, fw0) = azos_syscall::dispatch::fast_call_stats::read();
            kprintln!("[IPC-CENSUS] fast_call: turns={} ready={} waiting={} waiting_turn0={} gone={} exhausted={} no_slot={}",
                ft, fr, fw, fw0, fg, fe, fns);
            let u = azos_sched::unswitched::read();
            let bsp = azos_sched::unswitched::block_split();
            kprintln!("[IPC-CENSUS] no-switch returns WITH CURRENT BLOCKED: queue={} self={} | with Running: queue={} self={} | block skipped={} slept={}",
                u.0, u.1, u.2, u.3, bsp.0, bsp.1);
            let (d, st, mm, ab, enq, late, sched_enq) = azos_sched::wake_counters();
            kprintln!("[IPC-CENSUS] wake: dispatched={} stamped={} MISMATCH={} absent={} enq_refused={} late_dispatch={} sched_enq_refused={}",
                d, st, mm, ab, enq, late, sched_enq);
            // state 3 is Replied. A caller matching a sleeping client's tid, and a slot matching the index, is a lost wake.
            let mut slots = [(0u8, 0u8, 0u32, 0u32); 8];
            let ns = azos_ipc::fastcall::slot_ids(&mut slots);
            for e in slots.iter().take(ns) {
                kprintln!("[IPC-CENSUS]   slot idx={} state={} caller={} server={}",
                    e.0, e.1, e.2, e.3);
            }
            let mut unq = [(0u32, 0u32, 0u32, [0u8; 8], 0 as azos_sched::task::ready_site::Tag); 8];
            let nu = azos_sched::ready_unqueued_ids(&mut unq);
            for e in unq.iter().take(nu) {
                let name = core::str::from_utf8(&e.3).unwrap_or("?");
                kprintln!("[IPC-CENSUS]   READY-UNQUEUED tid={} prio={} home={} name={} by={} on_hart={}",
                    e.0, e.1, e.2, name,
                    azos_sched::task::ready_site::name(e.4), azos_sched::task::ready_site::hart(e.4));
            }
            let mut cur = [(0u32, 0u32, [0u8; 8]); azos_sched::MAX_CPUS];
            azos_sched::current_snapshot(&mut cur);
            for (cpu, e) in cur.iter().enumerate() {
                if e.0 == 0 { continue; }
                let name = core::str::from_utf8(&e.2).unwrap_or("?");
                kprintln!("[IPC-CENSUS]   cpu={} cur_tid={} word={:#x} name={}",
                    cpu, e.0, e.1, name);
            }
            // `word` bit 3 is WAKE_STAMP. Blocked with saving set can only be stamped. No switch-out sweeps it.
            let mut blk = [(0u32, false, 0u32, 0u32, false); 8];
            let nb = azos_sched::blocked_fastipc_ids(&mut blk);
            for e in blk.iter().take(nb) {
                kprintln!("[IPC-CENSUS]   blocked tid={} client={} payload={} word={:#x} saving={}",
                    e.0, e.1, e.2, e.3, e.4);
            }
            last = now;
        }
        // A yield loop would spin and compete with the race this is measuring.
        let dl = azos_time::now() + IPC_CENSUS_INTERVAL;
        azos_sched::task_block(azos_sched::WaitReason::Timer(dl));
    }
}
