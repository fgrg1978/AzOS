// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Prints the decision ring (`DECISION_RECORDS_CONSOLE`).
//! A record overwritten before it was read is counted on its own line. The missing text is not filled in.

use azos_records::record::Read;
use azos_sched::WaitReason;

use crate::kprintln;

const POLL_MS: u64 = 50;

fn decision_console_task(_: usize) {
    let poll = POLL_MS * (azos_time::TIMER_FREQ / 1000).max(1);
    let mut next = 1u64;
    loop {
        let end = azos_time::now() + poll;
        while azos_time::now() < end {
            azos_sched::task_block(WaitReason::Timer(end));
        }
        let lost = drain(&mut next, azos_decision::total(), |r| {
            let name = r.rule_info().map_or("?", |i| i.name);
            kprintln!("[DECISION] {} {} subject={} n={},{},{}", name, r.verdict_name(), r.subject, r.n[0], r.n[1], r.n[2]);
        });
        if lost != 0 {
            kprintln!("[DECISION] lost {} records to the ring", lost);
        }
    }
}

fn drain(next: &mut u64, last: u64, mut emit: impl FnMut(azos_decision::Record)) -> u64 {
    let mut lost = 0;
    while *next <= last {
        match azos_decision::read_ring(*next) {
            Ok(record) => emit(record),
            Err(Read::Lost(_) | Read::Stale) => lost += 1,
            Err(_) => break,
        }
        *next += 1;
    }
    lost
}

#[cfg(feature = "ktest")]
azos_ktest::ktest! {
    fn decision_console_retries_an_unpublished_record() {
        let writer = azos_records::writer(azos_records::SOURCE_DECISION).ok_or("no decision ring")?;
        let mut next = writer.head() + 1;
        let mut emitted = None;
        let mut lost = 0;
        let head = azos_records::record::Head {
            kind: azos_decision::Rule::WaitCycle as u16 | (azos_decision::Verdict::Refuse as u16) << 8,
            len: azos_records::DECISION_PAYLOAD as u16,
            ..Default::default()
        };
        let seq = writer.publish(&head, |p| {
            for (i, word) in [42, 0, 0, 0, 0].into_iter().enumerate() {
                p.word(i * 8, word);
            }
            lost = drain(&mut next, writer.head(), |r| emitted = Some(r));
        });
        if lost != 0 || emitted.is_some() || next != seq + 1 {
            return Err("the console skipped an in-flight decision");
        }
        let lost = drain(&mut next, seq + 1, |r| emitted = Some(r));
        if lost != 0 || next != seq + 2 || emitted.is_none_or(|r| r.seq != seq + 1 || r.subject != 42) {
            return Err("the console did not emit the completed decision");
        }
        Ok(())
    }
}

/// Under the real-time band, and not pinned to a CPU.
pub(crate) fn create_decision_console_task() {
    azos_sched::task_create("decision-console", decision_console_task, 0, azos_limits::MM_RECLAIM_PRIORITY as u32);
}
