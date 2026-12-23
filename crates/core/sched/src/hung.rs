// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Hung task: `Blocked`, the wait names an owner, and the switch count is unchanged for the timeout.
//! A server, a wait queue, a port, a timed sleep, and a PI futex name no owner.
//! Stuck CPU: in the kernel for the timeout, QSBR word unmoved, and no tick found it preemptible.
//! Times are timebase ticks.

use crate::task::{WaitReason, MAX_TASKS};
use azos_sync::qsbr_core;
use azos_sync::waitgraph::EdgeKind;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

/// Kconfig HUNG_DETECT.
pub const ON: bool = azos_limits::HUNG_DETECT;

const NTASK: usize = if ON { MAX_TASKS } else { 0 };
const NCPU: usize = if ON && azos_sync::qsbr::ON { azos_limits::NR_CPUS } else { 0 };

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Call = 0,
    Owner = 1,
    Cpu = 2,
}

/// One report, captured when the timeout ran out.
#[derive(Clone, Copy, Debug)]
pub struct Finding {
    pub kind: Kind,
    /// Task tid, or CPU id.
    pub subject: u32,
    /// Task slot for `Call` and `Owner`.
    pub slot: usize,
    /// Ticks the same reading stood.
    pub waited: u64,
    /// Tid that must act, when the graph knows.
    pub culprit: Option<u32>,
    /// Call handle (low 32 bits), edge kind, or a CPU's progress word.
    pub detail: u32,
}

/// `None` when the wait names no owner.
pub const fn watched(reason: WaitReason, edge: Option<EdgeKind>) -> Option<Kind> {
    match (edge, reason) {
        (Some(EdgeKind::IpcCall), _) | (None, WaitReason::FastIpcClient(_)) => Some(Kind::Call),
        (Some(EdgeKind::Mutex | EdgeKind::Claim), _) => Some(Kind::Owner),
        _ => None,
    }
}

struct TaskSeen {
    tid: AtomicU32,
    switches: AtomicU64,
    since: AtomicU64,
    reported: AtomicBool,
}

struct CpuSeen {
    word: AtomicU64,
    since: AtomicU64,
    /// 0 not watching, 1 watching, 2 reported.
    state: AtomicU32,
}

static BLIND_TASKS: AtomicBool = AtomicBool::new(false);
static BLIND_CPUS: AtomicBool = AtomicBool::new(false);

/// Gate canary `hung-task-blind` (ktest `hung_task_detector_reports_a_blocked_owner_wait`):
/// the scan reads no task.
pub fn canary_blind_tasks() {
    BLIND_TASKS.store(true, Ordering::Relaxed);
}

/// Gate canary `hung-cpu-blind` (ktest `stuck_cpu_detector_names_the_cpu`): the
/// scan reads no CPU.
pub fn canary_blind_cpus() {
    BLIND_CPUS.store(true, Ordering::Relaxed);
}

/// The newest tick at which each CPU was preemptible, in timebase ticks.
static PREEMPTIBLE_AT: [AtomicU64; NCPU] = [const { AtomicU64::new(0) }; NCPU];

/// Note that this CPU was preemptible at timebase `now`. Interrupt context.
#[inline]
pub fn tick(now: u64) {
    if NCPU != 0 && azos_sync::preempt::depth() == 0 {
        // percpu-hint: the timer interrupt: interrupts off
        if let Some(at) = PREEMPTIBLE_AT.get(crate::smp::current_cpu_id()) {
            at.store(now, Ordering::Relaxed);
        }
    }
}

/// First sighting of each task and CPU's current reading. One owner scans.
pub struct Hung {
    tasks: [TaskSeen; NTASK],
    cpus: [CpuSeen; NCPU],
}

impl Hung {
    pub const fn new() -> Self {
        Hung {
            tasks: [const {
                TaskSeen {
                    tid: AtomicU32::new(0),
                    switches: AtomicU64::new(0),
                    since: AtomicU64::new(0),
                    reported: AtomicBool::new(false),
                }
            }; NTASK],
            cpus: [const {
                CpuSeen { word: AtomicU64::new(0), since: AtomicU64::new(0), state: AtomicU32::new(0) }
            }; NCPU],
        }
    }

    /// One scan. Each hang is handed to `found` once, then watched afresh after it moves.
    pub fn scan(&self, now: u64, task_ticks: u64, cpu_ticks: u64, external_wait: impl Fn(usize, u32) -> bool, mut found: impl FnMut(Finding)) {
        for (idx, seen) in self.tasks.iter().enumerate() {
            self.task(idx, seen, now, task_ticks, &external_wait, &mut found);
        }
        self.cpus(now, cpu_ticks, &mut found);
    }

    fn task(&self, idx: usize, seen: &TaskSeen, now: u64, timeout: u64, external_wait: &impl Fn(usize, u32) -> bool, found: &mut impl FnMut(Finding)) {
        let row = if BLIND_TASKS.load(Ordering::Relaxed) { None } else { crate::scheduler::blocked_task_at(idx) };
        let watch = row.and_then(|r| watched(r.reason, r.edge.map(|e| e.0)).map(|k| (r, k)));
        let Some((row, kind)) = watch.filter(|(r, k)| *k != Kind::Call || !external_wait(idx, r.tid)) else {
            seen.tid.store(0, Ordering::Relaxed);
            return;
        };
        if seen.tid.load(Ordering::Relaxed) != row.tid || seen.switches.load(Ordering::Relaxed) != row.switches {
            seen.tid.store(row.tid, Ordering::Relaxed);
            seen.switches.store(row.switches, Ordering::Relaxed);
            seen.since.store(now, Ordering::Relaxed);
            seen.reported.store(false, Ordering::Relaxed);
            return;
        }
        let since = seen.since.load(Ordering::Relaxed);
        if seen.reported.load(Ordering::Relaxed) || !qsbr_core::stalled(since, now, timeout) {
            return;
        }
        seen.reported.store(true, Ordering::Relaxed);
        let (owner, detail) = match (row.edge, row.reason) {
            (Some((k, owner)), _) => (owner, k as u32),
            (None, WaitReason::FastIpcClient(h)) => (None, h as u32),
            _ => (None, 0),
        };
        found(Finding {
            kind,
            subject: row.tid,
            slot: idx,
            waited: now.wrapping_sub(since),
            culprit: owner.and_then(|s| crate::scheduler::tid_for_idx(s as usize)),
            detail,
        });
    }

    fn cpus(&self, now: u64, timeout: u64, found: &mut impl FnMut(Finding)) {
        // percpu-hint: a stale id only skips one CPU's check for a pass
        let me = crate::smp::current_cpu_id();
        for (cpu, seen) in self.cpus.iter().enumerate().take(azos_percpu::nr_cpu_ids()) {
            let word = if cpu == me || !azos_percpu::cpu_online(cpu) || BLIND_CPUS.load(Ordering::Relaxed) {
                None
            } else {
                azos_sync::qsbr::cpu_word(cpu)
            };
            let Some(word) = word.filter(|&w| !qsbr_core::quiescent(w)) else {
                seen.state.store(0, Ordering::Relaxed);
                continue;
            };
            if seen.state.load(Ordering::Relaxed) == 0 || seen.word.load(Ordering::Relaxed) != word {
                seen.word.store(word, Ordering::Relaxed);
                seen.since.store(now, Ordering::Relaxed);
                seen.state.store(1, Ordering::Relaxed);
                continue;
            }
            let since = seen.since.load(Ordering::Relaxed);
            if seen.state.load(Ordering::Relaxed) != 1 || !qsbr_core::stalled(since, now, timeout) {
                continue;
            }
            // A later preemptible tick means the CPU can still schedule.
            if PREEMPTIBLE_AT[cpu].load(Ordering::Relaxed) >= since {
                continue;
            }
            seen.state.store(2, Ordering::Relaxed);
            found(Finding {
                kind: Kind::Cpu,
                subject: cpu as u32,
                slot: 0,
                waited: now.wrapping_sub(since),
                culprit: None,
                detail: word as u32,
            });
        }
    }
}

impl Default for Hung {
    fn default() -> Self {
        Self::new()
    }
}
