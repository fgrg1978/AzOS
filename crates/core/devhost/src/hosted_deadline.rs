// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The deadline of the kernel-hosted call a task is serving, set around the
//! call by `khost::serve_admitted` and read by `motor_host`.

/// One slot per task.
const HOSTED_SLOTS: usize = azos_limits::MAX_TASKS;

/// Deadline of the hosted call this task is serving, absolute ns (0 = none).
static HOSTED: [core::sync::atomic::AtomicU64; HOSTED_SLOTS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; HOSTED_SLOTS];

/// While it lives, slot `slot` is held to `deadline` (absolute ns). Drop restores the previous value.
pub struct HostedScope {
    slot: usize,
    prev: u64,
}

/// Hold the task in slot `slot` to `deadline` for the length of the returned
/// guard.
#[inline]
pub fn hosted_scope(slot: usize, deadline: u64) -> HostedScope {
    let prev = HOSTED.get(slot).map_or(0, |h| h.swap(deadline, core::sync::atomic::Ordering::Relaxed));
    HostedScope { slot, prev }
}

impl Drop for HostedScope {
    #[inline]
    fn drop(&mut self) {
        if let Some(h) = HOSTED.get(self.slot) {
            h.store(self.prev, core::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Time left at `now` of the hosted call in slot `slot`; `None` when none, or `IPC_DEADLINE_CHAIN` is off.
#[inline]
pub fn hosted_left(slot: usize, now: u64) -> Option<u64> {
    if !azos_limits::IPC_DEADLINE_CHAIN {
        return None;
    }
    let d = HOSTED.get(slot)?.load(core::sync::atomic::Ordering::Relaxed);
    (d != 0).then(|| d.saturating_sub(now))
}
