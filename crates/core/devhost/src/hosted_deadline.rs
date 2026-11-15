// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The deadline of the kernel-hosted call a task is serving: set by the
//! dispatcher around the call (`azos_syscall::khost::serve_admitted`), read by
//! the host whose effect it bounds (`motor_host`).

/// Slots of the table below: one per task.
const HOSTED_SLOTS: usize = azos_limits::MAX_TASKS;

/// Per task slot: the deadline of the kernel-hosted call the task is serving
/// (0 = none). A hosted interface runs on its caller's own stack, so the call's
/// deadline reaches the effect it causes (`motor_host`) through this, set by
/// `khost::serve_admitted` and read on the same stack.
static HOSTED: [core::sync::atomic::AtomicU64; HOSTED_SLOTS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; HOSTED_SLOTS];

/// While it lives, the task in slot `slot` serves a hosted call held to
/// `deadline` (absolute ns on `MONO`); the previous value comes back on drop.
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

/// The time left at `now` of the deadline of the hosted call the task in slot
/// `slot` is serving; `None` when it serves none or `IPC_DEADLINE_CHAIN` is off.
#[inline]
pub fn hosted_left(slot: usize, now: u64) -> Option<u64> {
    if !azos_limits::IPC_DEADLINE_CHAIN {
        return None;
    }
    let d = HOSTED.get(slot)?.load(core::sync::atomic::Ordering::Relaxed);
    (d != 0).then(|| d.saturating_sub(now))
}
