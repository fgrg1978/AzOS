// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Arming a timer source of a port, and moving one when its clock does.

use super::*;

/// `moved` is asked, for a timer that follows a clock, once the timer is where [`port_clock_stepped`] finds it: the clocks as
/// they are now, if its deadline was converted before they moved.
pub(super) fn arm_timer(r: u32, user_key: u64, deadline_ns: u64, attr: TimerAttr, moved: impl FnOnce() -> Option<ClockOffsets>) -> Result<(), PortCapError> {
    let bill = caller_bill();
    let woken = {
        let mut port = lock_live(r)?;
        let armed = port.sources.position(|src| {
            matches!(src.kind, PortSourceKind::Timer(_)) && src.user_key == user_key && !src.timer.cancelled
        });
        let s = match armed {
            Some(s) => {
                list_unlink(&mut port, true, s);
                let was = port.sources.get(s).timer.follows_steps();
                port.sources.edit(s, |x| {
                    x.kind = PortSourceKind::Timer(deadline_ns);
                    x.timer = attr;
                });
                timer_link(&mut port, s);
                if attr.follows_steps() && !was {
                    STEP_TIMERS.fetch_add(1, Ordering::Relaxed);
                } else if was && !attr.follows_steps() {
                    STEP_TIMERS.fetch_sub(1, Ordering::Relaxed);
                }
                s
            }
            None => {
                let s = insert_source_locked(&mut port, PortSourceKind::Timer(deadline_ns), user_key, 0, 0, bill)
                    .ok_or(PortCapError::Full)?;
                port.sources.edit(s, |x| x.timer = attr);
                if attr.follows_steps() {
                    STEP_TIMERS.fetch_add(1, Ordering::Relaxed);
                }
                s
            }
        };
        if attr.follows_steps() {
            // Pairs with the fence of `port_clock_stepped`: a step whose walk misses this timer is one `moved` reads.
            core::sync::atomic::fence(Ordering::SeqCst);
            if let Some(now) = moved() {
                step_timer_locked(&mut port, s, &now);
            }
        }
        detach_waiters_locked(&mut port, WaiterState::Woken)
    };
    woken.wake(r);
    Ok(())
}

/// The clock timer source `s` of `port` is on moved to `offsets`: the timer ends if it was bound to cancel on a step of the
/// wall clock, else its deadline is converted again. Its lock held.
pub(super) fn step_timer_locked(port: &mut Held, s: usize, offsets: &ClockOffsets) {
    let timer = port.sources.get(s).timer;
    list_unlink(port, true, s);
    let cancels = timer.cancel_on_step && timer.clock == ClockId::KIND_REAL && !cfg!(feature = "port-timer-cancel-skip-canary");
    if cancels {
        port.sources.edit(s, |x| {
            x.kind = PortSourceKind::Timer(0);
            x.timer.cancelled = true;
        });
    } else {
        let due = offsets.mono_of(timer.clock, timer.target).unwrap_or(timer.target);
        port.sources.edit(s, |x| x.kind = PortSourceKind::Timer(due));
    }
    timer_link(port, s);
}
