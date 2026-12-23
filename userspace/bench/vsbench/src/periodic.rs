// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `periodic-1khz`: a 1 kHz timer the kernel re-arms itself, one blocking wait per wake.
use crate::bench_core::{Abi, Vdso};
use crate::vdso::timer_now_ns;
use crate::{fail_line, put_u, SIDE};

const PERIOD_NS: u64 = 1_000_000;
const WARM: u64 = 20;
const WAKES: usize = 500;
/// Longest a wait may take past the deadline it expects; a longer one is a lost timer, not a late one.
#[cfg(feature = "azos")]
const GIVE_UP_NS: u64 = 100_000_000;

/// AzOS: a port with one periodic `MONO` timer bound. Linux: a `CLOCK_MONOTONIC` timerfd.
struct Ticker {
    #[cfg(feature = "azos")]
    port: azos_libsys::Cap<azos_libsys::targets::Port>,
    #[cfg(feature = "linux")]
    fd: i64,
}

#[cfg(feature = "azos")]
const TIMER_KEY: u64 = 1;

impl Ticker {
    #[cfg(feature = "azos")]
    fn start(first_ns: u64) -> Option<Ticker> {
        use azos_libsys::port;
        let port = port::create().ok()?;
        let timer = port::Source::TimerOn {
            deadline_ns: first_ns,
            interval_ns: PERIOD_NS,
            clock: azos_libsys::ClockId::MONO,
            cancel_on_step: false,
        };
        port::bind(port.as_ref(), timer, TIMER_KEY).ok()?;
        Some(Ticker { port })
    }

    /// Periods the next wake stands for; `None` when no event came by `expect_ns` plus [`GIVE_UP_NS`] or the call failed.
    #[cfg(feature = "azos")]
    fn wait(&self, expect_ns: u64) -> Option<u64> {
        if cfg!(feature = "periodic-no-wait-canary") {
            return Some(1);
        }
        match azos_libsys::port::wait(self.port.as_ref(), expect_ns.saturating_add(GIVE_UP_NS)) {
            Ok(Some(ev)) if ev.key == TIMER_KEY && ev.source_type == azos_libsys::PORT_EVENT_TIMER && ev.code >= 1 => {
                Some(u64::from(ev.code))
            }
            _ => None,
        }
    }

    #[cfg(feature = "linux")]
    fn start(first_ns: u64) -> Option<Ticker> {
        let fd = crate::abi_linux::timerfd_periodic(first_ns, PERIOD_NS);
        (fd >= 0).then_some(Ticker { fd })
    }

    #[cfg(feature = "linux")]
    fn wait(&self, _expect_ns: u64) -> Option<u64> {
        if cfg!(feature = "periodic-no-wait-canary") {
            return Some(1);
        }
        crate::abi_linux::timerfd_wait(self.fd)
    }
}

#[cfg(feature = "linux")]
impl Drop for Ticker {
    fn drop(&mut self) {
        crate::abi_linux::timerfd_close(self.fd);
    }
}

/// Wakes of a timer that repeats by itself, and how late each came after the newest period it stands for (`now - deadline`, ns, on the clock the timer is defined on). AzOS: a port timer (`PORT_BIND` with an interval), one `PORT_WAIT` per wake, the event's code the periods it stands for. Linux: `timerfd` on `CLOCK_MONOTONIC` with an interval, one `read` per wake, the count it returns the same. Both arm the first expiry the same way, 1 ms ahead of one read of the clock.
/// `timer-periodic` is the other way to the same wake: a sleep to each deadline in turn, re-armed by the program. One line:
/// `[VSBENCH] <side> periodic-1khz: wakes=N late_ns mean=.. p50=.. p99=.. max=.. coalesced=..`. `coalesced` is the periods that shared a wake with a later one (the program was late enough to miss a whole period). Refused, with no number, when the timer cannot be made, a wait fails, or the wakes span less than nine tenths of the periods they stand for (a wake that did not wait).
pub(crate) fn periodic_lane(abi: &(impl Abi + Vdso)) {
    let first = timer_now_ns(abi) + PERIOD_NS;
    let Some(tick) = Ticker::start(first) else {
        fail_line(abi, b"periodic-1khz timer", -1);
        return;
    };
    let mut late = [0u64; WAKES];
    let (mut periods, mut events, mut recorded) = (0u64, 0u64, 0usize);
    let (mut t_first, mut periods_first, mut t_last) = (0u64, 0u64, 0u64);
    while recorded < WAKES {
        let expect = first + periods * PERIOD_NS;
        let Some(n) = tick.wait(expect) else {
            fail_line(abi, b"periodic-1khz wait", periods as i64);
            return;
        };
        let now = timer_now_ns(abi);
        periods += n;
        events += 1;
        if events <= WARM {
            continue;
        }
        if recorded == 0 {
            t_first = now;
            periods_first = periods;
        }
        late[recorded] = now.saturating_sub(first + (periods - 1) * PERIOD_NS);
        recorded += 1;
        t_last = now;
    }
    if t_last.saturating_sub(t_first) < (periods - periods_first) * PERIOD_NS / 10 * 9 {
        abi.write(b"[VSBENCH] periodic-1khz: wakes came ahead of their periods, no number\n");
        return;
    }
    let coalesced = periods - events;
    late.sort_unstable();
    let sum: u64 = late.iter().sum();
    abi.write(b"[VSBENCH] ");
    abi.write(SIDE);
    abi.write(b" periodic-1khz: wakes=");
    put_u(abi, WAKES as u64);
    abi.write(b" late_ns mean=");
    put_u(abi, sum / WAKES as u64);
    abi.write(b" p50=");
    put_u(abi, late[WAKES / 2]);
    abi.write(b" p99=");
    put_u(abi, late[WAKES * 99 / 100]);
    abi.write(b" max=");
    put_u(abi, late[WAKES - 1]);
    abi.write(b" coalesced=");
    put_u(abi, coalesced);
    abi.write(b"\n");
}
