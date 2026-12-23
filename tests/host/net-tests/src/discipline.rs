// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use crate::conformance_ntp::{begin, reply_with, UNIX_2026_09_13};
use crate::ntp::{self, Exchange};
use std::sync::Mutex;

#[expect(dead_code, reason = "the suite drives clock discipline without the production clock sources")]
#[path = "../../../../crates/core/time/src/clockdisc.rs"]
mod clockdisc;
use clockdisc::{source, Discipline, Params, Verdict};

const MS: u64 = 1_000_000;
const SEC: u64 = 1_000_000_000;

fn exchange(t1: u64, real: u64, behind_ns: u64, out_ns: u64, hold_ns: u64, back_ns: u64) -> Exchange {
    let server_at_t1 = t1 + real + behind_ns;
    Exchange {
        t1_mono_ns: t1,
        t2_unix_ns: server_at_t1 + out_ns,
        t3_unix_ns: server_at_t1 + out_ns + hold_ns,
        t4_mono_ns: t1 + out_ns + hold_ns + back_ns,
    }
}

/// **Canary:** swapping the subtraction gives -3 s; using T3 - T1 for the delay gives 41 ms.
#[test]
fn offset_is_server_minus_client_and_delay_excludes_the_hold() {
    let ex = exchange(100 * SEC, 0, 3 * SEC, 20 * MS, MS, 20 * MS);
    assert_eq!(ex.measure(0), (3 * SEC as i64, 40 * MS));
    // Ahead by 3 s: the same exchange, the server's clock 3 s behind ours.
    let ahead = Exchange { t2_unix_ns: ex.t2_unix_ns - 6 * SEC, t3_unix_ns: ex.t3_unix_ns - 6 * SEC, ..ex };
    assert_eq!(ahead.measure(0), (-(3 * SEC as i64), 40 * MS));
}

#[test]
fn the_real_offset_is_part_of_our_clock() {
    let ex = exchange(100 * SEC, 3 * SEC, 0, 20 * MS, MS, 20 * MS);
    assert_eq!(ex.measure(3 * SEC), (0, 40 * MS));
    assert_eq!(ex.measure(0), (3 * SEC as i64, 40 * MS), "against the bare counter it is 3 s ahead of us");
}

/// Half the one-way difference lands in the offset. That is the error SNTP cannot see.
#[test]
fn path_asymmetry_is_half_in_the_offset() {
    let ex = exchange(100 * SEC, 0, 0, 30 * MS, 0, 10 * MS);
    assert_eq!(ex.measure(0), (10 * MS as i64, 40 * MS));
}

/// A hold longer than the round trip (a stepped clock, or stamps out of order) has no negative path.
#[test]
fn a_negative_delay_is_zero() {
    let ex = Exchange { t1_mono_ns: 5 * SEC, t4_mono_ns: 5 * SEC + MS, t2_unix_ns: 9 * SEC, t3_unix_ns: 9 * SEC + 10 * MS };
    assert_eq!(ex.measure(0).1, 0);
}

/// Unix times of 2026 are 1.8e18 ns against a counter near zero: the subtractions run in 128 bits and the offset still fits.
#[test]
fn a_boot_exchange_measures_the_whole_unix_time() {
    let unix = UNIX_2026_09_13 as u64 * SEC;
    let ex = Exchange { t1_mono_ns: SEC, t4_mono_ns: SEC + 2 * MS, t2_unix_ns: unix, t3_unix_ns: unix };
    let (off, delay) = ex.measure(0);
    assert_eq!(off, unix as i64 - SEC as i64 - MS as i64, "midpoint of the exchange");
    assert_eq!(delay, 2 * MS);
}

/// The wall clock the exchanges are measured against: nothing set it.
const WALL: u64 = 0;

static FED: Mutex<Option<Discipline>> = Mutex::new(None);
static MEASURED: Mutex<Vec<(Exchange, i64, u64, Verdict)>> = Mutex::new(Vec::new());

/// Measures against real offset 0 (nothing has set it) and only records. The sink stays installed.
fn feed(ex: &Exchange) {
    let (off, delay) = ex.measure(0);
    let mut d = FED.lock().unwrap_or_else(|e| e.into_inner());
    let d = d.get_or_insert_with(|| Discipline::new(Params::DEVELOPMENT));
    let v = d.sample(ex.t4_mono_ns, WALL, off, delay, source::NTP);
    MEASURED.lock().unwrap_or_else(|e| e.into_inner()).push((*ex, off, delay, v));
}

/// **Canary:** `measure` with T2 = T3 fails the equality.
#[test]
fn an_ntp_sync_steps_the_clock_by_the_servers_midpoint() {
    let _g = begin();
    *FED.lock().unwrap_or_else(|e| e.into_inner()) = None;
    MEASURED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    ntp::set_exchange_sink(feed);
    reply_with([0xEE, 0x50, 0x66, 0x00, 0x80, 0x00, 0x00, 0x00]);
    assert_eq!(ntp::ntp_sync_with_yield(core::hint::spin_loop), UNIX_2026_09_13);

    let m = MEASURED.lock().unwrap();
    assert_eq!(m.len(), 1);
    let (ex, off, delay, verdict) = m[0];
    let t3 = UNIX_2026_09_13 as u64 * SEC + SEC / 2;
    assert_eq!(ex.t3_unix_ns, t3);
    assert_eq!(ex.t2_unix_ns, t3 - SEC);
    let ours_mid = (ex.t1_mono_ns + ex.t4_mono_ns) / 2;
    assert_eq!(off, (t3 - SEC / 2) as i64 - ours_mid as i64, "server midpoint minus our midpoint");
    assert_eq!(delay, 0, "the 1 s hold exceeds the instant exchange: no negative path");
    assert_eq!(verdict, Verdict::Stepped { delta_ns: off, limit_ns: 0 }, "the boot step");
    let snap = FED.lock().unwrap().unwrap().snapshot();
    assert_eq!(snap.steps, 1);
    assert_eq!(snap.source, source::NTP);
}
