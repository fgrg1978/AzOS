// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-Domain CPU share and ceiling: `domain-share` and `domain-cap`. A Domain on AzOS, a cgroup v2 group on Linux (`cpu.weight`, `cpu.max`), the same forked hogs on both.
use crate::bench_core::{Abi, Domains, Proc, Shell, Tail, Vdso};
use crate::proc::read_full;
use crate::vdso::{timer_now_ns, timer_sleep_until_ns};
use crate::{fail_line, put_u, SIDE};

/// Spinning tasks of the group that has more of them. The other group has one.
const HOGS_MANY: u64 = 3;
/// Both groups get this weight (Linux's default `cpu.weight`), so the only difference between them is the task count.
const WEIGHT_EQUAL: u32 = 100;
/// The ceiling of `domain-cap`: percent of one CPU.
const CAP_PCT: u32 = 25;
/// Measured window of both lanes.
const WINDOW_NS: u64 = 400_000_000;
/// Time the parent leaves for every child to be forked and in its group before the window opens.
const LEAD_NS: u64 = 150_000_000;
/// Solo run that gives the speed of one hog, to turn a count into CPU time.
const CALIBRATE_NS: u64 = 50_000_000;
/// Interactive thread period, as `timer-periodic`'s.
const PERIOD_NS: u64 = 1_000_000;
/// Spin iterations between two clock reads.
const CHUNK: u64 = 512;

const MSG_WORDS: usize = 8;
const MSG: usize = MSG_WORDS * 8;
const KIND_HOG: u64 = 0;
const KIND_INTERACTIVE: u64 = 1;
const OK: u64 = 0;
const LATE_START: u64 = 1;
const NOT_IN_GROUP: u64 = 2;
const NO_SWITCH_COUNT: u64 = u64::MAX;

#[derive(Clone, Copy, Default)]
struct Reply {
    group: u64,
    status: u64,
    id: u64,
    a: u64,
    b: u64,
    c: u64,
    d: u64,
}

impl Reply {
    fn encode(&self, kind: u64) -> [u8; MSG] {
        let w = [kind, self.group, self.status, self.id, self.a, self.b, self.c, self.d];
        let mut out = [0u8; MSG];
        for (i, v) in w.iter().enumerate() { out[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes()); }
        out
    }

    fn decode(m: &[u8; MSG]) -> (u64, Reply) {
        let g = |i: usize| u64::from_le_bytes(m[i * 8..i * 8 + 8].try_into().unwrap());
        (g(0), Reply { group: g(1), status: g(2), id: g(3), a: g(4), b: g(5), c: g(6), d: g(7) })
    }
}

/// Share of group A in permille of all hog iterations; `None` when nothing ran.
pub(crate) fn share_permille(a: u64, b: u64) -> Option<u64> {
    let total = a.checked_add(b)?;
    if total == 0 { return None; }
    Some(a * 1000 / total)
}

/// CPU time used by the hogs, permille of one CPU, from the iterations of one calibration run. `None` without a calibration.
pub(crate) fn usage_permille(total: u64, cal_count: u64, cal_ns: u64, window_ns: u64) -> Option<u64> {
    if cal_count == 0 || window_ns == 0 { return None; }
    Some((total as u128 * cal_ns as u128 * 1000 / (cal_count as u128 * window_ns as u128)) as u64)
}

/// A lane measures two Domains only if the kernel reports two. Same id, or none, is no measurement.
pub(crate) fn distinct_groups(a: Option<u64>, b: Option<u64>) -> bool {
    matches!((a, b), (Some(x), Some(y)) if x != y)
}

fn spin(abi: &impl Vdso, until_ns: u64) -> u64 {
    let mut n = 0u64;
    loop {
        for _ in 0..CHUNK { n = core::hint::black_box(n + 1); }
        if timer_now_ns(abi) >= until_ns { return n; }
    }
}

fn switch_total(abi: &impl Abi) -> Option<u64> {
    abi.ctx_switches().map(|(v, i)| v + i)
}

fn child_enter(abi: &(impl Abi + Domains), g: u64, r: &mut Reply) {
    r.group = g;
    match abi.domain_enter(g as u8) {
        Ok(()) => r.id = abi.domain_id().unwrap_or(0),
        Err(_) => r.status = NOT_IN_GROUP,
    }
}

fn hog_child(abi: &(impl Abi + Proc + Shell + Vdso + Domains), g: u64, start: u64, end: u64, w: u64) -> ! {
    let mut r = Reply::default();
    child_enter(abi, g, &mut r);
    if r.status == OK {
        if timer_now_ns(abi) > start { r.status = LATE_START; }
        spin(abi, start);
        let s0 = switch_total(abi);
        r.a = spin(abi, end);
        r.b = match (s0, switch_total(abi)) { (Some(x), Some(y)) => y - x, _ => NO_SWITCH_COUNT };
    }
    let _ = abi.fd_write(w, &r.encode(KIND_HOG));
    abi.exit_child()
}

fn interactive_child(abi: &(impl Abi + Proc + Shell + Vdso + Domains), g: u64, start: u64, end: u64, w: u64) -> ! {
    let mut r = Reply::default();
    child_enter(abi, g, &mut r);
    if r.status == OK {
        let mut t = Tail::new();
        let mut next = start + PERIOD_NS;
        timer_sleep_until_ns(start);
        while next < end {
            timer_sleep_until_ns(next);
            let now = timer_now_ns(abi);
            t.record(now.saturating_sub(next));
            next += PERIOD_NS;
            if next <= now { next = now + PERIOD_NS; }
        }
        r.a = t.quantile_ticks(500);
        r.b = t.quantile_ticks(990);
        r.c = t.max;
        r.d = t.n;
    }
    let _ = abi.fd_write(w, &r.encode(KIND_INTERACTIVE));
    abi.exit_child()
}

enum Role { Hog, Interactive }

/// Fork one child of `role` into group `g`. `false` when the fork failed.
fn start_child(abi: &(impl Abi + Proc + Shell + Vdso + Domains), role: Role, g: u64, start: u64, end: u64, r: u64, w: u64) -> bool {
    match abi.spawn_peer_raw() {
        Some(true) => {
            abi.fd_close(r);
            match role {
                Role::Hog => hog_child(abi, g, start, end, w),
                Role::Interactive => interactive_child(abi, g, start, end, w),
            }
        }
        Some(false) => true,
        None => false,
    }
}

/// What the parent needs before a lane: the control exists and the pipe for the replies is open.
fn begin(abi: &(impl Abi + Shell), label: &[u8]) -> Option<(u64, u64)> {
    match abi.pipe_open() {
        Ok(p) => Some(p),
        Err(e) => { fail_line(abi, label, e); None }
    }
}

/// The `ns/op` line of `main.rs` `report` for a lane that already holds nanoseconds per operation.
fn report_ns(abi: &impl Abi, label: &[u8], ns: u64, floor_ns: u64) {
    abi.write(b"[VSBENCH] ");
    abi.write(SIDE);
    abi.write(b" ");
    abi.write(label);
    abi.write(b" = ");
    put_u(abi, ns);
    abi.write(b" ns/op (");
    let x = if floor_ns == 0 { 0 } else { ns * 100 / floor_ns };
    put_u(abi, x / 100);
    abi.write(b".");
    if x % 100 < 10 { abi.write(b"0"); }
    put_u(abi, x % 100);
    abi.write(b"x floor)\n");
}

fn refuse(abi: &impl Abi, label: &[u8], why: &[u8]) {
    abi.write(b"[VSBENCH] ");
    abi.write(label);
    abi.write(b": REFUSED, ");
    abi.write(why);
    abi.write(b". No number.\n");
}

fn collect(abi: &(impl Abi + Shell), r: u64, w: u64, n: u64, out: &mut [Option<(u64, Reply)>]) -> bool {
    abi.fd_close(w);
    let mut ok = true;
    for slot in out.iter_mut().take(n as usize) {
        let mut m = [0u8; MSG];
        if !read_full(abi, r, &mut m) { ok = false; break; }
        *slot = Some(Reply::decode(&m));
    }
    abi.fd_close(r);
    ok
}

pub(crate) fn domain_lanes(abi: &(impl Abi + Proc + Shell + Vdso + Domains), floor_ns: u64) {
    if let Err(e) = abi.domain_prepare() {
        for label in [&b"domain-share"[..], &b"domain-cap"[..]] {
            abi.write(b"[VSBENCH] ");
            abi.write(SIDE);
            abi.write(b" ");
            abi.write(label);
            abi.write(b": no per-Domain share or ceiling control on this kernel (rc=");
            crate::put_i(abi, e);
            abi.write(b"), no number\n");
        }
        return;
    }
    if let Err(e) = abi.domain_group(0, WEIGHT_EQUAL, 0) {
        fail_line(abi, b"domain group", e);
        return;
    }
    abi.domain_config();
    share_lane(abi, floor_ns);
    cap_lane(abi);
}

/// `domain-share`: group A one hog, group B [`HOGS_MANY`] hogs, equal weight. Equal share per group reads 500, equal share per task 250. `domain-share` reports the window per context switch inside it (the cost of a pick under group fairness).
fn share_lane(abi: &(impl Abi + Proc + Shell + Vdso + Domains), floor_ns: u64) {
    const LABEL: &[u8] = b"domain-share";
    let Some((r, w)) = begin(abi, LABEL) else { return };
    let ga = 0u64;
    let gb = if cfg!(feature = "domain-share-one-domain-canary") { 0 } else { 1 };
    for g in [ga, gb] {
        if let Err(e) = abi.domain_group(g as u8, WEIGHT_EQUAL, 0) {
            abi.pipe_close(r, w);
            fail_line(abi, b"domain-share group", e);
            return;
        }
    }
    let start = timer_now_ns(abi) + LEAD_NS;
    let end = start + WINDOW_NS;
    let n = 1 + HOGS_MANY;
    let mut spawned = 0u64;
    for i in 0..n {
        let g = if i == 0 { ga } else { gb };
        if !start_child(abi, Role::Hog, g, start, end, r, w) { break; }
        spawned += 1;
    }
    if spawned != n {
        abi.fd_close(w);
        abi.fd_close(r);
        abi.write(b"[VSBENCH] domain-share: could not start the hogs, no number\n");
        return;
    }
    let mut got: [Option<(u64, Reply)>; 4] = [None; 4];
    let complete = collect(abi, r, w, n, &mut got);
    let (mut a, mut b) = (0u64, 0u64);
    let (mut id_a, mut id_b) = (None, None);
    let mut switches = 0u64;
    let mut switches_known = true;
    let mut bad = !complete;
    for (_, rep) in got.iter().flatten() {
        bad |= rep.status != OK;
        if rep.group == ga { a += rep.a; id_a = Some(rep.id); } else { b += rep.a; id_b = Some(rep.id); }
        if rep.b == NO_SWITCH_COUNT { switches_known = false; } else { switches += rep.b; }
    }
    if bad {
        refuse(abi, LABEL, b"a hog was missing, did not reach its group or started after the window opened");
        return;
    }
    if !distinct_groups(id_a, id_b) {
        refuse(abi, LABEL, b"both groups report the same Domain, so this is one group's own fairness");
        return;
    }
    let Some(p) = share_permille(a, b) else { refuse(abi, LABEL, b"no hog made progress"); return };
    abi.write(b"[VSBENCH] ");
    abi.write(SIDE);
    abi.write(b" domain-share split: group-A ");
    put_u(abi, p);
    abi.write(b" permille (1 hog against ");
    put_u(abi, HOGS_MANY);
    abi.write(b"; equal weight; 500 = equal per group, 250 = equal per task)\n");
    if switches_known && switches > 0 {
        report_ns(abi, LABEL, WINDOW_NS / switches, floor_ns);
    } else {
        abi.write(b"[VSBENCH] domain-share: no switch count, so no cost per pick\n");
    }
}

/// `domain-cap`: one group capped at [`CAP_PCT`] percent of one CPU, [`HOGS_MANY`] + 1 hogs and one interactive task inside it. Reports the hogs' use against one hog's solo speed and the interactive task's wake lateness.
fn cap_lane(abi: &(impl Abi + Proc + Shell + Vdso + Domains)) {
    const LABEL: &[u8] = b"domain-cap";
    let Some((r, w)) = begin(abi, LABEL) else { return };
    let cal_end = timer_now_ns(abi) + CALIBRATE_NS;
    let cal = spin(abi, cal_end);
    if let Err(e) = abi.domain_group(0, WEIGHT_EQUAL, CAP_PCT) {
        abi.pipe_close(r, w);
        fail_line(abi, b"domain-cap group", e);
        return;
    }
    let start = timer_now_ns(abi) + LEAD_NS;
    let end = start + WINDOW_NS;
    let hogs = HOGS_MANY + 1;
    let mut ok = true;
    for _ in 0..hogs { ok &= start_child(abi, Role::Hog, 0, start, end, r, w); }
    ok &= start_child(abi, Role::Interactive, 0, start, end, r, w);
    if !ok {
        abi.fd_close(w);
        abi.fd_close(r);
        abi.write(b"[VSBENCH] domain-cap: could not start the group, no number\n");
        return;
    }
    let n = hogs + 1;
    let mut got: [Option<(u64, Reply)>; 5] = [None; 5];
    let complete = collect(abi, r, w, n, &mut got);
    let (mut total, mut bad) = (0u64, !complete);
    let mut tail: Option<Reply> = None;
    for (kind, rep) in got.iter().flatten() {
        bad |= rep.status != OK;
        if *kind == KIND_HOG { total += rep.a; } else { tail = Some(*rep); }
    }
    let Some(t) = tail else { refuse(abi, LABEL, b"no report from the interactive task"); return };
    if bad {
        refuse(abi, LABEL, b"a member was missing, did not reach the group or started after the window opened");
        return;
    }
    let Some(u) = usage_permille(total, cal, CALIBRATE_NS, WINDOW_NS) else { refuse(abi, LABEL, b"no calibration"); return };
    abi.write(b"[VSBENCH] ");
    abi.write(SIDE);
    abi.write(b" domain-cap use: ");
    put_u(abi, u);
    abi.write(b" permille of one CPU (ceiling ");
    put_u(abi, CAP_PCT as u64 * 10);
    abi.write(b")\n[VSBENCH] ");
    abi.write(SIDE);
    abi.write(b" tail domain-cap p50=");
    put_u(abi, t.a);
    abi.write(b" p99=");
    put_u(abi, t.b);
    abi.write(b" max=");
    put_u(abi, t.c);
    abi.write(b" ns (n=");
    put_u(abi, t.d);
    abi.write(b")\n");
}
