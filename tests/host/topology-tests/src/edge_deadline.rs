// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::{parse_caps, parse_sched, AdmissionError, Topology};

const WAIT_MS: u64 = azos_limits::PROXY_REPLY_TIMEOUT_MS;
const SCHED: &[u8] = b"[class.rt]\npolicy = \"edf\"\nadmission_control = true\n\
    priority_range = [15, 30]\ncpu_budget_max_pct = 100\n\
    [class.fair]\npolicy = \"fair\"\npriority_range = [16, 30]\n";

fn row(name: &str, endpoint: &str, perm: &str, period: u32, deadline: u32, runtime: u32) -> String {
    let class = if period == 0 { "fair" } else { "rt" };
    format!(
        "[task.{name}]\nclass = \"{class}\"\npriority = 16\nperiod_us = {period}\n\
         deadline_us = {deadline}\nruntime_us = {runtime}\ncaps = [\n\
         {{ kind = \"endpoint\", target = \"endpoint.{endpoint}\", perm = \"{perm}\" }},\n]\n"
    )
}

fn load(caps: &str) -> Box<Topology<'_>> {
    let mut t = Box::new(Topology::empty());
    parse_sched(SCHED, &mut t).unwrap();
    parse_caps(caps.as_bytes(), &mut t).unwrap();
    t
}

fn refusal(server: usize, caller: Option<usize>, deadline: u32, wait: u64) -> Result<(), AdmissionError> {
    Err(AdmissionError::EdgeDeadline { server, caller, deadline, wait })
}

#[test]
fn inadrv_full_wait() {
    let full = (WAIT_MS * 1000) as u32;
    let caps = row("INADRV.ELF", "powermon", "r", full, full, 1);
    assert_eq!(load(&caps).admission_check(), refusal(0, None, full, WAIT_MS));
}

#[test]
fn half_wait_fits() {
    let half = (WAIT_MS * 500) as u32;
    let caps = row("INADRV.ELF", "powermon", "r", half * 2, half, 1);
    assert_eq!(load(&caps).admission_check(), Ok(()));
}

#[test]
fn rtc_implicit_deadline() {
    let period = (WAIT_MS * 500) as u32 + 1;
    let caps = row("RTCDRV.ELF", "rtc", "r", period, 0, 1);
    assert_eq!(load(&caps).admission_check(), refusal(0, None, period, WAIT_MS));
}

#[test]
fn runtime_exceeds_deadline() {
    let caps = row("INADRV.ELF", "powermon", "r", 5000, 2000, 2001);
    assert_eq!(load(&caps).admission_check(), refusal(0, None, 2000, WAIT_MS));
}

#[test]
fn unreserved_proxy_needs_wait() {
    let caps = row("RTCDRV.ELF", "rtc", "r", 0, 0, 0);
    let t = load(&caps);
    assert_eq!(t.admission_check(), Ok(()));
    assert_eq!(t.edge_deadline_admission(0), refusal(0, None, 0, 0));
}

#[test]
fn reserved_caller_wait() {
    let caps = row("SERVER", "demo", "r", 20_000, 6000, 100)
        + &row("CLIENT", "demo", "w", 20_000, 5000, 100);
    let t = load(&caps);
    assert_eq!(t.edge_deadline_admission(10), refusal(0, Some(1), 6000, 10));
    assert_eq!(t.edge_deadline_admission(12), Ok(()));
    let expected = if WAIT_MS < 12 { refusal(0, Some(1), 6000, WAIT_MS) } else { Ok(()) };
    assert_eq!(t.admission_check(), expected);
}

#[test]
fn unreserved_edges_pass() {
    let period = (WAIT_MS * 1000) as u32;
    for (server, caller) in [(0, period), (period, 0)] {
        let caps = row("SERVER", "demo", "r", server, server, u32::from(server != 0))
            + &row("CLIENT", "demo", "w", caller, caller, u32::from(caller != 0))
            + &row("OTHER", "powermon", "w", period, period, 1);
        assert_eq!(load(&caps).admission_check(), Ok(()));
    }
    let caps = row("RTCDRV.ELF", "rtc", "r", period, period, 1).replace("\"rt\"", "\"fair\"");
    assert_eq!(load(&caps).admission_check(), Ok(()));
}

#[test]
fn added_grant_marks_proxy() {
    let period = (WAIT_MS * 1000) as u32;
    let caps = row("SERVER", "demo", "r", period, period, 1)
        + &row("RTC", "rtc", "r", 0, 0, 0);
    let mut t = load(&caps);
    assert_eq!(t.admission_check(), Ok(()));
    let grant = t.caps_of(&t.tasks()[1])[0];
    let server = t.tasks()[0].name;
    assert!(t.extend_task_caps(&server, &[grant]));
    assert_eq!(t.admission_check(), refusal(0, None, period, WAIT_MS));
}
