// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::{parse_caps, parse_sched, AdmissionError, Topology};

const SCHED: &[u8] = b"[class.best_effort]\ncpu_budget_min_pct = 5\npolicy = \"fair\"\n";

/// **The login call right is never lent on**: a terminal server row whose
/// right on `endpoint.login` carries `transfer` is refused at admission.
/// The server's own `READ` grant and a plain call right are admitted.
///
/// **Canary.** Skip the login loop in `admission_check`: the refusal is
/// gone and this goes red.
#[test]
fn a_login_call_right_with_transfer_is_refused() {
    let file = |transfer: bool| -> &'static str {
        Box::leak(format!(
            "format = 1\n[task.LOGIND.ELF]\ncaps = [\n  {{ kind = \"endpoint\", target = \"endpoint.login\", perm = \"r\" }},\n]\n\
[task.TERMD.ELF]\ncaps = [\n  {{ kind = \"endpoint\", target = \"endpoint.login\", perm = \"w\", transfer = {transfer} }},\n]\n"
        ).into_boxed_str())
    };
    for (transfer, want) in [(false, Ok(())), (true, Err(AdmissionError::LentLoginCall))] {
        let mut t = Topology::empty();
        parse_sched(SCHED, &mut t).unwrap();
        assert_eq!(parse_caps(file(transfer).as_bytes(), &mut t), Ok(()));
        assert_eq!(t.admission_check(), want, "transfer = {transfer}");
    }
}
