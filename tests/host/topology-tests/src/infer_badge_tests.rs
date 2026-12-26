// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Who a call to the inference service is from: the row, stamped by the kernel. The service's half (what it
//! keeps apart by that badge) is `tests/host/infsrv-tests`.

use crate::cap_seed::{seed_row_cap_ops, SeedOutcome};
use crate::cap_store;
use azos_topology::Topology;

const TWO_CLIENTS: &[u8] = b"format = 1
[task.SRV.ELF]
caps = [ { kind = \"endpoint\", target = \"endpoint.infer\", perm = \"r\" } ]
[task.A.ELF]
caps = [ { kind = \"endpoint\", target = \"endpoint.infer\", perm = \"w\" } ]
[task.B.ELF]
caps = [ { kind = \"endpoint\", target = \"endpoint.infer\", perm = \"w\" } ]
";

/// Start row `row` in a fresh task, as a spawn does, and read the badge of its one grant.
fn started(topo: &Topology<'_>, row: usize) -> u32 {
    let tid = super::cap_seed_bridge_tests::fresh_tid();
    let [cap] = topo.caps_of(&topo.tasks()[row]) else { panic!("one grant per row") };
    let SeedOutcome::Minted(h) = seed_row_cap_ops(tid, row, cap.kind, cap.grant_perms(), cap.target.as_str(), cap.ops)
    else { panic!("row {row} refused") };
    cap_store::with_table(tid, |t| t.ext_of(h)).flatten().map(|e| e.badge).expect("the grant's record")
}

/// **Mutant** `infer-rows-share-badge`: every row is stamped with the same badge.
#[test]
fn infer_rows_have_own_badges() {
    let _g = crate::harness::serial();
    crate::endpoint::__endpoint_reset_for_tests();
    let mut topo = Topology::empty();
    azos_topology::parse_caps(TWO_CLIENTS, &mut topo).expect("the topology parses");
    let badges: Vec<u32> = (0..topo.tasks_len() as usize).map(|row| started(&topo, row)).collect();
    let [server, a, b] = badges[..] else { panic!("three rows: {badges:?}") };
    assert_eq!(server, 0, "the serving right is nobody's call");
    assert!(a != 0 && b != 0 && a != b, "a {a}, b {b}");
    assert_eq!((started(&topo, 1), started(&topo, 2)), (a, b), "a restart is the same client");
}

#[test]
fn infer_plan_context_limit() {
    use azos_topology::{parse_caps, parse_sched, AdmissionError};
    let limit = azos_limits::INFSRV_CONTEXTS;
    let sched = b"[class.best_effort]\ncpu_budget_min_pct = 5\npolicy = \"fair\"\n";
    let call = "{ kind = \"endpoint\", target = \"endpoint.infer\", perm = \"w\" }";
    for clients in [limit, limit + 1] {
        let mut plan = String::from("format = 1\n[task.SRV.ELF]\ncaps = [ { kind = \"endpoint\", target = \"endpoint.infer\", perm = \"r\" } ]\n");
        for i in 0..clients {
            plan.push_str(&format!("[task.C{i}.ELF]\ncaps = [ {call}, {call} ]\n"));
        }
        let mut topo = Topology::empty();
        parse_sched(sched, &mut topo).unwrap();
        parse_caps(plan.as_bytes(), &mut topo).unwrap();
        let expected = if clients == limit { Ok(()) } else { Err(AdmissionError::TooManyInferClients { clients, limit }) };
        assert_eq!(topo.admission_check(), expected);
    }
}
