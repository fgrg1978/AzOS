// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests for the Decisions codec, stubs, decisd decoder, and `why`.
//! The server and the tool are `#[path]` includes of the ELF sources. The client drives them over a loopback, so the wire form is what `why` sends.

#[path = "../../../../userspace/services/decisd/src/bin.rs"]
pub mod bin;
#[path = "../../../../userspace/services/why/src/cli.rs"]
pub mod cli;

/// Hand-written sealed-log ring: `(sequence, kind, payload)`, oldest first.
#[derive(Default)]
pub struct Ring(pub Vec<(u64, u16, Vec<u8>)>);

impl azos_decisions::SecRing for Ring {
    fn each(&self, f: &mut dyn FnMut(u64, u16, &[u8])) {
        for (seq, kind, p) in &self.0 {
            f(*seq, *kind, p);
        }
    }
}

#[cfg(test)]
mod compact;
#[cfg(test)]
mod guards;
#[cfg(test)]
mod record_numbers;
#[cfg(test)]
mod owned;
#[cfg(test)]
mod compat;
#[cfg(test)]
mod launch;
#[cfg(test)]
mod view;

#[cfg(test)]
mod tests {
    use crate::bin::{BinSource, MAX};
    use crate::cli::{self, Cmd, Fail};
    use azos_decision::{Cite, Rule, Verdict, PROVENANCE_SIZE};
    use azos_decisions::*;
    use std::cell::RefCell;
    use std::sync::Mutex;

    /// Kernel statics are process-global: one test writes records at a time.
    static GUARD: Mutex<()> = Mutex::new(());

    /// Take the lock even if the previous holder poisoned it, so this test reports its own result.
    pub(crate) fn guard() -> std::sync::MutexGuard<'static, ()> {
        GUARD.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn rec(seq: u64, rule: Rule, verdict: Verdict, subject: u32, n: [u64; 3]) -> ProvenanceRecord {
        let mut p = ProvenanceRecord::new(rule as u8, verdict as u8, subject, n);
        p.seq = seq;
        p.clock_ns = seq * 1_000_000;
        p
    }

    pub(crate) fn bytes(rs: &[ProvenanceRecord]) -> Vec<u8> {
        rs.iter().flat_map(|p| p.to_bytes()).collect()
    }

    /// Every field set, so each one has to survive the wire.
    fn full() -> ProvenanceRecord {
        let mut p = ProvenanceRecord::new(Rule::CapDerive as u8, Verdict::Admit as u8, 0x0A0B_0C0D, [0xC1, 0xC2, 0xC3]);
        p.seq = 0x1111_2222_3333;
        p.slack_unit = 3;
        p.slack = 0x51AC;
        p.set_authority(1, 3);
        p.set_row(0x55, 0x77);
        p.node_id = 0x66;
        p.set_image(0x7777_8888_9999_AAAA);
        p.set_boot(0xBBBB);
        p.set_site(5);
        p.cite_count = 3;
        p.cites[0] = Cite { stream: 1, pad0: 0, generation: 2, seq: 3, pad1: 0, ts_ns: 0xAAAA };
        p.cites[1] = Cite { stream: 4, pad0: 0, generation: 5, seq: 6, pad1: 0, ts_ns: 0xBBBB };
        p.set_clock(0xDDDD_EEEE);
        p.set_launch(0xCCCC_0000_0001);
        p
    }

    /// Loopback: the request crosses the wire form into the server dispatcher.
    pub(crate) struct Loop<'a, S: Source>(pub(crate) &'a RefCell<Service<S>>);

    impl<S: Source> Transport for Loop<'_, S> {
        fn call(&self, msg: &mut MsgDesc) -> azos_idl::Result {
            let req = *msg;
            let _ = DecisionsIdl::dispatch(&mut *self.0.borrow_mut(), &req, msg);
            Ok(())
        }
    }

    pub(crate) type Bin = BinSource<crate::Ring>;

    fn served(rs: &[ProvenanceRecord]) -> RefCell<Service<Bin>> {
        let mut s = Bin::new();
        s.load(&bytes(rs));
        RefCell::new(Service(s))
    }

    fn all_parts(p: &ProvenanceRecord) -> [[u64; REPLY_WORDS]; PARTS as usize] {
        [0, 1, 2, 3].map(|k| pack_part(p, k).unwrap())
    }

    /// Four parts carry the whole record, and no more than four. **Canary.**
    /// Send word 19 of the record in no part: the record that comes back differs in `launch`.
    #[test]
    fn four_parts_carry_every_field() {
        let p = full();
        assert_eq!(PARTS, 4);
        assert_eq!(join_parts(&all_parts(&p)), Some(p));
        assert_eq!(pack_part(&p, PARTS), None);
    }

    /// Parts of two decisions do not join, in either later part, and a part 0
    /// that says "not held" joins nothing. **Canary.** Drop the id test of one
    /// part in `join_parts`: the mismatched set joins, red.
    #[test]
    fn parts_of_two_decisions_do_not_join() {
        let (mut p, mut q) = (full(), full());
        q.seq = p.seq + 1;
        for bad in [1usize, 2, 3] {
            let mut parts = all_parts(&p);
            parts[bad] = pack_part(&q, bad as u32).unwrap();
            assert_eq!(join_parts(&parts), None, "part {bad} of another decision");
        }
        p.seq = 0;
        assert_eq!(join_parts(&all_parts(&p)), None);
    }

    #[test]
    fn the_count_word_keeps_both_halves() {
        assert_eq!(unpack_count(pack_count(6, 123_456_789)), (6, 123_456_789));
        assert_eq!(unpack_count(pack_count(0, 0)), (0, 0));
        // A count wider than a byte cannot spill into the total.
        assert_eq!(unpack_count(pack_count(300, 7)), (300 & 0xff, 7));
    }

    fn refusals() -> Vec<ProvenanceRecord> {
        vec![
            rec(3, Rule::DeadlineAdmission, Verdict::Refuse, 7, [500, 1000, 2 << 32]),
            rec(4, Rule::CapDenial, Verdict::Deny, 9, [1, 2, 0]),
            rec(5, Rule::DeadlineAdmission, Verdict::Refuse, 8, [900, 1000, 40 | 3 << 32]),
            rec(9, Rule::MemoryAdmission, Verdict::Refuse, 2, [100, 50, 10]),
        ]
    }

    /// `get` over the wire returns the record that was exported. **Canary.**
    /// Decode the file with the records' halves swapped (`to_bytes` offsets):
    /// the numbers differ, red.
    #[test]
    fn a_client_fetches_a_decision_through_the_wire() {
        let s = served(&refusals());
        let c = DecisionsClient::new(Loop(&s));
        let p = fetch(&c, 5).unwrap().expect("decision 5 is held");
        assert_eq!((p.rule, p.verdict, p.subject, p.n), (Rule::DeadlineAdmission as u8, Verdict::Refuse as u8, 8, [900, 1000, 40 | 3 << 32]));
        assert_eq!(p.clock_ns, 5_000_000);
        assert_eq!(fetch(&c, 6).unwrap(), None, "an id nobody holds");
        assert_eq!(fetch(&c, 0).unwrap(), None);
    }

    /// `query` pages through the matches, six ids a reply. **Canary.** Report
    /// `after` as inclusive in `BinSource::query`: ids repeat across pages.
    #[test]
    fn a_query_pages_through_the_matches() {
        let many: Vec<_> = (1..=20).map(|i| rec(i, Rule::DeadlineAdmission, Verdict::Refuse, 7, [i, 0, 0])).collect();
        let s = served(&many);
        let c = DecisionsClient::new(Loop(&s));
        let mut ids = [0u64; 32];
        let (n, total) = list(&c, &Filter::ANY, &mut ids).unwrap();
        assert_eq!((n, total), (20, 20));
        assert_eq!(&ids[..n], (1..=20).collect::<Vec<u64>>().as_slice());
        // A short buffer ends the paging mid-way.
        let mut few = [0u64; 8];
        assert_eq!(list(&c, &Filter::ANY, &mut few).unwrap().0, 8);
        assert_eq!(few, [1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn the_filter_reaches_the_server() {
        let s = served(&refusals());
        let c = DecisionsClient::new(Loop(&s));
        let mut ids = [0u64; 8];
        let f = Filter { rule: Some(Rule::DeadlineAdmission as u8), ..Filter::ANY };
        assert_eq!(list(&c, &f, &mut ids).unwrap().0, 2);
        assert_eq!(&ids[..2], &[3, 5]);
        let f = Filter { verdict: Some(Verdict::Deny as u8), ..Filter::ANY };
        assert_eq!(list(&c, &f, &mut ids).unwrap().0, 1);
        assert_eq!(ids[0], 4);
        let f = Filter { subject: Some(8), after: 3, ..Filter::ANY };
        assert_eq!(list(&c, &f, &mut ids).unwrap().0, 1);
        assert_eq!(ids[0], 5);
        let f = Filter { subject: Some(8), after: 5, ..Filter::ANY };
        assert_eq!(list(&c, &f, &mut ids).unwrap().0, 0);
        // The newest id held is the total the server reports.
        assert_eq!(list(&c, &Filter::ANY, &mut ids).unwrap().1, 9);
    }

    #[test]
    fn the_decoder_keeps_whole_records_and_the_newest() {
        let mut b = bytes(&refusals());
        let mut s = Bin::new();
        // A partial tail is ignored.
        b.extend_from_slice(&[0xAA; PROVENANCE_SIZE - 1]);
        assert_eq!(s.load(&b), 4);
        assert_eq!(s.total(), 9);
        // A record with no id is not a decision.
        assert_eq!(s.load(&bytes(&[rec(0, Rule::CapDenial, Verdict::Deny, 1, [0; 3])])), 0);
        // More than the table holds: the newest are kept.
        let many: Vec<_> = (1..=MAX as u64 + 5).map(|i| rec(i, Rule::CapDenial, Verdict::Deny, 1, [0; 3])).collect();
        assert_eq!(s.load(&bytes(&many)), MAX);
        assert_eq!(s.lookup(5), None);
        assert!(s.lookup(6).is_some() && s.lookup(MAX as u64 + 5).is_some());
        assert_eq!(s.load(&[]), 0);
        assert_eq!(s.total(), 0);
    }

    /// A rewrite between parts shows different ids, so the client says not held instead of joining two decisions.
    /// **Canary.** Skip the retry's id check in `fetch`: the halves join.
    #[test]
    fn a_rewrite_between_the_parts_is_not_joined() {
        struct Flaky(Vec<ProvenanceRecord>, std::cell::Cell<usize>);
        impl DecisionsCall for Flaky {
            fn query(&self, _: [u64; 2]) -> azos_idl::Result<[u64; REPLY_WORDS]> {
                Ok([0; REPLY_WORDS])
            }
            fn get(&self, _id: u64, part: u32) -> azos_idl::Result<[u64; REPLY_WORDS]> {
                // Part 0 is decision 5; part 1 is always decision 6's.
                let k = self.1.get();
                self.1.set(k + 1);
                let which = if part == 0 { 0 } else { 1 };
                Ok(pack_part(&self.0[which], part).unwrap())
            }
            fn sealed(&self, _id: u64) -> azos_idl::Result<[u64; REPLY_WORDS]> {
                Ok([0; REPLY_WORDS])
            }
            fn resolve(&self, _tid: u32, _id: u64) -> azos_idl::Result<[u64; REPLY_WORDS]> {
                Ok([0; REPLY_WORDS])
            }
        }
        let c = Flaky(vec![rec(5, Rule::CapDenial, Verdict::Deny, 1, [1, 1, 1]), rec(6, Rule::CapDenial, Verdict::Deny, 2, [2, 2, 2])], Default::default());
        assert_eq!(fetch(&c, 5).unwrap(), None);
        assert_eq!(c.1.get(), 8, "two tries, four parts each, then give up");
    }

    /// A slot rewritten between the second and the third part is not joined
    /// either. **Canary.** Join without checking part 2's id: the halves join.
    #[test]
    fn a_rewrite_before_the_last_part_is_not_joined() {
        struct Late(Vec<ProvenanceRecord>);
        impl DecisionsCall for Late {
            fn query(&self, _: [u64; 2]) -> azos_idl::Result<[u64; REPLY_WORDS]> {
                Ok([0; REPLY_WORDS])
            }
            fn get(&self, _id: u64, part: u32) -> azos_idl::Result<[u64; REPLY_WORDS]> {
                Ok(pack_part(&self.0[(part == 2) as usize], part).unwrap())
            }
            fn sealed(&self, _id: u64) -> azos_idl::Result<[u64; REPLY_WORDS]> {
                Ok([0; REPLY_WORDS])
            }
            fn resolve(&self, _tid: u32, _id: u64) -> azos_idl::Result<[u64; REPLY_WORDS]> {
                Ok([0; REPLY_WORDS])
            }
        }
        let c = Late(vec![rec(5, Rule::CapDenial, Verdict::Deny, 1, [1, 1, 1]), rec(6, Rule::CapDenial, Verdict::Deny, 2, [2, 2, 2])]);
        assert_eq!(fetch(&c, 5).unwrap(), None);
    }

    fn args(a: &[&str]) -> Vec<Vec<u8>> {
        a.iter().map(|s| s.as_bytes().to_vec()).collect()
    }

    fn parse(a: &[&str]) -> Result<Cmd, &'static str> {
        let owned = args(a);
        let refs: Vec<&[u8]> = owned.iter().map(|v| v.as_slice()).collect();
        cli::parse(&refs)
    }

    #[test]
    fn the_command_line() {
        assert_eq!(parse(&[]), Ok(Cmd::Latest));
        assert_eq!(parse(&["17"]), Ok(Cmd::Chain(17)));
        assert_eq!(parse(&["list"]), Ok(Cmd::List(Filter::ANY)));
        assert_eq!(
            parse(&["list", "-r", "deadline-admission", "-v", "refuse", "-s", "7", "-a", "3"]),
            Ok(Cmd::List(Filter {
                rule: Some(Rule::DeadlineAdmission as u8),
                verdict: Some(Verdict::Refuse as u8),
                subject: Some(7),
                after: 3
            }))
        );
        assert!(parse(&["list", "-r", "no-such-rule"]).is_err());
        assert!(parse(&["list", "-v"]).is_err());
        assert!(parse(&["list", "-x", "1"]).is_err());
        assert!(parse(&["list", "-s", "99999999999"]).is_err());
        assert!(parse(&["nonsense"]).is_err());
        assert!(parse(&["1", "2"]).is_err());
        // Every rule and verdict the kernel names can be asked for by name.
        for (i, r) in azos_decision::RULES.iter().enumerate() {
            assert_eq!(cli::rule_by_name(r.name.as_bytes()), Some(i as u8));
        }
        for (i, v) in azos_decision::VERDICTS.iter().enumerate() {
            assert_eq!(cli::verdict_by_name(v.as_bytes()), Some(i as u8));
        }
    }

    fn run(cmd: Cmd, s: &RefCell<Service<Bin>>) -> (Result<i32, Fail>, String) {
        let c = DecisionsClient::new(Loop(s));
        let mut out = String::new();
        let r = cli::run(&cmd, &c, &mut out);
        (r, out)
    }

    /// The tool prints the chain of a refusal, numbers by name. **Canary.**
    /// Return the wrong part from `pack_part(.., 1)`: the clock or the
    /// provenance lines go red.
    #[test]
    fn why_prints_the_chain() {
        let s = served(&refusals());
        let (r, out) = run(Cmd::Chain(3), &s);
        assert_eq!(r, Ok(0));
        assert!(out.starts_with("decision 3: deadline-admission refuse\n"), "{out}");
        assert!(out.contains("  subject   tid=7\n"), "{out}");
        assert!(out.contains("  numbers   runtime_us=500 period_us=1000 available_us=0 reason=2(no-room)\n"), "{out}");
        assert!(out.contains("  clock     3000000 ns (0.003000 s)\n"), "{out}");
    }

    #[test]
    fn why_says_so_when_the_decision_is_not_held() {
        let s = served(&refusals());
        let (r, out) = run(Cmd::Chain(77), &s);
        assert_eq!(r, Ok(1));
        assert!(out.contains("decision 77 is not held"), "{out}");
    }

    #[test]
    fn why_lists_the_latest_and_filtered() {
        let many: Vec<_> = (1..=30).map(|i| rec(i, Rule::DeadlineAdmission, Verdict::Refuse, 7, [i, 1, 0])).collect();
        let s = served(&many);
        let (r, out) = run(Cmd::Latest, &s);
        assert_eq!(r, Ok(0));
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 1 + cli::LATEST, "{out}");
        assert!(lines[0].starts_with("# 12 shown, 30 decisions since boot"), "{out}");
        assert!(lines[1].starts_with("19 deadline-admission refuse"), "{out}");
        assert!(lines[12].starts_with("30 deadline-admission refuse"), "{out}");
        let s = served(&refusals());
        let (_, out) = run(Cmd::List(Filter { verdict: Some(Verdict::Deny as u8), ..Filter::ANY }), &s);
        assert!(out.contains("4 cap-denial deny tid=9") && !out.contains("deadline-admission"), "{out}");
    }

    /// `azos_decision` as a [`Source`]: a kernel-hosted placement of the interface.
    struct Kernel;
    impl Source for Kernel {
        fn total(&self) -> u64 {
            azos_decision::total()
        }
        fn query(&self, f: &Filter, out: &mut [u64]) -> usize {
            azos_decision::query(f, out)
        }
        fn lookup(&self, id: u64) -> Option<ProvenanceRecord> {
            azos_decision::lookup(id)
        }
    }

    // Receipt-conditioned warrants (`b3.rs`) live here so they share the kernel source, the loopback, and the lock.
    mod b3 {
        include!("b3.rs");
    }

    /// Ring off: an admitted login is held by id like a refusal, and another rule's admission is not. Ring on: every verdict is held, so the query meets that admission too.
    /// **Canary.** Take `Rule::Login` out of `to_sink` in
    /// `azos_decision::record_keyed`: the admit is not held, red.
    #[test]
    fn an_admitted_login_is_held_like_a_refusal() {
        use azos_decision::{lookup, query, record, total, Filter};
        let _g = guard();
        let t0 = total();
        record(Rule::Login, Verdict::Admit, 3, [4, 0, 0]);
        record(Rule::Login, Verdict::Refuse, 0, [4, 1, 1]);
        record(Rule::DeadlineAdmission, Verdict::Admit, 3, [1, 2, 3]);
        let mut ids = [0u64; 8];
        let n = query(&Filter { after: t0, ..Filter::ANY }, &mut ids);
        let held = if azos_decision::ON { 3 } else { 2 };
        assert_eq!(n, held, "the two login attempts, and the deadline admission only where the ring holds every verdict");
        let admit = lookup(ids[0]).expect("the admit is held");
        assert_eq!((admit.rule, admit.verdict, admit.subject, admit.n), (Rule::Login as u8, Verdict::Admit as u8, 3, [4, 0, 0]));
        assert_eq!(lookup(ids[1]).map(|p| p.verdict), Some(Verdict::Refuse as u8));
    }

    /// Mutant `key-change-not-durable`.
    #[test]
    fn made_key_change_is_held() {
        use azos_decision::numbers::{record_key_change, KeyAct, KeyWhy};
        use azos_decision::{lookup, query, total, Filter};
        let _g = guard();
        let t0 = total();
        record_key_change(KeyAct::SshKeySet, 3, 0xA1, KeyWhy::Made);
        record_key_change(KeyAct::ChainAdd, 4, 0xB2, KeyWhy::FoundNotMade);
        let mut ids = [0u64; 8];
        assert_eq!(query(&Filter { after: t0, ..Filter::ANY }, &mut ids), 2);
        let said = |id| lookup(id).map(|p| (p.rule, p.verdict, p.subject, p.n));
        assert_eq!(said(ids[0]), Some((Rule::KeyChange as u8, Verdict::Admit as u8, 3, [5, 0xA1, 0])));
        assert_eq!(said(ids[1]), Some((Rule::KeyChange as u8, Verdict::Refuse as u8, 4, [1, 0xB2, 6])));
    }

    /// `why` explains a refusal the kernel recorded, with no ring and no file in between.
    /// **Canary.** Stop `durable` storing into the journal: the chain is
    /// "not held", red.
    #[test]
    fn a_recorded_refusal_is_explained_through_the_interface() {
        let _g = guard();
        let before = azos_decision::total();
        azos_decision::record(Rule::DeadlineAdmission, Verdict::Refuse, 4242, [500, 1000, 2 << 32]);
        let s = RefCell::new(Service(Kernel));
        let c = DecisionsClient::new(Loop(&s));
        let mut out = String::new();
        let f = Filter { rule: Some(Rule::DeadlineAdmission as u8), subject: Some(4242), after: before, ..Filter::ANY };
        let cmd = Cmd::List(f);
        assert_eq!(cli::run(&cmd, &c, &mut out), Ok(0));
        let id = azos_decision::total();
        assert!(out.contains(&format!("{id} deadline-admission refuse tid=4242")), "{out}");
        out.clear();
        assert_eq!(cli::run(&Cmd::Chain(id), &c, &mut out), Ok(0));
        assert!(out.contains("numbers   runtime_us=500 period_us=1000 available_us=0 reason=2(no-room)"), "{out}");
    }
    /// A memory kill records the victim, the reason, the Domain's charge, and the Domain's pressure level.
    /// **Canary** `mem-kill-unrecorded-canary`: the kill leaves no record.
    #[test]
    fn a_memory_kill_is_a_record_of_its_victim() {
        let _g = guard();
        let before = azos_decision::total();
        azos_decision::record_mem_kill(4747, azos_decision::MemKillReason::Quota, 321, 2);
        assert_eq!(azos_decision::total(), before + 1, "the kill was recorded");
        let p = azos_decision::lookup(azos_decision::total()).expect("a kill is durable");
        assert_eq!((p.rule, p.verdict, p.subject), (Rule::MemKill as u8, Verdict::Refuse as u8, 4747));
        assert_eq!(p.n, [2, 321, 2]);
        let mut out = String::new();
        p.write_chain(&mut out).unwrap();
        assert!(out.contains("rejected  let the task run on"), "{out}");
    }

    /// Each way a PCI function is kept off the bus, or left on it unconfined, records its requester id, the gate, why, and what
    /// stood at the time.
    /// **Canary** `dma-gate-unrecorded-canary`: the gate leaves no record.
    #[test]
    fn dma_gate_records_its_function() {
        use azos_decision::DmaGate as G;
        let _g = guard();
        let rid = |bus: u32, dev: u32, f: u32| bus << 8 | dev << 3 | f;
        let gates = [(rid(0, 3, 0), G::MasterBefore, 0, 0b001), (rid(1, 0, 1), G::MasterAfter, 0, 0b110), (rid(3, 0, 0), G::Unconfined, 0, 0b100), (rid(2, 31, 7), G::Block, 9, 0), (rid(3, 4, 0), G::Allowed, 0, 0)];
        assert_eq!(gates.len(), 5, "no case dropped from the list");
        let before = azos_decision::total();
        for (rid, gate, why, standing) in gates {
            azos_decision::record_dma_gate(rid, gate, why, standing);
        }
        assert_eq!(azos_decision::total(), before + gates.len() as u64, "every gate was recorded");
        for (i, (rid, gate, why, standing)) in gates.into_iter().enumerate() {
            let p = azos_decision::lookup(before + 1 + i as u64).expect("a gate is durable");
            let verdict = if matches!(gate, G::Unconfined | G::Allowed) { Verdict::Admit } else { Verdict::Refuse };
            assert_eq!((p.rule, p.verdict, p.subject), (Rule::DmaGate as u8, verdict as u8, rid));
            assert_eq!(p.n, [gate as u64, why as u64, standing as u64]);
        }
        let mut out = String::new();
        azos_decision::lookup(before + 4).unwrap().write_chain(&mut out).unwrap();
        assert!(out.contains("rule      dma-gate\n") && out.contains("rejected  leave the function mastering the bus"), "{out}");
    }

    /// A unit that did not start is a refusal that names the unit, not a function.
    #[test]
    fn unit_down_is_recorded() {
        let _g = guard();
        azos_decision::record_dma_gate(1, azos_decision::DmaGate::UnitDown, 2, 0);
        let p = azos_decision::lookup(azos_decision::total()).expect("a gate is durable");
        assert_eq!((p.rule, p.verdict, p.subject, p.n), (Rule::DmaGate as u8, Verdict::Refuse as u8, 1, [5, 2, 0]));
    }

    /// A real-time task's refused block request is a Deny of its tid with its base priority, the operation and the sector, kept in the ring and not in the durable journal.
    #[cfg(feature = "ring")]
    #[test]
    fn ring_rt_block_io_denies() {
        let _g = guard();
        let before = azos_decision::total();
        azos_decision::record(Rule::RtBlockIo, Verdict::Deny, 3131, [7, 1, 4096]);
        let id = azos_decision::total();
        assert_eq!(id, before + 1, "the refusal was recorded");
        assert!(!azos_decision::durable_held(id), "a Deny stays in the ring");
        let p = azos_decision::lookup(id).expect("the ring holds it");
        assert_eq!((p.rule, p.verdict, p.subject, p.n), (Rule::RtBlockIo as u8, Verdict::Deny as u8, 3131, [7, 1, 4096]));
        let mut out = String::new();
        p.write_chain(&mut out).unwrap();
        assert!(out.contains("rule      rt-block-io\n") && out.contains("rejected  let the task wait on the disk"), "{out}");
    }

    /// A required row's missing image is a Refuse of the row index with the reaction, the posture and the row's start flag.
    #[cfg(feature = "ring")]
    #[test]
    fn ring_image_missing_refuses() {
        let _g = guard();
        let before = azos_decision::total();
        azos_decision::record(Rule::ImageMissing, Verdict::Refuse, 4, [2, 0, 1]);
        let id = azos_decision::total();
        assert_eq!(id, before + 1, "the refusal was recorded");
        let p = azos_decision::lookup(id).expect("the ring holds it");
        assert_eq!((p.rule, p.verdict, p.subject, p.n), (Rule::ImageMissing as u8, Verdict::Refuse as u8, 4, [2, 0, 1]));
        let mut out = String::new();
        p.write_chain(&mut out).unwrap();
        assert!(out.contains("rule      image-missing\n") && out.contains("rejected  start the row from an image"), "{out}");
    }

    /// A record is stamped on TAI: the timebase's
    /// nanoseconds plus the offset the vDSO publishes. Before the offset is
    /// installed the stamp is time since boot. **Canary.** Stamp with
    /// `ticks_to_ns` again (no offset): the second row goes red.
    #[test]
    fn a_record_is_stamped_on_tai() {
        const TAI_OFFSET_NS: u64 = 1_700_000_037_000_000_000;
        let _g = guard();
        // 1 kHz timebase, "now" = 5000 ticks = 5 s since boot.
        azos_decision::set_clock(|| 5_000, 1_000);
        assert_eq!(azos_decision::ticks_to_tai_ns(2_000), 2_000_000_000, "no offset yet: since boot");
        azos_decision::set_tai_offset(|_| Some(TAI_OFFSET_NS));
        assert_eq!(azos_decision::ticks_to_tai_ns(2_000), 2_000_000_000 + TAI_OFFSET_NS);
        assert_eq!(azos_decision::ticks_to_tai_ns(0), 0, "0 stays \"no clock when written\"");
        azos_decision::record(Rule::DeadlineAdmission, Verdict::Refuse, 5151, [1, 2, 3]);
        let p = azos_decision::lookup(azos_decision::total()).expect("a refusal is kept in the journal");
        assert_eq!(p.clock_ns, 5_000_000_000 + TAI_OFFSET_NS);
    }

    /// With `SEC_LOG` off a safety refusal stays whole in the journal, and its seal class does not depend on the build.
    #[test]
    #[cfg(not(feature = "seclog"))]
    fn a_safety_refusal_without_sec_log_stays_in_the_journal() {
        let _g = guard();
        for rule in [Rule::EstopRelease, Rule::SafeState, Rule::EffectDeadline, Rule::SafetyLine] {
            assert_eq!(rule.security_class(0), Some(azos_decision::SecClass::Safety));
            azos_decision::record(rule, Verdict::Refuse, 5252, [4, 5, 6]);
            let p = azos_decision::lookup(azos_decision::total()).expect("a refusal is kept in the journal");
            assert_eq!((p.rule, p.subject, p.n), (rule as u8, 5252, [4, 5, 6]));
        }
    }

    /// `Receipt` reads `to_compact`: every number whole, the id's high half included, matching that event and no other.
    /// **Canary.** Change a width or an offset in `Receipt::from_parts`, or drop
    /// a field from `Receipt::is_of`: red.
    #[test]
    fn a_receipt_matches_the_sealed_event_it_was_written_for() {
        use azos_seclog::receipt::{Receipt, Seal, BASE_CODE, BASE_LEN, EXT_CODE, VERSION};
        use azos_seclog::{Class, Event};
        assert_eq!(
            (BASE_CODE, EXT_CODE, VERSION, BASE_LEN),
            (azos_decision::COMPACT_BASE_CODE, azos_decision::COMPACT_EXT_CODE, azos_decision::COMPACT_VERSION, azos_decision::COMPACT_BYTES)
        );
        let n = [u64::MAX, 7, 0x12_3456_789A_BCDE];
        let e = Event {
            image_hash_prefix: 0x1122_3344_5566_7788,
            topology_row_id: 4,
            ..Event::of(0x5_0000_0009, 77, Rule::EstopRelease as u8, Verdict::Refuse as u8, Class::Safety, n)
        };
        let mut p = azos_decision::ProvenanceRecord::new(e.rule, e.verdict, e.subject, e.n);
        (p.seq, p.image_hash_prefix, p.topology_row_id, p.session_id, p.clock_ns) = (e.id, e.image_hash_prefix, 5, 3, 1234);
        let c = p.to_compact();
        let parts: Vec<&[u8]> = c.as_slice().iter().rev().map(|x| &x[..]).collect();
        let r = Receipt::from_parts(&parts).expect("a receipt");
        assert_eq!(r.seal(&[e]), Seal::Chained, "the topology row is not compared");
        for other in [
            Event { subject: 78, ..e },
            Event { verdict: Verdict::Admit as u8, ..e },
            Event { rule: Rule::SafeState as u8, ..e },
            Event { n: [u64::MAX - 1, 7, n[2]], ..e },
            Event { n: [u64::MAX, 8, n[2]], ..e },
            Event { n: [u64::MAX, 7, n[2] + (1 << 40)], ..e },
            Event { id: 0x6_0000_0009, ..e },
            Event { image_hash_prefix: 0x1122_3344_5566_7789, ..e },
        ] {
            assert_eq!(r.seal(&[other]), Seal::Unverified, "{other:?}");
        }
        assert_eq!(r.seal(&[]), Seal::Unverified);
        let n = parts.len();
        assert_eq!(Receipt::from_parts(&parts[..n - 1]), None, "no head");
        assert_eq!(Receipt::from_parts(&parts[1..]), Some(Receipt { image_hash_prefix: 0, ..r }), "the image part is optional");
        assert_eq!(Receipt::from_parts(&parts[2..]), None, "a required part is missing");
        let mut twice = parts.clone();
        twice.push(parts[0]);
        assert_eq!(Receipt::from_parts(&twice), None, "a part twice");
        let mut q = p;
        q.seq += 1;
        let other = q.to_compact();
        let mut mixed = parts.clone();
        mixed[0] = &other.as_slice()[4][..];
        assert_eq!(Receipt::from_parts(&mixed), None, "a part of another receipt");
    }

    /// A package refusal keeps the package id prefix and its first row in the journal (the receipt `why` reads).
    /// **Canary.** Leave `durable` building the record from the numbers alone
    /// (the old sink): both fields read 0, red.
    #[test]
    fn a_package_refusal_keeps_its_image_and_row() {
        let _g = guard();
        let id = azos_decision::Receipt::new(Rule::PackageInstall, Verdict::Refuse, 0, [0, 2, 3]).row(12, 0).image(0x1122_3344_5566_7788).write();
        assert_ne!(id, 0, "a refusal is a receipt");
        let p = azos_decision::lookup(id).expect("the refusal is in the journal");
        assert_eq!((p.rule, p.topology_row_id, p.image_hash_prefix, p.n), (Rule::PackageInstall as u8, 12, 0x1122_3344_5566_7788, [0, 2, 3]));
    }

    /// `record_keyed_with` names the user's `[login.NAME]` row in the journal, under the caller's rate-cap share.
    /// **Canary.** `canary-keyed-origin`: the origin is dropped, red.
    #[test]
    fn a_keyed_login_record_keeps_the_users_row() {
        let _g = guard();
        let id = azos_decision::record_keyed_with(Rule::Login, Verdict::Refuse, 9, 9, [6, 0, 3], 2);
        assert_ne!(id, 0, "a login record is always kept");
        let p = azos_decision::lookup(id).expect("the record is in the journal");
        assert_eq!((p.rule, p.subject, p.topology_row_id, p.n), (Rule::Login as u8, 9, 2, [6, 0, 3]));
    }

    /// A driver's move is a receipt: it is kept whole (with its topology
    /// row) and `why` explains it, while a move that is only an admission
    /// of another rule is not. **Canary.** Drop `Rule::Placement` from the
    /// `Place` arm of `record_keyed`'s `to_sink`: the lookup is `None`, red.
    #[test]
    fn a_placement_move_is_kept_and_explained() {
        let _g = guard();
        let before = azos_decision::total();
        // move = reason 1 (fault) << 16 | from 1 (kernel) << 8 | to 2 (ring 3)
        azos_decision::record(Rule::Placement, Verdict::Place, 6, [1 << 16 | 1 << 8 | 2, 0, 0]);
        let id = azos_decision::total();
        assert_eq!(id, before + 1);
        let p = azos_decision::lookup(id).expect("a move is held in the journal");
        assert_eq!((p.rule, p.verdict, p.subject, p.topology_row_id), (Rule::Placement as u8, Verdict::Place as u8, 6, 7));
        let s = RefCell::new(Service(Kernel));
        let c = DecisionsClient::new(Loop(&s));
        let mut out = String::new();
        assert_eq!(cli::run(&Cmd::Chain(id), &c, &mut out), Ok(0));
        assert!(out.contains("placement"), "{out}");
        // A placement `Admit` is not a move and is not kept.
        azos_decision::record(Rule::Placement, Verdict::Admit, 6, [0; 3]);
        // The ring stores every verdict, so there an admit claims an id of its own; the lookup still holds no move.
        let claimed = if azos_decision::ON { id + 1 } else { id };
        assert_eq!(azos_decision::total(), claimed, "an admit claims no id where nothing stores it");
        assert!(azos_decision::lookup(id + 1).is_none_or(|p| p.verdict == Verdict::Admit as u8), "an admit is not kept as a move");
    }

    /// Envelope: source, rule and verdict (the kind `logd` decodes), index (the id less one). Payload: subject and the three numbers. `get` reads them back.
    /// **Canary.** Swap rule and verdict in `write`'s kind: the envelope
    /// assertion goes red.
    #[cfg(feature = "ring")]
    #[test]
    fn ring_a_decision_is_a_record_of_the_substrate() {
        use azos_records::record::{Envelope, Read};
        let _g = guard();
        azos_decision::record(Rule::WaitCycle, Verdict::Refuse, 42, [7, 8, 9]);
        let id = azos_decision::total();
        let ring = azos_records::reader(azos_records::SOURCE_DECISION).expect("the dev cell keeps the ring");
        let (mut c, mut env, mut p) = (id - 1, Envelope::default(), [0u8; azos_records::DECISION_PAYLOAD]);
        assert_eq!(ring.read(&mut c, &mut env, &mut p), Read::Record);
        assert_eq!(
            (env.source, env.seq, env.kind, env.len as usize),
            (azos_records::SOURCE_DECISION, id - 1, Rule::WaitCycle as u16 | (Verdict::Refuse as u16) << 8, azos_records::DECISION_PAYLOAD)
        );
        let w = |i: usize| u64::from_le_bytes(p[i * 8..i * 8 + 8].try_into().unwrap());
        assert_eq!([w(0), w(1), w(2), w(3)], [42, 7, 8, 9]);
        let r = azos_decision::get(id).expect("the ring holds it");
        assert_eq!((r.rule, r.verdict, r.subject, r.n), (Rule::WaitCycle as u8, Verdict::Refuse as u8, 42, [7, 8, 9]));
    }

    #[cfg(feature = "ring")]
    #[test]
    fn ring_read_distinguishes_pending_and_published_decisions() {
        use azos_records::record::{Head, Read};
        let _g = guard();
        let writer = azos_records::writer(azos_records::SOURCE_DECISION).unwrap();
        let pending = writer.head() + 1;
        let head = Head {
            kind: Rule::WaitCycle as u16 | (Verdict::Refuse as u16) << 8,
            len: azos_records::DECISION_PAYLOAD as u16,
            ..Default::default()
        };
        let seq = writer.publish(&head, |p| {
            assert!(matches!(azos_decision::read_ring(pending), Err(Read::Pending)));
            for (i, word) in [42, 7, 8, 9, 0].into_iter().enumerate() {
                p.word(i * 8, word);
            }
        });
        assert_eq!(seq + 1, pending);
        let record = azos_decision::read_ring(pending).unwrap();
        assert_eq!((record.subject, record.n), (42, [7, 8, 9]));
    }

    /// A decision stamped before the timebase runs at its rate (x86_64 until
    /// `timer_probe`) carries `FLAG_CLOCK_UNCALIBRATED`, so a reader knows its
    /// `ts` is not to be scaled. **Canary.** Leave the flags out of `write`'s
    /// head: the flag assertion goes red.
    #[cfg(feature = "ring")]
    #[test]
    fn ring_a_decision_stamped_on_an_uncalibrated_clock_says_so() {
        use azos_records::record::{Envelope, Read};
        let _g = guard();
        azos_decision::set_clock_flags(|| azos_records::FLAG_CLOCK_UNCALIBRATED);
        azos_decision::record(Rule::WaitCycle, Verdict::Refuse, 43, [1, 2, 3]);
        let id = azos_decision::total();
        let ring = azos_records::reader(azos_records::SOURCE_DECISION).unwrap();
        let (mut c, mut env, mut p) = (id - 1, Envelope::default(), [0u8; azos_records::DECISION_PAYLOAD]);
        assert_eq!(ring.read(&mut c, &mut env, &mut p), Read::Record);
        assert_eq!(env.flags & azos_records::FLAG_CLOCK_UNCALIBRATED, azos_records::FLAG_CLOCK_UNCALIBRATED);
    }

    /// The journal keeps the last N durable records however many ids the ring claims between them. A refusal after every `JOURNAL_ENTRIES - 1` wake placements lands `JOURNAL_ENTRIES` past the previous id, so an id-keyed slot would keep only the newest.
    /// Each stays held by id after the ring overwrites it, the query lists them all, and one more drops exactly the oldest. Without the ring the ids are dense and it passes either way.
    /// **Canary.** Take the journal slot by the id again (`p.seq %
    /// JOURNAL_ENTRIES` in `journal::store`, and `get` reading that slot): only
    /// the newest refusal is held, red.
    #[test]
    fn journal_a_durable_record_outlives_the_ids_the_ring_claims() {
        use azos_decision::{durable_held, lookup, query, record, total, Filter, JOURNAL_ENTRIES, ON};
        let _g = guard();
        let n = JOURNAL_ENTRIES as u64;
        let refuse = |subject| {
            record(Rule::DeadlineAdmission, Verdict::Refuse, subject, [1, 2, 0]);
            total()
        };
        let t0 = total();
        let mut ids = Vec::new();
        for k in 0..n {
            ids.push(refuse(7700));
            for _ in 1..n {
                record(Rule::WakePlacement, Verdict::Place, k as u32, [1, 0, 7]);
            }
        }
        if ON {
            assert!(ids.windows(2).all(|w| w[1] - w[0] == n), "the refusals' ids collide modulo the journal's depth");
            assert!(total() - ids[0] >= azos_decision::ENTRIES as u64, "the ring no longer holds the oldest");
        }
        for &id in &ids {
            assert!(durable_held(id), "refusal {id} is held in the journal");
            assert_eq!(lookup(id).map(|p| (p.seq, p.subject)), Some((id, 7700)), "refusal {id} resolves");
        }
        let mut got = vec![0u64; ids.len() + 1];
        let f = Filter { subject: Some(7700), verdict: Some(Verdict::Refuse as u8), after: t0, ..Filter::ANY };
        let k = query(&f, &mut got);
        assert_eq!(got[..k], ids[..], "the query lists every one, oldest first");
        let mut page = [0u64; 3];
        let k = query(&Filter { after: ids[4], ..f }, &mut page);
        assert_eq!(page[..k], ids[5..8], "and pages by id");
        let newest = refuse(7701);
        assert!(!durable_held(ids[0]) && durable_held(ids[1]) && durable_held(newest), "the oldest of N + 1 is gone, the rest held");
    }

    /// Every rule has a stable number and a name, and the two map both ways:
    /// the number indexes `RULES`, the name finds the number back (the
    /// `why -r` flag). The numbers are written down here, so renumbering a
    /// rule goes red. **Canary.** Swap two variants' numbers in the enum, or
    /// two entries of `RULES`: the row for either goes red.
    #[test]
    fn every_rule_round_trips_number_and_name() {
        let all: &[(Rule, u8, &str)] = &[
            (Rule::DeadlineAdmission, 0, "deadline-admission"),
            (Rule::RtBandCap, 1, "rt-band-cap"),
            (Rule::MemoryAdmission, 2, "memory-admission"),
            (Rule::WakePlacement, 3, "wake-placement"),
            (Rule::CapDenial, 4, "cap-denial"),
            (Rule::DeadlineExpired, 5, "deadline-expired"),
            (Rule::SplitLock, 6, "split-lock"),
            (Rule::CapDerive, 7, "cap-derive"),
            (Rule::CapRevoke, 8, "cap-revoke"),
            (Rule::Neverallow, 9, "neverallow"),
            (Rule::DeviceAdmission, 10, "device-admission"),
            (Rule::IrqBudget, 11, "irq-budget"),
            (Rule::Placement, 12, "placement"),
            (Rule::PackageInstall, 13, "package-install"),
            (Rule::WaitCycle, 14, "wait-cycle"),
            (Rule::EffectDeadline, 15, "effect-deadline"),
            (Rule::SafeState, 16, "safe-state"),
            (Rule::Compensation, 17, "compensation"),
            (Rule::ReceiptCaveat, 18, "receipt-caveat"),
            (Rule::Declassify, 19, "declassify"),
            (Rule::ShadowRefusal, 20, "shadow-refusal"),
            (Rule::SubtreePolicy, 21, "subtree-policy"),
            (Rule::RemoteRevoke, 22, "remote-revoke"),
            (Rule::Compress, 23, "compress"),
            (Rule::SwapOut, 24, "swap-out"),
            (Rule::KmemCharge, 25, "kmem-charge"),
            (Rule::ClockStep, 26, "clock-step"),
            (Rule::PacketRefused, 27, "packet-refused"),
            (Rule::GuestEgress, 28, "guest-egress"),
            (Rule::Livepatch, 29, "livepatch"),
            (Rule::CpuHotplug, 30, "cpu-hotplug"),
            (Rule::Suspend, 31, "suspend"),
            (Rule::BatteryDegrade, 32, "battery-degrade"),
            (Rule::ProvenanceMeet, 33, "provenance-meet"),
            (Rule::EffectRecord, 34, "effect-record"),
            (Rule::MeasuredBoot, 35, "measured-boot"),
            (Rule::HardeningFallback, 36, "hardening-fallback"),
            (Rule::Pledge, 37, "pledge"),
            (Rule::AccelAdmission, 38, "accel-admission"),
            (Rule::TsnAdmission, 39, "tsn-admission"),
            (Rule::EnvelopeConfig, 40, "envelope-config"),
            (Rule::EnvelopeOta, 41, "envelope-ota"),
            (Rule::EnvelopeEgress, 42, "envelope-egress"),
            (Rule::EnvelopeDelete, 43, "envelope-delete"),
            (Rule::EnvelopeRtTime, 44, "envelope-rt-time"),
            (Rule::Freeze, 45, "freeze"),
            (Rule::ThreadControl, 46, "thread-control"),
            (Rule::Login, 47, "login"),
            (Rule::KeyUse, 48, "key-use"),
            (Rule::MemPressure, 49, "mem-pressure"),
            (Rule::Purge, 50, "purge"),
            (Rule::Wipe, 51, "wipe"),
            (Rule::MissionEnergy, 52, "mission-energy"),
            (Rule::DeferredActivity, 53, "deferred-activity"),
            (Rule::TimeProtection, 54, "time-protection"),
            (Rule::Attest, 55, "attest"),
            (Rule::BootChain, 56, "boot-chain"),
            (Rule::Ras, 57, "ras"),
            (Rule::Fieldbus, 58, "fieldbus"),
            (Rule::AudioCapture, 59, "audio-capture"),
            (Rule::Focus, 60, "focus"),
            (Rule::UsbAuthorize, 61, "usb-authorize"),
            (Rule::BlockTimeout, 62, "block-timeout"),
            (Rule::ClockSet, 63, "clock-set"),
            (Rule::EstopRelease, 64, "estop-release"),
            (Rule::Thermal, 65, "thermal"),
            (Rule::Durability, 66, "durability"),
            (Rule::NetTimeout, 67, "net-timeout"),
            (Rule::UsbHostFault, 68, "usb-host-fault"),
            (Rule::CallAdmission, 69, "call-admission"),
            (Rule::OppApply, 70, "opp-apply"),
            (Rule::PowerAssertion, 71, "power-assertion"),
            (Rule::NicQueue, 72, "nic-queue"),
            (Rule::Clocksource, 73, "clocksource"),
            (Rule::IoportReserved, 74, "ioport-reserved"),
            (Rule::Rangefinder, 75, "rangefinder"),
            (Rule::Hang, 76, "hang"),
            (Rule::CoreDump, 77, "core-dump"),
            (Rule::RefusalLimited, 78, "refusal-limited"),
            (Rule::AsymCpus, 79, "asym-cpus"),
            (Rule::RtCoreClass, 80, "rt-core-class"),
            (Rule::CpuRefused, 81, "cpu-refused"),
            (Rule::CapSlotRestart, 82, "cap-slot-restart"),
            (Rule::CapTableFull, 83, "cap-table-full"),
            (Rule::RcuCallbackCpu, 84, "rcu-callback-cpu"),
            (Rule::ExecGrant, 85, "exec-grant"),
            (Rule::EffectUnserved, 86, "effect-unserved"),
            (Rule::PackageIndex, 87, "package-index"),
            (Rule::BudgetGrow, 88, "budget-grow"),
            (Rule::SafetyLine, 89, "safety-line"),
            (Rule::Ring3Dma, 90, "ring3-dma"),
            (Rule::LineGrant, 91, "line-grant"),
            (Rule::MsiVector, 92, "msi-vector"),
            (Rule::CamCapture, 93, "cam-capture"),
            (Rule::MemKill, 94, "mem-kill"),
            (Rule::SwappableRing, 95, "swappable-ring"),
            (Rule::ReclaimSkip, 96, "reclaim-skip"),
            (Rule::PinRestore, 97, "pin-restore"),
            (Rule::EstopIngress, 100, "estop-ingress"),
            (Rule::EstopRestop, 101, "estop-restop"),
            (Rule::KeyRotation, 102, "key-rotation"),
            (Rule::MsiDrop, 103, "msi-drop"),
            (Rule::IrqInline, 104, "irq-inline"),
            (Rule::WaitDepth, 105, "wait-depth"),
            (Rule::BootMetaRepair, 106, "boot-meta-repair"),
            (Rule::Partition, 107, "partition"),
            (Rule::DmaGate, 108, "dma-gate"),
            (Rule::RtOverrun, 109, "rt-overrun"),
            (Rule::RtBlockIo, 110, "rt-block-io"),
            (Rule::BadFree, 111, "bad-free"),
            (Rule::ImageMissing, 112, "image-missing"),
            (Rule::FrameRetired, 113, "frame-retired"),
            (Rule::SealedRange, 114, "sealed-range"),
            (Rule::TrimRequest, 115, "trim-request"),
            (Rule::AslrSpawn, 116, "aslr-spawn"),
            (Rule::LastResort, 117, "last-resort"),
            (Rule::VdsoPlace, 118, "vdso-place"),
            (Rule::AslrAreas, 119, "aslr-areas"),
            (Rule::HwIntegrity, 120, "hw-integrity"),
            (Rule::SensorFault, 121, "sensor-fault"),
            (Rule::PcieError, 122, "pcie-error"),
            (Rule::SysimagePlace, 123, "sysimage-place"),
            (Rule::KeyChange, 124, "key-change"),
            (Rule::AddressReuse, 125, "address-reuse"),
            (Rule::CopiedChildren, 126, "copied-children"),
        ];
        assert!(azos_decision::RULES.len() >= all.len(), "a pinned rule lost its entry");
        for &(rule, num, name) in all {
            assert_eq!(rule as u8, num, "{name}: the number is part of the record format");
            assert_eq!(azos_decision::RULES[num as usize].name, name);
            assert_eq!(cli::rule_by_name(name.as_bytes()), Some(num));
            // The chain `why` prints names the rule from the number alone.
            let mut out = String::new();
            let mut p = ProvenanceRecord::new(num, Verdict::Refuse as u8, 1, [0; 3]);
            p.seq = 1;
            p.write_chain(&mut out).unwrap();
            assert!(out.contains(&format!("rule      {name}\n")), "{out}");
        }
        // Rules added after the pinned ones take their number from their place.
        for (num, info) in azos_decision::RULES.iter().enumerate().skip(all.len()) {
            assert_eq!(cli::rule_by_name(info.name.as_bytes()), Some(num as u8), "{}", info.name);
            let mut out = String::new();
            let mut p = ProvenanceRecord::new(num as u8, Verdict::Refuse as u8, 1, [0; 3]);
            p.seq = 1;
            p.write_chain(&mut out).unwrap();
            assert!(out.contains(&format!("rule      {}\n", info.name)), "{out}");
        }
        let mut names: Vec<&str> = azos_decision::RULES.iter().map(|r| r.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), azos_decision::RULES.len(), "two rules share a name");
        assert_eq!(cli::rule_by_name(b"no-such-rule"), None);
        assert!(azos_decision::RULES.get(azos_decision::RULES.len()).is_none());
    }

    /// Each `Rule` variant, in source order, is named like the `RULES` entry at its number. An explicit `= N` must be the next number, and every variant and entry has a match.
    /// **Canary.** Swap two new
    /// variants of the enum, or two new entries of `RULES`: red.
    #[test]
    fn every_variant_sits_where_the_table_puts_it() {
        let src = include_str!("../../../../crates/core/decision/src/lib.rs");
        let start = src.find("pub enum Rule {").expect("the enum");
        let body = &src[start..];
        let body = &body[..body.find("\n}\n").expect("the enum's end")];
        let mut next = 0usize;
        for line in body.lines().skip(1) {
            let l = line.trim().trim_end_matches(',');
            if l.is_empty() || l.starts_with("//") {
                continue;
            }
            let (name, explicit) = match l.split_once(" = ") {
                Some((n, v)) => (n, Some(v.parse::<usize>().expect("a number"))),
                None => (l, None),
            };
            assert_eq!(explicit.unwrap_or(next), next, "{name}: a number that is not its place");
            let mut kebab = String::new();
            for (i, c) in name.chars().enumerate() {
                if c.is_ascii_uppercase() && i > 0 {
                    kebab.push('-');
                }
                kebab.push(c.to_ascii_lowercase());
            }
            let info = azos_decision::RULES.get(next).unwrap_or_else(|| panic!("{name}: no RuleInfo at {next}"));
            assert_eq!(info.name, kebab, "{name} is variant {next}: the entry there is another rule");
            next += 1;
        }
        assert_eq!(next, azos_decision::RULES.len(), "an entry of RULES without a variant");
    }

    /// A rule number names one rule and each number has one entry: the source declares as many variants, as many entries
    /// of `RULES` and as many names as `RULES` holds, and no number is written twice. Two entries joined into one by a
    /// merge, or two variants with one number, go red.
    /// **Canary.** Give two variants one explicit `= N`, or drop the `RuleInfo {` of one entry.
    #[test]
    fn rule_numbers_unique_and_whole() {
        let src = include_str!("../../../../crates/core/decision/src/lib.rs");
        let enum_at = src.find("pub enum Rule {").expect("the enum");
        let body = &src[enum_at..];
        let body = &body[..body.find("\n}\n").expect("the enum's end")];
        let variants: Vec<&str> = body
            .lines()
            .skip(1)
            .map(|l| l.trim().trim_end_matches(','))
            .filter(|l| !l.is_empty() && !l.starts_with("//"))
            .collect();
        let explicit: Vec<usize> = variants.iter().filter_map(|l| l.split_once(" = ").map(|(_, n)| n.parse().expect("a number"))).collect();
        let mut sorted = explicit.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), explicit.len(), "two variants carry one number");
        let table = &src[src.find("pub const RULES: &[RuleInfo] = &[").expect("the table")..];
        let table = &table[..table.find("\n];\n").expect("the table's end")];
        let entries = table.matches("\n    RuleInfo {").count();
        let names = table.matches("\n        name: \"").count();
        let n = azos_decision::RULES.len();
        assert_eq!((variants.len(), entries, names), (n, n, n), "variants, entries and names: one each per number");
        for num in 0..n {
            assert_eq!(azos_decision::rule_info(num as u8).map(|r| r.name), Some(azos_decision::RULES[num].name));
        }
    }

    /// The admin region's `DECISION_ROWS` and decisd's `MAX` are both `azos_decision::VIEW_ROWS` (Kconfig `DECISION_VIEW_ROWS`), from the `.config` the build read (`KCONFIG_CONFIG`, else the checkout's). The kernel constant is named in source, which this suite cannot link.
    /// **Canary.** `MAX = 24` in decisd's `bin.rs`, built with a `.config`
    /// whose DECISION_VIEW_ROWS is not 24: red; `DECISION_ROWS = 24` in the
    /// kernel: red.
    #[test]
    fn the_view_and_the_server_take_the_kconfig_row_count() {
        let path = std::env::var("KCONFIG_CONFIG").unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../../../.config").to_string());
        let cfg = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let rows: usize = cfg
            .lines()
            .find_map(|l| l.strip_prefix("CONFIG_DECISION_VIEW_ROWS="))
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| panic!("{path} sets no DECISION_VIEW_ROWS"));
        assert_eq!(azos_decision::VIEW_ROWS, rows, "the decision crate reads the Kconfig value");
        assert_eq!(MAX, rows, "decisd's table holds as many records as the Kconfig value");
        let kernel = include_str!("../../../../kernel/src/boot/inspect_views.rs");
        assert!(
            kernel.contains("pub(crate) const DECISION_ROWS: usize = azos_decision::VIEW_ROWS;"),
            "the kernel's view takes its row count from azos_decision::VIEW_ROWS"
        );
    }


    /// Fills the slots the way the kernel does (`view_slot`, newest id per slot), in order. `durable` marks the durable path.
    fn view(rs: &[(ProvenanceRecord, bool)], split: bool) -> Vec<ProvenanceRecord> {
        let mut slots: Vec<Option<ProvenanceRecord>> = vec![None; MAX];
        let mut nth = 0u64;
        for &(p, durable) in rs {
            let n = durable.then(|| {
                nth += 1;
                nth - 1
            });
            let k = azos_decision::view_slot(MAX, split, p.seq, n);
            if slots[k].map_or(true, |q| q.seq < p.seq) {
                slots[k] = Some(p);
            }
        }
        slots.into_iter().flatten().collect()
    }

    /// Durable records keep half the slots, so logins (always durable) and refusals stay listed while wake placements share the rest. Keyed by id alone, the placements push the logins out.
    /// **Canary.** The view not split (`split` false, every record by id):
    /// no login is listed.
    #[test]
    fn a_login_outlasts_a_flood_of_wake_placements_in_the_view() {
        let mut rs = Vec::new();
        let mut seq = 0;
        let mut push = |rs: &mut Vec<_>, rule, verdict, n, durable| {
            seq += 1;
            rs.push((rec(seq, rule, verdict, 0, n), durable));
        };
        for _ in 0..40 {
            push(&mut rs, Rule::WakePlacement, Verdict::Place, [1, 0, 7], false);
        }
        push(&mut rs, Rule::Login, Verdict::Refuse, [4, 1, 1], true);
        push(&mut rs, Rule::Login, Verdict::Admit, [4, 1, 0], true);
        for _ in 0..200 {
            push(&mut rs, Rule::WakePlacement, Verdict::Place, [2, 1, 7], false);
        }
        let logins = |split| {
            let s = served(&view(&rs, split));
            let c = DecisionsClient::new(Loop(&s));
            let mut ids = [0u64; MAX];
            let f = Filter { rule: Some(Rule::Login as u8), ..Filter::ANY };
            let (n, total) = list(&c, &f, &mut ids).unwrap();
            (ids[..n].to_vec(), total)
        };
        let (ids, total) = logins(true);
        assert_eq!(ids, vec![41, 42], "both logins listed, oldest first");
        assert_eq!(total, 242, "the newest placement is in the view");
        assert_eq!(view(&rs, true).len(), MAX / 2 + 2, "the placements fill their half, the logins two of theirs");
        assert!(logins(false).0.is_empty(), "keyed by id alone, the placements pushed the logins out");
    }
}

/// Gate rows (`login: console`) match these `write_line`s: an admitted session and a refused attempt.
/// **Canary.** Rename a field of the `login` rule in `crates/core/decision`
/// (`attempt` to `tries`): the gate rows' markers stop matching, and this
/// test is red first.
#[cfg(all(test, feature = "seclog"))]
mod seclog;

/// `why` names the first seal whose `through` (the first record it does not cover) is past the decision's event (`SEC_LOG`, `DECISD_SEAL_MARK`). This ring is written by hand.
/// **Canary.** `canary-seal-mark-covers-through` (a seal whose `through` is the
/// record counts as covering it): the boundary test goes red.
#[cfg(test)]
mod sealmark {
    use crate::bin::BinSource;
    use crate::cli::{self, Cmd};
    use crate::Ring;
    use azos_decision::{ProvenanceRecord, Rule, Verdict};
    use azos_decisions::*;
    use azos_seclog::{kind, Backend, Class, Event, Seal, FLAG_HARDWARE};
    use std::cell::RefCell;

    struct Loop<'a>(&'a RefCell<Service<BinSource<Ring>>>);

    impl Transport for Loop<'_> {
        fn call(&self, msg: &mut MsgDesc) -> azos_idl::Result {
            let req = *msg;
            let _ = DecisionsIdl::dispatch(&mut *self.0.borrow_mut(), &req, msg);
            Ok(())
        }
    }

    fn rec(seq: u64, rule: Rule) -> ProvenanceRecord {
        let mut p = ProvenanceRecord::new(rule as u8, Verdict::Admit as u8, 7, [1, 2, 3]);
        p.seq = seq;
        p
    }

    fn event(id: u64, rule: Rule) -> Vec<u8> {
        let e = Event::of(id, 7, rule as u8, Verdict::Admit as u8, Class::Microphone, [1, 2, 3]);
        e.encode().to_vec()
    }

    fn seal(count: u32, through: u64, hardware: bool) -> Vec<u8> {
        let s = Seal {
            backend: if hardware { Backend::TpmNv } else { Backend::Forward },
            flags: if hardware { FLAG_HARDWARE } else { 0 },
            count,
            through,
            counter: count as u64,
            nonce: 9,
            head: [1; 32],
            anchor: [2; 32],
            prev: [3; 32],
            boot_anchor: [0; 32],
            sink_lost: 0,
            sink_start: 0,
            sink_digest: [0; 32],
        };
        s.encode().to_vec()
    }

    /// Decision 5, a microphone capture, is record 3 of the log.
    fn ring(seals: &[(u64, u32, u64, bool)]) -> Ring {
        let mut r = Ring(vec![(1, kind::EVENT, event(4, Rule::AudioCapture)), (3, kind::EVENT, event(5, Rule::AudioCapture))]);
        for &(seq, count, through, hw) in seals {
            r.0.push((seq, kind::SEAL, seal(count, through, hw)));
        }
        r
    }

    fn served(recs: &[ProvenanceRecord], ring: Option<Ring>) -> RefCell<Service<BinSource<Ring>>> {
        let mut s = BinSource::new();
        s.load(&recs.iter().flat_map(|p| p.to_bytes()).collect::<Vec<_>>());
        if let Some(r) = ring {
            s.set_ring(r);
        }
        RefCell::new(Service(s))
    }

    fn asked(s: &RefCell<Service<BinSource<Ring>>>, id: u64) -> Mark {
        seal_mark(&DecisionsClient::new(Loop(s)), id).unwrap()
    }

    fn why(s: &RefCell<Service<BinSource<Ring>>>, id: u64) -> String {
        let mut out = String::new();
        assert_eq!(cli::run(&Cmd::Chain(id), &DecisionsClient::new(Loop(s)), &mut out), Ok(0));
        out
    }

    #[test]
    fn sealmark_every_mark_survives_the_wire() {
        for m in [
            Mark::Unavailable,
            Mark::NotHeld,
            Mark::NotCarried,
            Mark::Gone,
            Mark::Pending { at: 41 },
            Mark::Forgotten { at: 41 },
            Mark::Sealed { at: 41, seal: 7, backend: Backend::TpmNv as u8, hardware: true },
            Mark::Sealed { at: 41, seal: 7, backend: Backend::Forward as u8, hardware: false },
        ] {
            assert_eq!(Mark::unpack(&m.pack()), Some(m));
        }
        assert_eq!(Mark::pack(Mark::Unavailable), [0; REPLY_WORDS], "a server without the op answers all zero");
    }

    /// The first covering seal is the one named, and `why` ends the chain with it.
    #[test]
    fn sealmark_a_covering_seal_marks_the_decision_sealed() {
        let s = served(&[rec(5, Rule::AudioCapture)], Some(ring(&[(2, 1, 2, true), (4, 2, 4, true), (6, 3, 6, true)])));
        assert_eq!(asked(&s, 5), Mark::Sealed { at: 3, seal: 2, backend: Backend::TpmNv as u8, hardware: true });
        let out = why(&s, 5);
        assert!(out.starts_with("decision 5: audio-capture admit\n"), "{out}");
        assert!(out.ends_with("  sealed    in seal 2 of this boot, to tpm-nv (security record 3)\n"), "{out}");
        let s = served(&[rec(5, Rule::AudioCapture)], Some(ring(&[(4, 1, 4, false)])));
        assert!(why(&s, 5).ends_with("  sealed    in seal 1 of this boot, advisory: forward-only did not take it (security record 3)\n"));
    }

    /// `through` is the first record a seal does not cover, so a seal through this record leaves it pending.
    #[test]
    fn sealmark_a_seal_through_the_record_does_not_cover_it() {
        let s = served(&[rec(5, Rule::AudioCapture)], Some(ring(&[(4, 1, 3, true)])));
        assert_eq!(asked(&s, 5), Mark::Pending { at: 3 });
        assert!(why(&s, 5).ends_with("  sealed    not yet: security record 3, the next seal covers it\n"));
        let s = served(&[rec(5, Rule::AudioCapture)], Some(ring(&[(4, 1, 3, true), (8, 2, 8, true)])));
        assert_eq!(asked(&s, 5), Mark::Sealed { at: 3, seal: 2, backend: Backend::TpmNv as u8, hardware: true });
    }

    /// A rule the log does not carry is never sealed. A security rule whose record is gone is unknown.
    #[test]
    fn sealmark_a_rule_the_log_does_not_carry_is_never_sealed() {
        let s = served(&[rec(5, Rule::Placement), rec(9, Rule::CamCapture)], Some(ring(&[(4, 1, 4, true)])));
        assert_eq!(asked(&s, 5), Mark::NotCarried);
        assert!(why(&s, 5).ends_with("  sealed    never: not a security rule, the sealed log does not carry it\n"));
        assert_eq!(asked(&s, 9), Mark::Gone);
        assert_eq!(asked(&s, 77), Mark::NotHeld);
    }

    /// With no ring granted, the server says it reads no log and `why` says so instead of guessing.
    #[test]
    fn sealmark_without_the_ring_the_server_reads_no_log() {
        let s = served(&[rec(5, Rule::AudioCapture)], None);
        assert_eq!(asked(&s, 5), Mark::Unavailable);
        assert!(why(&s, 5).ends_with("  sealed    unknown: the decision server reads no sealed log (Kconfig SEC_LOG, DECISD_SEAL_MARK)\n"));
    }
}

#[cfg(test)]
mod receipt;

#[cfg(test)]
mod login_lines {
    use azos_decision::{ProvenanceRecord, Rule, Verdict};

    fn line(verdict: Verdict, session: u32, n: [u64; 3]) -> String {
        let mut r = ProvenanceRecord::new(Rule::Login as u8, verdict as u8, session, n);
        r.seq = 7;
        let mut s = String::new();
        r.write_line(&mut s).unwrap();
        s
    }

    #[test]
    fn an_admitted_session_and_a_refused_attempt_read_as_the_gate_rows_expect() {
        // method 4 (local console), no failures before, reason 0 (admitted), the user's root as the session.
        assert!(line(Verdict::Admit, 1, [4, 0, 0]).contains("login admit session=1 method=4 attempt=0 reason=0"));
        // One wrong secret: a refusal of no session (0), reason 1.
        assert!(line(Verdict::Refuse, 0, [4, 1, 1]).contains("login refuse session=0 method=4 attempt=1 reason=1"));
        // Locked out and no root to verify with are the other two reasons.
        assert!(line(Verdict::Refuse, 0, [4, 5, 2]).contains("reason=2"));
        assert!(line(Verdict::Refuse, 0, [4, 0, 4]).contains("reason=4"));
        assert!(line(Verdict::Refuse, 0, [4, 0, 5]).contains("reason=5"));
    }


    /// These rules go into the sealed log, every verdict alike, and nothing else does. `RefusalLimited` is `limited` only when the rule it held back is one of them.
    #[test]
    fn the_security_rules_and_their_classes() {
        use azos_decision::SecClass as C;
        let want = [
            (Rule::AudioCapture, C::Microphone),
            (Rule::CamCapture, C::Camera),
            (Rule::EnvelopeEgress, C::Egress),
            (Rule::GuestEgress, C::Egress),
            (Rule::CapDenial, C::CapDenial),
            (Rule::Neverallow, C::CapDenial),
            (Rule::ExecGrant, C::ImageLoad),
            (Rule::Livepatch, C::ImageLoad),
            (Rule::ImageMissing, C::ImageLoad),
            (Rule::AslrSpawn, C::ImageLoad),
            (Rule::VdsoPlace, C::ImageLoad),
            (Rule::AslrAreas, C::ImageLoad),
            (Rule::SysimagePlace, C::ImageLoad),
            (Rule::BootChain, C::ImageLoad),
            (Rule::MeasuredBoot, C::ImageLoad),
            (Rule::EnvelopeOta, C::Update),
            (Rule::PackageInstall, C::Update),
            (Rule::KeyRotation, C::Update),
            (Rule::KeyChange, C::Update),
            (Rule::BootMetaRepair, C::Update),
            (Rule::Login, C::Login),
            (Rule::UsbAuthorize, C::Usb),
            (Rule::HardeningFallback, C::Hardening),
            (Rule::Partition, C::Hardening),
            (Rule::DmaGate, C::Hardening),
        ];
        for (r, c) in want {
            assert_eq!(r.security_class(0), Some(c), "{r:?}");
            assert_eq!(Rule::RefusalLimited.security_class(r as u64), Some(C::Limited), "{r:?} held back");
        }
        for r in [Rule::Placement, Rule::KeyUse, Rule::CoreDump, Rule::ThreadControl, Rule::PacketRefused] {
            assert_eq!(r.security_class(Rule::AudioCapture as u64), None, "{r:?}");
            assert_eq!(Rule::RefusalLimited.security_class(r as u64), None, "{r:?} held back");
        }
    }
}

/// Move, lend, confirm, forget and handover occupy a block at the top of the byte. No rule has one, no table row names one, and the table stays below them.
/// **Canary.** `reserved-rule-known-canary`: a reserved number names a rule.
#[test]
fn reserved_numbers_name_no_rule() {
    use azos_decision::reserved_rule as r;
    let all = [
        r::MOVE, r::RETURN, r::HOME_TRANSFER, r::FENCE, r::LEASE_GRANT, r::LEASE_EXPIRY, r::RELOCATE_ASK, r::RELOCATE_ANSWER,
        r::IMPORT_ADMIT, r::IMPORT_REFUSE, r::NODE_ADMIT, r::NODE_EVICT, r::FORGOTTEN, r::CONFIRM, r::HANDOVER,
    ];
    assert_eq!(all, core::array::from_fn(|i| r::FIRST + i as u8));
    assert_eq!(r::LAST, 254);
    assert_eq!([r::handover_reason::REFUSED, r::handover_reason::ROLLED_BACK], [1, 2]);
    for code in all {
        assert!(azos_decision::rule_info(code).is_none(), "rule {code}");
    }
    assert!(azos_decision::RULES.len() < r::FIRST as usize);
    assert!(azos_decision::rule_info(0).is_some() && azos_decision::rule_info((azos_decision::RULES.len() - 1) as u8).is_some());
}
