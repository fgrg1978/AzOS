// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests for the power policy.
//! The server never sees the kernel's floors except by being refused, which is
//! the point: the tests make the kernel refuse and check what the server does
//! about it.

#[path = "../../../../userspace/services/power/src/policy.rs"]
pub mod policy;
#[path = "../../../../userspace/services/power/src/lines.rs"]
pub mod lines;
#[path = "../../../../userspace/services/power/src/orders.rs"]
pub mod orders;

#[cfg(test)]
mod mode_cost;
#[cfg(test)]
mod runtime_pm;

/// The pieces of a line leave in one write, and what follows it starts the next; one that does not fit leaves in pieces.
/// Mutant `power-line-in-pieces`.
#[test]
fn a_line_is_one_write() {
    let line = lines::Line::<8>::new();
    let mut out = Vec::new();
    for piece in ["[p] ", "ab", "\nc", "\n", "0123456789\n"] {
        line.push(piece.as_bytes(), |w| out.push(String::from_utf8(w.to_vec()).unwrap()));
    }
    assert_eq!(out, ["[p] ab\n", "c\n", "01234567", "89\n"]);
    let source = include_str!("../../../../userspace/services/power/src/main.rs");
    assert_eq!(source.matches("write_all(").count(), 1, "another way out would split the lines again");
}

/// A locked console turns the machine off or restarts it, and gives the tool no other order.
#[test]
fn locked_console_power_orders() {
    use orders::taken;
    let all: [&[u8]; 9] = [b"shutdown", b"reboot", b"suspend", b"sched_hz", b"cpu", b"apply", b"serve", b"state", b"devices"];
    assert_eq!(all.map(|o| taken(true, o)), [true, true, false, false, false, false, false, false, false]);
    assert!(all.iter().all(|o| taken(false, o)) && !taken(true, b""));
}

/// A press is a count that differs from the last one, the first included; no key is no press.
#[test]
fn power_key_counts_from_start() {
    use azos_power::WORD_ERR;
    use policy::key_pressed;
    assert!(!key_pressed(3, 3) && key_pressed(3, 4));
    assert!(!key_pressed(WORD_ERR, WORD_ERR) && !key_pressed(3, WORD_ERR) && !key_pressed(WORD_ERR, 3));
}

/// `power state` names the kind of the word, and a word it does not know promises nothing. Mutant `watchdog-shown-as-hardware`.
#[test]
fn watchdog_kind_is_named() {
    use azos_power::{WATCHDOG_HARDWARE, WATCHDOG_NONE, WATCHDOG_SIMULATED};
    let name = |kind: u64| policy::watchdog_name(kind << 32 | 500);
    assert_eq!(name(WATCHDOG_HARDWARE), "watchdog hardware ");
    assert_eq!(name(WATCHDOG_SIMULATED), "watchdog simulated ");
    assert_eq!((name(WATCHDOG_NONE), name(7)), ("watchdog none ", "watchdog none "));
    let source = include_str!("../../../../userspace/services/power/src/main.rs");
    let shown = source.find("policy::watchdog_name(watchdog_word)").expect("the command prints it");
    assert!(shown < source.find("if !line(\"mode\"").unwrap(), "a kernel without an energy policy says it too");
}

/// The count to compare with is read before any driver is asked, so a press while the devices are set up is answered too.
/// Mutant `power-key-read-late`.
#[test]
fn power_key_is_read_before_the_devices() {
    let source = include_str!("../../../../userspace/services/power/src/main.rs");
    let serve = source.split_once("fn apply_cmd(").unwrap().1.split_once("\n}").unwrap().0;
    let at = |needle: &str| serve.find(needle).unwrap_or_else(|| panic!("the service misses {needle}"));
    assert_eq!(serve.matches("k.state(POLICY_STATE_POWER_KEY as u32)").count(), 1);
    let key = at("let mut key = Key { seen: k.state(POLICY_STATE_POWER_KEY as u32) };");
    assert!(key < at("apply_plan(") && key < at("open_devices()") && key < at("poll_devices("));
}

/// Every call to a driver ends: the ones on a device at the time its turn set, the battery's at one of its own. The key is
/// looked at before each. Mutants `power-clock-page-alone`, `power-driver-waits-for-ever`, `power-battery-waits-for-ever`, `power-key-after-the-drivers`.
#[test]
fn hung_driver_does_not_hold_the_key() {
    let source = include_str!("../../../../userspace/services/power/src/main.rs");
    let code: String = source.lines().map(|l| l.split("//").next().unwrap()).collect::<String>().split_whitespace().collect();
    assert_eq!(code.matches("Client::new(self.ep)").count(), 1);
    assert!(code.contains("Client::new(self.ep).with_deadline(self.until)"));
    assert!(code.contains("SensorClient::new(sys::dev::Ep(ep)).with_deadline(answer_by()).read()") && !code.contains("sensor_read("));
    assert!(code.contains("letmutbefore=|dev:&mutDevice|{key.look(k);dev.until=answer_by();};devices::poll_all(devs,tracked,&mutbefore,"));
    assert!(code.contains("fnanswer_by()->u64{devices::answer_by(now_ns())}"));
    assert!(code.contains("fnnow_ns()->u64{devices::now_ns(sys::vdso_now_ns(),sys::uptime_ecall)}"));
    assert_eq!(code.matches("vdso_now_ns").count(), 1, "every time has the call behind it");
}

/// A row that may not use the endpoint stops after three refusals. A machine with no key is asked for ever.
#[test]
fn denied_row_stops_serving() {
    use azos_power::outcome::{DENIED, NO_SERVER, OK, UNSUPPORTED};
    let mut d = policy::Denials::default();
    assert_eq!([DENIED, NO_SERVER, OK, DENIED, DENIED, DENIED].map(|c| d.enough(c)), [false, false, false, false, false, true]);
    let mut d = policy::Denials::default();
    assert!((0..100).all(|_| !d.enough(UNSUPPORTED)));
}

#[cfg(test)]
mod power_ring3;

#[cfg(test)]
mod suspend;

#[cfg(test)]
mod pm_wdt;

/// A kernel with the real limits behind the `PowerPolicy` trait.
#[cfg(test)]
mod kern {
    use azos_energy::model::{IdleState, Opp, PerfDomain};
    use azos_energy::{EnergyModel, ModelSource, Policy, Refusal};
    use azos_power::*;

    use azos_energy::Governor;

    pub struct Kern {
        pub model: EnergyModel,
        pub policy: Policy,
        /// Real-time density admitted on every hart, ppm.
        pub admitted_ppm: u32,
        /// Answer every governor call with this errno instead (a call that
        /// fails outright: no capability).
        pub fail_governor: Option<u32>,
        /// The kernel is built without `energy`: every reading is refused.
        pub no_energy: bool,
        pub calls: u32,
    }

    pub fn opp(f: u32, c: u16, p: u32) -> Opp {
        Opp { freq_khz: f, capacity: c, power_mw: p }
    }

    /// One domain per entry of `wcet_ref_khz`: four OPPs (250 MHz .. 2 GHz),
    /// three idle states.
    pub fn machine(wcet_ref_khz: &[u32]) -> EnergyModel {
        let mut m = EnergyModel::from_source(ModelSource::Topology);
        for (i, &w) in wcet_ref_khz.iter().enumerate() {
            let mut d = PerfDomain::new(1 << i);
            for o in [opp(250_000, 128, 20), opp(500_000, 256, 60), opp(1_000_000, 512, 200), opp(2_000_000, 1024, 900)] {
                d.push_opp(o).unwrap();
            }
            d.push_idle(IdleState::new(b"wfi", 1, 1, 8)).unwrap();
            d.push_idle(IdleState::new(b"retention", 120, 500, 2)).unwrap();
            d.push_idle(IdleState::new(b"off", 900, 4_000, 0)).unwrap();
            d.wcet_ref_khz = w;
            m.push_domain(d).unwrap();
        }
        m
    }

    impl Kern {
        pub fn new(model: EnergyModel) -> Self {
            Kern { model, policy: Policy::new(Governor::Fixed), admitted_ppm: 0, fail_governor: None, calls: 0, no_energy: false }
        }
        fn code(&mut self, r: Result<(), Refusal>) -> u32 {
            self.calls += 1;
            r.map_or_else(|e| e.code(), |()| 0)
        }
    }

    impl PowerPolicy for Kern {
        fn set_governor(&mut self, gov: u32) -> u32 {
            if let Some(e) = self.fail_governor {
                self.calls += 1;
                return VERDICT_FAILED | e;
            }
            let r = self.policy.set_governor(&self.model, gov);
            self.code(r)
        }
        fn set_opp_range(&mut self, domain: u32, min: u32, max: u32) -> u32 {
            let r = self.policy.set_opp_range(&self.model, domain, min, max, self.admitted_ppm);
            self.code(r)
        }
        fn set_headroom(&mut self, pct: u32) -> u32 {
            let r = self.policy.set_headroom(pct);
            self.code(r)
        }
        fn set_rate_limit(&mut self, us: u32) -> u32 {
            let r = self.policy.set_rate_limit(us);
            self.code(r)
        }
        fn set_idle_depth(&mut self, depth: u32) -> u32 {
            let r = self.policy.set_idle_depth(&self.model, depth);
            self.code(r)
        }
        fn set_power_cap(&mut self, domain: u32, mw: u32) -> u32 {
            let r = self.policy.set_power_cap(&self.model, domain, mw, self.admitted_ppm);
            self.code(r)
        }
        fn set_parked(&mut self, word: u32, bits: u64) -> u32 {
            let r = self.policy.set_parked(&self.model, word, bits, &[self.admitted_ppm; 32]);
            self.code(r)
        }
        fn set_qos_domains(&mut self, class: u32, word: u32, bits: u64) -> u32 {
            let r = self.policy.set_qos_domains(&self.model, class, word, bits);
            self.code(r)
        }
        fn report_battery(&mut self, soc_pct: u32, level: u32) -> u32 {
            let r = self.policy.report_battery(soc_pct, level).map(|_| ());
            self.code(r)
        }
        fn state(&self, sel: u32) -> u64 {
            match sel as u64 {
                _ if self.no_energy => WORD_ERR,
                POLICY_STATE_MODE => 1,
                POLICY_STATE_GOVERNOR => match self.policy.governor() {
                    Governor::Fixed => 0,
                    Governor::Schedutil => 1,
                    Governor::DeadlineFloor => 2,
                },
                POLICY_STATE_DOMAINS => self.model.domains().len() as u64,
                POLICY_STATE_HEADROOM => self.policy.headroom_pct() as u64,
                POLICY_STATE_RATE_LIMIT => self.policy.rate_limit_us() as u64,
                POLICY_STATE_IDLE_DEPTH => self.policy.idle_depth() as u64,
                _ if policy_sel_parts(sel).0 == POLICY_SEL_DOMAIN => {
                    let di = policy_sel_parts(sel).1 as usize;
                    let Some(d) = self.model.domains().get(di) else { return WORD_ERR };
                    let (lo, hi) = self.policy.opp_range(di);
                    d.opps().len() as u64
                        | 255 << 8
                        | (lo as u64) << 16
                        | (hi as u64) << 24
                        | (azos_energy::governor::safety_floor_opp(d) as u64) << 32
                        | (d.idle_states().len() as u64) << 40
                }
                _ => WORD_ERR,
            }
        }
        fn stats(&self, sel: u32) -> u64 {
            match sel as u64 {
                POLICY_STATS_APPLIED => self.policy.applied() as u64,
                POLICY_STATS_REFUSED => self.policy.refused() as u64,
                _ => WORD_ERR,
            }
        }
    }
}

#[cfg(test)]
mod table {
    use crate::policy::*;
    use azos_energy::governor::{HEADROOM_PCT, RATE_LIMIT_US};
    use azos_power::*;

    /// The performance preset restores what the kernel booted with; if the
    /// kernel's defaults move, this fails before a profile lies.
    #[test]
    fn performance_is_the_kernels_boot_policy() {
        let p = profile(Preset::Performance);
        assert_eq!(p.governor as u64, POLICY_GOV_FIXED);
        assert_eq!(p.headroom_pct, HEADROOM_PCT);
        assert_eq!(p.rate_limit_us as u64, RATE_LIMIT_US);
        assert_eq!((DEFAULT_HEADROOM_PCT, DEFAULT_RATE_LIMIT_US as u64), (HEADROOM_PCT, RATE_LIMIT_US));
        assert_eq!((p.cap_pct, p.idle_depth), (100, POLICY_IDLE_UNLIMITED));
    }

    #[test]
    fn the_presets_differ_where_they_should() {
        let (b, e) = (profile(Preset::Balanced), profile(Preset::Endurance));
        assert_eq!(b.governor as u64, POLICY_GOV_DEADLINE_FLOOR);
        assert_eq!(e.governor as u64, POLICY_GOV_DEADLINE_FLOOR);
        assert_eq!(b.cap_pct, 100);
        assert!(e.cap_pct < b.cap_pct && e.headroom_pct < b.headroom_pct && e.rate_limit_us > b.rate_limit_us);
        // Every request is inside the kernel's hard ranges: the table alone
        // never provokes a refusal.
        for p in [Preset::Performance, Preset::Balanced, Preset::Endurance] {
            let r = profile(p);
            assert!((POLICY_HEADROOM_MIN_PCT..=POLICY_HEADROOM_MAX_PCT).contains(&r.headroom_pct), "{p:?}");
            assert!((POLICY_RATE_LIMIT_MIN_US..=POLICY_RATE_LIMIT_MAX_US).contains(&r.rate_limit_us), "{p:?}");
            assert!((1..=100).contains(&r.cap_pct));
        }
    }

    #[test]
    fn names_and_modes_map_to_presets() {
        for (n, p) in [("performance", Preset::Performance), ("balanced", Preset::Balanced), ("endurance", Preset::Endurance)] {
            assert_eq!(Preset::from_name(n.as_bytes()), Some(p));
            assert_eq!(p.name(), n);
        }
        assert_eq!(Preset::from_name(b"turbo"), None);
        assert_eq!(Preset::from_mode(0), Some(Preset::Performance));
        assert_eq!(Preset::from_mode(2), Some(Preset::Endurance));
        assert_eq!(Preset::from_mode(3), None);
    }

    #[test]
    fn a_cap_rounds_up_and_never_leaves_the_table() {
        assert_eq!(cap_index(4, 100), 3);
        assert_eq!(cap_index(4, 60), 2);
        assert_eq!(cap_index(4, 1), 1, "rounded up: 1% of three steps is one step, not zero");
        assert_eq!(cap_index(1, 50), 0);
        assert_eq!(cap_index(0, 50), 0);
        for n in 1..=16 {
            for pct in 1..=100 {
                assert!(cap_index(n, pct) < n);
            }
        }
    }
}

#[cfg(test)]
mod decisions {
    use crate::kern::{machine, Kern};
    use crate::policy::*;
    use azos_power::*;

    fn run(k: &mut Kern, p: Preset) -> (Outcome, Vec<Decision>) {
        let mut log = Vec::new();
        let o = apply(k, &profile(p), &mut |d| log.push(*d));
        (o, log)
    }

    fn range(domain: u32, min: u32, max: u32) -> Step {
        Step::OppRange { domain, min, max }
    }

    /// A clean machine: every call applied, in the order the table says, and
    /// the kernel ends up in the profile's state.
    #[test]
    fn balanced_on_a_clean_machine_applies_every_call_in_order() {
        let mut k = Kern::new(machine(&[1_000_000, 1_000_000]));
        let (o, log) = run(&mut k, Preset::Balanced);
        assert_eq!(o, Outcome { applied: 6, ..Outcome::default() });
        let steps: Vec<Step> = log.iter().map(|d| d.step).collect();
        assert_eq!(steps, [
            Step::Governor(POLICY_GOV_DEADLINE_FLOOR as u32),
            Step::Headroom(25),
            Step::RateLimit(4_000),
            Step::IdleDepth(POLICY_IDLE_UNLIMITED),
            range(0, 0, 3),
            range(1, 0, 3),
        ]);
        assert!(log.iter().all(|d| d.verdict == Verdict::Applied && !d.retry));
        assert_eq!(k.state(POLICY_STATE_GOVERNOR as u32), POLICY_GOV_DEADLINE_FLOOR);
    }

    /// Endurance caps a domain below its WCET reference clock: the kernel
    /// refuses (I6), the server raises the cap to the floor and the second
    /// call is applied; a domain whose cap is legal is left alone.
    #[test]
    fn a_cap_below_the_safety_floor_is_answered_with_the_floor() {
        // Domain 0 may be capped at OPP 2 (reference 1 GHz); domain 1's
        // reference is the top OPP, so OPP 2 is below its floor.
        let mut k = Kern::new(machine(&[1_000_000, 2_000_000]));
        let (o, log) = run(&mut k, Preset::Endurance);
        assert_eq!((o.refused, o.fallbacks, o.applied, o.failed), (1, 1, 6, false));
        let r: Vec<&Decision> = log.iter().filter(|d| matches!(d.step, Step::OppRange { .. })).collect();
        assert_eq!(r.len(), 3);
        assert_eq!((r[0].step, r[0].verdict, r[0].retry), (range(0, 0, 2), Verdict::Applied, false));
        assert_eq!((r[1].step, r[1].verdict), (range(1, 0, 2), Verdict::Refused(POLICY_REFUSED_SAFETY_FLOOR)));
        assert_eq!((r[2].step, r[2].verdict, r[2].retry), (range(1, 0, 3), Verdict::Applied, true));
        assert_eq!(k.policy.opp_range(0), (0, 2));
        assert_eq!(k.policy.opp_range(1), (0, 3), "the cap sits at the safety floor, not below it");
        assert_eq!(k.policy.refused(), 1, "the kernel recorded the refusal");
    }

    /// Admitted real-time reservations lift the floor (I1): the server asks
    /// for no cap when the kernel says the cap breaks a deadline.
    #[test]
    fn a_cap_below_the_deadline_floor_is_answered_with_no_cap() {
        let mut k = Kern::new(machine(&[250_000]));
        k.admitted_ppm = 600_000;
        let (o, log) = run(&mut k, Preset::Endurance);
        assert_eq!((o.refused, o.fallbacks, o.failed), (1, 1, false));
        let last = log.last().unwrap();
        assert_eq!((last.step, last.verdict, last.retry), (range(0, 0, 3), Verdict::Applied, true));
        assert_eq!(k.policy.opp_range(0), (0, 3));
        assert_eq!(k.policy.refused_by(POLICY_REFUSED_DEADLINE_FLOOR as usize), 1);
    }

    /// No energy model: nothing to govern, and the server asks for nothing.
    #[test]
    fn a_machine_with_no_model_is_not_asked() {
        let mut k = Kern::new(azos_energy::EnergyModel::NONE);
        let (o, log) = run(&mut k, Preset::Endurance);
        assert!(o.no_model && !o.failed);
        assert_eq!((k.calls, log.len(), o.applied), (0, 0, 0));
    }

    /// A kernel without `energy` refuses every reading: nothing is asked, and the server stays for
    /// the devices and the power key.
    #[test]
    fn no_energy_reading_still_serves() {
        let mut k = Kern::new(machine(&[1_000_000]));
        k.no_energy = true;
        let mode = k.state(POLICY_STATE_MODE as u32);
        let (o, log) = run(&mut k, serve_preset(mode).unwrap());
        assert!(o.failed && o.no_model && o.serves());
        assert_eq!((k.calls, log.len()), (0, 0));
        assert_eq!(serve_preset(WORD_ERR), Some(Preset::Performance), "no reading asks for nothing");
        assert_eq!((serve_preset(1), serve_preset(7)), (Some(Preset::Balanced), None));
    }

    /// A call that fails outright (no capability) stops the run: the other
    /// setters would fail the same way.
    #[test]
    fn a_failed_call_stops_the_run() {
        let mut k = Kern::new(machine(&[1_000_000]));
        k.fail_governor = Some(1);
        let (o, log) = run(&mut k, Preset::Balanced);
        assert!(o.failed && !o.serves());
        assert_eq!((log.len(), k.calls), (1, 1));
        assert_eq!(log[0].verdict, Verdict::Failed(1));
    }

    /// One level of fallback, no more: a kernel that refuses everything sees
    /// each setter at most twice.
    #[test]
    fn a_refused_fallback_is_not_retried() {
        struct Never(u32);
        impl PowerPolicy for Never {
            fn set_governor(&mut self, _: u32) -> u32 { self.0 += 1; POLICY_REFUSED_GOVERNOR }
            fn set_opp_range(&mut self, _: u32, _: u32, _: u32) -> u32 { self.0 += 1; POLICY_REFUSED_SAFETY_FLOOR }
            fn set_headroom(&mut self, _: u32) -> u32 { self.0 += 1; POLICY_REFUSED_HEADROOM }
            fn set_rate_limit(&mut self, _: u32) -> u32 { self.0 += 1; POLICY_REFUSED_RATE_LIMIT }
            fn set_idle_depth(&mut self, _: u32) -> u32 { self.0 += 1; POLICY_REFUSED_IDLE_DEPTH }
            fn set_power_cap(&mut self, _: u32, _: u32) -> u32 { self.0 += 1; POLICY_REFUSED_RANGE }
            fn set_parked(&mut self, _: u32, _: u64) -> u32 { self.0 += 1; POLICY_REFUSED_PARK }
            fn set_qos_domains(&mut self, _: u32, _: u32, _: u64) -> u32 { self.0 += 1; POLICY_REFUSED_QOS }
            fn report_battery(&mut self, _: u32, _: u32) -> u32 { self.0 += 1; POLICY_REFUSED_BATTERY }
            fn state(&self, sel: u32) -> u64 {
                match sel as u64 {
                    POLICY_STATE_DOMAINS => 1,
                    _ if policy_sel_parts(sel).0 == POLICY_SEL_DOMAIN => 4 | 3 << 32,
                    _ => 0,
                }
            }
            fn stats(&self, _: u32) -> u64 { 0 }
        }
        let mut n = Never(0);
        let mut seen = 0;
        let o = apply(&mut n, &profile(Preset::Endurance), &mut |_| seen += 1);
        assert_eq!(o.applied, 0);
        assert_eq!(n.0, seen);
        assert!(n.0 <= 2 * 5, "{} calls for five setters", n.0);
        assert!(o.fallbacks >= 1 && o.fallbacks <= 5);
    }

    #[test]
    fn the_fallback_table() {
        let info = Some(DomainInfo { n_opps: 4, cur: 255, min: 0, max: 255, safety: 3, n_idle: 3 });
        let r = |s, why, i| fallback(s, why, i);
        assert_eq!(r(range(0, 0, 1), POLICY_REFUSED_SAFETY_FLOOR, info), Some(range(0, 0, 3)));
        assert_eq!(r(range(0, 2, 2), POLICY_REFUSED_SAFETY_FLOOR, info), Some(range(0, 2, 3)), "min kept");
        assert_eq!(r(range(0, 3, 3), POLICY_REFUSED_SAFETY_FLOOR, info), None, "already at the floor");
        assert_eq!(r(range(0, 0, 1), POLICY_REFUSED_DEADLINE_FLOOR, info), Some(range(0, 0, 3)));
        assert_eq!(r(range(0, 0, 1), POLICY_REFUSED_SAFETY_FLOOR, None), None, "no domain word, no guess");
        assert_eq!(r(range(0, 0, 9), POLICY_REFUSED_RANGE, info), None);
        assert_eq!(r(range(7, 0, 1), POLICY_REFUSED_DOMAIN, info), None);
        assert_eq!(r(Step::Governor(2), POLICY_REFUSED_NO_MODEL, None), None);
        assert_eq!(r(Step::Governor(1), POLICY_REFUSED_GOVERNOR, None), Some(Step::Governor(0)));
        assert_eq!(r(Step::Governor(0), POLICY_REFUSED_GOVERNOR, None), None, "Fixed is the floor");
        assert_eq!(r(Step::Headroom(5), POLICY_REFUSED_HEADROOM, None), Some(Step::Headroom(25)));
        assert_eq!(r(Step::RateLimit(1), POLICY_REFUSED_RATE_LIMIT, None), Some(Step::RateLimit(4_000)));
        assert_eq!(r(Step::IdleDepth(9), POLICY_REFUSED_IDLE_DEPTH, None), Some(Step::IdleDepth(POLICY_IDLE_UNLIMITED)));
    }

    /// The serve loop re-applies when another client moves the policy, and
    /// only then: applying twice leaves the same signature even when a
    /// fallback was needed.
    #[test]
    fn the_signature_moves_only_when_someone_else_does() {
        let mut k = Kern::new(machine(&[1_000_000, 2_000_000]));
        run(&mut k, Preset::Endurance);
        let sig = signature(&k);
        run(&mut k, Preset::Endurance);
        assert_eq!(signature(&k), sig, "a second apply, fallback included, is a fixed point");
        assert_eq!(k.set_headroom(60), 0);
        assert_ne!(signature(&k), sig);
        run(&mut k, Preset::Endurance);
        assert_eq!(signature(&k), sig, "re-applied");
    }

    #[test]
    fn domain_words_unpack() {
        let w = 4 | 7 << 8 | 1 << 16 | 255 << 24 | 3 << 32 | 3 << 40;
        assert_eq!(DomainInfo::of(w), DomainInfo { n_opps: 4, cur: 7, min: 1, max: 255, safety: 3, n_idle: 3 });
    }
}

#[cfg(test)]
mod wire {
    use crate::kern::{machine, Kern};
    use azos_devif::{outcome, EnergyPolicy, EnergyPolicyCall, EnergyPolicyClient, EnergyPolicyIdl, IdlError, MsgDesc, Out, PowerIdl, Transport};
    use azos_power::*;
    use std::cell::RefCell;

    /// The kernel's `EnergyPolicy` interface over the model of its limits.
    struct Host(Kern);

    /// A verdict as the interface answers it.
    fn out(v: u32) -> Out<u32> {
        match Verdict::of(v) {
            Verdict::Applied => Out::ok(0),
            Verdict::Refused(why) => Out::new(outcome::REFUSED, why),
            Verdict::Failed(code) => Out::err(code),
        }
    }

    fn word(w: u64) -> Out<u64> {
        if w == WORD_ERR { Out::err(outcome::BAD_ARGUMENT) } else { Out::ok(w) }
    }

    impl EnergyPolicy for Host {
        fn set_governor(&mut self, gov: u32) -> Out<u32> { out(self.0.set_governor(gov)) }
        fn set_opp_range(&mut self, domain: u32, min: u32, max: u32) -> Out<u32> {
            out(self.0.set_opp_range(domain, min, max))
        }
        fn set_headroom(&mut self, pct: u32) -> Out<u32> { out(self.0.set_headroom(pct)) }
        fn set_rate_limit(&mut self, us: u32) -> Out<u32> { out(self.0.set_rate_limit(us)) }
        fn set_idle_depth(&mut self, depth: u32) -> Out<u32> { out(self.0.set_idle_depth(depth)) }
        fn set_power_cap(&mut self, domain: u32, mw: u32) -> Out<u32> { out(self.0.set_power_cap(domain, mw)) }
        fn set_parked(&mut self, word: u32, bits: u64) -> Out<u32> { out(self.0.set_parked(word, bits)) }
        fn set_qos_domains(&mut self, class: u32, word: u32, bits: u64) -> Out<u32> {
            out(self.0.set_qos_domains(class, word, bits))
        }
        fn report_battery(&mut self, soc_pct: u32, level: u32) -> Out<u32> {
            out(self.0.report_battery(soc_pct, level))
        }
        fn state(&self, sel: u32) -> Out<u64> { word(self.0.state(sel)) }
        fn stats(&self, sel: u32) -> Out<u64> { word(self.0.stats(sel)) }
    }

    /// The request goes through the wire form to the server's dispatcher.
    struct Loop<'a>(&'a RefCell<Host>);

    impl Transport for Loop<'_> {
        fn call(&self, msg: &mut MsgDesc) -> azos_idl::Result {
            let req = *msg;
            let _ = EnergyPolicyIdl::dispatch(&mut *self.0.borrow_mut(), &req, msg);
            Ok(())
        }
    }

    #[test]
    fn every_setter_and_reader_round_trips_through_the_wire() {
        let k = RefCell::new(Host(Kern::new(machine(&[1_000_000]))));
        let mut c = EnergyPolicyClient::new(Loop(&k));
        assert_eq!(c.set_governor(POLICY_GOV_DEADLINE_FLOOR as u32), Ok(Out::ok(0)));
        assert_eq!(c.set_headroom(40), Ok(Out::ok(0)));
        assert_eq!(c.set_rate_limit(8_000), Ok(Out::ok(0)));
        assert_eq!(c.set_idle_depth(1), Ok(Out::ok(0)));
        assert_eq!(c.set_opp_range(0, 1, 3), Ok(Out::ok(0)));
        assert_eq!(c.state(POLICY_STATE_HEADROOM as u32), Ok(Out::ok(40)));
        assert_eq!(c.state(POLICY_STATE_RATE_LIMIT as u32), Ok(Out::ok(8_000)));
        assert_eq!(c.state(POLICY_STATE_IDLE_DEPTH as u32), Ok(Out::ok(1)));
        assert_eq!(
            c.state(policy_sel(POLICY_SEL_DOMAIN, 0, 0)).map(|o| (o.value >> 16) & 0xFFFF),
            Ok(1 | 3 << 8)
        );
        // A refusal travels as an outcome and its reason, not as a transport error.
        assert_eq!(c.set_headroom(1), Ok(Out::new(outcome::REFUSED, POLICY_REFUSED_HEADROOM)));
        assert_eq!(c.set_opp_range(0, 0, 1), Ok(Out::new(outcome::REFUSED, POLICY_REFUSED_SAFETY_FLOOR)));
        assert_eq!(c.stats(POLICY_STATS_REFUSED as u32), Ok(Out::ok(2)));
        assert_eq!(c.state(0x7FFF), Ok(Out::err(outcome::BAD_ARGUMENT)), "an unknown selector is refused");
        // The endpoint that tunes the clocks answers no request of the one that turns the machine off.
        let mut m = MsgDesc { version: azos_idl::MSG_VERSION, n_words: 1, ..MsgDesc::default() };
        m.words[0] = azos_idl::header(PowerIdl::ID, PowerIdl::LEVEL, PowerIdl::OP_SHUTDOWN);
        assert_eq!(EnergyPolicyIdl::dispatch(&mut *k.borrow_mut(), &m, &mut MsgDesc::default()), Err(IdlError::BadInterface));
    }

    #[test]
    fn the_op_table_marks_the_readers_idempotent_only() {
        assert_eq!((PowerIdl::OPS.len(), EnergyPolicyIdl::OPS.len()), (8, 11));
        for o in PowerIdl::OPS.iter().chain(&EnergyPolicyIdl::OPS) {
            // `sync` changes nothing a second ask would undo: the second
            // writes back what the first did not, if anything; nor does a
            // second `wake_all`.
            let reader = ["state", "stats", "sched_hz", "sync", "wake_all"].contains(&o.name);
            assert_eq!(o.idempotent(), reader, "{}", o.name);
        }
    }

    #[test]
    fn a_foreign_message_is_refused() {
        let mut k = Host(Kern::new(machine(&[1_000_000])));
        let mut m = MsgDesc { version: azos_idl::MSG_VERSION, n_words: 1, ..MsgDesc::default() };
        m.words[0] = azos_idl::header(0x1234_5678, 1, 1);
        let mut rep = MsgDesc::default();
        assert_eq!(EnergyPolicyIdl::dispatch(&mut k, &m, &mut rep), Err(IdlError::BadInterface));
    }

    #[test]
    fn verdicts_encode_and_decode() {
        assert_eq!(verdict_of(outcome::OK, 0), 0);
        assert_eq!(verdict_of(outcome::REFUSED, 5), 5);
        assert_eq!(verdict_of(outcome::UNSUPPORTED, 0), VERDICT_FAILED | outcome::UNSUPPORTED);
        assert_eq!(word_of(outcome::DENIED, 7), WORD_ERR);
        assert_eq!(word_of(outcome::OK, 1 << 40), 1 << 40);
        assert_eq!(Verdict::of(0), Verdict::Applied);
        assert_eq!(Verdict::of(POLICY_REFUSED_RANGE), Verdict::Refused(POLICY_REFUSED_RANGE));
        assert_eq!(Verdict::of(VERDICT_FAILED | outcome::BAD_ARGUMENT), Verdict::Failed(outcome::BAD_ARGUMENT));
        for code in 1..POLICY_REFUSED_COUNT as u32 {
            assert_ne!(refusal_name(code), "unknown", "{code}");
        }
        for code in 1..=SUSPEND_REFUSED_GUEST_RUNS {
            assert_ne!(suspend_refusal_name(code), "unknown", "{code}");
        }
        for code in 1..HOTPLUG_REFUSED_COUNT {
            assert_ne!(hotplug_refusal_name(code), "unknown", "{code}");
        }
        assert_eq!(hotplug_refusal_name(HOTPLUG_REFUSED_COUNT), "unknown");
    }
}
