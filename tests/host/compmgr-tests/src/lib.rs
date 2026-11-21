// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host-side tests for the component manager (`userspace/services/compmgr`).
//!
//! The supervision tree (`tree.rs`) and the table of IDL failure contracts
//! (`contracts.rs`) are pulled in with `#[path]`, so the code under test is
//! the code `COMPMGR.ELF` is built from. The tree is driven over a [`World`]:
//! a clock, the tasks it started, the stops it asked for and the records it
//! wrote. What the kernel does with a spawn or a stop (the row's capabilities,
//! the seccomp profile, the exit notice) is tested where the kernel is.

#[allow(dead_code)]
#[path = "../../../../userspace/services/compmgr/src/tree.rs"]
pub mod tree;

#[allow(dead_code)]
#[path = "../../../../userspace/services/compmgr/src/contracts.rs"]
pub mod contracts;

#[allow(dead_code)]
#[path = "../../../../userspace/services/compmgr/src/request.rs"]
pub mod request;

#[cfg(test)]
mod tests {
    use crate::contracts;
    use crate::tree::*;
    use azos_idl::OnFailure;
    use std::collections::HashMap;

    const SEC: u64 = 1_000_000_000;

    /// The world the tree sees.
    struct World {
        now: u64,
        next_tid: u32,
        /// Images whose spawn is refused, with the errno.
        refuse: HashMap<&'static str, i32>,
        /// Images spawned, in order, with the TID given.
        spawned: Vec<(String, u32)>,
        /// The directory each spawn was given, in order ("" for /fat).
        dirs: Vec<String>,
        /// The arguments each spawn was given, in order.
        args: Vec<String>,
        stopped: Vec<u32>,
        /// Every record, as (kind, name, tid, code, attempt).
        log: Vec<(EventKind, String, u32, i32, u8)>,
        /// Failure contracts by endpoint (instead of the IDL's).
        contracts: HashMap<&'static str, OnFailure>,
        /// Use the IDL's contracts (`contracts::contract_of`).
        idl: bool,
    }

    impl World {
        fn new() -> World {
            World {
                now: 10 * SEC,
                next_tid: 100,
                refuse: HashMap::new(),
                spawned: Vec::new(),
                dirs: Vec::new(),
                args: Vec::new(),
                stopped: Vec::new(),
                log: Vec::new(),
                contracts: HashMap::new(),
                idl: false,
            }
        }

        fn tid_of(&self, image: &str) -> u32 {
            self.spawned.iter().rev().find(|(n, _)| n == image).map(|(_, t)| *t).expect("never spawned")
        }

        fn spawned_names(&self) -> Vec<&str> {
            self.spawned.iter().map(|(n, _)| n.as_str()).collect()
        }

        fn kinds(&self, k: EventKind) -> Vec<&(EventKind, String, u32, i32, u8)> {
            self.log.iter().filter(|e| e.0 == k).collect()
        }

        fn count(&self, k: EventKind, name: &str) -> usize {
            self.log.iter().filter(|e| e.0 == k && e.1 == name).count()
        }
    }

    impl Host for World {
        fn spawn(&mut self, dir: &[u8], image: &[u8], args: &[u8]) -> Result<u32, i32> {
            self.dirs.push(String::from_utf8(dir.to_vec()).unwrap());
            self.args.push(String::from_utf8(args.to_vec()).unwrap());
            let name = String::from_utf8(image.to_vec()).unwrap();
            if let Some(rc) = self.refuse.get(name.as_str()) {
                return Err(*rc);
            }
            self.next_tid += 1;
            self.spawned.push((name, self.next_tid));
            Ok(self.next_tid)
        }
        fn stop(&mut self, tid: u32) {
            self.stopped.push(tid);
        }
        fn now_ns(&mut self) -> u64 {
            self.now
        }
        fn record(&mut self, e: &Event<'_>) {
            self.log.push((e.kind, String::from_utf8_lossy(e.name).into_owned(), e.tid, e.code, e.attempt));
        }
        fn contract(&mut self, endpoint: &[u8]) -> Option<OnFailure> {
            if self.idl {
                return contracts::contract_of(endpoint);
            }
            self.contracts.get(std::str::from_utf8(endpoint).unwrap()).copied()
        }
    }

    /// A reap of one child as the manager's loop does it: the tree is told of
    /// the end, then starts what is due. Several ends in one reap are
    /// `on_exit` for each and one `tick` (the tests of the session).
    trait Reap {
        fn exit(&mut self, tid: u32, code: i32, w: &mut World) -> bool;
    }

    impl Reap for Tree {
        fn exit(&mut self, tid: u32, code: i32, w: &mut World) -> bool {
            let known = self.on_exit(tid, code, w);
            self.tick(w);
            known
        }
    }

    fn intensity(burst: u8) -> Intensity {
        Intensity { burst, interval_ns: 300 * SEC, cooldown_ns: SEC }
    }

    /// A whole plan, one component a line as `image restart serves needs
    /// [dir] [lazy]` (the fields of `topology/components/<n>`); a line with the
    /// wrong number of fields is a row with no `restart`, which is no
    /// component. Blank lines are not rows.
    fn load(view: &str, burst: u8, w: &mut World) -> Tree {
        load_plan(view, true, burst, w)
    }

    fn load_plan(view: &str, whole: bool, burst: u8, w: &mut World) -> Tree {
        let rows: Vec<Row<'_>> = view
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                let f: Vec<&str> = l.split(' ').filter(|x| !x.is_empty()).collect();
                let lazy = f.last() == Some(&"lazy");
                let f = if lazy { &f[..f.len() - 1] } else { &f[..] };
                if f.len() < 4 || f.len() > 5 {
                    return Row { image: f.first().copied().unwrap_or("").as_bytes(), restart: b"", serves: b"", needs: b"", dir: b"", args: b"", lazy: false };
                }
                Row {
                    image: f[0].as_bytes(),
                    restart: f[1].as_bytes(),
                    serves: f[2].as_bytes(),
                    needs: f[3].as_bytes(),
                    dir: f.get(4).copied().unwrap_or("").as_bytes(),
                    args: b"",
                    lazy,
                }
            })
            .collect();
        let mut t = Tree::new(intensity(burst));
        t.load(&rows, whole, w);
        t
    }

    fn order(t: &Tree) -> Vec<String> {
        t.order().map(|n| String::from_utf8(n.to_vec()).unwrap()).collect()
    }

    /// The native shell session as the kernel lists it: the name server, then
    /// the console program (the terminal server), then the shell.
    const SESSION: &str = "NAMESD.ELF on-failure endpoint.names -\n\
                           TERMD.ELF on-failure endpoint.term -\n\
                           SH.ELF on-failure - endpoint.names,endpoint.term\n";

    // ---- start order -------------------------------------------------------

    #[test]
    fn starts_follow_the_dependencies_the_endpoints_imply() {
        let mut w = World::new();
        // The view lists the shell FIRST; it needs both servers.
        let mut t = load(
            "SH.ELF on-failure - endpoint.names,endpoint.term\n\
             TERMD.ELF on-failure endpoint.term -\n\
             NAMESD.ELF on-failure endpoint.names -\n",
            3,
            &mut w,
        );
        assert_eq!(order(&t), ["TERMD.ELF", "NAMESD.ELF", "SH.ELF"]);
        t.start_all(&mut w);
        assert_eq!(w.spawned_names(), ["TERMD.ELF", "NAMESD.ELF", "SH.ELF"]);
        assert_eq!(w.kinds(EventKind::Start).len(), 3);
        assert_eq!(t.state_of(b"SH.ELF"), Some(State::Running));
    }

    #[test]
    fn independent_components_keep_the_kernels_order() {
        let mut w = World::new();
        let mut t = load("B.ELF on-failure - -\nA.ELF on-failure - -\nC.ELF no - -\n", 3, &mut w);
        t.start_all(&mut w);
        assert_eq!(w.spawned_names(), ["B.ELF", "A.ELF", "C.ELF"]);
    }

    /// A row a package brought is in `/pkg/APPS`, not on `/fat`: the view says
    /// so in a fifth field and the manager hands the directory to the host.
    #[test]
    fn a_package_row_is_spawned_from_its_directory() {
        let mut w = World::new();
        let mut t = load("SH.ELF on-failure - -\nVISION.ELF on-failure - - /pkg/APPS\n", 3, &mut w);
        t.start_all(&mut w);
        assert_eq!(w.spawned_names(), ["SH.ELF", "VISION.ELF"]);
        assert_eq!(w.dirs, ["", "/pkg/APPS"], "only the package's row leaves /fat");
    }

    /// A directory that is not absolute, or is past the longest kept, is a bad
    /// line, not a path the manager joins to an image.
    #[test]
    fn a_relative_or_overlong_image_directory_is_a_bad_line() {
        let mut w = World::new();
        let mut t = load("A.ELF on-failure - - pkg\nB.ELF on-failure - - /aaaaaaaaaaaaaaaaaaaa\nC.ELF on-failure - -\n", 3, &mut w);
        assert_eq!(w.kinds(EventKind::ViewRejected).len(), 2);
        t.start_all(&mut w);
        assert_eq!(w.spawned_names(), ["C.ELF"]);
    }

    #[test]
    fn a_need_nobody_listed_serves_is_no_dependency() {
        let mut w = World::new();
        // `entropy` is served by the kernel; `endpoint.packages` by a row
        // that is not started: neither holds the shell back.
        let mut t = load("SH.ELF on-failure - entropy,endpoint.packages\n", 3, &mut w);
        t.start_all(&mut w);
        assert_eq!(w.spawned_names(), ["SH.ELF"]);
    }

    #[test]
    fn a_dependency_cycle_blocks_its_members_and_nothing_else() {
        let mut w = World::new();
        let mut t = load(
            "A.ELF on-failure ea eb\nB.ELF on-failure eb ea\nC.ELF on-failure - -\nD.ELF on-failure - ea\n",
            3,
            &mut w,
        );
        assert_eq!(w.count(EventKind::Blocked, "A.ELF"), 1);
        assert_eq!(w.count(EventKind::Blocked, "B.ELF"), 1);
        assert_eq!(w.count(EventKind::Blocked, "D.ELF"), 1, "what waits for a cycle waits for ever");
        t.start_all(&mut w);
        assert_eq!(w.spawned_names(), ["C.ELF"]);
        assert_eq!(t.state_of(b"A.ELF"), Some(State::Blocked));
    }

    #[test]
    fn a_bad_line_is_recorded_and_skipped() {
        let mut w = World::new();
        let mut t = load("A.ELF sometimes - -\nB.ELF on-failure - -\nnonsense\n\n", 3, &mut w);
        assert_eq!(t.len(), 1);
        assert_eq!(w.kinds(EventKind::ViewRejected).len(), 2);
        t.start_all(&mut w);
        assert_eq!(w.spawned_names(), ["B.ELF"]);
    }

    /// A plan that is not whole (a component did not fit the tree, so the
    /// kernel wrote no `rows`) is recorded once; the rows that were read are
    /// used, none with a list cut short (the kernel writes a row whole or not
    /// at all). A whole plan with no rows is not an error.
    ///
    /// Canary: ignore `whole` in `Tree::load` and the record is missing.
    #[test]
    fn a_plan_that_is_not_whole_is_recorded() {
        let mut w = World::new();
        let mut t = load_plan("A.ELF on-failure - -\nB.ELF on-failure - -\n", false, 3, &mut w);
        assert_eq!(t.len(), 2);
        assert_eq!(w.kinds(EventKind::ViewRejected).len(), 1);
        t.start_all(&mut w);
        assert_eq!(w.spawned_names(), ["A.ELF", "B.ELF"]);
        let mut w = World::new();
        let t = load_plan("", false, 3, &mut w);
        assert_eq!(t.len(), 0);
        assert_eq!(w.kinds(EventKind::ViewRejected).len(), 1);
        let mut w = World::new();
        let t = load_plan("", true, 3, &mut w);
        assert_eq!(t.len(), 0);
        assert!(w.kinds(EventKind::ViewRejected).is_empty());
    }

    #[test]
    fn components_past_the_table_are_recorded_and_skipped() {
        let mut w = World::new();
        let mut view = String::new();
        for i in 0..MAX_COMPONENTS + 2 {
            view.push_str(&format!("C{i}.ELF on-failure - -\n"));
        }
        let mut t = load(&view, 3, &mut w);
        assert_eq!(t.len(), MAX_COMPONENTS);
        assert_eq!(w.kinds(EventKind::ViewRejected).len(), 2);
        t.start_all(&mut w);
        assert_eq!(w.spawned.len(), MAX_COMPONENTS);
    }

    // ---- restart strategies ------------------------------------------------

    #[test]
    fn a_server_with_no_contract_restarts_its_dependents_behind_it() {
        let mut w = World::new();
        let mut t = load(SESSION, 3, &mut w);
        assert_eq!(t.strategy_of(b"TERMD.ELF"), Some(Strategy::RestForOne));
        t.start_all(&mut w);
        let (termd, names, sh) = (w.tid_of("TERMD.ELF"), w.tid_of("NAMESD.ELF"), w.tid_of("SH.ELF"));
        w.spawned.clear();
        // The terminal server fails.
        assert!(t.exit(termd, 7, &mut w));
        // The shell (it needs `endpoint.term`) was stopped; the name server
        // (it only serves) was not.
        assert_eq!(w.stopped, [sh]);
        assert_eq!(t.state_of(b"SH.ELF"), Some(State::Stopping));
        assert_eq!(t.state_of(b"NAMESD.ELF"), Some(State::Running));
        // The terminal server is started again at once; the shell waits for
        // its own exit to be seen.
        assert_eq!(w.spawned_names(), ["TERMD.ELF"]);
        assert!(t.exit(sh, 9, &mut w));
        assert_eq!(w.spawned_names(), ["TERMD.ELF", "SH.ELF"], "behind it, in order");
        assert_eq!(w.count(EventKind::Restart, "TERMD.ELF"), 1);
        assert_eq!(w.count(EventKind::Restart, "SH.ELF"), 1);
        assert_eq!(w.count(EventKind::Stopped, "SH.ELF"), 1);
        // A stop is not a failure: the shell's restart spent none of its budget.
        let shell_restart = w.log.iter().find(|e| e.0 == EventKind::Restart && e.1 == "SH.ELF").unwrap();
        assert_eq!(shell_restart.4, 0);
        // The name server was never touched.
        assert_eq!(w.count(EventKind::Restart, "NAMESD.ELF"), 0);
        assert_eq!(w.spawned.iter().filter(|(n, _)| n == "NAMESD.ELF").count(), 0);
        let _ = names;
    }

    // ---- the shell session ends together ------------------------------------
    //
    // `exit 1` in the shell hangs up the terminal server with the status, and
    // both end with it (`userspace/services/termd`): the manager reaps two
    // ends in one pass. (the `inspect.components` view spells the shell's imports as the
    // endpoints they stand for: `tests/host/topology-tests`, `compmgr_view`.)

    /// Both ends are in one reap, the shell's first: the shell is not started
    /// while its terminal server is still `Running` in the tree's eyes (it
    /// would ask the name server for a terminal nobody serves, exit 1 on its
    /// own, and spend a restart of its budget on a crash that was not its
    /// own). The terminal server comes back first, the shell behind it.
    ///
    /// **Canary.** Start what is due inside `on_exit` again (call
    /// `self.reconcile(host)` before its `true`): the shell is started at once,
    /// ahead of the terminal server, and is stopped when the terminal
    /// server's end is seen; the spawn order and the stop list below fail.
    #[test]
    fn a_session_that_ends_together_restarts_the_terminal_server_first() {
        let mut w = World::new();
        let mut t = load(SESSION, 3, &mut w);
        t.start_all(&mut w);
        let (sh, termd) = (w.tid_of("SH.ELF"), w.tid_of("TERMD.ELF"));
        w.spawned.clear();
        assert!(t.on_exit(sh, 1, &mut w));
        assert!(w.spawned.is_empty(), "nothing starts until the whole reap is known");
        assert!(t.on_exit(termd, 1, &mut w));
        assert!(w.spawned.is_empty());
        t.tick(&mut w);
        assert_eq!(w.spawned_names(), ["TERMD.ELF", "SH.ELF"], "the server first, the shell behind it");
        assert!(w.stopped.is_empty(), "the shell had already ended: nothing to stop");
        // One crash, one restart each; the name server was not touched.
        for n in ["SH.ELF", "TERMD.ELF"] {
            let r = w.log.iter().find(|e| e.0 == EventKind::Restart && e.1 == n).unwrap();
            assert_eq!((r.3, r.4), (1, 1), "{n}: the failure it replaces, the first attempt");
        }
        assert_eq!(w.count(EventKind::Restart, "NAMESD.ELF"), 0);
    }

    /// The shell's end is seen first and in a reap of its own, so it is
    /// started again while the terminal server is still `Running`; then the
    /// terminal server's end is seen. The new shell depends on it, so it is
    /// stopped and started again behind it, and the stop is no failure.
    ///
    /// **Canary.** Drop the edge (the `inspect.components` view spelling the shell's
    /// import as `term`, which no row serves): the shell is never stopped and
    /// keeps running against a server that has gone.
    #[test]
    fn a_shell_started_ahead_of_its_dead_terminal_server_is_stopped_not_charged() {
        let mut w = World::new();
        let mut t = load(SESSION, 3, &mut w);
        t.start_all(&mut w);
        let (sh, termd) = (w.tid_of("SH.ELF"), w.tid_of("TERMD.ELF"));
        w.spawned.clear();
        t.exit(sh, 1, &mut w);
        let early = w.tid_of("SH.ELF");
        assert_ne!(early, sh);
        t.exit(termd, 1, &mut w);
        assert_eq!(w.stopped, [early], "the early shell is stopped behind its server");
        // The stop ends it (137 is what a forced stop is): no charge.
        t.exit(early, 137, &mut w);
        assert_eq!(w.spawned_names(), ["SH.ELF", "TERMD.ELF", "SH.ELF"]);
        let restarts: Vec<_> = w.log.iter().filter(|e| e.0 == EventKind::Restart && e.1 == "SH.ELF").collect();
        assert_eq!(restarts.len(), 2);
        assert_eq!(restarts[1].4, 1, "the stop spent nothing: still the first attempt of the burst");
        assert_eq!(t.state_of(b"SH.ELF"), Some(State::Running));
    }

    /// `exit 1` four times: each time the shell and the terminal server end
    /// together and come back together, and the fourth time both budgets are
    /// spent in the same reap: the terminal server stays down, so console
    /// input is released for good (`kernel/src/console_mode.rs` hands it to
    /// the recovery console), and so does the shell. Nothing is started
    /// afterwards, and the name server was never a casualty.
    ///
    /// **Canary.** Start what is due inside `on_exit` again: the shell is
    /// started ahead of the terminal server in the first round, which fails.
    #[test]
    fn exit_one_four_times_gives_up_the_session_together() {
        let mut w = World::new();
        let mut t = load(SESSION, 3, &mut w);
        t.start_all(&mut w);
        for round in 1..=3u8 {
            let (sh, termd) = (w.tid_of("SH.ELF"), w.tid_of("TERMD.ELF"));
            t.on_exit(sh, 1, &mut w);
            t.on_exit(termd, 1, &mut w);
            w.now += 2 * SEC;
            t.tick(&mut w);
            assert_eq!(t.state_of(b"SH.ELF"), Some(State::Running), "round {round}");
            assert_eq!(t.state_of(b"TERMD.ELF"), Some(State::Running), "round {round}");
            assert_eq!(w.count(EventKind::Restart, "SH.ELF"), round as usize);
            assert_eq!(w.count(EventKind::Restart, "TERMD.ELF"), round as usize);
        }
        let spawned = w.spawned.len();
        let (sh, termd) = (w.tid_of("SH.ELF"), w.tid_of("TERMD.ELF"));
        t.on_exit(sh, 1, &mut w);
        t.on_exit(termd, 1, &mut w);
        t.tick(&mut w);
        assert_eq!(t.state_of(b"TERMD.ELF"), Some(State::Down), "console input is released for good");
        assert_eq!(t.state_of(b"SH.ELF"), Some(State::Down));
        assert_eq!(w.count(EventKind::GiveUp, "TERMD.ELF"), 1);
        assert_eq!(w.count(EventKind::GiveUp, "SH.ELF"), 1);
        assert!(w.stopped.is_empty());
        w.now += 1000 * SEC;
        t.tick(&mut w);
        assert_eq!(w.spawned.len(), spawned, "nothing starts again");
        assert_eq!(t.state_of(b"NAMESD.ELF"), Some(State::Running));
        assert_eq!(w.count(EventKind::Restart, "NAMESD.ELF"), 0);
    }

    #[test]
    fn the_restart_follows_the_chain_not_just_the_direct_dependents() {
        let mut w = World::new();
        let mut t = load("C.ELF on-failure - eb\nB.ELF on-failure eb ea\nA.ELF on-failure ea -\n", 3, &mut w);
        t.start_all(&mut w);
        assert_eq!(w.spawned_names(), ["A.ELF", "B.ELF", "C.ELF"]);
        let (a, b, c) = (w.tid_of("A.ELF"), w.tid_of("B.ELF"), w.tid_of("C.ELF"));
        w.spawned.clear();
        t.exit(a, 1, &mut w);
        let mut stopped = w.stopped.clone();
        stopped.sort();
        assert_eq!(stopped, [b, c]);
        t.exit(c, 0, &mut w);
        assert_eq!(w.spawned_names(), ["A.ELF"], "B is not out yet: C waits for it");
        t.exit(b, 0, &mut w);
        assert_eq!(w.spawned_names(), ["A.ELF", "B.ELF", "C.ELF"]);
    }

    #[test]
    fn a_declared_contract_restarts_the_component_alone() {
        let mut w = World::new();
        w.idl = true; // the IDL: the Packages interface declares degrade
        let mut t = load(
            "PKGD.ELF on-failure endpoint.packages -\nPKG.ELF on-failure - endpoint.packages\n",
            3,
            &mut w,
        );
        assert_eq!(t.strategy_of(b"PKGD.ELF"), Some(Strategy::OneForOne));
        t.start_all(&mut w);
        let pkgd = w.tid_of("PKGD.ELF");
        w.spawned.clear();
        t.exit(pkgd, 1, &mut w);
        assert!(w.stopped.is_empty(), "its callers are refused meanwhile, not restarted");
        assert_eq!(w.spawned_names(), ["PKGD.ELF"]);
        assert_eq!(t.state_of(b"PKG.ELF"), Some(State::Running));
    }

    #[test]
    fn the_strongest_contract_among_the_served_endpoints_wins() {
        let mut w = World::new();
        w.contracts.insert("e1", OnFailure::Degrade);
        w.contracts.insert("e2", OnFailure::Escalate);
        w.contracts.insert("e3", OnFailure::Restart);
        // A escalates, B restarts: observed through what a failure does.
        let mut t = load("A.ELF on-failure e1,e2,e3 -\nB.ELF on-failure e3,e1 -\n", 3, &mut w);
        t.start_all(&mut w);
        let (a, b) = (w.tid_of("A.ELF"), w.tid_of("B.ELF"));
        t.exit(a, 1, &mut w);
        assert_eq!(t.state_of(b"A.ELF"), Some(State::Down));
        assert_eq!(w.count(EventKind::Escalate, "A.ELF"), 1);
        t.exit(b, 1, &mut w);
        assert_eq!(t.state_of(b"B.ELF"), Some(State::Running), "B restarted");
        assert_eq!(w.count(EventKind::Escalate, "B.ELF"), 0);
    }

    #[test]
    fn escalate_is_handed_up_not_restarted_and_takes_the_dependents_down() {
        let mut w = World::new();
        w.contracts.insert("motor", OnFailure::Escalate);
        let mut t = load("MOTOR.ELF on-failure motor -\nCTL.ELF on-failure - motor\nLOG.ELF on-failure - -\n", 3, &mut w);
        t.start_all(&mut w);
        let (motor, ctl) = (w.tid_of("MOTOR.ELF"), w.tid_of("CTL.ELF"));
        w.spawned.clear();
        t.exit(motor, 139, &mut w);
        assert_eq!(w.count(EventKind::Escalate, "MOTOR.ELF"), 1);
        assert_eq!(w.log.iter().find(|e| e.0 == EventKind::Escalate).unwrap().3, 139);
        assert!(w.spawned.is_empty(), "nothing is restarted");
        assert_eq!(w.stopped, [ctl]);
        assert_eq!(t.state_of(b"MOTOR.ELF"), Some(State::Down));
        assert_eq!(t.state_of(b"CTL.ELF"), Some(State::Blocked));
        assert_eq!(t.state_of(b"LOG.ELF"), Some(State::Running), "what does not depend on it is untouched");
        // The dependent's own exit, which the stop caused, changes nothing.
        t.exit(ctl, 143, &mut w);
        assert!(w.spawned.is_empty());
    }

    #[test]
    fn safe_state_is_recorded_and_the_component_restarted() {
        let mut w = World::new();
        w.contracts.insert("pwm", OnFailure::SafeState);
        let mut t = load("PWM.ELF on-failure pwm -\n", 3, &mut w);
        t.start_all(&mut w);
        let tid = w.tid_of("PWM.ELF");
        t.exit(tid, 11, &mut w);
        assert_eq!(w.count(EventKind::SafeState, "PWM.ELF"), 1);
        assert_eq!(w.count(EventKind::Restart, "PWM.ELF"), 1);
    }

    // ---- restart policy ----------------------------------------------------

    #[test]
    fn on_failure_leaves_a_clean_exit_alone() {
        let mut w = World::new();
        let mut t = load("A.ELF on-failure - -\n", 3, &mut w);
        t.start_all(&mut w);
        t.exit(w.tid_of("A.ELF"), 0, &mut w);
        assert_eq!(t.state_of(b"A.ELF"), Some(State::Exited));
        assert_eq!(w.count(EventKind::Exit, "A.ELF"), 1);
        assert_eq!(w.spawned.len(), 1);
    }

    #[test]
    fn always_restarts_a_clean_exit_against_the_same_window() {
        let mut w = World::new();
        let mut t = load("A.ELF always - -\n", 2, &mut w);
        t.start_all(&mut w);
        for round in 0..3u32 {
            let tid = w.tid_of("A.ELF");
            t.exit(tid, 0, &mut w);
            w.now += 2 * SEC; // past the cooldown
            t.tick(&mut w);
            assert_eq!(w.spawned.len() as u32, 2 + round.min(1), "round {round}");
        }
        assert_eq!(t.state_of(b"A.ELF"), Some(State::Down));
        assert_eq!(w.count(EventKind::GiveUp, "A.ELF"), 1);
    }

    #[test]
    fn no_restarts_nothing_whatever_the_code() {
        let mut w = World::new();
        let mut t = load("A.ELF no - -\n", 3, &mut w);
        t.start_all(&mut w);
        t.exit(w.tid_of("A.ELF"), 139, &mut w);
        assert_eq!(t.state_of(b"A.ELF"), Some(State::Exited));
        let e = w.kinds(EventKind::Exit);
        assert_eq!((e.len(), e[0].3), (1, 139));
        assert_eq!(w.spawned.len(), 1);
    }

    #[test]
    fn a_child_the_tree_does_not_know_is_ignored() {
        let mut w = World::new();
        let mut t = load("A.ELF on-failure - -\n", 3, &mut w);
        t.start_all(&mut w);
        let n = w.log.len();
        assert!(!t.exit(4242, 1, &mut w));
        assert!(!t.exit(0, 1, &mut w));
        assert_eq!(w.log.len(), n);
    }

    // ---- the buzzer's ring-3 host ---------------------------------------------

    /// The row of the buzzer's ring-3 host as the kernel renders it
    /// (`inspect.components`): it serves `endpoint.buzzer`; its PWM channel is a
    /// kernel-hosted interface, so it is no `needs`. The kernel's placement
    /// controller does not start or end this task, so the manager's restart
    /// policy is the only one there is.
    fn buzzer_view(restart: &str) -> String {
        format!("BUZZDRV.ELF {restart} endpoint.buzzer -\n")
    }

    /// The manager restarts the buzzer's ring-3 host after a death it did not
    /// ask for, as it does any row: a fresh task, the failure on the record,
    /// no charge on anything else.
    ///
    /// **Canary.** Make `on_exit` ignore a failure of a `Running` component
    /// (return before `fail`): no restart is recorded and the spawn count
    /// stays 1, so every assertion below goes red.
    #[test]
    fn the_buzzer_host_is_restarted_by_the_manager_after_an_injected_death() {
        let mut w = World::new();
        w.idl = true;
        let mut t = load(&buzzer_view("on-failure"), 3, &mut w);
        // It declares no failure contract and nothing depends on it.
        assert_eq!(t.strategy_of(b"BUZZDRV.ELF"), Some(Strategy::RestForOne));
        t.start_all(&mut w);
        assert_eq!(w.spawned_names(), ["BUZZDRV.ELF"]);
        let first = w.tid_of("BUZZDRV.ELF");

        // The injected death: a forced stop (137), as `task_kill` ends it.
        assert!(t.exit(first, 137, &mut w));
        assert_eq!(t.state_of(b"BUZZDRV.ELF"), Some(State::Running));
        assert_eq!(w.spawned_names(), ["BUZZDRV.ELF", "BUZZDRV.ELF"]);
        let second = w.tid_of("BUZZDRV.ELF");
        assert_ne!(first, second, "the successor is a new task");
        // The death notice: one restart record that carries the failure.
        let r = w.kinds(EventKind::Restart);
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].1.as_str(), r[0].2, r[0].3, r[0].4), ("BUZZDRV.ELF", second, 137, 1));
        assert!(w.stopped.is_empty(), "nothing else was stopped for it");
        assert_eq!(w.count(EventKind::GiveUp, "BUZZDRV.ELF"), 0);
    }

    /// The row's `restart` key is the buzzer host's policy: the same death
    /// under `restart = no` is final (the topology gate row `restart-smoke`
    /// states it on a boot), and a clean exit under `on-failure` is too.
    ///
    /// This is the test above's canary seen from the other side: a manager
    /// that restarted whatever the key says would pass that one and fail
    /// this one.
    #[test]
    fn the_buzzer_host_follows_its_rows_restart_key() {
        let mut w = World::new();
        w.idl = true;
        let mut t = load(&buzzer_view("no"), 3, &mut w);
        t.start_all(&mut w);
        t.exit(w.tid_of("BUZZDRV.ELF"), 137, &mut w);
        assert_eq!(t.state_of(b"BUZZDRV.ELF"), Some(State::Exited));
        assert_eq!((w.count(EventKind::Exit, "BUZZDRV.ELF"), w.count(EventKind::Restart, "BUZZDRV.ELF")), (1, 0));
        w.now += 5 * SEC;
        t.tick(&mut w);
        assert_eq!(w.spawned.len(), 1, "nothing starts it again");

        let mut w = World::new();
        let mut t = load(&buzzer_view("on-failure"), 3, &mut w);
        t.start_all(&mut w);
        t.exit(w.tid_of("BUZZDRV.ELF"), 0, &mut w);
        assert_eq!(t.state_of(b"BUZZDRV.ELF"), Some(State::Exited));
        assert_eq!(w.spawned.len(), 1);
    }

    /// A buzzer host that keeps dying is given up on after the burst, once,
    /// and stays down; the kernel's calls then find no server on
    /// `endpoint.buzzer` (the placement controller waits for one and does not
    /// start another).
    #[test]
    fn a_buzzer_host_that_keeps_dying_is_given_up_on() {
        let mut w = World::new();
        let mut t = load(&buzzer_view("on-failure"), 2, &mut w);
        t.start_all(&mut w);
        for _ in 0..3 {
            fail_and_wait(&mut t, &mut w, "BUZZDRV.ELF", 137);
        }
        assert_eq!(t.state_of(b"BUZZDRV.ELF"), Some(State::Down));
        assert_eq!(w.spawned.len(), 3, "the first start and two restarts");
        assert_eq!(w.count(EventKind::GiveUp, "BUZZDRV.ELF"), 1);
    }

    // ---- intensity ---------------------------------------------------------

    /// Fail the running `name` and let the cooldown pass.
    fn fail_and_wait(t: &mut Tree, w: &mut World, name: &str, code: i32) {
        let tid = w.tid_of(name);
        t.exit(tid, code, w);
        w.now += 2 * SEC;
        t.tick(w);
    }

    #[test]
    fn the_intensity_limit_gives_up_with_exactly_one_record() {
        let mut w = World::new();
        let mut t = load("SRV.ELF on-failure es -\nCLI.ELF on-failure - es\n", 3, &mut w);
        t.start_all(&mut w);
        for _ in 0..3 {
            fail_and_wait(&mut t, &mut w, "SRV.ELF", 1);
        }
        assert_eq!(w.count(EventKind::Restart, "SRV.ELF"), 3);
        assert_eq!(t.state_of(b"SRV.ELF"), Some(State::Running));
        // The fourth failure within the window is final.
        let spawned = w.spawned.len();
        let tid = w.tid_of("SRV.ELF");
        t.exit(tid, 1, &mut w);
        assert_eq!(t.state_of(b"SRV.ELF"), Some(State::Down));
        let g = w.kinds(EventKind::GiveUp);
        assert_eq!(g.len(), 1, "one record");
        assert_eq!((g[0].1.as_str(), g[0].3, g[0].4), ("SRV.ELF", 1, 3));
        // No more spawns, however long we wait; the dependent is blocked.
        w.now += 1000 * SEC;
        t.tick(&mut w);
        assert_eq!(w.spawned.len(), spawned);
        assert_eq!(t.state_of(b"CLI.ELF"), Some(State::Blocked));
        assert_eq!(w.count(EventKind::GiveUp, "SRV.ELF"), 1);
        assert_eq!(t.wake_at(), None);
    }

    #[test]
    fn restarts_older_than_the_interval_do_not_count() {
        let mut w = World::new();
        let mut t = load("A.ELF on-failure - -\n", 2, &mut w);
        t.start_all(&mut w);
        // Ten failures, each further apart than the interval: never given up.
        for _ in 0..10 {
            w.now += 301 * SEC;
            let tid = w.tid_of("A.ELF");
            t.exit(tid, 1, &mut w);
        }
        assert_eq!(t.state_of(b"A.ELF"), Some(State::Running));
        assert_eq!(w.count(EventKind::GiveUp, "A.ELF"), 0);
        assert_eq!(w.count(EventKind::Restart, "A.ELF"), 10);
    }

    #[test]
    fn a_second_restart_waits_out_the_cooldown() {
        let mut w = World::new();
        let mut t = load("A.ELF on-failure - -\n", 3, &mut w);
        t.start_all(&mut w);
        let t0 = w.now;
        // The first restart in a window is immediate.
        t.exit(w.tid_of("A.ELF"), 1, &mut w);
        assert_eq!(w.spawned.len(), 2);
        // The second waits `cooldown` after the first.
        w.now = t0 + 100;
        t.exit(w.tid_of("A.ELF"), 1, &mut w);
        assert_eq!(w.spawned.len(), 2, "not yet");
        assert_eq!(t.state_of(b"A.ELF"), Some(State::Wanted));
        assert_eq!(t.wake_at(), Some(t0 + SEC));
        w.now = t0 + SEC - 1;
        t.tick(&mut w);
        assert_eq!(w.spawned.len(), 2);
        w.now = t0 + SEC;
        t.tick(&mut w);
        assert_eq!(w.spawned.len(), 3);
        assert_eq!(t.wake_at(), None);
    }

    #[test]
    fn the_budget_is_per_component() {
        let mut w = World::new();
        let mut t = load("A.ELF on-failure - -\nB.ELF on-failure - -\n", 2, &mut w);
        t.start_all(&mut w);
        for _ in 0..3 {
            fail_and_wait(&mut t, &mut w, "A.ELF", 1);
        }
        assert_eq!(t.state_of(b"A.ELF"), Some(State::Down));
        // B has spent nothing.
        fail_and_wait(&mut t, &mut w, "B.ELF", 1);
        assert_eq!(t.state_of(b"B.ELF"), Some(State::Running));
    }

    #[test]
    fn a_refused_spawn_counts_like_a_failure_and_ends_in_a_give_up() {
        let mut w = World::new();
        w.refuse.insert("GONE.ELF", -13);
        let mut t = load("GONE.ELF on-failure - -\nOK.ELF on-failure - -\n", 3, &mut w);
        t.start_all(&mut w);
        for _ in 0..5 {
            w.now += 2 * SEC;
            t.tick(&mut w);
        }
        // The first try and three restarts are refused; the fourth failure
        // is final. Nothing loops.
        assert_eq!(w.count(EventKind::SpawnRefused, "GONE.ELF"), 4);
        assert_eq!(w.count(EventKind::GiveUp, "GONE.ELF"), 1);
        assert_eq!(t.state_of(b"GONE.ELF"), Some(State::Down));
        assert_eq!(w.kinds(EventKind::SpawnRefused)[0].3, -13);
        assert_eq!(t.state_of(b"OK.ELF"), Some(State::Running), "its neighbour is unaffected");
    }

    #[test]
    fn a_dependency_that_is_down_keeps_its_dependents_from_ever_starting() {
        let mut w = World::new();
        w.refuse.insert("SRV.ELF", -2);
        let mut t = load("CLI.ELF on-failure - es\nSRV.ELF on-failure es -\n", 1, &mut w);
        t.start_all(&mut w);
        for _ in 0..3 {
            w.now += 2 * SEC;
            t.tick(&mut w);
        }
        assert_eq!(t.state_of(b"SRV.ELF"), Some(State::Down));
        assert_eq!(t.state_of(b"CLI.ELF"), Some(State::Blocked));
        assert!(w.spawned.is_empty());
        assert_eq!(w.count(EventKind::Blocked, "CLI.ELF"), 1);
    }

    #[test]
    fn the_wake_up_is_the_earliest_cooldown_among_the_startable() {
        let mut w = World::new();
        let mut t = load("A.ELF on-failure - -\nB.ELF on-failure - ea\nC.ELF on-failure ea -\n", 3, &mut w);
        t.start_all(&mut w);
        assert_eq!(t.wake_at(), None);
        let c = w.tid_of("C.ELF");
        t.exit(c, 1, &mut w);
        t.exit(w.tid_of("C.ELF"), 1, &mut w);
        // C waits out a cooldown. B, which needs it, was stopped behind it
        // and is not waiting for the clock.
        assert_eq!(t.wake_at(), Some(w.now + SEC));
    }

    // ---- the IDL's contracts -----------------------------------------------

    #[test]
    fn the_idl_declares_what_the_manager_acts_on() {
        // The Packages interface declares `degrade` on its ops; the others
        // served on a topology endpoint declare nothing today.
        assert_eq!(contracts::contract_of(b"endpoint.packages"), Some(OnFailure::Degrade));
        assert_eq!(contracts::contract_of(b"endpoint.names"), None);
        assert_eq!(contracts::contract_of(b"endpoint.term"), None);
        assert_eq!(contracts::contract_of(b"endpoint.decisions"), None);
        // The buzzer's ring-3 host is a row of the manager like the others:
        // its interface is classified, and declares no contract.
        assert!(contracts::SERVED.iter().any(|(e, _)| *e == b"endpoint.buzzer"));
        assert_eq!(contracts::contract_of(b"endpoint.buzzer"), None);
        assert_eq!(contracts::contract_of(b"endpoint.unheard-of"), None);
        // It is the generated table, not a copy: the strongest of the ops.
        assert_eq!(
            contracts::strongest(&azos_packages::PackagesIdl::OPS),
            Some(OnFailure::Degrade),
        );
        assert_eq!(contracts::strongest(&azos_names::NamesIdl::OPS), None);
        // An unstable op counts only where the build serves it.
        let mut ops = azos_devif::infer::InferIdl::OPS;
        ops[1].on_failure = Some(OnFailure::Escalate);
        assert!(ops[1].unstable);
        let want = if azos_idl::SERVE_UNSTABLE { OnFailure::Escalate } else { OnFailure::Degrade };
        assert_eq!(contracts::strongest(&ops), Some(want));
    }

    /// One order for failure handling: `tree::severity` merges the contracts
    /// of the endpoints a row serves and `contracts::strongest` merges those
    /// of an interface's ops (it calls `severity`; there is no second ranking
    /// to drift).
    #[test]
    fn failure_handling_has_one_order() {
        let order = [OnFailure::Degrade, OnFailure::Restart, OnFailure::SafeState, OnFailure::Escalate];
        for w in order.windows(2) {
            assert!(severity(w[0]) < severity(w[1]));
        }
    }

    #[test]
    fn the_shell_session_over_the_real_contracts() {
        let mut w = World::new();
        w.idl = true;
        let mut t = load(SESSION, 3, &mut w);
        // The three declare nothing: a failure takes the dependents along.
        for n in [&b"NAMESD.ELF"[..], b"TERMD.ELF", b"SH.ELF"] {
            assert_eq!(t.strategy_of(n), Some(Strategy::RestForOne));
        }
        t.start_all(&mut w);
        assert_eq!(w.spawned_names(), ["NAMESD.ELF", "TERMD.ELF", "SH.ELF"]);
        let (names, sh) = (w.tid_of("NAMESD.ELF"), w.tid_of("SH.ELF"));
        t.exit(names, 1, &mut w);
        // The shell needs `endpoint.names`: stopped, started again behind it.
        assert_eq!(w.stopped, [sh]);
    }

    /// **A child is lent the console.** The kernel lends a child nothing the
    /// request does not name, and a `std` child (the package installer)
    /// prints through its `Out` and `Log`, which fall to the console only
    /// when it was lent: the request the manager sent with no entry left its
    /// banner and every diagnostic nowhere, and a gate row waiting for the
    /// banner failed on a healthy boot. The request is well formed, lends no
    /// handle, and no `In` (console input is the terminal server's).
    ///
    /// **Canary.** A request with `nmoves = 0` (what the manager sent):
    /// the console is absent from the lend list.
    #[test]
    fn a_child_is_started_with_the_console_lent() {
        use crate::request;
        use azos_abi::ushell::{Move, Role, SPAWN_F_DIE_WITH_PARENT, SPAWN_F_DOMAIN_CAP};
        let req = request::child_request();
        assert_eq!(req.check_shape(), Ok(()));
        assert_eq!(req.flags, SPAWN_F_DIE_WITH_PARENT | SPAWN_F_DOMAIN_CAP, "the child's Domain handle is what a stop uses");
        assert_eq!((req.argv_ptr, req.env_ptr, req.cwd_ptr), (0, 0, 0));
        let lent = &req.moves[..req.nmoves as usize];
        assert!(lent.iter().any(|m| *m == Move::console()), "the console is lent");
        assert!(lent.iter().all(|m| m.handle == 0), "no handle is lent");
        assert!(!lent.iter().any(|m| m.role() == Some(Role::In)), "no input");
    }

    /// **A server is started with the module list its row carries.** The kernel
    /// works out the modules a Linux driver server loads (`modules` of its
    /// component: the leaves of the admitted devices, dependencies first,
    /// each with its slot); the manager hands them on as the child's
    /// arguments, the child's own name first. A row with none starts with
    /// no argument at all, as every other component does, and a restart gets
    /// the same list again.
    ///
    /// **Canary** `compmgr-args-canary`: the row's arguments are dropped at
    /// the spawn, so the server is told nothing.
    #[test]
    fn a_server_is_started_with_the_modules_its_row_carries() {
        use crate::request::argv_block;
        use azos_abi::ushell::SPAWN_ARGV_MAX;
        let rows = [
            Row { image: b"LXSRV.ELF", restart: b"on-failure", serves: b"-", needs: b"-", dir: b"", args: b"LXBASE.KO:0:2 XZ_DEC.KO:3:5", lazy: false },
            Row { image: b"OTHER.ELF", restart: b"on-failure", serves: b"-", needs: b"-", dir: b"", args: b"", lazy: false },
        ];
        let mut w = World::new();
        let mut t = Tree::new(intensity(3));
        t.load(&rows, true, &mut w);
        t.tick(&mut w);
        assert_eq!(w.spawned_names(), ["LXSRV.ELF", "OTHER.ELF"]);
        assert_eq!(w.args, ["LXBASE.KO:0:2 XZ_DEC.KO:3:5", ""], "the module list is the row's, and only the row's");
        t.exit(w.tid_of("LXSRV.ELF"), 1, &mut w);
        assert_eq!(w.args.last().unwrap(), "LXBASE.KO:0:2 XZ_DEC.KO:3:5", "a restart lost the list");
        // The block the kernel takes: the image's name and each module, NUL-ended.
        let mut buf = [0u8; SPAWN_ARGV_MAX];
        let (bytes, argc) = argv_block(b"LXSRV.ELF", rows[0].args, &mut buf).unwrap();
        assert_eq!((bytes, argc), (10 + 14 + 14, 3));
        assert_eq!(&buf[..bytes as usize], b"LXSRV.ELF\0LXBASE.KO:0:2\0XZ_DEC.KO:3:5\0");
        // A list too long for the kernel is refused, never cut.
        let long = vec![b'A'; 600].into_iter().chain([b' ']).chain(vec![b'B'; 600]).collect::<Vec<u8>>();
        assert_eq!(argv_block(b"X.ELF", &long, &mut buf), None);
        assert_eq!(argv_block(b"X.ELF", "A ".repeat(16).as_bytes(), &mut buf), None, "more arguments than the kernel takes");
    }

    /// **The longest module list the kernel hands a server fits every layer.**
    /// Kconfig `LX_MODULES_PER_SERVER` entries of `MODULE_ARG_MAX` bytes each
    /// are a row the manager keeps and a spawn the kernel takes, whole; a row
    /// that carries more is no component, so it is never started with a cut list.
    #[test]
    fn the_longest_module_list_fits_every_layer() {
        use crate::request::argv_block;
        use azos_abi::syscall_nr::MODULE_ARG_MAX;
        use azos_abi::ushell::SPAWN_ARGV_MAX;
        let entry = |c: u8| [c; MODULE_ARG_MAX].to_vec();
        let full: Vec<u8> = (0..azos_limits::LX_MODULES_PER_SERVER as u8).map(|i| entry(b'A' + i)).collect::<Vec<_>>().join(&b' ');
        assert!(full.len() <= ARGS_MAX);
        let mut buf = [0u8; SPAWN_ARGV_MAX];
        let (_, argc) = argv_block(b"LXSRV.ELF", &full, &mut buf).expect("the longest list does not fit a spawn");
        assert_eq!(argc as usize, azos_limits::LX_MODULES_PER_SERVER + 1);
        let over = [&full[..], b" X"].concat();
        let rows = [
            Row { image: b"LXSRV.ELF", restart: b"on-failure", serves: b"-", needs: b"-", dir: b"", args: &full, lazy: false },
            Row { image: b"LXOVER.ELF", restart: b"on-failure", serves: b"-", needs: b"-", dir: b"", args: &over, lazy: false },
        ];
        let mut w = World::new();
        let mut t = Tree::new(intensity(3));
        t.load(&rows, true, &mut w);
        t.tick(&mut w);
        assert_eq!(w.spawned_names(), ["LXSRV.ELF"], "a row over the limit was started");
        assert_eq!(w.args, [String::from_utf8(full).unwrap()]);
    }

    // ---- lazy rows ---------------------------------------------------------

    const LAZY_PLAN: &str = "SH.ELF on-failure - endpoint.lazy\n\
                             LAZY.ELF on-failure endpoint.lazy - lazy\n";

    /// **A lazy row is not running after load and starts on the first call**
    /// (Kconfig `LAZY_START`): the plan's lazy row is dormant, nothing
    /// spawns it, and the one record of its start follows a wake.
    ///
    /// **Canary** `compmgr-lazy-nowake-canary`: a call does not wake the row.
    #[test]
    fn lazy_starts_on_first_call() {
        let mut w = World::new();
        let mut t = load(LAZY_PLAN, 3, &mut w);
        t.start_all(&mut w);
        assert_eq!(w.spawned_names(), ["SH.ELF"], "a lazy row was started at load");
        assert_eq!(t.state_of(b"LAZY.ELF"), Some(State::Dormant));
        t.tick(&mut w);
        assert_eq!(w.spawned_names(), ["SH.ELF"], "a tick started a dormant row");
        assert!(t.wake(b"LAZY.ELF", &mut w));
        t.tick(&mut w);
        assert_eq!(w.spawned_names(), ["SH.ELF", "LAZY.ELF"]);
        assert_eq!(t.state_of(b"LAZY.ELF"), Some(State::Running));
        assert_eq!((w.count(EventKind::Wake, "LAZY.ELF"), w.count(EventKind::Start, "LAZY.ELF")), (1, 1));
    }

    /// A dependent does not wait for a dormant server: its call is what wakes
    /// the server. The order still puts the server first.
    #[test]
    fn dependent_skips_dormant_server() {
        let mut w = World::new();
        let mut t = load(LAZY_PLAN, 3, &mut w);
        assert_eq!(order(&t), ["LAZY.ELF", "SH.ELF"]);
        t.start_all(&mut w);
        assert_eq!(t.state_of(b"SH.ELF"), Some(State::Running));
    }

    /// A wake is for a dormant lazy row and for nothing else: an unknown or
    /// an eager component, a row already running or coming back from a
    /// failure, and a second call before the first start, start nothing more.
    #[test]
    fn wake_needs_a_dormant_row() {
        let mut w = World::new();
        let mut t = load(LAZY_PLAN, 3, &mut w);
        t.start_all(&mut w);
        assert!(!t.wake(b"NOPE.ELF", &mut w));
        assert!(!t.wake(b"SH.ELF", &mut w), "an eager row is not woken");
        assert!(t.wake(b"LAZY.ELF", &mut w));
        assert!(!t.wake(b"LAZY.ELF", &mut w), "a second call before the start");
        t.tick(&mut w);
        assert!(!t.wake(b"LAZY.ELF", &mut w), "a running row");
        let tid = w.tid_of("LAZY.ELF");
        t.exit(tid, 1, &mut w);
        assert!(!t.wake(b"LAZY.ELF", &mut w), "a row on its way back from a failure");
        assert_eq!(w.spawned_names().iter().filter(|n| **n == "LAZY.ELF").count(), 2, "the failure restarts it as any component");
        assert_eq!(w.count(EventKind::Restart, "LAZY.ELF"), 1);
    }

    /// A clean end, whatever the `restart` key says, makes the row dormant
    /// and the next call starts it again; the budget of failures is not
    /// charged for it.
    ///
    /// **Canary** `compmgr-lazy-final-canary`: a clean end is final, as for an
    /// eager row.
    #[test]
    fn clean_end_goes_dormant() {
        for restart in ["on-failure", "always", "no"] {
            let mut w = World::new();
            let plan = format!("LAZY.ELF {restart} endpoint.lazy - lazy\n");
            let mut t = load(&plan, 1, &mut w);
            for round in 1..=3 {
                assert!(t.wake(b"LAZY.ELF", &mut w), "{restart} round {round}");
                t.tick(&mut w);
                let tid = w.tid_of("LAZY.ELF");
                assert!(t.exit(tid, 0, &mut w));
                assert_eq!(t.state_of(b"LAZY.ELF"), Some(State::Dormant), "{restart} round {round}");
            }
            assert_eq!(w.spawned_names().len(), 3, "{restart}");
            assert_eq!(w.count(EventKind::Dormant, "LAZY.ELF"), 3);
            assert_eq!(w.count(EventKind::GiveUp, "LAZY.ELF"), 0, "a clean end spent the budget");
        }
    }

    /// A lazy row's failure contract and dependents are an eager row's: a
    /// server with no contract takes its dependents down with it
    /// (`rest_for_one`), and a lazy row that gives up leaves them blocked.
    #[test]
    fn lazy_failure_is_ordinary() {
        let mut w = World::new();
        let mut t = load(LAZY_PLAN, 1, &mut w);
        t.start_all(&mut w);
        assert!(t.wake(b"LAZY.ELF", &mut w));
        t.tick(&mut w);
        let tid = w.tid_of("LAZY.ELF");
        t.exit(tid, 7, &mut w);
        assert_eq!(w.stopped.len(), 1, "the dependent was stopped behind a server with no contract");
        let tid = w.tid_of("LAZY.ELF");
        w.now += 1;
        t.exit(tid, 7, &mut w);
        assert_eq!(t.state_of(b"LAZY.ELF"), Some(State::Down));
        assert_eq!(t.state_of(b"SH.ELF"), Some(State::Blocked));
    }
}
