// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The tree, the plan reader, the scratch and the failure contracts `COMPMGR.ELF`
//! is built from, driven over a [`World`], a written view and an in-memory tree of files.

/// `azos_libsys` leaves these items out on riscv32; the host builds them all.
macro_rules! word64 {
    ($($item:item)*) => { $( $item )* };
}

/// The close `spawn` gives a returned capability to; nothing is lent here.
mod caps {
    pub fn close(_word: azos_abi::cap::HandleWord) -> Result<(), ()> {
        Ok(())
    }
}

#[path = "../../../../crates/core/libsys/src/spawn.rs"]
pub mod spawn;

#[path = "../../../../userspace/services/compmgr/src/tree.rs"]
pub mod tree;

#[path = "../../../../userspace/services/compmgr/src/plan.rs"]
pub mod plan;

#[path = "../../../../userspace/services/compmgr/src/scratch.rs"]
pub mod scratch;

#[expect(dead_code, unused_imports, reason = "the component fixtures reuse the pure syscall ABI helpers")]
#[path = "../../../../crates/core/libsys/src/pure.rs"]
mod libsys_pure;

/// The part of `azos_libsys` the scratch calls: its pure name helper as
/// shipped, and the directory calls over an in-memory tree of files.
pub mod sys {
    pub use crate::libsys_pure::name_beneath;

    pub mod targets {
        pub struct Dir;
    }

    pub struct CapRef<'a, T>(core::marker::PhantomData<&'a T>);
    impl<T> Clone for CapRef<'_, T> {
        fn clone(&self) -> Self {
            *self
        }
    }
    impl<T> Copy for CapRef<'_, T> {}

    pub mod fs {
        use super::{targets::Dir, CapRef};
        use azos_abi::call_error::FsError;
        use azos_abi::fs::{DirItem, NodeKind};
        use std::cell::RefCell;
        use std::collections::{BTreeMap, BTreeSet};

        /// The files beneath the manager's directory, by name (`true`: a
        /// directory), and the faults a test injects.
        #[derive(Default)]
        pub struct Files {
            pub nodes: BTreeMap<Vec<u8>, bool>,
            pub no_own_dir: bool,
            /// Names whose unlink or rmdir fails.
            pub stuck: BTreeSet<Vec<u8>>,
            pub reads: u32,
        }

        thread_local! {
            pub static FILES: RefCell<Files> = RefCell::new(Files::default());
        }

        fn key(name: &[u8]) -> Vec<u8> {
            name[..name.iter().position(|&b| b == 0).expect("NUL-terminated")].to_vec()
        }

        fn parent(k: &[u8]) -> &[u8] {
            k.iter().rposition(|&b| b == b'/').map_or(&[][..], |i| &k[..i])
        }

        pub fn own_dir() -> Result<CapRef<'static, Dir>, FsError> {
            FILES.with(|f| if f.borrow().no_own_dir { Err(FsError::Denied) } else { Ok(CapRef(core::marker::PhantomData)) })
        }

        pub fn mkdir_at(_: CapRef<'_, Dir>, name: &[u8]) -> Result<(), FsError> {
            let k = key(name);
            FILES.with(|f| {
                let mut f = f.borrow_mut();
                let up = parent(&k);
                if !up.is_empty() && f.nodes.get(up) != Some(&true) {
                    return Err(FsError::NotFound);
                }
                if f.nodes.contains_key(&k) {
                    return Err(FsError::Exists);
                }
                f.nodes.insert(k, true);
                Ok(())
            })
        }

        pub struct Listing<const N: usize> {
            entries: std::vec::IntoIter<(Vec<u8>, bool)>,
            last: Vec<u8>,
        }

        /// `.` and `..` first, then the children in name order.
        pub fn list<const N: usize>(_: CapRef<'_, Dir>, name: &[u8]) -> Result<Listing<N>, FsError> {
            let k = key(name);
            FILES.with(|f| {
                let mut f = f.borrow_mut();
                f.reads += 1;
                if f.nodes.get(&k) != Some(&true) {
                    return Err(FsError::NotFound);
                }
                let mut list = vec![(b".".to_vec(), true), (b"..".to_vec(), true)];
                list.extend(f.nodes.iter().filter(|(n, _)| parent(n) == k.as_slice()).map(|(n, &d)| (n[k.len() + 1..].to_vec(), d)));
                Ok(Listing { entries: list.into_iter(), last: Vec::new() })
            })
        }

        impl<const N: usize> Listing<N> {
            pub fn next(&mut self) -> Result<Option<DirItem<'_>>, FsError> {
                let Some((name, is_dir)) = self.entries.next() else { return Ok(None) };
                self.last = name;
                let kind = if is_dir { NodeKind::Dir } else { NodeKind::File };
                Ok(Some(DirItem { next: 0, size: 0, kind, name: &self.last }))
            }
        }

        fn remove(name: &[u8], dir: bool) -> Result<(), FsError> {
            let k = key(name);
            FILES.with(|f| {
                let mut f = f.borrow_mut();
                match f.nodes.get(&k) {
                    None => return Err(FsError::NotFound),
                    Some(&d) if d != dir => return Err(if d { FsError::IsDir } else { FsError::NotDir }),
                    _ => {}
                }
                if f.stuck.contains(&k) {
                    return Err(FsError::Busy);
                }
                if dir && f.nodes.keys().any(|n| parent(n) == k.as_slice()) {
                    return Err(FsError::NotEmpty);
                }
                f.nodes.remove(&k);
                Ok(())
            })
        }

        pub fn rmdir_at(_: CapRef<'_, Dir>, name: &[u8]) -> Result<(), FsError> {
            remove(name, true)
        }

        pub fn unlink_at(_: CapRef<'_, Dir>, name: &[u8]) -> Result<(), FsError> {
            remove(name, false)
        }
    }
}

#[path = "../../../../userspace/services/compmgr/src/contracts.rs"]
pub mod contracts;

#[path = "../../../../userspace/services/compmgr/src/request.rs"]
pub mod request;

#[cfg(test)]
mod tests {
    use crate::contracts;
    use crate::tree::*;
    use azos_idl::OnFailure;
    use std::collections::HashMap;

    const SEC: u64 = 1_000_000_000;

    struct World {
        now: u64,
        next_tid: u32,
        refuse: HashMap<&'static str, i32>,
        spawned: Vec<(String, u32)>,
        /// "" is `/fat`.
        dirs: Vec<String>,
        files: Vec<String>,
        stopped: Vec<u32>,
        log: Vec<(EventKind, String, u32, i32, u8)>,
        contracts: HashMap<&'static str, OnFailure>,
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
                files: Vec::new(),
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

        /// The `code` of the first `Blocked` record of `name`.
        fn blocked_code(&self, name: &str) -> Option<i32> {
            self.log.iter().find(|e| e.0 == EventKind::Blocked && e.1 == name).map(|e| e.3)
        }
    }

    impl Host for World {
        fn spawn(&mut self, dir: &[u8], image: &[u8]) -> Result<u32, i32> {
            self.dirs.push(String::from_utf8(dir.to_vec()).unwrap());
            let name = String::from_utf8(image.to_vec()).unwrap();
            if let Some(rc) = self.refuse.get(name.as_str()) {
                return Err(*rc);
            }
            self.next_tid += 1;
            self.spawned.push((name, self.next_tid));
            Ok(self.next_tid)
        }
        fn spawn_path(&mut self, file: &[u8], image: &[u8]) -> Result<u32, i32> {
            self.files.push(String::from_utf8(file.to_vec()).unwrap());
            self.spawn(b"", image)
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

    fn load(view: &str, burst: u8, w: &mut World) -> Tree {
        load_plan(view, true, burst, w)
    }

    /// One row a line; a trailing `unstartable` puts it among the rows the
    /// kernel will not start.
    fn load_plan(view: &str, whole: bool, burst: u8, w: &mut World) -> Tree {
        let (mut rows, mut unstartable) = (Vec::new(), Vec::new());
        for l in view.lines().filter(|l| !l.trim().is_empty()) {
            let f: Vec<&str> = l.split(' ').filter(|x| !x.is_empty()).collect();
            match f.split_last() {
                Some((&"unstartable", rest)) => unstartable.push(line_row(rest)),
                _ => rows.push(line_row(&f)),
            }
        }
        let mut t = Tree::new(intensity(burst));
        t.load_with(&rows, &unstartable, whole, w);
        t
    }

    fn line_row<'a>(f: &[&'a str]) -> Row<'a> {
        let lazy = f.last() == Some(&"lazy");
        let f = if lazy { &f[..f.len() - 1] } else { f };
        if f.len() < 4 || f.len() > 5 {
            return Row { image: f.first().copied().unwrap_or("").as_bytes(), restart: b"", serves: b"", needs: b"", dir: b"", path: b"", lazy: false, deferred: false, unneeded: false };
        }
        Row {
            image: f[0].as_bytes(),
            restart: f[1].as_bytes(),
            serves: f[2].as_bytes(),
            needs: f[3].as_bytes(),
            dir: f.get(4).copied().unwrap_or("").as_bytes(),
            path: b"",
            lazy,
            deferred: false,
            unneeded: false,
        }
    }

    fn order(t: &Tree) -> Vec<String> {
        t.order().map(|n| String::from_utf8(n.to_vec()).unwrap()).collect()
    }

    const SESSION: &str = "NAMESD.ELF on-failure endpoint.names -\n\
                           TERMD.ELF on-failure endpoint.term -\n\
                           SH.ELF on-failure - endpoint.names,endpoint.term\n";

    #[test]
    fn watched_children_sleep_indefinitely() {
        assert_eq!(sleep_deadline(SEC, None, false), u64::MAX);
        assert_eq!(sleep_deadline(SEC, Some(3 * SEC), false), 3 * SEC);
        assert_eq!(sleep_deadline(SEC, Some(0), false), SEC);
    }

    #[test]
    fn unwatched_children_bound_sleep() {
        assert_eq!(sleep_deadline(SEC, None, true), SEC + 20_000_000);
        assert_eq!(sleep_deadline(SEC, Some(SEC + 1), true), SEC + 1);
        assert_eq!(sleep_deadline(u64::MAX - 1, None, true), u64::MAX);
    }

    #[test]
    fn settled_counts_blocked_rows() {
        let mut w = World::new();
        let mut t = load("APP no - -\nLAZY no - - lazy\nA no a b\nB no b a\nBAD no - - unstartable\nMALFORMED", 2, &mut w);
        assert_eq!(t.settled(), None);
        t.start_all(&mut w);
        assert_eq!(t.live_children(), 1);
        assert_eq!(t.settled(), Some(Settled { started: 1, dormant: 1, blocked: 2, unstartable: 2, pending: 0, unneeded: 0, of: 6 }));
        assert!(t.exit(w.tid_of("APP"), 0, &mut w));
        assert_eq!(t.live_children(), 0);
        assert_eq!(t.settled().unwrap().started, 1);
        assert_eq!(load_plan("", false, 2, &mut w).settled(), None);
    }

    #[test]
    fn cooldown_defers_settlement() {
        let mut w = World::new();
        let mut t = load("SERVER on-failure - -", 2, &mut w);
        t.start_all(&mut w);
        for _ in 0..2 {
            assert!(t.exit(w.tid_of("SERVER"), 1, &mut w));
        }
        assert_eq!(t.settled(), None);
        w.now = t.wake_at().unwrap();
        t.tick(&mut w);
        assert_eq!(t.settled().unwrap().started, 1);
    }

    #[test]
    fn death_before_first_accept() {
        use azos_srv_tests::ep_queue::{self, Collected, NO_DONEE};

        for one_for_one in [false, true] {
            let mut w = World::new();
            if one_for_one {
                w.contracts.insert("svc", OnFailure::Restart);
            }
            let mut t = load("CLIENT on-failure - svc\nSERVER on-failure svc -", 2, &mut w);
            t.start_all(&mut w);
            assert_eq!(w.spawned_names(), ["SERVER", "CLIENT"]);
            let (server, client) = (w.tid_of("SERVER"), w.tid_of("CLIENT"));
            const EP: usize = 0;
            const GEN: u32 = 1;
            ep_queue::open(EP, GEN, server, 1);
            let call = ep_queue::call(1, client, EP, GEN, server, 0, [0; 4], 0, NO_DONEE).unwrap();
            assert_eq!(ep_queue::collect(call, client), Collected::Nothing);

            // The kernel orphans the endpoint and drains it before the exit is reaped.
            ep_queue::set_owner(EP, GEN, ep_queue::UNCLAIMED, 1);
            let mut woken = Vec::new();
            ep_queue::drain(EP, 1, ep_queue::PEER_DIED, server, |c| woken.push(c.caller));
            assert_eq!(woken, [client]);
            assert_eq!(ep_queue::collect(call, client),
                Collected::Done(azos_abi::error::Status::PeerDied.to_syscall_ret() as i32, NO_DONEE));

            assert!(t.exit(server, 1, &mut w));
            assert_ne!(w.tid_of("SERVER"), server);
            if one_for_one {
                assert!(w.stopped.is_empty());
                assert_eq!(w.tid_of("CLIENT"), client);
            } else {
                assert_eq!(w.stopped, [client]);
                assert_eq!(t.settled(), None);
                assert!(t.exit(client, 1, &mut w));
                assert_ne!(w.tid_of("CLIENT"), client);
            }
            assert_eq!(t.settled().unwrap().started, 2);
        }
    }

    #[test]
    fn starts_follow_the_dependencies_the_endpoints_imply() {
        let mut w = World::new();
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

    #[test]
    fn a_package_row_is_spawned_from_its_directory() {
        let mut w = World::new();
        let mut t = load("SH.ELF on-failure - -\nVISION.ELF on-failure - - /pkg/APPS\n", 3, &mut w);
        t.start_all(&mut w);
        assert_eq!(w.spawned_names(), ["SH.ELF", "VISION.ELF"]);
        assert_eq!(w.dirs, ["", "/pkg/APPS"], "only the package's row leaves /fat");
    }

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

    #[test]
    fn a_server_with_no_contract_restarts_its_dependents_behind_it() {
        let mut w = World::new();
        let mut t = load(SESSION, 3, &mut w);
        assert_eq!(t.strategy_of(b"TERMD.ELF"), Some(Strategy::RestForOne));
        t.start_all(&mut w);
        let (termd, names, sh) = (w.tid_of("TERMD.ELF"), w.tid_of("NAMESD.ELF"), w.tid_of("SH.ELF"));
        w.spawned.clear();
        assert!(t.exit(termd, 7, &mut w));
        assert_eq!(w.stopped, [sh]);
        assert_eq!(t.state_of(b"SH.ELF"), Some(State::Stopping));
        assert_eq!(t.state_of(b"NAMESD.ELF"), Some(State::Running));
        assert_eq!(w.spawned_names(), ["TERMD.ELF"]);
        assert!(t.exit(sh, 9, &mut w));
        assert_eq!(w.spawned_names(), ["TERMD.ELF", "SH.ELF"], "behind it, in order");
        assert_eq!(w.count(EventKind::Restart, "TERMD.ELF"), 1);
        assert_eq!(w.count(EventKind::Restart, "SH.ELF"), 1);
        assert_eq!(w.count(EventKind::Stopped, "SH.ELF"), 1);
        let shell_restart = w.log.iter().find(|e| e.0 == EventKind::Restart && e.1 == "SH.ELF").unwrap();
        assert_eq!(shell_restart.4, 0);
        assert_eq!(w.count(EventKind::Restart, "NAMESD.ELF"), 0);
        assert_eq!(w.spawned.iter().filter(|(n, _)| n == "NAMESD.ELF").count(), 0);
        let _ = names;
    }

    /// Canary. Start what is due inside `on_exit` again (call `self.reconcile(host)` before its `true`): the shell starts ahead of the terminal server.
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
        for n in ["SH.ELF", "TERMD.ELF"] {
            let r = w.log.iter().find(|e| e.0 == EventKind::Restart && e.1 == n).unwrap();
            assert_eq!((r.3, r.4), (1, 1), "{n}: the failure it replaces, the first attempt");
        }
        assert_eq!(w.count(EventKind::Restart, "NAMESD.ELF"), 0);
    }

    /// Canary. Drop the edge (the `inspect.components` view spelling the shell's import as `term`, which no row serves): the shell is never stopped.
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
        t.exit(early, 137, &mut w);
        assert_eq!(w.spawned_names(), ["SH.ELF", "TERMD.ELF", "SH.ELF"]);
        let restarts: Vec<_> = w.log.iter().filter(|e| e.0 == EventKind::Restart && e.1 == "SH.ELF").collect();
        assert_eq!(restarts.len(), 2);
        assert_eq!(restarts[1].4, 1, "the stop spent nothing: still the first attempt of the burst");
        assert_eq!(t.state_of(b"SH.ELF"), Some(State::Running));
    }

    /// Canary. Start what is due inside `on_exit` again: the shell is started ahead of the terminal server in the first round.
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
            "PKGD.ELF on-failure endpoint.packages -\nAZPKG.ELF on-failure - endpoint.packages\n",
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
        assert_eq!(t.state_of(b"AZPKG.ELF"), Some(State::Running));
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

    /// Asked for again at growing distances, and started as soon as there is room. Mutants `compmgr-share-wait-charged`,
    /// `compmgr-share-waits-for-ever`, `compmgr-share-wait-kept`.
    #[test]
    fn share_wait_is_no_failure() {
        const AGAIN: i32 = -(azos_abi::error::Status::Again as i32);
        let mut w = World::new();
        let mut t = load("RT.ELF on-failure - -\n", 1, &mut w);
        t.start_all(&mut w);
        let died = w.now;
        w.refuse.insert("RT.ELF", AGAIN);
        t.exit(w.tid_of("RT.ELF"), 1, &mut w);
        let mut asked = 1;
        while w.now < died + SEC / 10 {
            w.now = t.wake_at().expect("nobody asks again");
            t.tick(&mut w);
            asked += 1;
        }
        assert!(asked < 10, "{asked} questions in a tenth of a second");
        w.refuse.clear();
        w.now = t.wake_at().unwrap();
        t.tick(&mut w);
        assert!(w.now < died + SEC / 2, "a cooldown was waited for");
        assert_eq!((t.state_of(b"RT.ELF"), w.count(EventKind::SpawnRefused, "RT.ELF")), (Some(State::Running), 0));
        assert_eq!(w.kinds(EventKind::Restart)[0].4, 1, "the death is the one restart spent");

        // Room that never comes is a refusal: this one is past the burst.
        w.now += 1000 * SEC;
        let died = w.now;
        w.refuse.insert("RT.ELF", AGAIN);
        t.exit(w.tid_of("RT.ELF"), 1, &mut w);
        while let Some(at) = t.wake_at().filter(|&at| at < died + 10 * SEC) {
            w.now = at;
            t.tick(&mut w);
        }
        assert_eq!((t.state_of(b"RT.ELF"), w.now), (Some(State::Down), died + SEC));
        assert_eq!(w.count(EventKind::SpawnRefused, "RT.ELF"), 1);

        // A refusal for another reason ends the wait: a later one has its own cooldown.
        let mut w = World::new();
        let mut t = load("RT.ELF on-failure - -\n", 3, &mut w);
        t.start_all(&mut w);
        let died = w.now;
        for (rc, at, next) in [
            (AGAIN, died, died + SEC / 200),
            (-13, died + SEC / 200, died + SEC),
            (AGAIN, died + SEC, died + SEC + SEC / 200),
        ] {
            w.refuse.insert("RT.ELF", rc);
            w.now = at;
            if at == died {
                t.exit(w.tid_of("RT.ELF"), 1, &mut w);
            } else {
                t.tick(&mut w);
            }
            assert_eq!(t.wake_at(), Some(next), "after {rc} at {at}");
        }
        assert_eq!(w.count(EventKind::SpawnRefused, "RT.ELF"), 1, "the second wait was a failure at once");
    }

    /// While a server it needs is away nobody asks for its share: the wait starts again once the server is back.
    /// Mutant `compmgr-share-wait-over-gap`.
    #[test]
    fn share_wait_ends_without_server() {
        const AGAIN: i32 = -(azos_abi::error::Status::Again as i32);
        let mut w = World::new();
        let mut t = load("RT.ELF on-failure - es\nSRV.ELF on-failure es -\n", 3, &mut w);
        t.start_all(&mut w);
        let died = w.now;
        w.refuse.insert("RT.ELF", AGAIN);
        t.exit(w.tid_of("RT.ELF"), 1, &mut w);
        assert_eq!(t.wake_at(), Some(died + SEC / 200));
        w.refuse.insert("SRV.ELF", -13);
        t.exit(w.tid_of("SRV.ELF"), 1, &mut w);
        assert_eq!(t.wake_at(), Some(died + SEC), "the server waits out its cooldown");
        w.refuse.remove("SRV.ELF");
        w.now = died + SEC;
        t.tick(&mut w);
        assert_eq!((t.state_of(b"SRV.ELF"), t.state_of(b"RT.ELF")), (Some(State::Running), Some(State::Wanted)));
        assert_eq!((t.wake_at(), w.count(EventKind::SpawnRefused, "RT.ELF")), (Some(w.now + SEC / 200), 0));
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
    fn a_host_without_declared_paths_refuses_them_with_a_status() {
        struct NoPaths;
        impl Host for NoPaths {
            fn spawn(&mut self, _: &[u8], _: &[u8]) -> Result<u32, i32> {
                Ok(1)
            }
            fn stop(&mut self, _: u32) {}
            fn now_ns(&mut self) -> u64 {
                0
            }
            fn record(&mut self, _: &Event<'_>) {}
            fn contract(&mut self, _: &[u8]) -> Option<OnFailure> {
                None
            }
        }
        assert_eq!(NoPaths.spawn_path(b"/bin/x", b"x"), Err(-(azos_abi::error::Status::Unsupported as i32)));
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
        let mut storage = [0u8; azos_abi::ushell::SPAWN_REQ_SIZE + size_of::<Move>()];
        let raw = request::child_request(&mut storage).unwrap();
        let req = azos_abi::ushell::SpawnReq::from_bytes(raw).unwrap();
        let lent = [Move::from_bytes(&raw[req.fixed_len()..]).unwrap()];
        assert_eq!(req.check_shape(&lent, &[], &[], 32, 4096), Ok(()));
        assert_eq!(req.flags, SPAWN_F_DIE_WITH_PARENT | SPAWN_F_DOMAIN_CAP, "the child's Domain handle is what a stop uses");
        assert_eq!((req.argv_bytes, req.pers_bytes), (0, 0));
        assert!(lent.iter().any(|m| *m == Move::console()), "the console is lent");
        assert!(lent.iter().all(|m| m.handle == 0), "no handle is lent");
        assert!(!lent.iter().any(|m| m.role() == Some(Role::In)), "no input");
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

    /// A call that finds the server on its way out starts the next one, whether the manager
    /// hears of the call or of the end first. A call is answered by one start.
    #[test]
    fn call_during_end_starts_again() {
        for call_first in [true, false] {
            let mut w = World::new();
            let mut t = load(LAZY_PLAN, 3, &mut w);
            t.start_all(&mut w);
            assert!(t.wake(b"LAZY.ELF", &mut w));
            t.tick(&mut w);
            let first = w.tid_of("LAZY.ELF");
            if call_first {
                assert!(!t.wake(b"LAZY.ELF", &mut w), "its end was not seen yet");
                assert_eq!(t.state_of(b"LAZY.ELF"), Some(State::Running));
                assert!(t.exit(first, 0, &mut w));
            } else {
                assert!(t.exit(first, 0, &mut w));
                assert!(t.wake(b"LAZY.ELF", &mut w));
            }
            t.tick(&mut w);
            assert_eq!(t.state_of(b"LAZY.ELF"), Some(State::Running), "call first: {call_first}");
            let second = w.tid_of("LAZY.ELF");
            assert_ne!(second, first);
            assert!(t.exit(second, 0, &mut w));
            t.tick(&mut w);
            assert_eq!(t.state_of(b"LAZY.ELF"), Some(State::Dormant), "call first: {call_first}");
            assert_eq!((w.count(EventKind::Wake, "LAZY.ELF"), w.count(EventKind::Start, "LAZY.ELF")), (2, 2));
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

    // ── what the tree cannot start ──────────────────────────────────────────

    /// A row the kernel cannot start (its image is not on the volume) is
    /// recorded, and what needs it, directly or behind another row, is blocked.
    ///
    /// **Canary.** Treat an unstartable row as a row nobody listed: CLI and
    /// DEEP start without their server.
    #[test]
    fn unstartable_server_blocks_dependents() {
        let mut w = World::new();
        let mut t = load(
            "SRV.ELF on-failure es - unstartable\nCLI.ELF on-failure ec es\nDEEP.ELF on-failure - ec\nOK.ELF on-failure - -\n",
            3,
            &mut w,
        );
        assert_eq!(t.len(), 3);
        assert_eq!(w.count(EventKind::Unstartable, "SRV.ELF"), 1);
        assert_eq!((w.count(EventKind::Blocked, "CLI.ELF"), w.count(EventKind::Blocked, "DEEP.ELF")), (1, 1));
        t.start_all(&mut w);
        assert_eq!(w.spawned_names(), ["OK.ELF"]);
        assert_eq!(t.state_of(b"DEEP.ELF"), Some(State::Blocked));
    }

    /// A need only a refused row serves is never met: the dependent is
    /// blocked, not started as if the endpoint were the kernel's.
    #[test]
    fn refused_sole_server_blocks_dependent() {
        let mut w = World::new();
        let mut t = load("SRV.ELF sometimes es -\nCLI.ELF on-failure - es,entropy\n", 3, &mut w);
        assert_eq!(w.count(EventKind::ViewRejected, "SRV.ELF"), 1);
        assert_eq!(w.count(EventKind::Blocked, "CLI.ELF"), 1);
        t.start_all(&mut w);
        assert!(w.spawned.is_empty());
    }

    #[test]
    fn need_past_table_blocks_dependent() {
        let mut w = World::new();
        let mut view = String::from("CLI.ELF on-failure - elast\n");
        for i in 0..MAX_COMPONENTS - 1 {
            view.push_str(&format!("C{i}.ELF on-failure e{i} -\n"));
        }
        view.push_str("LAST.ELF on-failure elast -\n");
        let mut t = load(&view, 3, &mut w);
        assert_eq!(w.count(EventKind::ViewRejected, "LAST.ELF"), 1);
        assert_eq!(w.count(EventKind::Blocked, "CLI.ELF"), 1);
        t.start_all(&mut w);
        assert_eq!(w.spawned.len(), MAX_COMPONENTS - 1);
    }

    /// The spawn path holds a 16-byte directory and a 12-byte image: a longer
    /// image there is refused once at load, not at every spawn.
    #[test]
    fn overlong_image_refused_at_load() {
        let mut w = World::new();
        let mut t = load(
            "LONGIMAG1.ELF on-failure - - /pkg/ABCDEFGHIJK\nLONGIMAG.ELF on-failure - - /pkg/ABCDEFGHIJK\nLONGIMAG2.ELF on-failure - -\n",
            3,
            &mut w,
        );
        assert_eq!(w.count(EventKind::ViewRejected, "LONGIMAG1.ELF"), 1);
        t.start_all(&mut w);
        assert_eq!(w.spawned_names(), ["LONGIMAG.ELF", "LONGIMAG2.ELF"]);
    }

    /// A lazy row that ends for good is down, not exited: nothing wakes it, and
    /// what calls it is stopped and blocked.
    #[test]
    fn lazy_row_down_blocks_dependents() {
        let mut w = World::new();
        let mut t = load("LAZY.ELF no endpoint.lazy - lazy\nSH.ELF on-failure - endpoint.lazy\n", 3, &mut w);
        t.start_all(&mut w);
        assert!(t.wake(b"LAZY.ELF", &mut w));
        t.tick(&mut w);
        let (lazy, sh) = (w.tid_of("LAZY.ELF"), w.tid_of("SH.ELF"));
        t.exit(lazy, 1, &mut w);
        assert_eq!(t.state_of(b"LAZY.ELF"), Some(State::Down));
        assert_eq!(t.state_of(b"SH.ELF"), Some(State::Blocked));
        assert_eq!(w.stopped, [sh]);
        assert!(!t.wake(b"LAZY.ELF", &mut w));
    }

    // ── the plan as the view gives it (`plan.rs`) ───────────────────────────

    use crate::plan::{self, Plan};
    use crate::scratch::List;
    use azos_inspect::components::RowStart;
    use azos_inspect::{Builder, Class, NodeId, Reader, Region, Writer};
    use std::sync::atomic::AtomicU64;

    struct ViewRow {
        image: &'static str,
        serves: &'static str,
        needs: &'static str,
        start: u64,
        row: Option<u64>,
        deferred: bool,
    }

    fn view_row(image: &'static str, serves: &'static str, needs: &'static str, start: u64) -> ViewRow {
        ViewRow { image, serves, needs, start, row: Some(7), deferred: false }
    }

    fn text(b: &mut Builder<'_, '_>, d: NodeId, name: &str, s: &str) -> Result<NodeId, azos_inspect::Error> {
        b.string(d, name, s.len().max(1), s)
    }

    /// The view `kernel/src/boot/inspect_views.rs` publishes: `components/`
    /// with `rows` = `listed`, then `scratch/`.
    fn write_view(rows: &[ViewRow], listed: u64, scratch: &[(&str, Option<&str>)]) -> Vec<AtomicU64> {
        let v: Vec<AtomicU64> = (0..16384).map(|_| AtomicU64::new(0)).collect();
        let w = Writer::init(Region::from_atomics(&v), Class::Public).unwrap();
        w.rebuild(|b| {
            let dir = b.dir(NodeId::ROOT, "components")?;
            for (i, r) in rows.iter().enumerate() {
                let d = b.dir(dir, &i.to_string())?;
                text(b, d, "image", r.image)?;
                text(b, d, "restart", "on-failure")?;
                text(b, d, "serves", r.serves)?;
                text(b, d, "needs", r.needs)?;
                text(b, d, "dir", "")?;
                text(b, d, "install", if r.deferred { "deferred" } else { "required" })?;
                b.u64(d, "start", r.start)?;
                b.u64(d, "lazy", 0)?;
                if let Some(n) = r.row {
                    b.u64(d, "row", n)?;
                }
            }
            let sd = b.dir(NodeId::ROOT, "scratch")?;
            for (i, (image, path)) in scratch.iter().enumerate() {
                let d = b.dir(sd, &i.to_string())?;
                text(b, d, "image", image)?;
                if let Some(p) = path {
                    text(b, d, "path", p)?;
                }
            }
            b.u64(sd, "rows", scratch.len() as u64)?;
            b.u64(dir, "rows", listed)?;
            Ok(())
        })
        .unwrap();
        v
    }

    struct Read {
        got: Result<(), azos_inspect::Error>,
        plan: Box<Plan>,
        kept: Box<List>,
        notes: Vec<String>,
    }

    fn read_view(v: &[AtomicU64]) -> Read {
        let r = Reader::open(Region::from_atomics(v), Class::Public).unwrap();
        let (mut plan, mut scratch, mut notes) = (Box::new(Plan::EMPTY), Box::new(List::EMPTY), Vec::new());
        let got = plan::read(&r, &mut plan, &mut scratch, &mut |image, why| {
            notes.push(format!("{}: {}", String::from_utf8_lossy(image), String::from_utf8_lossy(why)))
        });
        Read { got, plan, kept: scratch, notes }
    }

    /// The rows the kernel starts, and those it will not.
    fn rows_of(plan: &Plan) -> (Vec<Row<'_>>, Vec<Row<'_>>) {
        let (start, not): (Vec<_>, Vec<_>) = plan.rows[..plan.n].iter().flatten().partition(|p| p.start);
        (start.into_iter().map(plan_row).collect(), not.into_iter().map(plan_row).collect())
    }

    fn plan_row(p: &crate::plan::PlanRow) -> Row<'_> {
        Row {
            image: p.image.as_bytes(),
            restart: p.restart.as_bytes(),
            serves: p.serves.as_bytes(),
            needs: p.needs.as_bytes(),
            dir: p.dir.as_bytes(),
            path: p.path.as_bytes(),
            lazy: p.lazy,
            deferred: p.deferred,
            unneeded: p.unneeded,
        }
    }

    /// The kernel marks a row whose image is not on the volume `start = 0`: the
    /// plan keeps it, is whole, and the tree over it blocks what needs it.
    ///
    /// **Canary.** Drop a `start = 0` row in `plan::read`: the plan still reads
    /// whole and CLI.ELF starts without its server.
    #[test]
    fn unstartable_row_keeps_plan_whole() {
        let v = write_view(&[view_row("SRV.ELF", "es", "-", 0), view_row("CLI.ELF", "-", "es", 1)], 2, &[]);
        let r = read_view(&v);
        assert_eq!(r.got, Ok(()));
        assert!(r.plan.whole);
        let starts: Vec<bool> = r.plan.rows[..r.plan.n].iter().flatten().map(|p| p.start).collect();
        assert_eq!(starts, [false, true]);
        let mut w = World::new();
        let mut t = Tree::new(intensity(3));
        let (rows, unstartable) = rows_of(&r.plan);
        t.load_with(&rows, &unstartable, r.plan.whole, &mut w);
        t.start_all(&mut w);
        assert!(w.spawned.is_empty(), "{:?}", w.spawned);
        assert_eq!((w.count(EventKind::Unstartable, "SRV.ELF"), w.count(EventKind::Blocked, "CLI.ELF")), (1, 1));
        assert!(w.kinds(EventKind::ViewRejected).is_empty(), "the plan was whole");
    }

    /// A deferred row whose image has not arrived is pending, counted apart from the rows
    /// the kernel refused, and blocks only what needs it.
    ///
    /// **Canary** `compmgr-pending-hard-canary`: a pending row counts as unstartable.
    #[test]
    fn pending_blocks_only_dependents() {
        let mut late = view_row("LATE.ELF", "late", "-", 0);
        late.deferred = true;
        let rows = [
            late,
            view_row("USER.ELF", "-", "late", 1),
            view_row("FREE.ELF", "-", "-", 1),
            view_row("GONE.ELF", "-", "-", 0),
        ];
        let v = write_view(&rows, 4, &[]);
        let r = read_view(&v);
        assert_eq!(r.got, Ok(()));
        assert!(r.plan.rows[..r.plan.n].iter().flatten().any(|p| p.deferred && p.image.as_bytes() == b"LATE.ELF"));
        let mut w = World::new();
        let mut t = Tree::new(intensity(3));
        let (rows, unstartable) = rows_of(&r.plan);
        t.load_with(&rows, &unstartable, r.plan.whole, &mut w);
        t.start_all(&mut w);
        assert_eq!(w.spawned.iter().map(|s| s.0.as_str()).collect::<Vec<_>>(), ["FREE.ELF"]);
        assert_eq!(w.count(EventKind::Pending, "LATE.ELF"), 1);
        assert_eq!(w.count(EventKind::Unstartable, "LATE.ELF"), 0);
        assert_eq!(w.count(EventKind::Unstartable, "GONE.ELF"), 1);
        assert_eq!(w.blocked_code("USER.ELF"), Some(BLOCKED_PENDING));
        assert_eq!(t.state_of(b"USER.ELF"), Some(State::Blocked));
        let s = t.settled().unwrap();
        assert_eq!((s.pending, s.unstartable, s.started, s.blocked, s.of), (1, 1, 1, 1, 4));
    }

    #[test]
    fn unneeded_row_is_no_fault() {
        let mut idle = view_row("IDLE.ELF", "idle", "-", RowStart::Unneeded.word());
        idle.deferred = true;
        let rows = [
            idle,
            view_row("FREE.ELF", "-", "-", RowStart::Yes.word()),
            view_row("USER.ELF", "-", "idle", RowStart::Yes.word()),
            view_row("GONE.ELF", "-", "-", RowStart::No.word()),
            view_row("ODD.ELF", "-", "-", 3),
        ];
        let v = write_view(&rows, 5, &[]);
        let r = read_view(&v);
        assert!(r.plan.whole);
        let mut w = World::new();
        let mut t = Tree::new(intensity(3));
        let (rows, left_out) = rows_of(&r.plan);
        t.load_with(&rows, &left_out, r.plan.whole, &mut w);
        t.start_all(&mut w);
        assert_eq!(w.spawned_names(), ["FREE.ELF"]);
        assert_eq!(w.kinds(EventKind::Unneeded).len(), 1);
        assert_eq!(w.count(EventKind::Unneeded, "IDLE.ELF"), 1);
        assert_eq!((w.count(EventKind::Unstartable, "GONE.ELF"), w.count(EventKind::Unstartable, "ODD.ELF")), (1, 1));
        assert_eq!(w.blocked_code("USER.ELF"), Some(0), "nobody will serve it on this boot");
        assert_eq!(t.settled(), Some(Settled { started: 1, dormant: 0, blocked: 1, unstartable: 2, pending: 0, unneeded: 1, of: 5 }));
    }

    /// A row that needs a refused row and a pending one is blocked for the refusal, not for the wait.
    #[test]
    fn refusal_outranks_pending_row() {
        let mut late = view_row("LATE.ELF", "late", "-", 0);
        late.deferred = true;
        let rows = [late, view_row("GONE.ELF", "gone", "-", 0), view_row("USER.ELF", "-", "late,gone", 1)];
        let v = write_view(&rows, 3, &[]);
        let r = read_view(&v);
        let mut w = World::new();
        let mut t = Tree::new(intensity(3));
        let (rows, unstartable) = rows_of(&r.plan);
        t.load_with(&rows, &unstartable, r.plan.whole, &mut w);
        assert_eq!(w.blocked_code("USER.ELF"), Some(0));
    }

    /// The row index names the row a lazy wake is for: a row without one is no
    /// plan, not row 0.
    #[test]
    fn indexless_row_is_no_plan() {
        let mut row = view_row("A.ELF", "-", "-", 1);
        row.row = None;
        assert_eq!(read_view(&write_view(&[row], 1, &[])).got, Err(azos_inspect::Error::Corrupt));
        let mut row = view_row("A.ELF", "-", "-", 1);
        row.row = Some(u64::from(u32::MAX) + 1);
        assert_eq!(read_view(&write_view(&[row], 1, &[])).got, Err(azos_inspect::Error::Corrupt));
    }

    /// A scratch the manager cannot keep is one it never empties: the plan is
    /// cut and the row named.
    #[test]
    fn scratch_not_kept_cuts_plan() {
        let rows = [view_row("A.ELF", "-", "-", 1), view_row("B.ELF", "-", "-", 1)];
        let r = read_view(&write_view(&rows, 2, &[("A.ELF", Some("/tmp/a")), ("B.ELF", None)]));
        assert_eq!(r.got, Ok(()));
        assert!(!r.plan.whole);
        assert_eq!(r.notes, ["B.ELF: scratch not kept: it is never emptied"]);
        let r = read_view(&write_view(&rows, 2, &[("A.ELF", Some("/tmp/a")), ("B.ELF", Some("/tmp/b"))]));
        assert!(r.plan.whole && r.notes.is_empty());
    }

    #[test]
    fn short_plan_is_not_whole() {
        let r = read_view(&write_view(&[view_row("A.ELF", "-", "-", 1)], 2, &[]));
        assert_eq!(r.got, Ok(()));
        assert!(!r.plan.whole);
    }

    // ── each row's scratch (`scratch.rs`) ───────────────────────────────────

    use crate::scratch::Scratch;
    use crate::sys::fs::{Files, FILES};
    use azos_abi::call_error::FsError;

    /// The manager's directory holds `paths` (a trailing `/` is a directory).
    fn files(paths: &[&str], set: impl FnOnce(&mut Files)) {
        FILES.with(|f| {
            let mut f = f.borrow_mut();
            *f = Files::default();
            for p in paths {
                f.nodes.insert(p.trim_end_matches('/').as_bytes().to_vec(), p.ends_with('/'));
            }
            set(&mut f);
        });
    }

    fn left() -> Vec<String> {
        FILES.with(|f| f.borrow().nodes.keys().map(|k| String::from_utf8_lossy(k).into_owned()).collect())
    }

    fn list(rows: &[(&str, &str)]) -> List {
        let mut l = List::EMPTY;
        for (i, (image, path)) in rows.iter().enumerate() {
            l.rows[i] = Scratch::new(image.as_bytes(), path.as_bytes());
        }
        l
    }

    /// Every level is emptied, however deep, and the directory stays.
    ///
    /// **Canary.** Give `empty` back a depth bound of 6: `x` below eight
    /// levels survives.
    #[test]
    fn fresh_empties_every_level() {
        files(&["c/", "c/top", "c/a/", "c/a/b/", "c/a/b/c/", "c/a/b/c/d/", "c/a/b/c/d/e/", "c/a/b/c/d/e/f/", "c/a/b/c/d/e/f/g/", "c/a/b/c/d/e/f/g/x", "c/z/", "c/z/y"], |_| {});
        assert_eq!(list(&[("C.ELF", "/tmp/c")]).fresh(b"C.ELF"), Ok(()));
        assert_eq!(left(), ["c"]);
    }

    /// Names as long as tmpfs takes, three deep, are removed: only the
    /// tree's path limit bounds a name, not a smaller one of the manager's.
    #[test]
    fn long_names_emptied_every_level() {
        let n = "n".repeat(63);
        let (one, two) = (format!("c/{n}"), format!("c/{n}/{n}"));
        let (three, file) = (format!("{two}/{n}"), format!("{two}/{n}/f"));
        let dirs = [format!("{one}/"), format!("{two}/"), format!("{three}/")];
        let mut paths = vec!["c/"];
        paths.extend(dirs.iter().map(String::as_str));
        paths.push(&file);
        files(&paths, |_| {});
        assert_eq!(list(&[("SH.ELF", "/tmp/c")]).fresh(b"SH.ELF"), Ok(()));
        assert_eq!(left(), ["c"]);
    }

    /// A scratch as full as tmpfs can hold, in the costliest shape (only
    /// directories, part of them a chain), is emptied in one start.
    #[test]
    fn full_tmpfs_emptied_one_start() {
        let total = azos_limits::TMPFS_MAX_FILES - 1;
        let chain = total.min(100) / 2;
        let mut owned = Vec::new();
        let mut at = String::from("c");
        for _ in 0..chain {
            at.push_str("/d");
            owned.push(format!("{at}/"));
        }
        for i in 0..total - chain {
            owned.push(format!("c/e{i}/"));
        }
        let mut paths = vec!["c/"];
        paths.extend(owned.iter().map(String::as_str));
        files(&paths, |_| {});
        assert_eq!(list(&[("C.ELF", "/tmp/c")]).fresh(b"C.ELF"), Ok(()));
        assert_eq!(left(), ["c"]);
    }

    #[test]
    fn fresh_makes_missing_scratch_only() {
        files(&["d/", "d/keep"], |_| {});
        let l = list(&[("C.ELF", "/tmp/c"), ("D.ELF", "/tmp/d")]);
        assert_eq!(l.fresh(b"C.ELF"), Ok(()));
        assert_eq!(l.fresh(b"NONE.ELF"), Ok(()), "a row with no scratch");
        assert_eq!(left(), ["c", "d", "d/keep"]);
    }

    /// An entry whose path is longer than the kernel takes cannot be named, so
    /// cannot be removed: the scratch is refused, not handed over with it inside.
    ///
    /// **Canary** `compmgr-scratch-skip-canary`: the entry is passed over.
    #[test]
    fn cut_name_refuses_scratch() {
        let mut path = String::from("c/");
        let mut dirs = vec![path.clone()];
        while path.len() < azos_abi::syscall_nr::PATH_MAX_BYTES {
            path.push_str(&"a".repeat(250));
            path.push('/');
            dirs.push(path.clone());
        }
        let planted = format!("{path}planted");
        dirs.push(planted.clone());
        files(&dirs.iter().map(String::as_str).collect::<Vec<_>>(), |_| {});
        assert_eq!(list(&[("C.ELF", "/tmp/c")]).fresh(b"C.ELF"), Err(FsError::NameTooLong));
        assert!(left().contains(&planted));
    }

    #[test]
    fn unremovable_entry_refuses_scratch() {
        files(&["c/", "c/a/", "c/a/f"], |f| {
            f.stuck.insert(b"c/a/f".to_vec());
        });
        assert_eq!(list(&[("C.ELF", "/tmp/c")]).fresh(b"C.ELF"), Err(FsError::Busy));
        files(&["c/", "c/a/", "c/a/f"], |f| {
            f.stuck.insert(b"c/a".to_vec());
        });
        assert_eq!(list(&[("C.ELF", "/tmp/c")]).fresh(b"C.ELF"), Err(FsError::Busy));
    }

    /// A scratch too big to empty in the work one start may take is refused.
    #[test]
    fn emptying_work_is_bounded() {
        let names: Vec<String> = (0..5000).map(|i| format!("c/f{i}")).collect();
        let mut paths = vec!["c/"];
        paths.extend(names.iter().map(String::as_str));
        files(&paths, |_| {});
        assert_eq!(list(&[("C.ELF", "/tmp/c")]).fresh(b"C.ELF"), Err(FsError::NotEmpty));
        assert!(FILES.with(|f| f.borrow().reads) < 5000);
    }

    #[test]
    fn scratch_outside_manager_dir_refused() {
        files(&[], |_| {});
        for path in ["/etc/c", "/tmp", "/tmpc"] {
            assert_eq!(list(&[("C.ELF", path)]).fresh(b"C.ELF"), Err(FsError::Denied), "{path}");
        }
        files(&[], |f| f.no_own_dir = true);
        assert_eq!(list(&[("C.ELF", "/tmp/c")]).fresh(b"C.ELF"), Err(FsError::Denied));
    }

    /// Make the directories of the view, as the manager does after it read it.
    fn make_view(v: &[AtomicU64], done: &mut usize) -> Vec<(String, FsError)> {
        let r = Reader::open(Region::from_atomics(v), Class::Public).unwrap();
        let mut refused = Vec::new();
        plan::make_scratch(&r, done, &mut |image, e| refused.push((String::from_utf8_lossy(image).into_owned(), e))).unwrap();
        refused
    }

    #[test]
    fn make_scratch_names_unmade_scratch() {
        files(&["b/"], |_| {});
        let rows = [view_row("A.ELF", "-", "-", 1)];
        let v = write_view(&rows, 1, &[("A.ELF", Some("/tmp/q/a")), ("B.ELF", Some("/tmp/b")), ("C.ELF", Some("/tmp/c")), ("D.ELF", None)]);
        assert_eq!(make_view(&v, &mut 0), [("A.ELF".to_string(), FsError::NotFound)]);
        assert_eq!(left(), ["b", "c"]);
    }

    /// Reading the plan makes nothing: the directories come from a second
    /// read, after the first came out whole.
    ///
    /// **Canary.** Make the directories inside `read_scratch`: `left()` is not
    /// empty after the read.
    #[test]
    fn plan_read_creates_no_directory() {
        files(&[], |_| {});
        let v = write_view(&[view_row("A.ELF", "-", "-", 1)], 1, &[("A.ELF", Some("/tmp/a")), ("K.ELF", Some("/tmp/k"))]);
        assert_eq!(read_view(&v).got, Ok(()));
        assert!(left().is_empty());
        let mut row = view_row("A.ELF", "-", "-", 1);
        row.row = None;
        let v = write_view(&[row], 1, &[("A.ELF", Some("/tmp/a"))]);
        assert_eq!(read_view(&v).got, Err(azos_inspect::Error::Corrupt));
        assert!(left().is_empty(), "a view that did not read makes nothing");
    }

    /// A read that is repeated does not make or report an entry twice.
    #[test]
    fn repeated_read_resumes_after_done() {
        files(&[], |_| {});
        let v = write_view(&[], 0, &[("A.ELF", Some("/tmp/q/a")), ("B.ELF", Some("/tmp/b"))]);
        let mut done = 0;
        assert_eq!(make_view(&v, &mut done).len(), 1);
        assert_eq!(done, 2);
        files(&[], |_| {});
        assert!(make_view(&v, &mut done).is_empty());
        assert!(left().is_empty(), "every entry was already handled");
    }

    /// More rows than the manager has components: every directory is made, only
    /// the rows it starts are kept, and the start of one empties its own and
    /// no other.
    ///
    /// **Canary.** Skip `empty` in `List::fresh`: `A.ELF`'s leftover stays.
    #[test]
    fn all_managed_scratch_kept() {
        let total = crate::tree::MAX_COMPONENTS * 3;
        let names: Vec<(String, String)> = (0..total).map(|i| (format!("R{i}.ELF"), format!("/tmp/r{i}"))).collect();
        let mut entries: Vec<(&str, Option<&str>)> = names.iter().map(|(i, p)| (i.as_str(), Some(p.as_str()))).collect();
        entries.insert(0, ("A.ELF", Some("/tmp/a")));
        entries.push(("B.ELF", Some("/tmp/b")));
        let rows = [view_row("A.ELF", "-", "-", 1), view_row("B.ELF", "-", "-", 1), view_row("NOT.ELF", "-", "-", 0)];
        let v = write_view(&rows, 3, &entries);
        files(&["a/", "a/old", "b/", "b/old", "r3/", "r3/mine"], |_| {});
        let r = read_view(&v);
        assert!(r.got == Ok(()) && r.plan.whole && r.notes.is_empty(), "{:?}", r.notes);
        let kept = r.kept;
        assert_eq!(kept.rows.iter().flatten().count(), 2);
        assert!(make_view(&v, &mut 0).is_empty());
        assert_eq!(left().len(), total + 5);
        assert_eq!(kept.fresh(b"A.ELF"), Ok(()));
        assert_eq!(kept.fresh(b"R3.ELF"), Ok(()), "a row another task starts has no entry here");
        assert!(!left().contains(&"a/old".to_string()));
        assert!(left().contains(&"b/old".to_string()) && left().contains(&"r3/mine".to_string()));
    }

    /// A row the manager starts whose scratch cannot be kept refuses its
    /// start; one it does not start and a row with none are not affected.
    ///
    /// **Canary.** Drop the `unusable` entry in `read_scratch`: `B.ELF` starts
    /// with its scratch as the last run left it.
    #[test]
    fn managed_row_requires_kept_scratch() {
        files(&["b/", "b/old"], |_| {});
        let rows = [view_row("A.ELF", "-", "-", 1), view_row("B.ELF", "-", "-", 1)];
        let v = write_view(&rows, 2, &[("A.ELF", Some("/tmp/a")), ("B.ELF", None), ("K.ELF", None)]);
        let r = read_view(&v);
        let kept = r.kept;
        assert!(!r.plan.whole);
        assert_eq!(r.notes, ["B.ELF: scratch not kept: it is never emptied", "K.ELF: scratch not kept: it is never emptied"]);
        assert_eq!(kept.fresh(b"A.ELF"), Ok(()));
        assert_eq!(kept.fresh(b"B.ELF"), Err(FsError::Denied));
        assert_eq!(kept.fresh(b"K.ELF"), Ok(()), "not a row this manager starts");
        assert!(left().contains(&"b/old".to_string()));
    }

    /// No room to keep a scratch: no row is known to be without one.
    #[test]
    fn full_list_refuses_unknown_rows() {
        let mut l = List::EMPTY;
        for i in 0..crate::tree::MAX_COMPONENTS {
            l.keep(Scratch::new(format!("R{i}.ELF").as_bytes(), format!("/tmp/r{i}").as_bytes()).unwrap());
        }
        files(&[], |_| {});
        assert_eq!(l.fresh(b"NONE.ELF"), Ok(()));
        l.keep(Scratch::new(b"X.ELF", b"/tmp/x").unwrap());
        assert_eq!(l.fresh(b"NONE.ELF"), Err(FsError::NoSpace));
        assert_eq!(l.fresh(b"R0.ELF"), Ok(()));
    }
    fn path_row<'a>(image: &'a [u8], path: &'a [u8]) -> Row<'a> {
        Row { image, restart: b"on-failure", serves: b"-", needs: b"-", dir: b"", path, lazy: false, deferred: false, unneeded: false }
    }

    #[test]
    fn row_path_starts_from_it() {
        let mut w = World::new();
        let mut t = Tree::new(intensity(3));
        t.load(&[path_row(b"BROKER.ELF", b"/sys/bin/session-broker"), path_row(b"PLAIN.ELF", b"")], true, &mut w);
        t.start_all(&mut w);
        assert_eq!(w.spawned_names(), ["BROKER.ELF", "PLAIN.ELF"]);
        assert_eq!(w.files, ["/sys/bin/session-broker"]);
    }

    #[test]
    fn row_path_bad_shape_rejected() {
        let long = format!("/{}", "a".repeat(PATH_MAX));
        for path in ["sys/bin/x", "/sys/../fat/x", "/sys/./x", "/sys//x", "/sys/bin/", long.as_str()] {
            let mut w = World::new();
            let mut t = Tree::new(intensity(3));
            t.load(&[path_row(b"BROKER.ELF", path.as_bytes())], true, &mut w);
            t.start_all(&mut w);
            assert_eq!(w.kinds(EventKind::ViewRejected).len(), 1, "{path}");
            assert!(w.files.is_empty() && w.spawned.is_empty(), "{path}");
        }
    }

    #[test]
    fn set_holds_past_32() {
        let last = WORDS * 64 - 1;
        let mut s = Set::EMPTY;
        for i in [0, 31, 32, 40, last] {
            assert!(!s.has(i), "{i}");
            s.insert(i);
            assert!(s.has(i), "{i}");
        }
        assert!(!s.has(33));
    }

    #[test]
    fn wide_table_keeps_order() {
        let n = MAX_COMPONENTS.min(40);
        let view: String = (0..n)
            .rev()
            .map(|k| {
                let needs = if k == 0 { "-".to_string() } else { format!("ep{}", k - 1) };
                format!("R{k}.ELF on-failure ep{k} {needs}\n")
            })
            .collect();
        let mut w = World::new();
        let mut t = load(&view, 3, &mut w);
        t.start_all(&mut w);
        let want: Vec<String> = (0..n).map(|k| format!("R{k}.ELF")).collect();
        assert_eq!(order(&t), want);
        assert_eq!(w.spawned_names(), want.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(t.len(), n);
    }

    #[test]
    fn wide_dependents_are_blocked() {
        let n = MAX_COMPONENTS.min(40);
        let view: String = (0..n)
            .map(|k| {
                let needs = if k == 0 { "-".to_string() } else { format!("ep{}", k - 1) };
                format!("R{k}.ELF on-failure ep{k} {needs}\n")
            })
            .collect();
        let mut w = World::new();
        w.refuse.insert("R0.ELF", -12);
        let mut t = load(&view, 1, &mut w);
        t.start_all(&mut w);
        t.tick(&mut w);
        t.tick(&mut w);
        for k in 1..n {
            assert_eq!(t.state_of(format!("R{k}.ELF").as_bytes()), Some(State::Blocked), "R{k}");
        }
        assert!(w.spawned.is_empty());
    }
}
