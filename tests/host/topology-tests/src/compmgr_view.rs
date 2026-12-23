// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::tree::{Event, Host, Intensity, Row, State, Tree};
use azos_idl::OnFailure;
use azos_topology::builder::{manager_starts, manager_view_endpoints};

#[derive(Default)]
struct World {
    next: u32,
    spawned: Vec<(String, u32)>,
    stopped: Vec<u32>,
}

impl Host for World {
    fn spawn(&mut self, _dir: &[u8], image: &[u8], _args: &[u8]) -> Result<u32, i32> {
        self.next += 1;
        self.spawned.push((String::from_utf8(image.to_vec()).unwrap(), self.next));
        Ok(self.next)
    }
    fn stop(&mut self, tid: u32) {
        self.stopped.push(tid);
    }
    fn now_ns(&mut self) -> u64 {
        1_000_000_000
    }
    fn record(&mut self, _e: &Event<'_>) {}
    fn contract(&mut self, endpoint: &[u8]) -> Option<OnFailure> {
        crate::contracts::contract_of(endpoint)
    }
}

/// The manager's plan for the rows the session starts, one line a row as
/// `image restart serves needs` (the fields of the `inspect.components`
/// view): the kernel lists the console program and then its follower, the
/// shell, last (`for_each_launch_row`).
fn view(topo: &azos_topology::Topology<'_>) -> String {
    use core::fmt::Write;
    let mut rows: Vec<_> = topo.tasks().iter().filter(|r| manager_starts(r)).collect();
    for last in [azos_topology::builder::TASK_TERMD_IMAGE, azos_topology::builder::TASK_SH_IMAGE] {
        if let Some(i) = rows.iter().position(|r| r.name.as_bytes() == last) {
            let r = rows.remove(i);
            rows.push(r);
        }
    }
    let mut out = String::new();
    for r in rows {
        write!(out, "{} {} ", r.name.as_str(), r.restart.as_str()).unwrap();
        manager_view_endpoints(topo, r, &mut out).unwrap();
        out.push('\n');
    }
    out
}

/// The plan's rows, as the manager reads them from the view.
fn plan_rows(view: &str) -> Vec<Row<'_>> {
    view.lines()
        .map(|l| {
            let f: Vec<&str> = l.split(' ').filter(|x| !x.is_empty()).collect();
            Row {
                image: f[0].as_bytes(),
                restart: f[1].as_bytes(),
                serves: f[2].as_bytes(),
                needs: f[3].as_bytes(),
                dir: f.get(4).copied().unwrap_or("").as_bytes(),
                path: b"",
                args: b"",
                lazy: false,
                deferred: false,
            }
        })
        .collect()
}

fn row_of<'a>(view: &'a str, image: &str) -> Vec<&'a str> {
    view.lines().find(|l| l.starts_with(&format!("{image} "))).expect("row in the view").split(' ').collect()
}

/// **Canary.** Render an import raw (`write!(w, "{}", name.as_str())` for
/// the names, as the view did before): the shell's `needs` lose
/// `endpoint.term`, its order no longer follows the terminal server and the
/// terminal server's failure does not stop it.
#[test]
fn the_shell_depends_on_the_name_server_and_the_terminal_server() {
    let topo = azos_topology::default_minimal();
    if !topo.tasks().iter().any(|r| r.name.as_bytes() == azos_topology::builder::TASK_SH_IMAGE && r.start)
        || topo.find_task(&azos_topology::MaybeStr::from_bytes(azos_topology::builder::TASK_TERMD_IMAGE)).is_none_or(|r| !r.start)
    {
        return; // no native shell session in this build (Kconfig CONSOLE_PROGRAM)
    }
    let v = view(&topo);
    let sh = row_of(&v, "SH.ELF");
    assert!(sh[3].split(',').any(|n| n == "endpoint.term"), "SH.ELF needs: {}", sh[3]);
    assert!(sh[3].split(',').any(|n| n == "endpoint.names"), "SH.ELF needs: {}", sh[3]);
    assert!(row_of(&v, "TERMD.ELF")[2].split(',').any(|n| n == "endpoint.term"));
    assert!(row_of(&v, "NAMESD.ELF")[2].split(',').any(|n| n == "endpoint.names"));
    // Every name a started row imports is the endpoint of that name.
    for r in topo.tasks().iter().filter(|r| manager_starts(r)) {
        for name in topo.imports_of(r) {
            let needs = row_of(&v, r.name.as_str())[3];
            assert!(needs.split(',').any(|n| n == format!("endpoint.{}", name.as_str())), "{}: {needs}", r.name.as_str());
        }
    }

    // The tree built from it: the shell starts after both servers, and
    // the terminal server's failure stops the shell behind it.
    let mut w = World::default();
    let mut t = Tree::new(Intensity { burst: 3, interval_ns: 300_000_000_000, cooldown_ns: 1_000_000_000 });
    t.load(&plan_rows(&v), true, &mut w);
    t.start_all(&mut w);
    let at = |n: &str| w.spawned.iter().position(|(i, _)| i == n).unwrap_or_else(|| panic!("{n} was not started"));
    assert!(at("SH.ELF") > at("TERMD.ELF") && at("SH.ELF") > at("NAMESD.ELF"));
    let termd = w.spawned[at("TERMD.ELF")].1;
    let sh = w.spawned[at("SH.ELF")].1;
    t.on_exit(termd, 1, &mut w);
    assert_eq!(w.stopped, [sh], "the terminal server's failure stops the shell, nothing else");
    assert_eq!(t.state_of(b"SH.ELF"), Some(State::Stopping));
}

/// A `World` whose spawn of `fail` is refused: the other images start.
struct Refusing<'a>(World, &'a str);

impl Host for Refusing<'_> {
    fn spawn(&mut self, dir: &[u8], image: &[u8], args: &[u8]) -> Result<u32, i32> {
        if image == self.1.as_bytes() {
            return Err(-13);
        }
        self.0.spawn(dir, image, args)
    }
    fn stop(&mut self, tid: u32) {
        self.0.stop(tid)
    }
    fn now_ns(&mut self) -> u64 {
        self.0.now_ns()
    }
    fn record(&mut self, e: &Event<'_>) {
        self.0.record(e)
    }
    fn contract(&mut self, endpoint: &[u8]) -> Option<OnFailure> {
        self.0.contract(endpoint)
    }
}

fn tree_over(view: &str, w: &mut impl Host) -> Tree {
    let mut t = Tree::new(Intensity { burst: 3, interval_ns: 300_000_000_000, cooldown_ns: 1_000_000_000 });
    t.load(&plan_rows(view), true, w);
    t.start_all(w);
    t
}

/// **The terminal server waits for the login service exactly when the build
/// has one, and the manager starts the terminal server and the shell last
/// either way.** The failure the `sh: family tools (rv)` gate row showed (the
/// manager silent after `LOGD.ELF`, the console program never started) is
/// ruled in or out here, for the view of the built-in topology: the terminal
/// server's `needs` column is `-` without the console login (so nothing it
/// could wait for is missing), and `endpoint.login` with it; the tree over that
/// view starts `TERMD.ELF` then `SH.ELF` after every other row.
///
/// **Canary.** Grant `TERMD.ELF` the call right on `endpoint.login` whatever
/// `LOGIND_ROW` says: with the console login off, its `needs` is not `-` and a
/// server nobody starts is waited for.
#[test]
fn the_terminal_server_needs_the_login_service_only_when_the_build_has_one() {
    let topo = azos_topology::default_minimal();
    if !topo.tasks().iter().any(|r| r.name.as_bytes() == azos_topology::builder::TASK_SH_IMAGE && r.start)
        || topo.find_task(&azos_topology::MaybeStr::from_bytes(azos_topology::builder::TASK_TERMD_IMAGE)).is_none_or(|r| !r.start)
    {
        return; // no native shell session in this build (Kconfig CONSOLE_PROGRAM)
    }
    let v = view(&topo);
    let needs = row_of(&v, "TERMD.ELF")[3].trim_end().to_string();
    let want = if azos_topology::builder::LOGIND_ROW { "endpoint.login" } else { "-" };
    assert_eq!(needs, want, "TERMD.ELF needs");
    let mut w = World::default();
    let _t = tree_over(&v, &mut w);
    let started: Vec<&str> = w.spawned.iter().map(|(n, _)| n.as_str()).collect();
    let last = started.len() - 2;
    assert_eq!(&started[last..], ["TERMD.ELF", "SH.ELF"], "the console program last: {started:?}");
    assert_eq!(started.len(), v.lines().count(), "every row of the view was started: {started:?}");
}

/// **A login service that cannot start holds back the console only when the
/// terminal server depends on it.** The same tree over the view of a build with
/// the console login (`LOGIND.ELF` serves `endpoint.login`, `TERMD.ELF` calls it)
/// and over the view of one without: with the service refused, the first starts
/// neither the terminal server nor the shell, the second starts both.
///
/// **Canary.** Make the view list the call right in a build without the service
/// (`TERMD.ELF ... endpoint.login`) and keep `LOGIND.ELF` out: the second tree
/// then waits for a server that is not in it.
#[test]
fn a_refused_login_service_holds_back_the_console_only_with_the_dependency() {
    let with = "NAMESD.ELF on-failure endpoint.names -\n\
                    LOGIND.ELF on-failure endpoint.login -\n\
                    TERMD.ELF on-failure endpoint.term endpoint.login\n\
                    SH.ELF on-failure - endpoint.names,endpoint.term\n";
    let without = "NAMESD.ELF on-failure endpoint.names -\n\
                       LOGD.ELF on-failure - -\n\
                       TERMD.ELF on-failure endpoint.term -\n\
                       SH.ELF on-failure - endpoint.names,endpoint.term\n";
    let names = |w: &Refusing<'_>| w.0.spawned.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>();
    let mut a = Refusing(World::default(), "LOGIND.ELF");
    let _ta = tree_over(with, &mut a);
    assert_eq!(names(&a), ["NAMESD.ELF"], "the console waits for the service it calls");
    let mut b = Refusing(World::default(), "LOGIND.ELF");
    let _tb = tree_over(without, &mut b);
    assert_eq!(names(&b), ["NAMESD.ELF", "LOGD.ELF", "TERMD.ELF", "SH.ELF"], "no service, nothing to wait for");
}
