// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The creation handlers call `families::creation_gate`. `install_policy` turns `[policy.NAME]` into Domain limits. A test of domain.rs alone would pass with no gate.
// **Canary.** `subtree-gate-canary` makes `creation_gate` allow everything: the handler tests go red (`the_creation_handlers_refuse_what_the_policy_forbids`).

use super::harness::serial;
use crate::ipc_handlers::*;
use azos_abi::error::Status;
use azos_abi::syscall_nr::SHM_CREATE_CLONE;
use azos_decision::{Rule, Verdict};
use azos_sched::domain::{self, Create, Key};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Once;

/// The task-pool slot the callers here are bound to; no other file binds it.
const SLOT: usize = 45;

static NEXT_TID: AtomicU32 = AtomicU32::new(0x7840_0001);
fn fresh_tid() -> u32 {
    NEXT_TID.fetch_add(1, Ordering::SeqCst)
}

fn eacces() -> i64 {
    Status::Denied.to_syscall_ret()
}

const SCHED: &str = "[class.best_effort]\ncpu_budget_min_pct = 5\npolicy = \"fair\"\n";

/// Also the motor tests' topology (`motor_guards`): wheel 0 has a device row
/// with a ring-3 driver whose call budget is 900 us, a commit time, a
/// `brake` safe state (which the kernel cannot drive lock-free) and a `stop`
/// inverse; wheel 1 has none.
///
/// Four rows: `JOBS.ELF` holds a `self` row (no ports) and a `subtree` row (no
/// endpoints), so both are narrowed together on it; `CAPPED.ELF` holds a
/// `subtree` ceiling of 4 pages; `PLAIN.ELF` holds none.
///
/// And the spawn hand-off's (`spawn_handoff_tests`): `HOSRV.ELF` serves
/// `endpoint.ho_term`, `HOJOB.ELF` receives it, and `HOOTHER.ELF` serves
/// `endpoint.ho_other`, which nobody receives; `HODIR.ELF` may be lent a directory
/// (`receives_dir`, `subdir_caps`). And the lookup by name's
/// (`named_cap_tests`): `HOGATE` grants call rights with the same rights on
/// `endpoint.ho_login` and `endpoint.ho_term`. `HOGATE` is a kernel row (no
/// `.ELF` name) on purpose: it holds `transfer` on endpoints it does not serve,
/// which the neverallow rule `endpoint-grant-transfer-server-only` refuses a
/// ring-3 row, and the lookup under test does not depend on the row's ring. It serves `endpoint.names`.
/// `SENSE.ELF` holds one I2C device, which `[sensor.power]` describes.
/// `FKROW.ELF` and `FKWEAK.ELF` hold a grant of each kind a row narrows (`foreign_fork_tests`).
/// `SECRET.ELF` is `nodump` and of trust class 7, for the exec tests below, and `autorun` is what the autorun loader joins to an
/// image's own row.
/// Pins 50 and 52 and PWM channel 3 are marked as actuators (`device_guards`).
/// `POWER.ELF` may turn the machine off, and `BATTD.ELF` may only look (`power_guards`).
/// And the clock's TAI-UTC table (`clock_guards`).
const CAPS: &str = "format = 1\n\
[peer.gateway]\nnodes = [23]\nnoise_pk = [\"1717171717171717171717171717171717171717171717171717171717171717\"]\n\
[task.JOBS.ELF]\ncaps = []\n\
[task.CAPPED.ELF]\ncaps = []\n\
[task.PLAIN.ELF]\ncaps = []\n\
[task.FLIGHT.ELF]\nperiod_us = 10000\nstale_after_us = 50000\nsafe_op = \"Safe\"\ncaps = [\n  { kind = \"endpoint\", target = \"i2c.1.0x50\", perm = \"w\", class = \"actuator\" },\n  { kind = \"endpoint\", target = \"i2c.2.0x52\", perm = \"w\", class = \"actuator\" },\n]\n\
[task.MOTORDRV.ELF]\ncaps = []\nplace = \"ring3\"\ncall_budget_us = 900\n\
[task.HOSRV.ELF]\ncaps = [\n  { kind = \"endpoint\", target = \"endpoint.ho_term\", perm = \"rw\", transfer = true },\n]\n\
[task.HOOTHER.ELF]\ncaps = [\n  { kind = \"endpoint\", target = \"endpoint.ho_other\", perm = \"r\" },\n]\n\
[task.HOJOB.ELF]\nreceives = [\"ho_term\"]\ncaps = []\n\
[task.HODIR.ELF]\nreceives_dir = true\ncaps = []\n\
[task.HOGATE]\ncaps = [\n  { kind = \"endpoint\", target = \"endpoint.ho_login\", perm = \"w\", transfer = true },\n  { kind = \"endpoint\", target = \"endpoint.ho_term\", perm = \"w\", transfer = true },\n  { kind = \"endpoint\", target = \"endpoint.names\", perm = \"rw\" },\n]\n\
[task.SENSE.ELF]\ncaps = [\n  { kind = \"endpoint\", target = \"i2c.1.0x40\", perm = \"rw\" },\n]\n\
[sensor.power]\ncompatible = \"ti,ina219\"\nbus = 1\naddr = \"0x40\"\nshunt_uohm = 10000\nmax_current_ma = 32000\n\
[task.SECRET.ELF]\nnodump = true\ntrust_class = 7\ncaps = []\n\
[task.FKROW.ELF]\nimports = [\"ho_term\"]\ncaps = [\n  { kind = \"net\", target = \"connect>10.0.2.0/24:443+listen:8080-8090\", perm = \"rw\" },\n  { kind = \"node\", target = \"/fat\", perm = \"lr\" },\n  { kind = \"endpoint\", target = \"linkkey\", perm = \"r\", ops = 4 },\n  { kind = \"endpoint\", target = \"endpoint.packages\", perm = \"w\" },\n  { kind = \"endpoint\", target = \"endpoint.infer\", perm = \"w\" },\n  { kind = \"endpoint\", target = \"endpoint.login\", perm = \"w\" },\n]\n\
[task.FKWEAK.ELF]\ncaps = [\n  { kind = \"net\", target = \"listen:8080\", perm = \"rw\" },\n  { kind = \"node\", target = \"/fat\", perm = \"lracwd\" },\n]\n\
[device.motor.0]\nmatch = \"dt:azos,motor0\"\ndriver = \"MOTORDRV.ELF\"\nsafe_state = \"brake\"\ncommit_ns = 400000\ncompensate = \"stop\"\n\
[device.gpio.50]\nmatch = \"dt:azos,valve\"\nsafe_state = \"low\"\n\
[device.gpio.52]\nmatch = \"dt:azos,brake\"\nsafe_state = \"high\"\n\
[device.pwm.3]\nmatch = \"dt:azos,servo\"\nsafe_state = \"low\"\n\
[task.autorun]\nnodump = true\nsecurity_boundary = true\ntime_protection = true\ncaps = []\n\
[task.POWER.ELF]\ncaps = [\n  { kind = \"endpoint\", target = \"power\", perm = \"rw\" },\n  { kind = \"endpoint\", target = \"energypolicy\", perm = \"rw\" },\n]\n\
[task.BATTD.ELF]\ncaps = [\n  { kind = \"endpoint\", target = \"power\", perm = \"r\" },\n  { kind = \"endpoint\", target = \"energypolicy\", perm = \"rw\" },\n]\n\
[task.KEYIN.ELF]\ncaps = [\n  { kind = \"endpoint\", target = \"keys\", perm = \"rw\", ops = 32768 },\n]\n\
[policy.autorunself]\ndomain = \"autorun\"\ncreate_ports = false\n\
[policy.jobsself]\ndomain = \"JOBS.ELF\"\ncreate_ports = false\n\
[policy.jobstree]\ndomain = \"JOBS.ELF\"\nscope = \"subtree\"\ncreate_endpoints = false\n\
[policy.capped]\ndomain = \"CAPPED.ELF\"\nscope = \"subtree\"\nmemobj_max_pages = 4\n\
[clock]\nleaps = [\"1435708800:36\", \"1483228800:37\"]\n";

/// Install the topology above, once for the process (the slot is write-once).
pub(super) fn topology() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        azos_topology::init_with(|t| {
            azos_topology::parse_sched(SCHED.as_bytes(), t).expect("SCHED");
            let mut versioned = format!("format = \"1.{}\"\n{}", azos_topology::parser::CAPS_FORMAT_MINOR, &CAPS["format = 1\n".len()..]);
            if azos_limits::SCHED_DOMAIN_SHARE {
                versioned = versioned.replace("[task.autorun]\n", "[task.autorun]\ncpu_weight = 40\n");
            }
            azos_topology::parse_caps(versioned.leak().as_bytes(), t).expect("CAPS");
        })
        .expect("the test topology is admitted");
    });
}

/// What a test made: Domains, and the tasks that created ports and MemObjs in
/// them. Dropped when the test is done (a panic included): the tasks' ports,
/// MemObjs and capabilities go, the Domains end in reverse order, so the next
/// test finds the tables whole.
#[derive(Default)]
struct Scene {
    doms: Vec<Key>,
    tids: Vec<u32>,
}

impl Scene {
    fn root(&mut self) -> Key {
        let k = domain::create().expect("a free Domain slot");
        self.doms.push(k);
        k
    }
    fn child(&mut self, parent: Key) -> Key {
        let k = domain::create_child(parent).expect("a free Domain slot");
        self.doms.push(k);
        k
    }

    /// Make a fresh task the calling one: a ring-3 task with an empty
    /// capability table, in the Domain `dom` (`None`: in no Domain, as a
    /// kernel task).
    fn task_in(&mut self, dom: Option<Key>) {
        // The task before leaves the one slot they share: its exit hook runs
        // while it still holds the slot, and gives its Domain's objects back.
        if let Some(&prev) = self.tids.last() {
            azos_ipc::memobj::memobj_release_all(prev);
        }
        let tid = fresh_tid();
        self.tids.push(tid);
        ipc_task_pool::shim_bind(tid, SLOT);
        azos_caps::cap_store::reset(tid);
        azos_sched::set_current_user_pt(0xBAD0_0000);
        azos_sched::set_current_task_tid(tid);
        azos_sched::set_current_proc_tid(tid);
        match dom {
            Some(k) => azos_sched::shim_bind_domain(tid, k),
            None => azos_sched::shim_unbind_domains(),
        }
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        azos_sched::set_current_user_pt(0);
        azos_sched::set_current_task_tid(0);
        azos_sched::set_current_proc_tid(0);
        // The exit hook runs while the task is still in its Domain: the objects
        // are the Domain's, found through the live task.
        for &t in &self.tids {
            azos_ipc::memobj::memobj_release_all(t);
        }
        azos_sched::shim_unbind_domains();
        for &t in &self.tids {
            azos_ipc::port::port_release_all(t);
            azos_caps::cap_store::reset(t);
        }
        for &k in self.doms.iter().rev() {
            domain::leave(k);
        }
    }
}

/// The `subtree-policy` records written for the Domain `subject`, oldest first.
fn records_for(subject: Key) -> Vec<azos_decision::Record> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == Rule::SubtreePolicy as u8 && r.subject == subject {
            v.push(*r);
        }
    });
    v
}

/// What `Domain` `d` is refused when it asks for `what`: the depth of the
/// Domain whose words refused it, and whose they are.
fn refused(d: Key, what: Create) -> Option<(u8, Key)> {
    domain::refusal(d, what).map(|r| (r.depth, r.policy))
}

#[test]
fn the_ring_is_live_in_this_suite() {
    // The ring is process-global and the count is read before and after: a
    // record written by a test running beside this one moved it by 2 (5 runs
    // of 1000 failed here).
    let _g = serial();
    let before = azos_decision::total();
    azos_decision::record(Rule::SubtreePolicy, Verdict::Refuse, 0xD0_0001, [0; 3]);
    assert_eq!(azos_decision::total(), before + 1, "decision `on` is not enabled: the record tests would be vacuous");
}

/// **The rows of a task row become the limits of its Domain: a `self` row binds
/// that Domain only, a `subtree` row binds it and every Domain beneath it, and
/// the rows of one task row are narrowed together.** `JOBS.ELF` forbids ports to
/// itself and endpoints to itself and below.
///
/// **Canary.** Install a `self` row as a `subtree` one: the child is refused
/// ports. Drop the `subtree` row: the child is allowed endpoints. Install
/// nothing: every line that expects a refusal fails.
#[test]
fn install_policy_binds_the_rows_of_a_task_row_with_their_reach() {
    let _g = serial();
    topology();
    let mut doms = Scene::default();

    let jobs = doms.root();
    crate::families::install_policy(jobs, "JOBS.ELF");
    let kid = doms.child(jobs);
    let grandkid = doms.child(kid);
    assert_eq!(refused(jobs, Create::Port), Some((0, jobs)), "its own `self` row");
    assert_eq!(refused(jobs, Create::Endpoint), Some((0, jobs)), "its `subtree` row binds it too");
    assert_eq!(refused(jobs, Create::MemObj(1 << 20)), None, "nothing says a word on MemObjs");
    assert_eq!(refused(kid, Create::Endpoint), Some((1, jobs)), "the `subtree` row, one level down");
    assert_eq!(refused(grandkid, Create::Endpoint), Some((2, jobs)), "and two");
    assert_eq!(refused(kid, Create::Port), None, "a `self` row does not reach a child");
    assert_eq!(refused(grandkid, Create::Port), None);

    let capped = doms.root();
    crate::families::install_policy(capped, "CAPPED.ELF");
    let under = doms.child(capped);
    for d in [capped, under] {
        assert_eq!(refused(d, Create::MemObj(4)), None, "at the ceiling");
        assert!(refused(d, Create::MemObj(5)).is_some(), "above it");
        assert!(refused(d, Create::MemObj(u32::MAX)).is_some(), "a size that is not stated");
        assert_eq!(refused(d, Create::Endpoint), None);
        assert_eq!(refused(d, Create::Port), None);
    }

    // A row nothing refers to, and a name no row has, bind nothing.
    for row in ["PLAIN.ELF", "NOSUCH.ELF", ""] {
        let d = doms.root();
        crate::families::install_policy(d, row);
        for what in [Create::Endpoint, Create::Port, Create::MemObj(u32::MAX)] {
            assert_eq!(refused(d, what), None, "row {row:?}");
        }
    }
}

/// **A new image replaces what the previous one's rows bound, and nothing an
/// ancestor or the floor imposes.** `install_policy` on a Domain that already
/// has rows (a Linux `execve` into another row is that) leaves it bound by
/// the new row only; its parent's `subtree` row and the limits folded into its
/// floor stay.
///
/// **Canary.** Make `set_policy` keep the old words: the replaced `self` row
/// still refuses ports. Make it clear the floor too: the orphaned Domain is
/// allowed endpoints after the second install.
#[test]
fn a_second_install_replaces_its_own_rows_but_not_an_ancestors_or_the_floor() {
    let _g = serial();
    topology();
    let mut doms = Scene::default();

    let jobs = doms.root();
    crate::families::install_policy(jobs, "JOBS.ELF");
    let c = doms.child(jobs);
    crate::families::install_policy(c, "JOBS.ELF");
    assert_eq!(refused(c, Create::Port), Some((0, c)), "bound by its own `self` row");
    crate::families::install_policy(c, "CAPPED.ELF");
    assert_eq!(refused(c, Create::Port), None, "the old image's `self` row is gone");
    assert!(refused(c, Create::MemObj(5)).is_some(), "the new image's row binds");
    assert_eq!(refused(c, Create::Endpoint), Some((1, jobs)), "the parent's `subtree` row still does");
    crate::families::install_policy(c, "PLAIN.ELF");
    assert_eq!(refused(c, Create::MemObj(5)), None, "a row-less image is bound by its ancestors only");
    assert_eq!(refused(c, Create::Endpoint), Some((1, jobs)));

    // A parent that ends folds its words into its children's floor.
    let top = doms.root();
    crate::families::install_policy(top, "JOBS.ELF");
    let orphan = doms.child(top);
    assert!(domain::leave(top), "the parent ends");
    assert_eq!(domain::info(orphan).unwrap().parent, domain::NONE, "precondition: the floor is all that binds");
    assert!(refused(orphan, Create::Endpoint).is_some(), "the floor holds the ended parent's row");
    crate::families::install_policy(orphan, "PLAIN.ELF");
    assert!(refused(orphan, Create::Endpoint).is_some(), "a new image does not shed the floor");
}

/// An exec into a `nodump` row from a plain Domain: the Domain takes the mark, the measurement and the class, and keeps the mark
/// when the next image's row does not say it.
#[test]
fn exec_marks_nodump_domain() {
    let _g = serial();
    topology();
    let mut doms = Scene::default();
    let d = doms.root();
    doms.task_in(Some(d));
    let tid = azos_sched::current_task_tid();

    crate::families::install_image(tid, "PLAIN.ELF", &[1; 32]);
    assert!(!domain::no_dump(d), "precondition: a plain Domain dumps");
    assert!(!crate::families::same_trust(d, "SECRET.ELF"), "another class");
    assert_eq!(crate::families::exec_keeps_trust(d, "SECRET.ELF"), !azos_limits::PREDICTOR_BARRIER_TRUST);

    crate::families::install_exec(tid, "SECRET.ELF", &[2; 32]);
    assert!(domain::no_dump(d));
    assert_eq!(domain::measurement(d), Some([2; 32]), "a node key is the running image's");
    assert_eq!(domain::trust_of(d), 7);
    assert!(crate::families::exec_keeps_trust(d, "SECRET.ELF"));
    assert!(domain::no_dump(doms.child(d)), "its children are born with it");

    crate::families::install_exec(tid, "PLAIN.ELF", &[3; 32]);
    assert!(domain::no_dump(d), "nothing clears it");
}

/// A parent with a subtree row execs into a row without one: its live child is still refused, by the handler too.
#[test]
fn exec_keeps_live_child_bound() {
    let _g = serial();
    topology();
    let mut doms = Scene::default();
    let jobs = doms.root();
    doms.task_in(Some(jobs));
    let tid = azos_sched::current_task_tid();
    crate::families::install_image(tid, "JOBS.ELF", &[6; 32]);
    let kid = doms.child(jobs);
    crate::families::install_exec(tid, "PLAIN.ELF", &[7; 32]);
    assert!(sys_endpoint_create_typed() > 0, "its new row says nothing of endpoints");
    assert_eq!(refused(kid, Create::Endpoint), Some((0, kid)));
    doms.task_in(Some(kid));
    assert_eq!(sys_endpoint_create_typed(), eacces());
}

/// The autorun image runs under two rows, `autorun`'s capabilities and its own row's budget, and either one binds its Domain.
/// Mutant `autorun-row-ignored`.
#[test]
fn autorun_joins_both_rows() {
    let _g = serial();
    topology();
    let mut doms = Scene::default();
    let d = doms.root();
    doms.task_in(Some(d));
    crate::families::install_autorun(azos_sched::current_task_tid(), "CAPPED.ELF", &[8; 32]);
    assert!(refused(d, Create::MemObj(5)).is_some(), "its own row's");
    assert_eq!(refused(d, Create::Port), Some((0, d)), "the `autorun` row's");
    assert!(domain::no_dump(d));
    assert_eq!(domain::measurement(d), Some([8; 32]));
    let protects = azos_limits::TIME_PROTECTION || azos_limits::PREDICTOR_BARRIER_OPT_IN;
    assert_eq!(domain::tp_group(d), if protects { d } else { domain::NONE });
    // Mutant `autorun-share-ignored`.
    let weight = domain::share_of(d).map(domain::cpu_share::weight_of);
    assert_eq!(weight, azos_limits::SCHED_DOMAIN_SHARE.then_some(40), "no more CPU than the `autorun` row's");

    let plain = doms.root();
    doms.task_in(Some(plain));
    crate::families::install_autorun(azos_sched::current_task_tid(), "SECRET.ELF", &[8; 32]);
    assert_eq!(domain::trust_of(plain), 7, "the class is the image's own");
}

/// An exec stays in the CPU share it runs in, into its own row and into one that declares none. Mutant `exec-takes-row-share`.
#[test]
fn exec_keeps_share() {
    let _g = serial();
    topology();
    let mut doms = Scene::default();
    let jobs = doms.root();
    crate::families::install_policy(jobs, "JOBS.ELF");
    let kid = doms.child(jobs);
    doms.task_in(Some(kid));
    let tid = azos_sched::current_task_tid();
    assert_eq!(refused(kid, Create::Port), None, "precondition: a `self` row does not reach a child");

    let own = domain::set_cpu_weight(kid, 50).then(|| domain::share_of(kid)).flatten();
    crate::families::install_exec(tid, "JOBS.ELF", &[4; 32]);
    assert_eq!(refused(kid, Create::Port), Some((0, kid)), "it runs the row's image");
    assert_eq!(domain::share_of(kid), own);
    if azos_limits::SCHED_DOMAIN_SHARE {
        assert!(own.is_some(), "precondition: a share of its own");
        crate::families::install_exec(tid, "PLAIN.ELF", &[5; 32]);
        assert_eq!(domain::share_of(kid), own, "a row that declares none is no way out of one");
        crate::families::install_image(tid, "PLAIN.ELF", &[5; 32]);
        assert_eq!(domain::share_of(kid), None, "a spawn's Domain starts with its row's");
    }
}

/// **The three creation handlers answer `Denied` when the calling task's
/// Domain, or an ancestor's `subtree` row, forbids the creation, and create it
/// otherwise.** A handler without the gate passes every other test of the
/// policy; this is the one that fails it.
///
/// `JOBS.ELF`: no ports for itself, no endpoints for it and below. `CAPPED.ELF`:
/// no MemObj above 4 pages for it and below, a clone that does not say its size
/// asked as the largest. A task in no Domain (a kernel task) is never refused.
///
/// **Canary.** `subtree-gate-canary` (`creation_gate` allows all): every
/// refusal line reads a capability handle.
#[test]
fn the_creation_handlers_refuse_what_the_policy_forbids() {
    let _g = serial();
    topology();
    let mut doms = Scene::default();

    // Endpoints and ports.
    let jobs = doms.root();
    crate::families::install_policy(jobs, "JOBS.ELF");
    let kid = doms.child(jobs);

    doms.task_in(Some(jobs));
    assert_eq!(sys_port_create_typed(), eacces(), "the `self` row, at the Domain itself");
    assert_eq!(sys_endpoint_create_typed(), eacces(), "the `subtree` row binds the Domain itself");

    doms.task_in(Some(kid));
    assert!(sys_port_create_typed() > 0, "a child is not bound by the parent's `self` row");
    assert_eq!(sys_endpoint_create_typed(), eacces(), "a child is by its `subtree` row");

    doms.task_in(None);
    assert!(sys_port_create_typed() > 0, "a task in no Domain");
    assert!(sys_endpoint_create_typed() > 0, "a task in no Domain");

    // MemObjs.
    let capped = doms.root();
    crate::families::install_policy(capped, "CAPPED.ELF");
    let under = doms.child(capped);
    for (label, dom) in [("the Domain", capped), ("a child", under)] {
        doms.task_in(Some(dom));
        let small = sys_shm_create_typed(2, 1, 0);
        assert!(small > 0, "{label}: 2 pages, {small}");
        assert!(sys_shm_create_typed(4, 1, 0) > 0, "{label}: at the ceiling");
        assert_eq!(sys_shm_create_typed(5, 1, 0), eacces(), "{label}: above it");
        let clone = |pages: u64| sys_shm_create_typed(pages, 1 | SHM_CREATE_CLONE, small as u64);
        assert_eq!(clone(0), eacces(), "{label}: a clone that does not state its size is the largest object");
        assert!(clone(2) > 0, "{label}: a clone that states a size within the ceiling");
    }
    doms.task_in(None);
    assert!(sys_shm_create_typed(64, 1, 0) > 0, "a task in no Domain is not capped");
}

/// **A refusal leaves a `subtree-policy` record naming the Domain whose limit
/// refused (`policy`), how far above the actor it is (`depth`) and the creation
/// (`action`); an allowed creation leaves none.**
///
/// **Canary.** Delete the `record` in `domain::check_create`: the refusal reads
/// no record. Record on every check: the allowed creation reads one.
#[test]
fn a_refused_creation_is_recorded_and_an_allowed_one_is_not() {
    let _g = serial();
    topology();
    let mut doms = Scene::default();

    let jobs = doms.root();
    crate::families::install_policy(jobs, "JOBS.ELF");
    let kid = doms.child(jobs);
    doms.task_in(Some(kid));

    assert!(sys_port_create_typed() > 0);
    assert!(records_for(kid).is_empty(), "an allowed creation is not a refusal");
    assert_eq!(sys_endpoint_create_typed(), eacces());
    let rs = records_for(kid);
    assert_eq!(rs.len(), 1, "one record per refusal");
    assert_eq!(rs[0].verdict, Verdict::Refuse as u8);
    assert_eq!(rs[0].n, [u64::from(jobs), 1, Create::Endpoint.action()], "whose limit, how far above, what");
}
