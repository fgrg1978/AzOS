// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The plan is whole only when the kernel has written `components/rows` last. A partial plan is [`EventKind::ViewRejected`].
//! A dependency is an endpoint one row needs and another serves. A cycle is [`EventKind::Blocked`].
//! A dormant row is not waited on. A clean end makes a lazy row dormant again, whatever its `restart`.
//! Intensity is per component. The first restart in a window is immediate. Later ones wait `cooldown`. A start that only waits for the last
//! life's share of a CPU is none.
//! A server that declares no failure contract restarts its dependents ([`Strategy::RestForOne`]). `escalate` is not restarted here.

use azos_idl::OnFailure;

/// Components at once (Kconfig `COMPMGR_MAX_COMPONENTS`, at most 256: `order` holds `u8` indexes).
pub const MAX_COMPONENTS: usize = azos_limits::COMPMGR_MAX_COMPONENTS;
/// Longest image name kept (an 8.3 name is 12).
pub const NAME_MAX: usize = azos_limits::TOPOLOGY_NAME_MAX;
/// Longest image directory kept (`/pkg/APPS` is 9).
pub const DIR_MAX: usize = 16;
/// Largest `burst` an [`Intensity`] may name.
pub const BURST_MAX: usize = 16;

/// Fallback for a child whose exit cannot be reported on the port.
const POLL_NS: u64 = 20_000_000;

pub fn sleep_deadline(now: u64, wake_at: Option<u64>, unwatched: bool) -> u64 {
    let deadline = wake_at.unwrap_or(u64::MAX).max(now);
    if unwatched || cfg!(feature = "compmgr-poll-canary") {
        deadline.min(now.saturating_add(POLL_NS))
    } else {
        deadline
    }
}

const _: () = assert!(MAX_COMPONENTS <= 256);

/// [`Host::spawn`]'s answer when the reservation will fit soon.
const AGAIN: i32 = -(azos_abi::error::Status::Again as i32);

/// 64-bit words of a [`Set`].
pub const WORDS: usize = MAX_COMPONENTS.div_ceil(64);

/// A set of component indexes, as wide as the table.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Set([u64; WORDS]);

impl Set {
    pub const EMPTY: Set = Set([0; WORDS]);

    fn slot(i: usize) -> Option<(usize, u64)> {
        (!cfg!(feature = "compmgr-mask32-canary") || i < 32).then_some((i / 64, 1 << (i % 64)))
    }

    pub fn insert(&mut self, i: usize) {
        if let Some((w, m)) = Set::slot(i) {
            self.0[w] |= m;
        }
    }

    fn remove(&mut self, i: usize) {
        if let Some((w, m)) = Set::slot(i) {
            self.0[w] &= !m;
        }
    }

    pub fn has(&self, i: usize) -> bool {
        Set::slot(i).is_some_and(|(w, m)| self.0[w] & m != 0)
    }

    fn within(&self, outer: &Set) -> bool {
        self.0.iter().zip(&outer.0).all(|(a, b)| a & !b == 0)
    }

    fn meets(&self, other: &Set) -> bool {
        self.0.iter().zip(&other.0).any(|(a, b)| a & b != 0)
    }
}

/// What ends of a component are restarted: the row's `restart` key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Restart {
    /// A failure is restarted, a clean exit is final.
    OnFailure,
    /// Every end is restarted, a clean exit included.
    Always,
    /// No end is restarted.
    No,
}

impl Restart {
    fn parse(w: &[u8]) -> Option<Restart> {
        match w {
            b"on-failure" => Some(Restart::OnFailure),
            b"always" => Some(Restart::Always),
            b"no" => Some(Restart::No),
            _ => None,
        }
    }
}

/// What a failure takes with it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Strategy {
    /// The failed component alone is restarted.
    OneForOne,
    /// The failed component is restarted and so is everything that depends
    /// on it, after it.
    RestForOne,
}

/// The restart limit. Durations are nanoseconds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Intensity {
    /// Restarts allowed within `interval`, 1..=[`BURST_MAX`] (clamped).
    pub burst: u8,
    /// The window restarts are counted in.
    pub interval_ns: u64,
    /// The pause between two restarts in one window.
    pub cooldown_ns: u64,
}

/// Where a component is in its life.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// Should run; not running yet (waiting for its dependencies or for the
    /// cooldown of a restart).
    Wanted,
    /// Its task is alive.
    Running,
    /// A lazy row waiting for a call to wake it ([`Tree::wake`]).
    Dormant,
    /// Stopped on purpose so it can start again behind a restarted
    /// dependency; becomes `Wanted` when its exit is seen. Not a failure.
    Stopping,
    /// Ended on purpose (clean exit under `on-failure`, any end under `no`).
    /// Final.
    Exited,
    /// Its budget is spent, it escalated, or it is lazy and ended for good. Final.
    Down,
    /// Cannot run: it is on a dependency cycle, or a component it depends on
    /// is down or never in the tree. Final.
    Blocked,
}

/// What the tree did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EventKind {
    /// First start: `tid` is the task.
    Start,
    /// A successor was started: `attempt` of the burst, `code` the failure it
    /// replaces.
    Restart,
    /// It ended on purpose and is not restarted: `code` its exit code.
    Exit,
    /// Its budget is spent: `attempt` restarts were granted, `code` the
    /// failure that was not restarted, `tid` the task that ended.
    GiveUp,
    /// Its failure contract is `escalate`: `code` the failure, handed up.
    Escalate,
    /// Its failure contract is `safe_state`: `code` the failure.
    SafeState,
    /// A running dependent was stopped (`tid`): its dependency is restarting
    /// (`rest_for_one`) or down.
    Stopped,
    /// It cannot run (see [`State::Blocked`]).
    Blocked,
    /// The spawn of its image failed with `code`; counted as a failure.
    SpawnRefused,
    /// A row of the plan was not a component and was skipped; or the plan
    /// was not whole.
    ViewRejected,
    /// A caller reached a dormant lazy row: it is started now.
    Wake,
    /// A lazy row ended cleanly and is dormant again: `code` its exit code.
    Dormant,
    /// The kernel will not start the row (`start = 0` of the view): it is not
    /// a component, and what needs it is blocked.
    Unstartable,
    /// A deferred row (`install = deferred`) whose image has not arrived: it is
    /// not a component yet, and only what needs it is blocked ([`BLOCKED_PENDING`]).
    Pending,
    /// The row has nothing to do on this boot. It is no fault, but what needs it is blocked.
    Unneeded,
}

/// The `code` of a [`EventKind::Blocked`] whose cause is a pending row.
pub const BLOCKED_PENDING: i32 = 1;

/// One record.
#[derive(Clone, Copy, Debug)]
pub struct Event<'a> {
    pub kind: EventKind,
    /// The component's image name (the row's, for `ViewRejected`).
    pub name: &'a [u8],
    pub tid: u32,
    pub code: i32,
    pub attempt: u8,
}

/// What the tree needs from its surroundings.
pub trait Host {
    /// Start `image` from `dir` (empty: `/fat`) with `SYS_SPAWN_EX`. Its TID,
    /// or the negated `Status`. The row of the image grants everything the child
    /// holds, so the manager passes no handle.
    fn spawn(&mut self, dir: &[u8], image: &[u8]) -> Result<u32, i32>;
    /// As [`Host::spawn`], from the file `path` the row declared (`image = "/path"`).
    /// A host that cannot start from a declared path refuses.
    fn spawn_path(&mut self, _path: &[u8], _image: &[u8]) -> Result<u32, i32> {
        Err(-(azos_abi::error::Status::Unsupported as i32))
    }
    /// Ask the task `tid` to stop (`SYS_STOP`, forced).
    fn stop(&mut self, tid: u32);
    /// The monotonic clock, nanoseconds.
    fn now_ns(&mut self) -> u64;
    /// Write one record.
    fn record(&mut self, e: &Event<'_>);
    /// Failure contract of the interface served on `endpoint`: the strongest
    /// `#[on_failure(..)]` among its ops. `None` when it declares none, or
    /// the endpoint is not one with an interface.
    fn contract(&mut self, endpoint: &[u8]) -> Option<OnFailure>;
}

#[derive(Clone, Copy)]
struct Comp {
    name: [u8; NAME_MAX],
    name_len: u8,
    dir: [u8; DIR_MAX],
    dir_len: u8,
    path: [u8; PATH_MAX],
    path_len: u8,
    restart: Restart,
    /// A lazy row: dormant until woken, dormant again after a clean end.
    lazy: bool,
    /// A call woke it while its task had not been seen to end. The kernel says so once.
    called: bool,
    strategy: Strategy,
    contract: Option<OnFailure>,
    /// Components this one waits for: bit `i` is component `i`.
    deps: Set,
    state: State,
    /// The task standing for it, 0 for none. Kept while `Blocked` or `Down`
    /// until its exit is seen.
    tid: u32,
    /// The task whose end was seen last, 0 for none: what a give-up or an
    /// escalation names (the kernel releases what it held for that task).
    dead: u32,
    /// When each restart still inside the interval was granted, oldest first.
    window: [u64; BURST_MAX],
    window_n: u8,
    not_before: u64,
    /// Since when its start waits for a share of the CPU ([`Tree::wait_for_share`]).
    waits_since: Option<u64>,
    /// The failure that put it in `Wanted`, for the `Restart` record.
    /// `restarting` is set when the next start is a restart.
    last_code: i32,
    restarting: bool,
}

impl Comp {
    const fn empty() -> Comp {
        Comp {
            name: [0; NAME_MAX],
            name_len: 0,
            dir: [0; DIR_MAX],
            dir_len: 0,
            path: [0; PATH_MAX],
            path_len: 0,
            restart: Restart::OnFailure,
            lazy: false,
            called: false,
            strategy: Strategy::OneForOne,
            contract: None,
            deps: Set::EMPTY,
            state: State::Wanted,
            tid: 0,
            dead: 0,
            window: [0; BURST_MAX],
            window_n: 0,
            not_before: 0,
            waits_since: None,
            last_code: 0,
            restarting: false,
        }
    }

    fn name(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }
}

/// Which failure handling is more demanding. One order, so the contracts of
/// the endpoints a component serves, and of the ops of one interface, can be
/// merged (`contracts::strongest`).
pub fn severity(f: OnFailure) -> u8 {
    match f {
        OnFailure::Degrade => 1,
        OnFailure::Restart => 2,
        OnFailure::SafeState => 3,
        OnFailure::Escalate => 4,
    }
}

fn split_list(w: &[u8]) -> impl Iterator<Item = &[u8]> {
    w.split(|&c| c == b',').filter(|e| !e.is_empty() && *e != b"-")
}

/// One row of the plan, as the kernel publishes it.
#[derive(Clone, Copy, Debug)]
pub struct Row<'a> {
    pub image: &'a [u8],
    /// The `restart` key.
    pub restart: &'a [u8],
    /// The endpoints it serves, a comma list (`-`: none).
    pub serves: &'a [u8],
    /// The endpoints it needs, a comma list (`-`: none).
    pub needs: &'a [u8],
    /// The directory of the image; empty for `/fat`.
    pub dir: &'a [u8],
    /// The row's declared image file (`image = "/path"`); empty: `dir` and `image`.
    pub path: &'a [u8],
    /// The row is lazy (`lazy` of the view): started by [`Tree::wake`], not at load.
    pub lazy: bool,
    /// `install = deferred`: when the kernel cannot start it, it waits for its image.
    pub deferred: bool,
    /// The kernel left it out because it has nothing to do on this boot.
    pub unneeded: bool,
}

/// The directory of a row with an empty `dir`.
pub const FAT_DIR: &[u8] = b"/fat";

/// The longest path built from a directory and an 8.3 image name, NUL included.
const RULE_PATH_MAX: usize = DIR_MAX + 1 + 12 + 1;

/// The longest spawn path, NUL included: a row's declared path or a directory and an image name.
pub const PATH_MAX: usize = if azos_limits::TOPOLOGY_IMAGE_PATH_MAX + 1 > RULE_PATH_MAX {
    azos_limits::TOPOLOGY_IMAGE_PATH_MAX + 1
} else {
    RULE_PATH_MAX
};

/// An absolute path with no empty, `.` or `..` component that fits [`PATH_MAX`].
fn declared_path_ok(p: &[u8]) -> bool {
    p.len() < PATH_MAX
        && p.first() == Some(&b'/')
        && p[1..].split(|&b| b == b'/').all(|c| !c.is_empty() && c != b"." && c != b"..")
}

/// A row that is a component: its restart key, or `None`.
fn valid(r: &Row<'_>) -> Option<Restart> {
    let restart = Restart::parse(r.restart)?;
    let dir_ok = r.dir.len() <= DIR_MAX && (r.dir.is_empty() || r.dir[0] == b'/');
    let file = if r.dir.is_empty() { FAT_DIR.len() } else { r.dir.len() } + 1 + r.image.len() + 1;
    let located = dir_ok && if r.path.is_empty() { file <= RULE_PATH_MAX } else { declared_path_ok(r.path) };
    (!r.image.is_empty() && located && r.image.len() <= NAME_MAX).then_some(restart)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Settled {
    pub started: usize,
    pub dormant: usize,
    pub blocked: usize,
    pub unstartable: usize,
    /// Deferred rows still waiting for their image.
    pub pending: usize,
    /// Rows with nothing to do on this boot.
    pub unneeded: usize,
    pub of: usize,
}

/// The tree.
pub struct Tree {
    comps: [Comp; MAX_COMPONENTS],
    n: usize,
    whole: bool,
    listed: usize,
    pending: usize,
    unneeded: usize,
    /// Start order: indexes into `comps`, dependencies first.
    order: [u8; MAX_COMPONENTS],
    order_n: usize,
    intensity: Intensity,
}

impl Tree {
    /// An empty tree with the restart limit `intensity`. Const, because the
    /// manager keeps its tree in a static, off a small stack.
    pub const fn new(intensity: Intensity) -> Tree {
        let burst = if intensity.burst < 1 {
            1
        } else if intensity.burst as usize > BURST_MAX {
            BURST_MAX as u8
        } else {
            intensity.burst
        };
        Tree {
            comps: [Comp::empty(); MAX_COMPONENTS],
            n: 0,
            whole: false,
            listed: 0,
            pending: 0,
            unneeded: 0,
            order: [0; MAX_COMPONENTS],
            order_n: 0,
            intensity: Intensity { burst, ..intensity },
        }
    }

    /// Fill the tree from the kernel's plan. `whole` means every component fit.
    /// `rows` are the ones it can start, `unstartable` the ones it will not.
    /// A row that is not a component, an unstartable row, or a row past
    /// [`MAX_COMPONENTS`] is recorded and skipped. A component on a dependency
    /// cycle, or one that needs what a skipped row serves, is recorded and
    /// [`State::Blocked`]. Call once, on a tree from [`Self::new`].
    pub fn load_with(&mut self, rows: &[Row<'_>], unstartable: &[Row<'_>], whole: bool, host: &mut impl Host) {
        self.whole = whole;
        self.listed = rows.len() + unstartable.len();
        if !whole {
            host.record(&Event {
                kind: EventKind::ViewRejected, name: b"(plan cut: rows missing)", tid: 0, code: 0, attempt: 0,
            });
        }
        // Components, with their contracts. `kept[i]` is the row of component i.
        let mut kept = [0usize; MAX_COMPONENTS];
        for r in unstartable {
            let shown = &r.image[..r.image.len().min(NAME_MAX)];
            let pending = r.deferred && !cfg!(feature = "compmgr-pending-hard-canary");
            let kind = if r.unneeded {
                self.unneeded += 1;
                EventKind::Unneeded
            } else if pending {
                self.pending += 1;
                EventKind::Pending
            } else {
                EventKind::Unstartable
            };
            host.record(&Event { kind, name: shown, tid: 0, code: 0, attempt: 0 });
        }
        for (k, r) in rows.iter().enumerate() {
            let Some(restart) = valid(r).filter(|_| self.n < MAX_COMPONENTS) else {
                let shown = &r.image[..r.image.len().min(NAME_MAX)];
                host.record(&Event { kind: EventKind::ViewRejected, name: shown, tid: 0, code: 0, attempt: 0 });
                continue;
            };
            let mut c = Comp::empty();
            c.name[..r.image.len()].copy_from_slice(r.image);
            c.name_len = r.image.len() as u8;
            c.dir[..r.dir.len()].copy_from_slice(r.dir);
            c.dir_len = r.dir.len() as u8;
            c.path[..r.path.len()].copy_from_slice(r.path);
            c.path_len = r.path.len() as u8;
            c.restart = restart;
            c.lazy = r.lazy;
            if r.lazy && !cfg!(feature = "compmgr-lazy-eager-canary") {
                c.state = State::Dormant;
            }
            for ep in split_list(r.serves) {
                if let Some(f) = host.contract(ep) {
                    if c.contract.map_or(true, |g| severity(f) > severity(g)) {
                        c.contract = Some(f);
                    }
                }
            }
            c.strategy = if c.contract.is_some() { Strategy::OneForOne } else { Strategy::RestForOne };
            kept[self.n] = k;
            self.comps[self.n] = c;
            self.n += 1;
        }
        // A component waits for the servers of what it needs. A need nobody
        // serves is a kernel-hosted endpoint. A need only a skipped row serves
        // can never be met.
        let serves = |r: &Row<'_>, need: &[u8]| split_list(r.serves).any(|s| s == need);
        let skipped = |k: usize| !kept[..self.n].contains(&k);
        let mut unmet = Set::EMPTY;
        let mut hard = Set::EMPTY;
        let pending = |r: &Row<'_>| r.deferred && !r.unneeded && !cfg!(feature = "compmgr-pending-hard-canary");
        for i in 0..self.n {
            for need in split_list(rows[kept[i]].needs) {
                let mut met = false;
                for k in 0..self.n {
                    if k != i && serves(&rows[kept[k]], need) {
                        self.comps[i].deps.insert(k);
                        met = true;
                    }
                }
                let refused = rows.iter().enumerate().any(|(k, r)| skipped(k) && serves(r, need));
                let down = unstartable.iter().any(|r| !pending(r) && serves(r, need));
                let waits = unstartable.iter().any(|r| pending(r) && serves(r, need));
                if !met && (refused || down || waits) {
                    unmet.insert(i);
                    if refused || down {
                        hard.insert(i);
                    }
                }
            }
        }
        // Stable topological order: the first component, in view order, whose
        // dependencies are all placed.
        let mut placed = Set::EMPTY;
        loop {
            let next = (0..self.n).find(|&j| !placed.has(j) && self.comps[j].deps.within(&placed));
            let Some(j) = next else { break };
            self.order[self.order_n] = j as u8;
            self.order_n += 1;
            placed.insert(j);
        }
        for j in 0..self.n {
            if !placed.has(j) || unmet.has(j) {
                self.comps[j].state = State::Blocked;
                let c = self.comps[j];
                let code = if unmet.has(j) && !hard.has(j) { BLOCKED_PENDING } else { 0 };
                host.record(&Event { kind: EventKind::Blocked, name: c.name(), tid: 0, code, attempt: 0 });
            }
        }
        for j in 0..self.n {
            if unmet.has(j) {
                let code = if hard.has(j) { 0 } else { BLOCKED_PENDING };
                self.block_dependents(j, code, host);
            }
        }
    }

    /// Start every component that can start now, in order.
    pub fn start_all(&mut self, host: &mut impl Host) {
        self.reconcile(host);
    }

    pub fn live_children(&self) -> usize {
        self.comps[..self.n].iter().filter(|c| c.tid != 0).count()
    }

    pub fn settled(&self) -> Option<Settled> {
        if !self.whole {
            return None;
        }
        let mut s = Settled {
            of: self.listed,
            unstartable: self.listed - self.n - self.pending - self.unneeded,
            pending: self.pending,
            unneeded: self.unneeded,
            ..Settled::default()
        };
        for c in &self.comps[..self.n] {
            match c.state {
                State::Wanted if self.deps_satisfied(c) => return None,
                State::Stopping => return None,
                State::Running | State::Exited => s.started += 1,
                State::Dormant => s.dormant += 1,
                State::Wanted | State::Blocked => s.blocked += 1,
                State::Down => s.unstartable += 1,
            }
        }
        Some(s)
    }

    /// The earliest time a component that is waiting only for its cooldown
    /// may start; `None` when none is.
    pub fn wake_at(&self) -> Option<u64> {
        let satisfied = |c: &Comp| self.deps_satisfied(c);
        self.comps[..self.n]
            .iter()
            .filter(|c| c.state == State::Wanted && satisfied(c))
            .map(|c| c.not_before)
            .min()
    }

    /// Start whatever is due. Call after the [`Self::on_exit`]s of one reap
    /// and when the clock reaches [`Self::wake_at`].
    pub fn tick(&mut self, host: &mut impl Host) {
        self.reconcile(host);
    }

    /// A call reached the lazy component `name`. Start it at the next
    /// [`Self::tick`]. `false` unless it is a dormant lazy component.
    /// One that still runs may be ending: its clean end starts it again.
    pub fn wake(&mut self, name: &[u8], host: &mut impl Host) -> bool {
        let Some(i) = self.comps[..self.n].iter().position(|c| c.lazy && c.name() == name) else { return false };
        match self.comps[i].state {
            State::Dormant if !cfg!(feature = "compmgr-lazy-nowake-canary") => {
                self.rouse(i, host);
                true
            }
            State::Running => {
                self.comps[i].called = true;
                false
            }
            _ => false,
        }
    }

    fn rouse(&mut self, i: usize, host: &mut impl Host) {
        let c = &mut self.comps[i];
        c.state = State::Wanted;
        c.not_before = host.now_ns();
        host.record(&Event { kind: EventKind::Wake, name: c.name(), tid: 0, code: 0, attempt: 0 });
    }

    fn deps_satisfied(&self, c: &Comp) -> bool {
        (0..self.n).all(|d| {
            !c.deps.has(d) || matches!(self.comps[d].state, State::Running | State::Exited | State::Dormant)
        })
    }

    /// The components that depend on `i`, directly or not.
    fn dependents_of(&self, i: usize) -> Set {
        let mut set = Set::EMPTY;
        set.insert(i);
        loop {
            let mut more = set;
            for j in 0..self.n {
                if self.comps[j].deps.meets(&set) {
                    more.insert(j);
                }
            }
            if more == set {
                set.remove(i);
                return set;
            }
            set = more;
        }
    }

    fn reconcile(&mut self, host: &mut impl Host) {
        let now = host.now_ns();
        for oi in 0..self.order_n {
            let i = self.order[oi] as usize;
            let c = self.comps[i];
            if c.state != State::Wanted {
                continue;
            }
            if !self.deps_satisfied(&c) {
                // Nobody asks for its share meanwhile.
                self.comps[i].waits_since = None;
                continue;
            }
            if now < c.not_before {
                continue;
            }
            self.launch(i, host);
        }
    }

    fn launch(&mut self, i: usize, host: &mut impl Host) {
        let (name, dir, path) = (self.comps[i].name, self.comps[i].dir, self.comps[i].path);
        let name = &name[..self.comps[i].name_len as usize];
        let path = &path[..self.comps[i].path_len as usize];
        let started = if path.is_empty() {
            host.spawn(&dir[..self.comps[i].dir_len as usize], name)
        } else {
            host.spawn_path(path, name)
        };
        match started {
            Ok(tid) => {
                let c = &mut self.comps[i];
                c.tid = tid;
                c.state = State::Running;
                c.called = false;
                let kind = if c.restarting { EventKind::Restart } else { EventKind::Start };
                let ev = Event { kind, name, tid, code: c.last_code, attempt: c.window_n };
                c.restarting = false;
                c.waits_since = None;
                host.record(&ev);
            }
            Err(AGAIN) if self.wait_for_share(i, host.now_ns()) => {}
            Err(rc) => {
                host.record(&Event { kind: EventKind::SpawnRefused, name, tid: 0, code: rc, attempt: self.comps[i].window_n });
                self.fail(i, rc, false, host);
            }
        }
    }

    /// The kernel refuses component `i`'s reservation only for what threads that are gone ran ahead of their rate. That is over within
    /// their period, so it is no failure: it is asked for again after as long as it has waited already. `false` once it has waited for a
    /// cooldown: a refusal like another then.
    fn wait_for_share(&mut self, i: usize, now: u64) -> bool {
        let (c, cooldown) = (&mut self.comps[i], self.intensity.cooldown_ns);
        let waited = now.saturating_sub(*c.waits_since.get_or_insert(now));
        if waited >= cooldown {
            return false;
        }
        c.not_before = now + waited.max(cooldown / 200).max(1).min(cooldown - waited);
        true
    }

    /// A child of the manager ended with `code`. `false` when no component
    /// has that task.
    ///
    /// Starts nothing. Call it for every child that has ended, then
    /// [`Self::tick`] once. A session's tasks end together (the shell hangs
    /// up and the terminal server ends with it). A component started between
    /// those two reaps would come up behind a server that is already gone,
    /// then be stopped, or fail on its own and spend restart budget on a
    /// crash that was not its own.
    pub fn on_exit(&mut self, tid: u32, code: i32, host: &mut impl Host) -> bool {
        if tid == 0 {
            return false;
        }
        let Some(i) = self.comps[..self.n].iter().position(|c| c.tid == tid) else { return false };
        let now = host.now_ns();
        let c = &mut self.comps[i];
        c.tid = 0;
        c.dead = tid;
        match c.state {
            // Stopped for a sibling's restart. It comes back, and this end
            // is not charged.
            State::Stopping => {
                c.state = State::Wanted;
                c.not_before = now;
            }
            State::Running => {
                let clean = code == 0;
                if c.lazy && clean && !cfg!(feature = "compmgr-lazy-final-canary") {
                    c.state = State::Dormant;
                    let name = c.name;
                    let name = &name[..c.name_len as usize];
                    host.record(&Event { kind: EventKind::Dormant, name, tid, code, attempt: c.window_n });
                    if c.called {
                        self.rouse(i, host);
                    }
                } else if c.restart == Restart::No || (clean && c.restart == Restart::OnFailure) {
                    // A lazy row that will not run again must not look up to its dependents.
                    let down = c.lazy;
                    c.state = if down { State::Down } else { State::Exited };
                    let name = c.name;
                    let name = &name[..c.name_len as usize];
                    host.record(&Event { kind: EventKind::Exit, name, tid, code, attempt: c.window_n });
                    if down {
                        self.block_dependents(i, 0, host);
                    }
                } else {
                    self.fail(i, code, clean, host);
                }
            }
            // Its end was already decided.
            _ => {}
        }
        true
    }

    /// What the end of component `i` means. `clean` is a clean exit of an
    /// `always` component, so no failure contract applies.
    fn fail(&mut self, i: usize, code: i32, clean: bool, host: &mut impl Host) {
        let now = host.now_ns();
        self.comps[i].waits_since = None;
        let name = self.comps[i].name;
        let name = &name[..self.comps[i].name_len as usize];
        if !clean {
            match self.comps[i].contract {
                Some(OnFailure::Escalate) => {
                    host.record(&Event { kind: EventKind::Escalate, name, tid: self.comps[i].dead, code, attempt: self.comps[i].window_n });
                    self.comps[i].state = State::Down;
                    self.block_dependents(i, 0, host);
                    return;
                }
                Some(OnFailure::SafeState) => {
                    host.record(&Event { kind: EventKind::SafeState, name, tid: 0, code, attempt: self.comps[i].window_n });
                }
                _ => {}
            }
        }
        let Intensity { burst, interval_ns, cooldown_ns } = self.intensity;
        let c = &mut self.comps[i];
        // Drop the restarts that have left the window.
        let mut kept = 0;
        for k in 0..c.window_n as usize {
            if now.wrapping_sub(c.window[k]) < interval_ns {
                c.window[kept] = c.window[k];
                kept += 1;
            }
        }
        c.window_n = kept as u8;
        if kept >= burst as usize {
            c.state = State::Down;
            host.record(&Event { kind: EventKind::GiveUp, name, tid: c.dead, code, attempt: c.window_n });
            self.block_dependents(i, 0, host);
            return;
        }
        // First one in the window runs now. Any later one waits out the cooldown.
        c.not_before = if kept == 0 { now } else { now.max(c.window[kept - 1].saturating_add(cooldown_ns)) };
        c.window[kept] = now;
        c.window_n += 1;
        c.last_code = code;
        c.restarting = true;
        c.state = State::Wanted;
        if c.strategy == Strategy::RestForOne {
            self.stop_dependents(i, host);
        }
    }

    /// `rest_for_one`: stop the running dependents of `i`. They start again
    /// behind it.
    fn stop_dependents(&mut self, i: usize, host: &mut impl Host) {
        let set = self.dependents_of(i);
        for j in 0..self.n {
            if !set.has(j) {
                continue;
            }
            let c = &mut self.comps[j];
            if c.state == State::Running {
                c.state = State::Stopping;
                c.restarting = true;
                c.last_code = 0;
                let name = c.name;
                let ev = Event { kind: EventKind::Stopped, name: &name[..c.name_len as usize], tid: c.tid, code: 0, attempt: 0 };
                host.stop(c.tid);
                host.record(&ev);
            }
        }
    }

    /// `i` is down for good, so its dependents can never run.
    fn block_dependents(&mut self, i: usize, code: i32, host: &mut impl Host) {
        let set = self.dependents_of(i);
        for j in 0..self.n {
            if !set.has(j) {
                continue;
            }
            let c = &mut self.comps[j];
            if matches!(c.state, State::Down | State::Blocked | State::Exited) {
                continue;
            }
            let was_running = c.state == State::Running || c.state == State::Stopping;
            let name = c.name;
            let name = &name[..c.name_len as usize];
            let tid = c.tid;
            c.state = State::Blocked;
            if was_running {
                host.stop(tid);
                host.record(&Event { kind: EventKind::Stopped, name, tid, code: 0, attempt: 0 });
            }
            host.record(&Event { kind: EventKind::Blocked, name, tid: 0, code, attempt: 0 });
        }
    }
}

/// What the host tests look at. The manager itself never needs it.
#[cfg(test)]
impl Tree {
    /// [`Self::load_with`] a plan whose every row the kernel can start.
    pub fn load(&mut self, rows: &[Row<'_>], whole: bool, host: &mut impl Host) {
        self.load_with(rows, &[], whole, host);
    }

    /// Components in the tree (including blocked ones).
    pub fn len(&self) -> usize {
        self.n
    }

    /// The state of the component named `name`.
    pub fn state_of(&self, name: &[u8]) -> Option<State> {
        self.comps[..self.n].iter().find(|c| c.name() == name).map(|c| c.state)
    }

    /// The strategy of the component named `name`.
    pub fn strategy_of(&self, name: &[u8]) -> Option<Strategy> {
        self.comps[..self.n].iter().find(|c| c.name() == name).map(|c| c.strategy)
    }

    /// The start order, as image names.
    pub fn order(&self) -> impl Iterator<Item = &[u8]> + '_ {
        self.order[..self.order_n].iter().map(move |&i| self.comps[i as usize].name())
    }
}
