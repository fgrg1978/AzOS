// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The component manager's supervision tree: which components start, in which
//! order, and what happens to them and to the ones that depend on them when
//! one ends.
//!
//! Pure given a [`Host`] (spawn, stop, clock, record, failure contracts): no
//! syscall, no allocation, fixed tables. `tests/host/compmgr-tests` pulls this
//! file in with `#[path]`, so the code under test is the code `COMPMGR.ELF`
//! is built from.
//!
//! # Input: the plan
//!
//! The kernel publishes the signed topology rows the manager starts in an
//! introspection tree only its row is granted (`MemObj inspect.components`,
//! `components/`, `kernel/src/boot/inspect_views.rs`),
//! one directory per component, in the order to start them (the console
//! program last): its image, its `restart` key (`always`, `on-failure`, `no`),
//! the endpoints it serves and needs (comma lists, `-` for none), the
//! directory of the image when it is not `/fat` (an image an applied package
//! brought is in `/pkg/APPS`; the manager spawns `dir/image`), and whether
//! its image is on the volume. `main.rs` reads them into [`Row`]s.
//!
//! The plan is whole only when every component fit the tree: the kernel
//! writes `components/rows` last, and only then. A plan that is not
//! whole is [`EventKind::ViewRejected`] as a whole, and the rows read are
//! used: a component that is missing is not started, none is started with
//! a shorter `needs` list than its row's.
//!
//! `serves` are the endpoints the row holds the serving half of, `needs` the
//! endpoints it holds the calling half of or may import. There is no
//! `depends_on` key in the topology: **a dependency is a consequence of
//! authority.** A component depends on every listed component that serves an
//! endpoint it needs; a need nobody listed serves (the kernel serves it, or
//! the server is not started) is no dependency. The start order is the view's
//! order, moved only as far as the dependencies require (a stable
//! topological sort); components on a cycle cannot be ordered and are
//! [`EventKind::Blocked`], not started.
//!
//! # Lazy rows
//!
//! A `lazy` row (`start = "lazy"`) is [`State::Dormant`] after [`Tree::load`];
//! [`Tree::wake`] makes it `Wanted` and the next [`Tree::tick`] starts it. A
//! dependent does not wait for a dormant row (its call wakes it). A clean end
//! makes the row dormant again, whatever its `restart`; a failure is any
//! component's.
//!
//! # The tree
//!
//! One supervisor (the manager) over the components, like Erlang/OTP's
//! `one_for_one` and `rest_for_one` strategies, with two deliberate
//! differences: the restart intensity is counted **per component** (as the
//! kernel's supervisor it replaces counted it, and as systemd's
//! `StartLimitBurst` does), so one flapping service cannot spend the budget
//! of the others; and a restart is paced, each one after the first in a window
//! waiting `cooldown` after the previous one.
//!
//! * **Strategy, from the failure contract.** The contract is the strongest
//!   `#[on_failure(..)]` among the ops of the interfaces the component serves
//!   ([`Host::contract`]). A server that declares nothing promises nothing
//!   about its callers surviving it, so its dependents are restarted behind it
//!   ([`Strategy::RestForOne`]: stopped, and started again after it, in
//!   order). A declared `restart`, `degrade` or `safe_state` is that promise
//!   (callers ask again, are refused, or find the effect safe): only the
//!   component itself is restarted ([`Strategy::OneForOne`]).
//! * **`escalate` is not restarted here.** The failure is handed up; the
//!   manager is the root, so it records it ([`EventKind::Escalate`]), stops
//!   the component's dependents and leaves the component down. A
//!   `safe_state` failure is recorded ([`EventKind::SafeState`]) before the
//!   restart; driving the effect to its safe state is the device path's.
//! * **Whether a restart happens at all** is the row's `restart` key, as
//!   systemd's `Restart=`: `on-failure` restarts a failure (non-zero exit,
//!   a fault, a stop request, a spawn that was refused), not a clean exit;
//!   `always` restarts a clean exit too; `no` restarts nothing.
//! * **Intensity.** At most `burst` restarts within `interval` per component;
//!   the failure after that is final ([`EventKind::GiveUp`]): the component
//!   stays down, and so do the ones that depend on it ([`EventKind::Blocked`]).
//!   A restart older than the interval no longer counts.
//!
//! Every start, restart, clean end, give-up, escalation and refusal is one
//! [`Event`] given to [`Host::record`].

use azos_idl::OnFailure;

/// Components at once. At most 32: the dependency sets are one `u32` each.
pub const MAX_COMPONENTS: usize = 24;
/// Longest image name kept (an 8.3 name is 12).
pub const NAME_MAX: usize = 16;
/// Longest image directory kept (`/pkg/APPS` is 9).
pub const DIR_MAX: usize = 16;
/// Most arguments a row may carry: a Linux class server's module list, Kconfig
/// `LX_MODULES_PER_SERVER` entries of at most `MODULE_ARG_MAX` bytes, space
/// separated.
pub const ARGS_MAX: usize = azos_limits::LX_MODULES_PER_SERVER * (azos_abi::syscall_nr::MODULE_ARG_MAX + 1);
/// Largest `burst` an [`Intensity`] may name.
pub const BURST_MAX: usize = 16;

const _: () = assert!(MAX_COMPONENTS <= 32);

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

/// The restart limit, in nanoseconds.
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
    /// Its budget is spent, or it escalated. Final.
    Down,
    /// Cannot run: it is on a dependency cycle, or a component it depends on
    /// is down. Final.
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
}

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
    /// Start the image named `image`, found in `dir` (empty: `/fat`)
    /// (`SYS_SPAWN_EX`); its TID, or a negative errno. The row of the image
    /// grants everything the child holds: the manager passes no handle.
    ///
    /// `args` are the arguments the row carries, space separated, after the
    /// image's own name (empty: none): for a Linux driver server, the modules
    /// the kernel works out it loads.
    fn spawn(&mut self, dir: &[u8], image: &[u8], args: &[u8]) -> Result<u32, i32>;
    /// Ask the task `tid` to stop (`SYS_STOP`, forced).
    fn stop(&mut self, tid: u32);
    /// The monotonic clock, nanoseconds.
    fn now_ns(&mut self) -> u64;
    /// Write one record.
    fn record(&mut self, e: &Event<'_>);
    /// The failure contract of the interface served on `endpoint`: the
    /// strongest `#[on_failure(..)]` among its ops, `None` when it declares
    /// none or the endpoint is not one with an interface.
    fn contract(&mut self, endpoint: &[u8]) -> Option<OnFailure>;
}

#[derive(Clone, Copy)]
struct Comp {
    name: [u8; NAME_MAX],
    name_len: u8,
    dir: [u8; DIR_MAX],
    dir_len: u8,
    args: [u8; ARGS_MAX],
    args_len: u16,
    restart: Restart,
    /// A lazy row: dormant until woken, dormant again after a clean end.
    lazy: bool,
    strategy: Strategy,
    contract: Option<OnFailure>,
    /// Components this one waits for: bit `i` is component `i`.
    deps: u32,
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
    /// The earliest the next start may happen.
    not_before: u64,
    /// The failure that put it in `Wanted`, for the `Restart` record; and
    /// whether the next start is a restart.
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
            args: [0; ARGS_MAX],
            args_len: 0,
            restart: Restart::OnFailure,
            lazy: false,
            strategy: Strategy::OneForOne,
            contract: None,
            deps: 0,
            state: State::Wanted,
            tid: 0,
            dead: 0,
            window: [0; BURST_MAX],
            window_n: 0,
            not_before: 0,
            last_code: 0,
            restarting: false,
        }
    }

    fn name(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }
}

/// Which failure handling is more demanding: the one order, for merging the
/// contracts of the endpoints one component serves and of the ops of one
/// interface (`contracts::strongest`).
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
    /// The arguments to start it with, space separated (`modules` of the view).
    pub args: &'a [u8],
    /// The row is lazy (`lazy` of the view): started by [`Tree::wake`], not at load.
    pub lazy: bool,
}

/// A row that is a component: its restart key, or `None`.
fn valid(r: &Row<'_>) -> Option<Restart> {
    let restart = Restart::parse(r.restart)?;
    let dir_ok = r.dir.len() <= DIR_MAX && (r.dir.is_empty() || r.dir[0] == b'/');
    (!r.image.is_empty() && r.image.len() <= NAME_MAX && dir_ok && r.args.len() <= ARGS_MAX).then_some(restart)
}

/// The tree.
pub struct Tree {
    comps: [Comp; MAX_COMPONENTS],
    n: usize,
    /// Start order: indexes into `comps`, dependencies first.
    order: [u8; MAX_COMPONENTS],
    order_n: usize,
    intensity: Intensity,
}

impl Tree {
    /// An empty tree with the restart limit `intensity` (const: the manager
    /// keeps its tree in a static, not on a small stack).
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
            order: [0; MAX_COMPONENTS],
            order_n: 0,
            intensity: Intensity { burst, ..intensity },
        }
    }

    /// Fill the tree from the kernel's plan (`whole`: every component fit
    /// it). Rows that are not components, or past [`MAX_COMPONENTS`], are
    /// recorded and skipped; components on a dependency cycle are recorded and
    /// [`State::Blocked`]. Call once, on a tree from [`Self::new`].
    #[allow(unexpected_cfgs)]
    pub fn load(&mut self, rows: &[Row<'_>], whole: bool, host: &mut impl Host) {
        if !whole {
            host.record(&Event {
                kind: EventKind::ViewRejected, name: b"(plan cut: rows missing)", tid: 0, code: 0, attempt: 0,
            });
        }
        // Components, with their contracts; `kept[i]` the row of component i.
        let mut kept = [0usize; MAX_COMPONENTS];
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
            c.args[..r.args.len()].copy_from_slice(r.args);
            c.args_len = r.args.len() as u16;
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
        // Dependencies: a component waits for the listed servers of what it
        // needs.
        for i in 0..self.n {
            for need in split_list(rows[kept[i]].needs) {
                for k in 0..self.n {
                    if k != i && split_list(rows[kept[k]].serves).any(|s| s == need) {
                        self.comps[i].deps |= 1 << k;
                    }
                }
            }
        }
        // Stable topological order: the first component, in view order,
        // whose dependencies are all placed.
        let mut placed = 0u32;
        loop {
            let next = (0..self.n).find(|&j| placed & (1 << j) == 0 && self.comps[j].deps & !placed == 0);
            let Some(j) = next else { break };
            self.order[self.order_n] = j as u8;
            self.order_n += 1;
            placed |= 1 << j;
        }
        for j in 0..self.n {
            if placed & (1 << j) == 0 {
                self.comps[j].state = State::Blocked;
                let c = self.comps[j];
                host.record(&Event { kind: EventKind::Blocked, name: c.name(), tid: 0, code: 0, attempt: 0 });
            }
        }
    }

    /// Start every component that can start now, in order.
    pub fn start_all(&mut self, host: &mut impl Host) {
        self.reconcile(host);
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

    /// A call reached the lazy component `name`: start it at the next
    /// [`Self::tick`]. `false` unless it is a dormant lazy component.
    #[allow(unexpected_cfgs)]
    pub fn wake(&mut self, name: &[u8], host: &mut impl Host) -> bool {
        let now = host.now_ns();
        let Some(c) = self.comps[..self.n].iter_mut().find(|c| c.lazy && c.name() == name) else { return false };
        if c.state != State::Dormant || cfg!(feature = "compmgr-lazy-nowake-canary") {
            return false;
        }
        c.state = State::Wanted;
        c.not_before = now;
        let n = c.name;
        host.record(&Event { kind: EventKind::Wake, name: &n[..c.name_len as usize], tid: 0, code: 0, attempt: 0 });
        true
    }

    fn deps_satisfied(&self, c: &Comp) -> bool {
        (0..self.n).all(|d| {
            c.deps & (1 << d) == 0 || matches!(self.comps[d].state, State::Running | State::Exited | State::Dormant)
        })
    }

    /// The components that depend on `i`, directly or not.
    fn dependents_of(&self, i: usize) -> u32 {
        let mut set = 1u32 << i;
        loop {
            let mut more = set;
            for j in 0..self.n {
                if self.comps[j].deps & set != 0 {
                    more |= 1 << j;
                }
            }
            if more == set {
                return set & !(1 << i);
            }
            set = more;
        }
    }

    fn reconcile(&mut self, host: &mut impl Host) {
        let now = host.now_ns();
        for oi in 0..self.order_n {
            let i = self.order[oi] as usize;
            let c = self.comps[i];
            if c.state != State::Wanted || !self.deps_satisfied(&c) || now < c.not_before {
                continue;
            }
            self.launch(i, host);
        }
    }

    // The canary feature is the host suite's (`tests/host/compmgr-tests`); no crate
    // that ships declares it.
    #[allow(unexpected_cfgs)]
    fn launch(&mut self, i: usize, host: &mut impl Host) {
        let (name, dir, args) = (self.comps[i].name, self.comps[i].dir, self.comps[i].args);
        let name = &name[..self.comps[i].name_len as usize];
        // Gate canary: the arguments of the row are not passed.
        let args = if cfg!(feature = "compmgr-args-canary") { &[][..] } else { &args[..self.comps[i].args_len as usize] };
        match host.spawn(&dir[..self.comps[i].dir_len as usize], name, args) {
            Ok(tid) => {
                let c = &mut self.comps[i];
                c.tid = tid;
                c.state = State::Running;
                let kind = if c.restarting { EventKind::Restart } else { EventKind::Start };
                let ev = Event { kind, name, tid, code: c.last_code, attempt: c.window_n };
                c.restarting = false;
                host.record(&ev);
            }
            Err(rc) => {
                host.record(&Event { kind: EventKind::SpawnRefused, name, tid: 0, code: rc, attempt: self.comps[i].window_n });
                self.fail(i, rc, false, host);
            }
        }
    }

    /// A child of the manager ended with `code`. `false` when no component
    /// has that task.
    ///
    /// **Nothing is started here.** Call it for every child that has ended,
    /// then [`Self::tick`] once: a session's tasks end together (the shell
    /// hangs up and the terminal server ends with it), and a component started
    /// between their two reaps would be started behind a server that is
    /// already gone, only to be stopped, or to fail on its own and spend the
    /// restart budget of a crash that was not its own.
    #[allow(unexpected_cfgs)]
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
            // Stopped for a sibling's restart: comes back, no charge.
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
                } else if c.restart == Restart::No || (clean && c.restart == Restart::OnFailure) {
                    c.state = State::Exited;
                    let name = c.name;
                    let name = &name[..c.name_len as usize];
                    host.record(&Event { kind: EventKind::Exit, name, tid, code, attempt: c.window_n });
                } else {
                    self.fail(i, code, clean, host);
                }
            }
            // Its end was already decided.
            _ => {}
        }
        true
    }

    /// Decide what the end of component `i` means. `clean`: a clean exit of
    /// an `always` component, which no failure contract applies to.
    fn fail(&mut self, i: usize, code: i32, clean: bool, host: &mut impl Host) {
        let now = host.now_ns();
        let name = self.comps[i].name;
        let name = &name[..self.comps[i].name_len as usize];
        if !clean {
            match self.comps[i].contract {
                Some(OnFailure::Escalate) => {
                    host.record(&Event { kind: EventKind::Escalate, name, tid: self.comps[i].dead, code, attempt: self.comps[i].window_n });
                    self.comps[i].state = State::Down;
                    self.block_dependents(i, host);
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
        // Drop the restarts that left the window.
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
            self.block_dependents(i, host);
            return;
        }
        // Immediate when none came before in the window, else paced.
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

    /// `rest_for_one`: stop the running dependents of `i`; they start again
    /// behind it.
    fn stop_dependents(&mut self, i: usize, host: &mut impl Host) {
        let set = self.dependents_of(i);
        for j in 0..self.n {
            if set & (1 << j) == 0 {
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

    /// `i` is down for good: its dependents can never run.
    fn block_dependents(&mut self, i: usize, host: &mut impl Host) {
        let set = self.dependents_of(i);
        for j in 0..self.n {
            if set & (1 << j) == 0 {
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
            host.record(&Event { kind: EventKind::Blocked, name, tid: 0, code: 0, attempt: 0 });
        }
    }
}

/// What the host tests look at; the manager itself never needs it.
#[cfg(test)]
impl Tree {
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
