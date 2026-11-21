// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `COMPMGR.ELF`: the AzOS component manager.
//!
//! The first ring-3 component, and the only supervisor of the rows that start:
//! every ring-3 component of the signed topology is its child, the ring-3 host
//! of a driver that moves between hosts (the buzzer) included. The placement
//! controller in the kernel (`kernel/src/buzzer.rs`) only routes calls between
//! such a driver's two hosts; it never starts or ends a ring-3 one, so the
//! manager's restart policy is the only one that applies to it.
//!
//! **The one remaining kernel supervision of a ring-3 image is this
//! manager's own:** a supervisor cannot supervise itself, and nothing in ring
//! 3 could restart it. The kernel starts it at boot, with the authority of
//! its row (`EXEC` on each image it starts, and `/tmp` read-write where it
//! makes each row's private scratch, `scratch.rs`),
//! and restarts it if it fails (`kernel/src/drv_supervisor.rs`).
//!
//! The manager reads the signed topology's startable rows from the kernel's
//! introspection tree (`components/` of the view region its row grants,
//! `MemObj inspect.components`: one map, then loads), starts each with `SYS_SPAWN_EX` (the child's
//! capabilities are those of its own row; the manager lends it no handle and
//! no environment, only the console on stdout and stderr, `request.rs`; it
//! dies with the manager), supervises
//! them as `tree.rs` says, and writes one line to the console for every
//! start, restart, clean end, give-up and refusal. The kernel keeps the
//! task-creation half; the decisions are `tree.rs`, pure and tested on the
//! host (`tests/host/compmgr-tests`).
//!
//! # Waiting
//!
//! A child's end is read with `domain::reap_any(0)`, which does not block and
//! answers the child's id, the tree's name for it. The loop
//! reaps every finished child, lets the tree start what is due **once, after
//! the whole reap** (a session's tasks end together, and the tree must know of
//! all of their ends before it starts any successor), and sleeps until the
//! next restart is due or [`POLL_NS`] has passed. A port source for
//! a child's exit would make the poll unnecessary.

#![no_std]
#![no_main]

mod contracts;
mod request;
mod scratch;
mod tree;

use azos_idl::OnFailure;
use azos_libsys as sys;
use core::fmt::Write as _;
use azos_inspect_lib::{str_in, u64_in, Error, Inspector, NodeId, Reader, Source, Str, Value};
use tree::{Event, EventKind, Host, Intensity, Row, Tree, ARGS_MAX, DIR_MAX, MAX_COMPONENTS, NAME_MAX};

/// How long the loop sleeps when no restart is due: the latency of noticing
/// a child's end.
const POLL_NS: u64 = 20_000_000;
/// The pause between two restarts of one component inside its window.
const COOLDOWN_NS: u64 = 1_000_000_000;
/// The exit code when the plan cannot be read (sysexits `EX_NOINPUT`); a
/// panic exits with 70.
const NO_VIEW_EXIT: i32 = 66;
/// A directory, "/", an 8.3 name and the NUL.
const PATH_MAX: usize = tree::DIR_MAX + 1 + 12 + 1;

/// A child the manager started: the tree's name for it, the handle to its
/// Domain, whether the port reports its end, its component's image name, and
/// whether it has ended. An ended child's handle is kept for the give-up that
/// may name it (also after a refused respawn) until its component starts again.
struct Child {
    tid: u32,
    handle: Option<sys::Cap<sys::targets::Domain>>,
    watched: bool,
    name: [u8; NAME_MAX],
    len: u8,
    ended: bool,
}

impl Child {
    const NONE: Child = Child { tid: 0, handle: None, watched: false, name: [0; NAME_MAX], len: 0, ended: false };

    fn of(&self, image: &[u8]) -> bool {
        self.handle.is_some() && self.name[..self.len as usize] == image[..image.len().min(NAME_MAX)]
    }
}

/// The manager's kernel: the Domain handle of each child it started, by the
/// id the tree names it with (`SYS_STOP` and the give-up take the handle).
struct Kernel {
    /// The children running, and each component's last one that ended.
    held: [Child; 2 * MAX_COMPONENTS],
    /// A port the children's ends are reported on (none, or no build that
    /// reports them): the loop sleeps on it, so an exit is seen when it
    /// happens and not at the next poll.
    port: Option<sys::Cap<sys::targets::Port>>,
    /// Children whose end the port was bound to report.
    watched: u32,
    /// The port also reports the wake of a lazy row (`PORT_SRC_LAZY`).
    lazy_bound: bool,
    /// Each row's private scratch, emptied before the row starts.
    scratch: scratch::List,
}

impl Kernel {
    const fn new() -> Self {
        Self { held: [const { Child::NONE }; 2 * MAX_COMPONENTS], port: None, watched: 0, lazy_bound: false, scratch: scratch::List::EMPTY }
    }

    /// Open the port the ends are reported on; without one the loop polls.
    fn open_port(&mut self) {
        self.port = sys::port::create().ok();
    }

    /// Have the kernel report the wake of a lazy row on the port.
    fn bind_lazy(&mut self) {
        self.lazy_bound = self
            .port
            .as_ref()
            .is_some_and(|p| sys::port::bind(p.as_ref(), sys::port::Source::Lazy, 0).is_ok());
    }

    /// Sleep until `until` (absolute, ns), or until a child's end or the wake
    /// of a lazy row is reported when any is watched. The lazy row that woke it.
    fn sleep_until(&mut self, until: u64) -> Option<u32> {
        if let (Some(port), true) = (&self.port, self.watched != 0 || self.lazy_bound) {
            if let Ok(ev) = sys::port::wait(port.as_ref(), until) {
                return ev.as_ref().and_then(sys::port::lazy_row);
            }
        }
        let _ = sys::time::sleep_until(until);
        None
    }

    /// Remember the handle of the child `tid` of the component `image`; a
    /// full table keeps none, and that child can be neither stopped nor given up.
    fn hold(&mut self, tid: u32, image: &[u8], handle: Option<sys::Cap<sys::targets::Domain>>) {
        let Some(handle) = handle else { return };
        let Some(slot) = self.held.iter_mut().find(|h| h.handle.is_none()) else { return };
        let watched = self
            .port
            .as_ref()
            .is_some_and(|p| sys::port::bind(p.as_ref(), sys::port::Source::Domain(handle.as_ref()), u64::from(tid)).is_ok());
        let len = image.len().min(NAME_MAX);
        *slot = Child { tid, handle: Some(handle), watched, name: [0; NAME_MAX], len: len as u8, ended: false };
        slot.name[..len].copy_from_slice(&image[..len]);
        self.watched += u32::from(watched);
    }

    /// The running child `tid`.
    fn running(&self, tid: u32) -> Option<&Child> {
        self.held.iter().find(|h| h.handle.is_some() && !h.ended && h.tid == tid)
    }

    /// The child `tid` ended: its handle is kept as its component's last
    /// ended child, in place of the one before.
    fn ended(&mut self, tid: u32) {
        let Some(i) = self.held.iter().position(|h| h.handle.is_some() && !h.ended && h.tid == tid) else { return };
        self.watched -= u32::from(self.held[i].watched);
        self.held[i].watched = false;
        self.held[i].ended = true;
        let (name, len) = (self.held[i].name, self.held[i].len as usize);
        for (j, h) in self.held.iter_mut().enumerate() {
            if j != i && h.ended && h.of(&name[..len]) {
                *h = Child::NONE;
            }
        }
    }

    /// Let go of the ended children of the component `image`: it started again.
    fn forget_ended(&mut self, image: &[u8]) {
        for h in self.held.iter_mut().filter(|h| h.ended && h.of(image)) {
            *h = Child::NONE;
        }
    }
}

/// One row of the plan, copied out of the tree.
#[derive(Clone, Copy)]
struct PlanRow {
    image: Str,
    restart: Str,
    serves: Str,
    needs: Str,
    dir: Str,
    modules: Args,
    /// The row's number in the topology: what a wake event names.
    row: u32,
    lazy: bool,
}

/// A row's arguments as the manager passes them: the `modules/<n>` strings of
/// its component, space separated.
#[derive(Clone, Copy)]
struct Args {
    b: [u8; ARGS_MAX],
    n: usize,
}

impl Args {
    const EMPTY: Args = Args { b: [0; ARGS_MAX], n: 0 };

    fn as_bytes(&self) -> &[u8] {
        &self.b[..self.n]
    }
}

/// The module list of the component at `dir`, or `None` when it is longer than
/// a server is handed (Kconfig `LX_MODULES_PER_SERVER`): such a row is not
/// started, rather than started with part of its list.
fn read_modules(r: &Reader<'_>, dir: NodeId) -> Result<Option<Args>, Error> {
    let mut a = Args::EMPTY;
    for i in 0..=azos_limits::LX_MODULES_PER_SERVER {
        let mut path = Line::new();
        path.put(b"modules/");
        path.num(i as i64);
        let Some(m) = str_in(r, dir, core::str::from_utf8(path.bytes()).unwrap_or(""))? else { return Ok(Some(a)) };
        let m = m.as_bytes();
        let sep = usize::from(a.n != 0);
        if i == azos_limits::LX_MODULES_PER_SERVER || a.n + sep + m.len() > ARGS_MAX {
            return Ok(None);
        }
        if sep == 1 {
            a.b[a.n] = b' ';
        }
        a.b[a.n + sep..a.n + sep + m.len()].copy_from_slice(m);
        a.n += sep + m.len();
    }
    Ok(Some(a))
}

/// The plan as read: its rows, and whether it was whole.
struct Plan {
    rows: [Option<PlanRow>; MAX_COMPONENTS],
    n: usize,
    whole: bool,
}

impl Plan {
    fn any_lazy(&self) -> bool {
        self.rows[..self.n].iter().flatten().any(|r| r.lazy)
    }
}

/// The startable components of the plan (`components/` of the view its row
/// grants, `MemObj inspect.components`), in order; `whole`
/// when `rows` says every component is there; and every row's private
/// scratch (`scratch/`). A view that cannot be mapped or read is no plan, not
/// an empty one: the error.
fn read_plan(plan: &mut Plan, scratch: &mut scratch::List) -> Result<(), NoPlan> {
    let public = sys::inspect_map(azos_abi::cap::SHM_INSPECT_COMPONENTS).map_err(NoPlan::Map)?;
    // SAFETY: the mapping lives as long as the task, read-only, and the kernel
    // writes the region only with aligned 64-bit stores.
    let mut view = unsafe { Inspector::from_mapped(public, None) }.map_err(NoPlan::Tree)?;
    view.with(Source::Public, |r| {
        plan.n = 0;
        plan.whole = false;
        if let Some(sd) = r.lookup("scratch")? {
            let mut k = 0usize;
            let mut err = None;
            r.children(sd, &mut |info, v| {
                if !matches!(v, Value::Dir) || err.is_some() || k == scratch.rows.len() {
                    return;
                }
                match (str_in(r, info.id, "image"), str_in(r, info.id, "path")) {
                    (Ok(Some(image)), Ok(Some(path))) => {
                        scratch.rows[k] = scratch::Scratch::new(image.as_bytes(), path.as_bytes());
                        k += usize::from(scratch.rows[k].is_some());
                    }
                    (Err(e), _) | (_, Err(e)) => err = Some(e),
                    _ => {}
                }
            })?;
            if let Some(e) = err {
                return Err(e);
            }
        }
        let Some(dir) = r.lookup("components")? else { return Ok(()) };
        let (mut listed, mut over, mut err) = (0u64, false, None);
        r.children(dir, &mut |info, v| {
            if !matches!(v, Value::Dir) || err.is_some() {
                return;
            }
            listed += 1;
            let row = (|| {
                if u64_in(r, info.id, "start")? != Some(1) {
                    return Ok(None);
                }
                let s = |p| str_in(r, info.id, p).map(|v| v.unwrap_or(Str::EMPTY));
                let Some(modules) = read_modules(r, info.id)? else {
                    let mut l = Line::new();
                    l.put(b"[compmgr] ");
                    l.put(s("image")?.as_bytes());
                    l.put(b": module list longer than LX_MODULES_PER_SERVER: not started\n");
                    let _ = sys::console_write(sys::STDOUT, l.bytes());
                    return Ok(None);
                };
                let lazy = u64_in(r, info.id, "lazy")? == Some(1);
                Ok(Some(PlanRow { image: s("image")?, restart: s("restart")?, serves: s("serves")?, needs: s("needs")?, dir: s("dir")?, modules, row: u64_in(r, info.id, "row")?.unwrap_or(0) as u32, lazy }))
            })();
            match row {
                Ok(Some(row)) if plan.n < MAX_COMPONENTS => {
                    plan.rows[plan.n] = Some(row);
                    plan.n += 1;
                }
                // Past the table: the tree records it as a row it skipped.
                Ok(Some(_)) => over = true,
                Ok(None) => {}
                Err(e) => err = Some(e),
            }
        })?;
        if let Some(e) = err {
            return Err(e);
        }
        plan.whole = !over && u64_in(r, dir, "rows")? == Some(listed);
        Ok(())
    })
    .map_err(NoPlan::Tree)
}

/// Why there is no plan: the view region was not mapped (the errno), or its
/// tree did not read.
enum NoPlan {
    Map(isize),
    Tree(Error),
}

const _: () = assert!(NAME_MAX <= 128 && DIR_MAX <= 128);
// The longest module list, after the image's name, is one spawn's arguments.
const _: () = assert!(
    NAME_MAX + 1 + ARGS_MAX <= azos_abi::ushell::SPAWN_ARGV_MAX
        && azos_limits::LX_MODULES_PER_SERVER < azos_abi::ushell::SPAWN_ARGC_MAX
);

impl Host for Kernel {
    fn spawn(&mut self, dir: &[u8], image: &[u8], args: &[u8]) -> Result<u32, i32> {
        let mut path = [0u8; PATH_MAX];
        let dir: &[u8] = if dir.is_empty() { b"/fat" } else { dir };
        let n = dir.len() + 1 + image.len();
        if n + 1 > PATH_MAX {
            return Err(-(sys::Status::Invalid as i32));
        }
        path[..dir.len()].copy_from_slice(dir);
        path[dir.len()] = b'/';
        path[dir.len() + 1..n].copy_from_slice(image);
        let mut req = request::child_request();
        let mut argv = [0u8; azos_abi::ushell::SPAWN_ARGV_MAX];
        if !args.is_empty() {
            let (bytes, argc) =
                request::argv_block(image, args, &mut argv).ok_or(-(sys::Status::Invalid as i32))?;
            (req.argv_ptr, req.argv_bytes, req.argc) = (argv.as_ptr() as u64, bytes, argc);
        }
        let launch = sys::domain::launch_for(image).map_err(|e| -i32::from(e.code()))?;
        self.scratch.fresh(image);
        match sys::domain::spawn(launch, &path[..n + 1], Some(&mut req)) {
            Ok(child) => {
                self.hold(child.id, image, child.task);
                Ok(child.id)
            }
            Err(e) => Err(-i32::from(e.code())),
        }
    }

    fn stop(&mut self, tid: u32) {
        // The stop record names the manager's reason: a restart or a stop of a
        // dependent is a supervisor's.
        if let Some(handle) = self.running(tid).and_then(|c| c.handle.as_ref()) {
            let _ = sys::domain::stop(handle, sys::domain::Stop::force(sys::StopReason::SUPERVISOR));
        }
    }

    fn now_ns(&mut self) -> u64 {
        sys::vdso_now_ns()
    }

    fn record(&mut self, e: &Event<'_>) {
        let what: &[u8] = match e.kind {
            EventKind::Start => b"start",
            EventKind::Restart => b"restart",
            EventKind::Exit => b"exit",
            EventKind::GiveUp => b"give-up",
            EventKind::Escalate => b"escalate",
            EventKind::SafeState => b"safe-state",
            EventKind::Stopped => b"stopped",
            EventKind::Blocked => b"blocked",
            EventKind::SpawnRefused => b"spawn-refused",
            EventKind::ViewRejected => b"view-rejected",
            EventKind::Wake => b"wake",
            EventKind::Dormant => b"dormant",
        };
        let mut line = Line::new();
        line.put(b"[compmgr] ");
        line.put(what);
        line.put(b" ");
        line.put(e.name);
        line.put(b" tid=");
        line.num(e.tid as i64);
        line.put(b" code=");
        line.num(e.code as i64);
        line.put(b" attempt=");
        line.num(e.attempt as i64);
        line.put(b"\n");
        let _ = sys::console_write(sys::STDOUT, line.bytes());
        match e.kind {
            EventKind::Start | EventKind::Restart => self.forget_ended(e.name),
            // Not restarted again: the kernel releases the endpoints it held
            // for the task that ended and records the give-up.
            EventKind::GiveUp | EventKind::Escalate if e.tid != 0 => {
                if let Some(h) = self.held.iter_mut().find(|h| h.ended && h.tid == e.tid) {
                    if let Some(handle) = h.handle.as_ref() {
                        let _ = sys::sup_give_up(handle.as_ref());
                    }
                    *h = Child::NONE;
                }
            }
            _ => {}
        }
    }

    fn contract(&mut self, endpoint: &[u8]) -> Option<OnFailure> {
        contracts::contract_of(endpoint)
    }
}

/// One console line.
struct Line {
    b: [u8; 96],
    n: usize,
}

impl Line {
    fn new() -> Line {
        Line { b: [0; 96], n: 0 }
    }

    fn put(&mut self, s: &[u8]) {
        let k = s.len().min(self.b.len() - self.n);
        self.b[self.n..self.n + k].copy_from_slice(&s[..k]);
        self.n += k;
    }

    fn num(&mut self, v: i64) {
        let mut d = [0u8; 20];
        let mut i = d.len();
        let mut u = v.unsigned_abs();
        loop {
            i -= 1;
            d[i] = b'0' + (u % 10) as u8;
            u /= 10;
            if u == 0 {
                break;
            }
        }
        if v < 0 {
            self.put(b"-");
        }
        self.put(&d[i..]);
    }

    fn bytes(&self) -> &[u8] {
        &self.b[..self.n]
    }
}

impl core::fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.put(s.as_bytes());
        Ok(())
    }
}

/// The tree: a static, so its table is not on the stack. The restart limit is
/// the kernel supervisor's, from the same Kconfig symbols.
static TREE: sys::Lock<Tree> = sys::Lock::new(Tree::new(Intensity {
    burst: azos_limits::SUP_RESTART_BURST as u8,
    interval_ns: azos_limits::SUP_RESTART_INTERVAL_S as u64 * 1_000_000_000,
    cooldown_ns: COOLDOWN_NS,
}));

/// The plan as read: a static, as the tree is (its rows are 24 copies of five
/// strings, more than a ring-3 stack holds).
static PLAN: sys::Lock<Plan> = sys::Lock::new(Plan { rows: [None; MAX_COMPONENTS], n: 0, whole: false });

/// The manager's handles: a static, as the tree is (two per component).
static HOST: sys::Lock<Kernel> = sys::Lock::new(Kernel::new());

#[sys::main(panic_exit = 70)]
fn main() -> ! {
    // The one reference, for the life of the program.
    let host = HOST.lock().leak();
    host.open_port();
    // The one reference, for the life of the program.
    let plan = PLAN.lock().leak();
    let got = read_plan(plan, &mut host.scratch);
    let _ = sys::console_write(sys::STDOUT, b"[compmgr] AzOS component manager\n");
    // No plan, nothing to supervise: end, so the kernel's supervision of the
    // manager sees the failure and restarts it, instead of an idle manager
    // that looks healthy and started nothing.
    if let Err(e) = got {
        let mut line = Line::new();
        let _ = match e {
            NoPlan::Map(rc) => writeln!(line, "[compmgr] cannot map the plan rc={rc}"),
            NoPlan::Tree(t) => writeln!(line, "[compmgr] cannot read the plan: {t:?}"),
        };
        let _ = sys::console_write(sys::STDOUT, line.bytes());
        sys::exit(NO_VIEW_EXIT);
    }
    host.scratch.make_all();
    let mut rows = [Row { image: b"", restart: b"", serves: b"", needs: b"", dir: b"", args: b"", lazy: false }; MAX_COMPONENTS];
    for (r, p) in rows.iter_mut().zip(plan.rows.iter().flatten()) {
        *r = Row {
            image: p.image.as_bytes(),
            restart: p.restart.as_bytes(),
            serves: p.serves.as_bytes(),
            needs: p.needs.as_bytes(),
            dir: p.dir.as_bytes(),
            args: p.modules.as_bytes(),
            lazy: p.lazy,
        };
    }
    // The one reference, for the life of the program.
    let tree = TREE.lock().leak();
    if plan.any_lazy() {
        host.bind_lazy();
    }
    tree.load(&rows[..plan.n], plan.whole, host);
    tree.start_all(host);
    let mut woke = None;
    loop {
        // Every child that finished.
        while let Ok((task, note)) = sys::domain::reap_any(0) {
            host.ended(task.raw());
            tree.on_exit(task.raw(), note.code(), host);
        }
        if let Some(row) = woke.take() {
            if let Some(p) = plan.rows[..plan.n].iter().flatten().find(|p| p.lazy && p.row == row) {
                tree.wake(p.image.as_bytes(), host);
            }
        }
        tree.tick(host);
        let now = sys::vdso_now_ns();
        let until = tree.wake_at().map_or(now + POLL_NS, |t| t.clamp(now, now + POLL_NS));
        woke = host.sleep_until(until);
    }
}
