// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! First ring-3 component, and the only supervisor of the rows that start.
//! The kernel starts and restarts the manager itself.
//! A child's end is `domain::reap_any(0)`, which does not block. Successors
//! start once, after the whole reap, because a session's tasks end together.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod contracts;
mod plan;
mod request;
mod scratch;
mod tree;

use azos_idl::OnFailure;
use azos_libsys as sys;
use azos_libsys::spawn;
use core::fmt::Write as _;
use azos_inspect_lib::{Error, Inspector, Source};
use plan::Plan;
use tree::{Event, EventKind, Host, Intensity, Row, Tree, ARGS_MAX, DIR_MAX, FAT_DIR, MAX_COMPONENTS, NAME_MAX, PATH_MAX};

/// Pause between two restarts of one component inside its window.
const COOLDOWN_NS: u64 = 1_000_000_000;
/// Exit code when the plan cannot be read (sysexits `EX_NOINPUT`). A panic
/// exits with 70.
const NO_VIEW_EXIT: i32 = 66;

/// A child the manager started. After it ends, the Domain handle stays until
/// the component starts again, so a give-up can still name it. A refused
/// respawn leaves that handle in place the same way.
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

/// Domain handle of each child, under the id the tree names it with.
/// `SYS_STOP` and the give-up both take the handle.
struct Kernel {
    /// Children still running, and each component's last one that ended.
    held: [Child; 2 * MAX_COMPONENTS],
    /// Port the children's ends are reported on. Missing on a build that
    /// does not report them. The loop sleeps on it, so an exit is seen
    /// when it happens.
    port: Option<sys::Cap<sys::targets::Port>>,
    /// How many children's ends the port is bound to report.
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

    /// Open the port child ends are reported on. With no port, the loop polls.
    fn open_port(&mut self) {
        self.port = sys::port::create().ok();
        if self.port.is_none() {
            let _ = sys::console_write(sys::STDOUT, b"[compmgr] no event port; polling every 20 ms\n");
        }
    }

    fn bind_lazy(&mut self) {
        self.lazy_bound = self
            .port
            .as_ref()
            .is_some_and(|p| sys::port::bind(p.as_ref(), sys::port::Source::Lazy, 0).is_ok());
    }

    /// Sleep until `until` (absolute, ns), or until a watched child's end or
    /// a lazy-row wake is reported. Returns the lazy row that woke it.
    fn sleep_until(&mut self, until: u64) -> Option<u32> {
        if let Some(port) = &self.port {
            if let Ok(ev) = sys::port::wait(port.as_ref(), until) {
                return ev.as_ref().and_then(sys::port::lazy_row);
            }
        }
        // A failed port wait cannot wake the fallback timer.
        let _ = sys::time::sleep_until(tree::sleep_deadline(sys::vdso_now_ns(), Some(until), true));
        None
    }

    /// Remember the handle of child `tid` of component `image`. A full table
    /// keeps none, and that child can be neither stopped nor given up.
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

    fn running(&self, tid: u32) -> Option<&Child> {
        self.held.iter().find(|h| h.handle.is_some() && !h.ended && h.tid == tid)
    }

    /// Child `tid` ended. Its handle stays as the component's latest ended
    /// child, replacing the one before.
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

    /// Drop ended children of component `image`. It started again.
    fn forget_ended(&mut self, image: &[u8]) {
        for h in self.held.iter_mut().filter(|h| h.ended && h.of(image)) {
            *h = Child::NONE;
        }
    }
}

/// Plan of the view this row grants, and the scratch of the rows this manager
/// starts. Map or read failure is [`NoPlan`]. An empty plan is a view that
/// listed no rows. Gives the view back for [`make_scratch`].
fn read_plan(plan: &mut Plan, scratch: &mut scratch::List) -> Result<Inspector<'static>, NoPlan> {
    let public = sys::inspect_map(azos_abi::cap::SHM_INSPECT_COMPONENTS).map_err(|e| NoPlan::Map(e.word()))?;
    // SAFETY: the mapping lives as long as the task, read-only, and the kernel
    // writes the region only with aligned 64-bit stores.
    let mut view = unsafe { Inspector::from_mapped(public, None) }.map_err(NoPlan::Tree)?;
    view.with(Source::Public, |r| plan::read(r, plan, scratch, &mut |image, why| note(image, why, None)))
        .map_err(NoPlan::Tree)?;
    Ok(view)
}

/// Create the directory of every row's scratch, whoever starts the row. The
/// view is read again, so no directory is made from a view that did not read.
fn make_scratch(mut view: Inspector<'_>) -> Result<(), NoPlan> {
    let mut done = 0;
    view.with(Source::Public, |r| {
        plan::make_scratch(r, &mut done, &mut |image, e| note(image, b"scratch not made", Some(-i64::from(e.code()))))
    })
    .map_err(NoPlan::Tree)
}

fn note(image: &[u8], why: &[u8], code: Option<i64>) {
    let mut l = Line::new();
    l.put(b"[compmgr] ");
    l.put(image);
    l.put(b": ");
    l.put(why);
    if let Some(c) = code {
        l.put(b" code=");
        l.num(c);
    }
    l.put(b"\n");
    let _ = sys::console_write(sys::STDOUT, l.bytes());
}

/// Why there is no plan. `Map` is the errno from the view region. `Tree`
/// means the bytes did not read.
enum NoPlan {
    Map(isize),
    Tree(Error),
}

const _: () = assert!(NAME_MAX <= 128 && DIR_MAX <= 128 && PATH_MAX <= azos_abi::syscall_nr::PATH_MAX_BYTES);
impl Kernel {
    fn start(&mut self, path: &[u8], image: &[u8], args: &[u8]) -> Result<u32, i32> {
        let mut argv = [0u8; NAME_MAX + 1 + ARGS_MAX + 1];
        let bytes = if args.is_empty() { 0 } else {
            request::argv_block(image, args, &mut argv).ok_or(-(sys::Status::Invalid as i32))?.0 as usize
        };
        let mut storage = [0; azos_abi::ushell::SPAWN_REQ_SIZE + core::mem::size_of::<azos_abi::ushell::Move>() + NAME_MAX + 1 + ARGS_MAX + 1];
        let req = request::child_request(&mut storage, &argv[..bytes]).ok_or(-(sys::Status::Invalid as i32))?;
        let launch = sys::domain::launch_for(image).map_err(|e| -i32::from(e.code()))?;
        self.scratch.fresh(image).map_err(|e| -i32::from(e.code()))?;
        match sys::domain::spawn(launch, path, Some(req)) {
            Ok(child) => {
                self.hold(child.id, image, child.task);
                Ok(child.id)
            }
            Err(e) => Err(-i32::from(e.code())),
        }
    }
}

impl Host for Kernel {
    fn spawn(&mut self, dir: &[u8], image: &[u8], args: &[u8]) -> Result<u32, i32> {
        let mut path = [0u8; PATH_MAX];
        let dir: &[u8] = if dir.is_empty() { FAT_DIR } else { dir };
        let n = dir.len() + 1 + image.len();
        if n + 1 > PATH_MAX {
            return Err(-(sys::Status::Invalid as i32));
        }
        path[..dir.len()].copy_from_slice(dir);
        path[dir.len()] = b'/';
        path[dir.len() + 1..n].copy_from_slice(image);
        self.start(&path[..n + 1], image, args)
    }

    fn spawn_path(&mut self, file: &[u8], image: &[u8], args: &[u8]) -> Result<u32, i32> {
        let mut path = [0u8; PATH_MAX];
        if file.len() + 1 > PATH_MAX {
            return Err(-(sys::Status::Invalid as i32));
        }
        path[..file.len()].copy_from_slice(file);
        self.start(&path[..file.len() + 1], image, args)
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
            EventKind::Unstartable => b"unstartable",
            EventKind::Pending => b"pending",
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
            // It will not be restarted. The kernel releases the endpoints it
            // held for the task that ended, and records the give-up.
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

/// Static, so the table stays off the stack. The restart limit is the kernel
/// supervisor's, from the same Kconfig symbols.
static TREE: sys::Lock<Tree> = sys::Lock::new(Tree::new(Intensity {
    burst: azos_limits::SUP_RESTART_BURST as u8,
    interval_ns: azos_limits::SUP_RESTART_INTERVAL_S as u64 * 1_000_000_000,
    cooldown_ns: COOLDOWN_NS,
}));

/// The plan, static like the tree. Its rows are 24 copies of five strings,
/// more than a ring-3 stack holds.
static PLAN: sys::Lock<Plan> = sys::Lock::new(Plan::EMPTY);

/// Handles, static like the tree. Two per component.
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
    // No plan, so nothing to supervise. Exit, and the kernel's supervision
    // of the manager sees the failure and restarts it. An idle manager would
    // look healthy and would have started nothing.
    if let Err(e) = got.and_then(make_scratch) {
        let mut line = Line::new();
        let _ = match e {
            NoPlan::Map(rc) => writeln!(line, "[compmgr] cannot map the plan rc={rc}"),
            NoPlan::Tree(t) => writeln!(line, "[compmgr] cannot read the plan: {t:?}"),
        };
        let _ = sys::console_write(sys::STDOUT, line.bytes());
        sys::exit(NO_VIEW_EXIT);
    }
    // Rows the kernel will start, ahead of the ones it will not.
    let mut rows = [Row { image: b"", restart: b"", serves: b"", needs: b"", dir: b"", path: b"", args: b"", lazy: false, deferred: false }; MAX_COMPONENTS];
    let listed = || plan.rows[..plan.n].iter().flatten();
    let startable = listed().filter(|p| p.start).count();
    let ordered = listed().filter(|p| p.start).chain(listed().filter(|p| !p.start));
    for (r, p) in rows.iter_mut().zip(ordered) {
        *r = Row {
            image: p.image.as_bytes(),
            restart: p.restart.as_bytes(),
            serves: p.serves.as_bytes(),
            needs: p.needs.as_bytes(),
            dir: p.dir.as_bytes(),
            path: p.path.as_bytes(),
            args: p.modules.as_bytes(),
            lazy: p.lazy,
            deferred: p.deferred,
        };
    }
    // The one reference, for the life of the program.
    let tree = TREE.lock().leak();
    let has_lazy = plan.any_lazy();
    if has_lazy {
        host.bind_lazy();
    }
    let (rows, unstartable) = rows[..plan.n].split_at(startable);
    tree.load_with(rows, unstartable, plan.whole, host);
    tree.start_all(host);
    let mut woke = None;
    let mut reported = false;
    loop {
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
        if !reported {
            if let Some(s) = tree.settled() {
                let blocked = if cfg!(feature = "compmgr-settled-lie-canary") { 1 } else { s.blocked };
                let mut line = Line::new();
                let _ = write!(line, "[compmgr] settled started={} dormant={} blocked={} unstartable={} of={}",
                    s.started, s.dormant, blocked, s.unstartable, s.of);
                if s.pending != 0 {
                    let _ = write!(line, " pending={}", s.pending);
                }
                let _ = writeln!(line);
                let _ = sys::console_write(sys::STDOUT, line.bytes());
                reported = true;
            }
        }
        if has_lazy && !host.lazy_bound && host.port.is_some() {
            host.bind_lazy();
        }
        let unwatched = host.port.is_none() || (has_lazy && !host.lazy_bound)
            || tree.live_children() != host.watched as usize;
        let until = tree::sleep_deadline(sys::vdso_now_ns(), tree.wake_at(), unwatched);
        woke = host.sleep_until(until);
    }
}
