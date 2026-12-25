// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The native system from ring 3. Each module checks one kernel area through the calls a native program makes, and judges
//! a good path by its effect. The other side of a check is this image started again with `SYS_SPAWN_EX` as `<area>-<mode>`,
//! holding only what it is lent. No fork, nothing of another system's ABI.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_abi::exit_note::ExitNote;
use azos_abi::ushell::SPAWN_REQ_SIZE;
use azos_libsys as sys;
use sys::targets::Domain;

mod caps;
mod dirs;
mod exhaust;
mod ipc;
mod memory;
mod sched;

/// The image every child runs, as `SYS_SPAWN_EX` and the launch grant name it.
pub const IMAGE: &[u8] = b"/fat/NTEST.ELF\0";

/// A child whose argument names no mode of its area.
pub const EXIT_NO_MODE: i32 = 0x7e;

/// The tally of one run. Each check prints one line, in one write, so a gate reads it whole.
pub struct Tap {
    area: &'static [u8],
    ok: u32,
    fail: u32,
}

impl Tap {
    /// Prints `[NTEST]   ok   <area>: <name> rc=<got>`; `got` is the number that decided it.
    pub fn check(&mut self, name: &[u8], ok: bool, got: isize) {
        let mut l = Line::new();
        l.put(if ok { b"[NTEST]   ok   " } else { b"[NTEST]  FAIL  " });
        l.put(self.area);
        l.put(b": ");
        l.put(name);
        l.put(b" rc=");
        l.int(got as i64);
        l.end();
        if ok {
            self.ok = self.ok.saturating_add(1);
        } else {
            self.fail = self.fail.saturating_add(1);
        }
    }
}

/// One console line, written with one call.
pub struct Line {
    buf: [u8; 192],
    len: usize,
}

impl Line {
    pub const fn new() -> Self {
        Line { buf: [0; 192], len: 0 }
    }

    pub fn put(&mut self, s: &[u8]) {
        let room = self.buf.len() - 1 - self.len;
        let n = s.len().min(room);
        self.buf[self.len..self.len + n].copy_from_slice(&s[..n]);
        self.len += n;
    }

    pub fn int(&mut self, v: i64) {
        if v < 0 {
            self.put(b"-");
        }
        let mut digits = [0u8; 20];
        let mut n = v.unsigned_abs();
        let mut i = digits.len();
        loop {
            i -= 1;
            digits[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        self.put(&digits[i..]);
    }

    pub fn end_with(mut self, s: &[u8]) {
        self.put(s);
        self.end();
    }

    pub fn end(mut self) {
        self.buf[self.len] = b'\n';
        sys::print(&self.buf[..=self.len]);
    }
}

/// Monotonic nanoseconds, the clock a call's deadline is read on.
pub fn now_ns() -> u64 {
    sys::vdso_now_ns()
}

/// The negative word of status `s`, as a call answers it.
pub const fn st(s: sys::Status) -> isize {
    s.to_syscall_ret() as isize
}

/// A wait bounded on the guest's clock.
pub struct Deadline(u64);

impl Deadline {
    pub fn in_ms(ms: u64) -> Self {
        Deadline(now_ns().saturating_add(ms.saturating_mul(1_000_000)))
    }

    pub fn expired(&self) -> bool {
        now_ns() >= self.0
    }
}

/// `done` within `ms`, asked once a millisecond.
pub fn until(ms: u64, mut done: impl FnMut() -> bool) -> bool {
    let d = Deadline::in_ms(ms);
    loop {
        if done() {
            return true;
        }
        if d.expired() {
            return false;
        }
        sys::sleep(1);
    }
}

/// Start this image as `<area>-<mode>` with `flags` on top of its Domain handle, lending `moves`. The child ends with
/// this process. The kernel's refusal word otherwise.
pub fn spawn(area: &[u8], mode: &[u8], flags: u32, moves: &[sys::Move]) -> Result<sys::Cap<Domain>, isize> {
    const MOVES_MAX: usize = 4;
    const ARGV_MAX: usize = 64;
    const NAME: &[u8] = b"ntest\0";
    let n = NAME.len() + area.len() + 1 + mode.len() + 1;
    if moves.len() > MOVES_MAX || n > ARGV_MAX {
        return Err(sys::E_INVAL);
    }
    let mut argv = [0u8; ARGV_MAX];
    let mut at = NAME.len();
    argv[..at].copy_from_slice(NAME);
    argv[at..at + area.len()].copy_from_slice(area);
    at += area.len();
    argv[at] = b'-';
    argv[at + 1..at + 1 + mode.len()].copy_from_slice(mode);
    let mut storage = [0u8; SPAWN_REQ_SIZE + MOVES_MAX * core::mem::size_of::<sys::Move>() + ARGV_MAX];
    let flags = flags | sys::SPAWN_F_DOMAIN_CAP | sys::SPAWN_F_DIE_WITH_PARENT;
    let req = sys::spawn::encode(&mut storage, flags, moves, &argv[..n], &[]).ok_or(sys::E_INVAL)?;
    let launch = sys::domain::launch_for(IMAGE).map_err(|e| e.word())?;
    let child = sys::domain::spawn(launch, IMAGE, Some(req)).map_err(|e| e.word())?;
    child.task.ok_or(sys::E_INVAL)
}

/// How `task` ended, waiting at most `ms`; `None` while it runs on or when the wait is refused.
pub fn reap(task: &sys::Cap<Domain>, ms: u64) -> Option<ExitNote> {
    sys::domain::wait(task.as_ref(), ms.saturating_mul(1_000_000)).ok()
}

/// Stop `task` and reap it: no child outlives the check that started it.
pub fn end(task: sys::Cap<Domain>) {
    if reap(&task, 0).is_none() {
        let _ = sys::domain::stop(task.as_ref(), sys::domain::Stop::force(sys::StopReason::TEST));
        let _ = reap(&task, 5_000);
    }
}

/// Run `<area>-<mode>` with nothing lent and wait at most `ms`: its exit note's code (a fault's included), or the
/// spawn's refusal word, or -1 for a child stopped past `ms`.
pub fn run_child(area: &[u8], mode: &[u8], ms: u64) -> isize {
    let task = match spawn(area, mode, 0, &[]) {
        Ok(task) => task,
        Err(e) => return e,
    };
    match reap(&task, ms) {
        Some(note) => note.code() as isize,
        None => {
            end(task);
            -1
        }
    }
}

/// A child that reports steps exits with this code and one bit set for each step that failed.
pub const STEPS_GOOD: i32 = 0x1000;

/// The exit code of a child whose steps went as `steps` says, at most 12 of them.
pub fn steps_code(steps: &[bool]) -> i32 {
    steps.iter().take(12).enumerate().fold(STEPS_GOOD, |acc, (bit, &ok)| acc | (i32::from(!ok) << bit))
}

/// One check that the child reported, then one per step of `names`, from the exit code `code` of [`steps_code`].
pub fn report_steps(t: &mut Tap, child: &[u8], code: isize, names: &[&[u8]]) {
    let code = code as i32;
    let reported = code & !0xFFF == STEPS_GOOD;
    t.check(child, reported, code as isize);
    for (bit, name) in names.iter().enumerate() {
        t.check(name, reported && code & (1 << bit) == 0, code as isize);
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    sys::exit(2)
}

#[no_mangle]
pub extern "C" fn _start(_a0: usize, a1: usize) -> ! {
    sys::startup_init(a1);
    if let Some(arg) = sys::arg(1) {
        sys::exit(run_mode(arg));
    }
    let mut t = Tap { area: b"", ok: 0, fail: 0 };
    Line::new().end_with(b"[NTEST] start");
    type Run = fn(&mut Tap);
    let areas: [(&'static [u8], Run); 6] = [
        (&b"ipc"[..], ipc::run as Run),
        (&b"caps"[..], caps::run as Run),
        (&b"dirs"[..], dirs::run as Run),
        (&b"memory"[..], memory::run as Run),
        (&b"exhaust"[..], exhaust::run as Run),
        (&b"sched"[..], sched::run as Run),
    ];
    for (area, run) in areas {
        t.area = area;
        run(&mut t);
    }
    let mut l = Line::new();
    l.put(b"[NTEST] done: ");
    l.int(i64::from(t.ok));
    l.put(b" ok, ");
    l.int(i64::from(t.fail));
    l.put(b" failed");
    l.end();
    sys::exit(if t.fail == 0 { 0 } else { 1 })
}

/// `<area>-<mode>`: the area's `child` runs the mode and exits; it returns only for a mode it does not have.
fn run_mode(arg: &[u8]) -> i32 {
    let Some(dash) = arg.iter().position(|&b| b == b'-') else { return EXIT_NO_MODE };
    let (area, mode) = (&arg[..dash], &arg[dash + 1..]);
    match area {
        b"ipc" => ipc::child(mode),
        b"caps" => caps::child(mode),
        b"memory" => memory::child(mode),
        b"sched" => sched::child(mode),
        _ => {}
    }
    EXIT_NO_MODE
}
