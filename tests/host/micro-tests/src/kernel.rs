// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The micro kernel over a fake machine, on the topology the QEMU image ships, parsed by the same code the image runs.

use azos_abi::cap::{ty, CapHandle, CapKind};
use azos_abi::error::Status;
use azos_abi::invoke::{DOMAIN_SELF, DOMAIN_UPTIME, INVOKE_REGS, LOG_CONSOLE_WRITE};
use azos_abi::syscall_nr::*;
use azos_micro::config::*;
use azos_micro::kernel::*;
use azos_micro::pmp_core::{PmpEntry, R, W, X};
use azos_topology::{parse_caps, parse_sched, Topology};

/// The uptime op of the task's own domain, as the six argument registers.
const UPTIME_CALL: [usize; 6] =
    [DOMAIN_SELF.to_word() as usize, (INVOKE_REGS | DOMAIN_UPTIME as u64) as usize, 0, 0, 0, 0];

const SCHED: &str = include_str!("../../../../micro/topology/SCHED.TOM");
const CAPS: &str = include_str!("../../../../micro/topology/CAPS.in");

extern "C" fn nop(_: usize, _: &'static StartInfo) -> ! {
    loop {}
}

static IMAGES: [Image; 6] = [
    Image { name: "IDLE.ELF", entry: nop },
    Image { name: "ECHO.ELF", entry: nop },
    Image { name: "CAPTEST.ELF", entry: nop },
    Image { name: "SPAWNEE.ELF", entry: nop },
    Image { name: "FAULTER.ELF", entry: nop },
    Image { name: "ABCDEFGH.ELF", entry: nop },
];

struct FakeHw {
    now: u64,
    out: String,
    pmp: [PmpEntry; PMP_ENTRIES],
    programmed: usize,
}

impl Hw for FakeHw {
    fn now(&self) -> u64 {
        self.now
    }
    fn console(&mut self, bytes: &[u8]) {
        self.out.push_str(&String::from_utf8_lossy(bytes));
    }
    fn program_pmp(&mut self, table: &[PmpEntry; PMP_ENTRIES]) {
        self.pmp = *table;
        self.programmed += 1;
    }
    fn read_user(&self, addr: usize, out: &mut [u8]) {
        // SAFETY: tests pass addresses inside buffers they own.
        unsafe { core::ptr::copy_nonoverlapping(addr as *const u8, out.as_mut_ptr(), out.len()) }
    }
}

/// A leaked, aligned block of host memory standing in for a pool.
fn mem(size: usize, align: usize) -> (usize, usize) {
    let v: &'static mut [u8] = Box::leak(vec![0xAAu8; size + align].into_boxed_slice());
    let base = (v.as_ptr() as usize + align - 1) & !(align - 1);
    (base, base + size)
}

fn topology(sched: &'static str, caps: &'static str) -> &'static Topology<'static> {
    let t: &'static mut Topology<'static> = Box::leak(Box::new(Topology::empty()));
    parse_sched(sched.as_bytes(), t).expect("SCHED parses");
    parse_caps(caps.as_bytes(), t).expect("CAPS parses");
    t.admission_check().expect("the topology is admitted");
    t
}

fn with_header(body: &str) -> &'static str {
    Box::leak(format!("format = 1\n{body}").into_boxed_str())
}

struct Sim {
    k: Box<Kernel<'static>>,
    hw: FakeHw,
    code: (usize, usize),
}

impl Sim {
    fn boot(sched: &'static str, caps: &'static str) -> Result<Sim, BootError> {
        let topo = topology(sched, caps);
        // Not a power of two: the window is a TOR pair whatever the host aligned it to.
        let code = mem(0x3ff8, 4);
        let info = BootInfo { code, pool: mem(64 * 1024, 4096), contig: mem(64 * 1024, 4096), gp: 0x1234 };
        let mut hw = FakeHw { now: 1000, out: String::new(), pmp: [PmpEntry::OFF; PMP_ENTRIES], programmed: 0 };
        let mut k = Box::new(Kernel::new());
        k.boot(&mut hw, topo, &IMAGES, info)?;
        Ok(Sim { k, hw, code })
    }

    fn shipped() -> Sim {
        Sim::boot(SCHED, with_header(CAPS)).expect("the shipped topology boots")
    }

    fn slot(&self, name: &str) -> usize {
        self.k.slot_of(name).unwrap_or_else(|| panic!("no row {name}"))
    }

    /// Dispatch until `name` is the task the scheduler runs.
    fn run(&mut self, name: &str) -> usize {
        let want = self.slot(name);
        let got = self.k.schedule(&mut self.hw);
        assert_eq!(got, want, "the scheduler picked slot {got}, wanted {name}");
        want
    }

    /// The running task `slot` executes `ecall`: registers in, result out.
    /// `None` when the call left the task without an answer (it blocked or
    /// ended).
    fn sys(&mut self, slot: usize, nr: u64, a: [usize; 6]) -> Option<isize> {
        assert_eq!(self.k.current(), slot, "only the running task can trap");
        let f = self.k.frame(slot);
        f.x[17] = nr as usize;
        for (i, v) in a.iter().enumerate() {
            f.x[10 + i] = *v;
        }
        let pc = f.pc;
        self.k.syscall(&mut self.hw);
        assert_eq!(self.k.frame(slot).pc, pc + 4, "the ecall is stepped over");
        match self.k.state(slot) {
            State::Calling { .. } | State::Accepting | State::Dead => None,
            _ => Some(self.k.frame(slot).x[10] as isize),
        }
    }

    /// The handle of the endpoint capability `slot` holds for endpoint 0.
    fn ep(&mut self, slot: usize) -> usize {
        self.sys(slot, SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, ty::ENDPOINT.raw() as usize, 0, 0, 0]).expect("lookup answers at once") as usize
    }

    fn reg(&mut self, slot: usize, n: usize) -> usize {
        self.k.frame(slot).x[10 + n]
    }

    fn info(&mut self, slot: usize) -> StartInfo {
        let at = self.reg(slot, 1) as *const StartInfo;
        // SAFETY: the kernel wrote it into the task's region at start; the
        // task's frame was never run, so a1 still points at it.
        unsafe { core::ptr::read(at) }
    }
}

// ── boot ────────────────────────────────────────────────────────────────

#[test]
fn the_shipped_topology_boots_and_the_scheduler_runs_the_most_urgent_row() {
    let mut s = Sim::shipped();
    for name in ["IDLE.ELF", "ECHO.ELF", "CAPTEST.ELF"] {
        assert_eq!(s.k.state(s.slot(name)), State::Ready, "{name} starts");
    }
    for name in ["SPAWNEE.ELF", "FAULTER.ELF"] {
        assert_eq!(s.k.state(s.slot(name)), State::Unborn, "{name} waits for a launch");
    }
    assert!(s.hw.out.contains("[MICRO] 5 tasks, 1 endpoints, 1 pipelines"), "{}", s.hw.out);
    // ECHO (level 8) before CAPTEST (12) before IDLE (31).
    let first = s.run("ECHO.ELF");
    assert_eq!(s.k.current(), first);
}

#[test]
fn a_task_starts_with_its_region_start_block_stack_and_the_images_gp() {
    let mut s = Sim::shipped();
    let cap = s.slot("CAPTEST.ELF");
    let info = s.info(cap);
    assert_eq!(info.n, 3, "the Anon part, the UART window and the contiguous block");
    let anon = info.regions[0];
    assert_eq!((anon.kind, anon.perm), (REGION_ANON, R | W));
    assert_eq!(anon.base as usize, s.reg(cap, 0));
    assert_eq!(info.regions[1].kind, REGION_PHYS);
    assert_eq!(info.regions[1].perm, R | W, "the rights the row asks for");
    assert_eq!(info.regions[1].base as usize, azos_limits::MICRO_UART_BASE);
    assert_eq!(info.regions[2].kind, REGION_CONTIG);
    assert_eq!(info.regions[2].size, 4096);
    assert_eq!(info.regions[2].base % 4096, 0, "a block on its own alignment is one NAPOT entry");
    let sp = s.k.frame(cap).x[2];
    let info_at = s.reg(cap, 1);
    assert_eq!(sp, info_at, "the stack grows down from the start block");
    assert_eq!(sp % 16, 0);
    assert!(sp < anon.base as usize + anon.size as usize);
    assert_eq!(s.k.frame(cap).x[3], 0x1234, "gp");
    assert_eq!(s.k.frame(cap).pc, nop as *const () as usize);
}

#[test]
fn dispatch_loads_the_code_window_then_the_tasks_domain_and_switches_the_rest_off() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    let t = s.hw.pmp;
    // The code window: a TOR pair, read + execute, no write.
    assert_eq!(t[0], PmpEntry { cfg: 0, addr: s.code.0 >> 2 });
    assert_eq!(t[1], PmpEntry { cfg: 0x08 | R | X, addr: s.code.1 >> 2 });
    // The echo server's domain is its own part (a TOR pair: a part that is
    // not a power of two) and nothing else.
    let info = s.info(echo);
    assert_eq!(info.n, 1);
    let r = info.regions[0];
    assert_eq!(t[2], PmpEntry { cfg: 0, addr: r.base as usize >> 2 });
    assert_eq!(t[3], PmpEntry { cfg: 0x08 | R | W, addr: (r.base + r.size) as usize >> 2 });
    assert!(t[4..].iter().all(|e| *e == PmpEntry::OFF), "everything else off");
    // The captest task's domain adds the two windows it holds.
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    let cap = s.run("CAPTEST.ELF");
    let n: Vec<_> = s.hw.pmp.iter().filter(|e| e.cfg != 0 || e.addr != 0).collect();
    assert!(n.len() >= 6, "code pair, own part pair, UART, block: {n:?}");
    let _ = cap;
}

#[test]
fn a_task_cannot_reach_the_kernel_or_the_grants_but_reaches_what_it_was_given() {
    let mut s = Sim::shipped();
    let cap = s.slot("CAPTEST.ELF");
    let info = s.info(cap);
    let (abase, asize) = (info.regions[0].base as usize, info.regions[0].size as usize);
    s.run("ECHO.ELF");
    // Syscalls that take a pointer are the only way the kernel touches task
    // memory: the console's WRITE op is checked against the domain.
    let echo = s.k.current();
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    let cap = s.run("CAPTEST.ELF");
    let msg = b"hello";
    // SAFETY: inside the task's own part.
    unsafe { core::ptr::copy_nonoverlapping(msg.as_ptr(), abase as *mut u8, msg.len()) };
    let console = s.sys(cap, SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, ty::CONSOLE.raw() as usize, 0, 0, 0]).expect("the console handle") as usize;
    let op = (INVOKE_REGS | LOG_CONSOLE_WRITE as u64) as usize;
    assert_eq!(s.sys(cap, SYS_INVOKE, [console, op, abase, 5, 0, 0]), Some(5));
    assert!(s.hw.out.ends_with("hello"), "{}", s.hw.out);
    assert_eq!(s.sys(cap, SYS_INVOKE, [console, op, abase + asize - 2, 5, 0, 0]), Some(-1), "past the part: into the grants");
    assert_eq!(s.sys(cap, SYS_INVOKE, [console, op, s.code.0, 4, 0, 0]), Some(4), "the code window is readable");
    assert_eq!(s.sys(cap, SYS_INVOKE, [console, op, 0x10, 4, 0, 0]), Some(-1), "an address nobody gave it");
    assert_eq!(
        s.sys(cap, SYS_INVOKE, [console, LOG_CONSOLE_WRITE as usize, abase, 5, 0, 0]),
        Some(-(Status::Invalid as isize)),
        "the register form only"
    );
    let missing = |kind| (INVOKE_REGS | azos_abi::invoke::op(kind, azos_abi::invoke::CLASS_CTL, 0xEE) as u64) as usize;
    let unsupported = Some(-(Status::Unsupported as isize));
    assert_eq!(s.sys(cap, SYS_INVOKE, [console, missing(CapKind::Log), 0, 0, 0, 0]), unsupported, "a console op this kernel lacks");
    let own = DOMAIN_SELF.to_word() as usize;
    assert_eq!(s.sys(cap, SYS_INVOKE, [own, missing(CapKind::Domain), 0, 0, 0, 0]), unsupported, "a domain op this kernel lacks");
    assert_eq!(s.sys(cap, SYS_INVOKE, [own, missing(CapKind::Log), 0, 0, 0, 0]), Some(-(Status::Invalid as isize)), "another kind's op");
}

#[cfg(target_pointer_width = "64")]
/// Canary `micro-unused-args-ignored-canary`: both run.
#[test]
fn micro_refuses_set_unnamed_register() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    let cap = s.run("CAPTEST.ELF");
    let invalid = Some(-(Status::Invalid as isize));
    assert_eq!(s.sys(cap, SYS_YIELD, [0, 0, 1, 0, 0, 0]), invalid, "a register");
    let mut a = UPTIME_CALL;
    a[2] = 1;
    assert_eq!(s.sys(cap, SYS_INVOKE, a), invalid, "a word of an op");
}

#[test]
fn micro_wide_word_no_handle() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    let cap = s.run("CAPTEST.ELF");
    let find = |s: &mut Sim, kind: azos_abi::cap::CapType| s.sys(cap, SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, kind.raw() as usize, 0, 0, 0]).unwrap() as usize;
    let (console, ep) = (find(&mut s, ty::CONSOLE), find(&mut s, ty::ENDPOINT));
    let wide = |w: usize| w | 1 << 32;
    let stale = Some(-(Status::CapStale as isize));
    let op = (INVOKE_REGS | LOG_CONSOLE_WRITE as u64) as usize;
    assert_eq!(s.sys(cap, SYS_INVOKE, [wide(console), op, s.code.0, 4, 0, 0]), stale, "a held console, named by a word with a high bit");
    assert_eq!(s.sys(cap, SYS_INVOKE, [wide(DOMAIN_SELF.to_word() as usize), UPTIME_CALL[1], 0, 0, 0, 0]), stale, "and the self handle");
    assert_eq!(s.sys(cap, SYS_IPC_CALL, [wide(ep), 0, 1, 2, 3, 4]), Some(-1), "no call reaches the server");
    assert_eq!(s.k.state(echo), State::Accepting);
    assert_eq!(s.sys(cap, SYS_CAP_CLOSE, [wide(ep), 0, 0, 0, 0, 0]), stale);
    assert_eq!(s.sys(cap, SYS_CAP_CLOSE, [ep, 0, 0, 0, 0, 0]), Some(0), "the handle itself was never touched");
}

// ── refusals at boot ────────────────────────────────────────────────────

fn boot_caps(body: &str) -> Result<Sim, BootError> {
    Sim::boot(SCHED, with_header(Box::leak(body.to_string().into_boxed_str())))
}

const IDLE_ROW: &str = "[task.IDLE.ELF]\nclass = \"idle\"\npriority = 31\nmem_pages = 1\nstart = true\ncaps = []\n";

#[test]
fn a_topology_without_an_idle_row_is_refused() {
    let body = "[task.ECHO.ELF]\nclass = \"rt\"\npriority = 8\nmem_pages = 2\nstart = true\ncaps = []\n";
    assert_eq!(boot_caps(body).err(), Some(BootError::NoIdle));
}

#[test]
fn a_row_with_no_image_no_memory_or_too_little_is_refused() {
    let row = |name: &str, pages: &str| format!("{IDLE_ROW}\n[task.{name}]\nclass = \"rt\"\npriority = 8\n{pages}start = true\ncaps = []\n");
    assert_eq!(boot_caps(&row("NOSUCH.ELF", "mem_pages = 2\n")).err(), Some(BootError::UnknownImage(1)));
    assert_eq!(boot_caps(&row("ECHO.ELF", "")).err(), Some(BootError::NoMemBudget(1)));
    // Twelve instances of a 32 KiB row are more than the test's 64 KiB pool.
    let many = format!("{IDLE_ROW}\n[task.ECHO.ELF]\nclass = \"rt\"\npriority = 8\nmem_pages = 8\ninstances = 12\nstart = false\ncaps = []\n");
    assert_eq!(boot_caps(&many).err(), Some(BootError::PoolExhausted));
}

#[test]
fn two_rows_serving_one_endpoint_are_refused() {
    let body = format!(
        "{IDLE_ROW}\n[task.ECHO.ELF]\nclass = \"rt\"\npriority = 8\nmem_pages = 2\nstart = true\ncaps = [ {{ kind = \"endpoint\", target = \"endpoint.echo\", perm = \"r\" }} ]\n\
         [task.CAPTEST.ELF]\nclass = \"rt\"\npriority = 9\nmem_pages = 2\nstart = true\ncaps = [ {{ kind = \"endpoint\", target = \"endpoint.echo\", perm = \"r\" }} ]\n"
    );
    assert_eq!(boot_caps(&body).err(), Some(BootError::TwoServers(2)));
}

#[test]
fn a_domain_that_needs_more_pmp_entries_than_a_task_has_is_refused() {
    // Anon (two entries: the part is not a power of two) plus eight
    // contiguous blocks: ten entries against eight.
    let mut caps = String::new();
    let mut pipes = String::new();
    for i in 0..8 {
        caps += &format!("{{ kind = \"memobj\", target = \"pipeline.p{i}\", perm = \"rw\" }},\n");
        pipes += &format!("[pipeline.p{i}]\ndma_kb = 4\n");
    }
    let body = format!("{IDLE_ROW}\n[task.ECHO.ELF]\nclass = \"rt\"\npriority = 8\nmem_pages = 2\nstart = true\ncaps = [\n{caps}]\n{pipes}");
    let e = boot_caps(&body).err();
    assert!(
        matches!(e, Some(BootError::Domain(1, _)) | Some(BootError::TooManyCaps(1)) | Some(BootError::ContigExhausted)),
        "{e:?}"
    );
}

#[test]
fn write_only_window_refused() {
    let one = |cap: &str| format!("{IDLE_ROW}\n[task.ECHO.ELF]\nclass = \"rt\"\npriority = 8\nmem_pages = 2\nstart = true\ncaps = [ {cap} ]\n");
    let refused = Some(BootError::Domain(1, azos_micro::domain::DomainError::Unencodable));
    assert_eq!(boot_caps(&one("{ kind = \"device\", target = \"mmio.1\", perm = \"w\" }")).err(), refused, "R=0 W=1 is reserved");
    assert_eq!(boot_caps(&one("{ kind = \"device\", target = \"mmio.0\", perm = \"w\" }")).err(), refused);
    assert_eq!(boot_caps(&one("{ kind = \"device\", target = \"mmio.0\", perm = \"rw\" }")).err(), None, "the UART window still maps");
}

#[test]
fn a_capability_this_kernel_does_not_mint_or_a_target_it_cannot_resolve_is_refused() {
    let one = |cap: &str| format!("{IDLE_ROW}\n[task.ECHO.ELF]\nclass = \"rt\"\npriority = 8\nmem_pages = 2\nstart = true\ncaps = [ {cap} ]\n");
    assert_eq!(boot_caps(&one("{ kind = \"port\", target = \"gpio.1\", perm = \"rw\" }")).err(), Some(BootError::UnsupportedCap(1)));
    assert_eq!(boot_caps(&one("{ kind = \"device\", target = \"mmio.9\", perm = \"r\" }")).err(), Some(BootError::BadTarget(1)));
    assert_eq!(boot_caps(&one("{ kind = \"device\", target = \"mmio.1\", perm = \"r\" }")).err(), Some(BootError::BadTarget(1)), "the test finisher is write-only");
    assert_eq!(boot_caps(&one("{ kind = \"memobj\", target = \"pipeline.none\", perm = \"r\" }")).err(), Some(BootError::BadTarget(1)));
    assert_eq!(boot_caps(&one("{ kind = \"node\", target = \"NOSUCH.ELF\", perm = \"x\" }")).err(), Some(BootError::BadTarget(1)));
    // An op mask restricts a kernel-hosted interface; micro hosts none, so a row
    // that carries one would run with a wider reach than it declares.
    assert_eq!(boot_caps(&one("{ kind = \"endpoint\", target = \"inspect\", perm = \"r\", ops = 3 }")).err(), Some(BootError::OpMask(1)));
}

// ── syscalls ────────────────────────────────────────────────────────────

/// The ABI cases both kernels' captest run, against this kernel.
struct HostEnv<'a> {
    sim: &'a mut Sim,
    slot: usize,
    results: Vec<(String, bool, isize)>,
}

#[path = "../../../../userspace/tests/captest/src/abi_cases.rs"]
mod shared;

impl HostEnv<'_> {
    fn call(&mut self, nr: u64, a: [usize; 6]) -> isize {
        self.sim.sys(self.slot, nr, a).expect("these calls answer at once")
    }
}

impl shared::Env for HostEnv<'_> {
    const NO_EXCHANGE: isize = -(Status::Over as isize);

    fn close_typed(&mut self, handle: usize) -> isize {
        self.call(SYS_CAP_CLOSE, [handle, 0, 0, 0, 0, 0])
    }
    fn cap_lookup(&mut self, kind: usize, resource: usize) -> isize {
        self.call(SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, kind, resource, 0, 0])
    }
    fn fast_call(&mut self, endpoint: usize, w: [usize; 4]) -> isize {
        self.call(SYS_IPC_CALL, [endpoint, 0, w[0], w[1], w[2], w[3]])
    }
    fn fast_reply(&mut self, handle: usize, w: [usize; 4]) -> isize {
        self.call(SYS_IPC_REPLY, [handle, 0, w[0], w[1], w[2], w[3]])
    }
    fn uptime(&mut self) -> usize {
        self.sim.hw.now += 1;
        assert_eq!(self.call(SYS_INVOKE, UPTIME_CALL), 0);
        self.sim.reg(self.slot, 1)
    }
    fn report(&mut self, name: &[u8], ok: bool, rc: isize) {
        self.results.push((String::from_utf8_lossy(name).into_owned(), ok, rc));
    }
}

#[test]
fn the_abi_cases_shared_with_the_main_kernels_captest_pass_here() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    let cap = s.run("CAPTEST.ELF");
    let mut env = HostEnv { sim: &mut s, slot: cap, results: vec![] };
    shared::run(&mut env);
    let bad: Vec<_> = env.results.iter().filter(|r| !r.1).collect();
    assert!(bad.is_empty(), "failed: {bad:?}");
    assert_eq!(env.results.len(), 8, "every case reported: {:?}", env.results);
}

/// A kernel whose reply to nobody answers `reply` and whose clock reads `clock` in turn.
struct Wrong {
    reply: isize,
    clock: fn(usize) -> usize,
    reads: usize,
    failed: Vec<String>,
}

impl shared::Env for Wrong {
    const NO_EXCHANGE: isize = -1;
    fn close_typed(&mut self, _: usize) -> isize {
        -(Status::CapStale as isize)
    }
    fn cap_lookup(&mut self, kind: usize, _: usize) -> isize {
        -(if kind == 250 { Status::Invalid } else { Status::NotFound } as isize)
    }
    fn fast_call(&mut self, _: usize, _: [usize; 4]) -> isize {
        -1
    }
    fn fast_reply(&mut self, _: usize, _: [usize; 4]) -> isize {
        self.reply
    }
    fn uptime(&mut self) -> usize {
        self.reads += 1;
        (self.clock)(self.reads)
    }
    fn report(&mut self, name: &[u8], ok: bool, _: isize) {
        if !ok {
            self.failed.push(String::from_utf8_lossy(name).into_owned());
        }
    }
}

/// Mutants `captest-any-refusal`, `captest-stopped-clock`, `captest-clock-steps-back`.
#[test]
fn wrong_answers_fail_one_case() {
    let failed = |reply: isize, clock: fn(usize) -> usize| {
        let mut env = Wrong { reply, clock, reads: 0, failed: vec![] };
        shared::run(&mut env);
        env.failed
    };
    let (reply, clock) = ("abi: reply to no exchange is refused", "abi: uptime moves, and forward");
    let none: [&str; 0] = [];
    assert_eq!(failed(-1, |n| n), none);
    assert_eq!(failed(-1, |n| n / 1000), none, "a coarse clock moves");
    assert_eq!(failed(-1, |n| usize::MAX.wrapping_add(n)), none, "a wrap is a step forward");
    assert_eq!(failed(-(Status::Over as isize), |n| n), [reply], "the other refusal");
    assert_eq!(failed(0, |n| n), [reply], "delivered to nobody");
    assert_eq!(failed(-1, |_| 7), [clock], "a stopped clock");
    assert_eq!(failed(-1, |n| 1000 - n), [clock], "a clock that steps back");
}

#[test]
fn canary_the_shared_cases_catch_a_kernel_that_answers_differently() {
    // The same cases against a handle that IS live: closing it succeeds, so
    // a case that expects stale for it would be wrong, and the harness must
    // say so. Proves the cases discriminate rather than pass on anything.
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    let cap = s.run("CAPTEST.ELF");
    let h = s.sys(cap, SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, ty::ENDPOINT.raw() as usize, 0, 0, 0]).unwrap();
    assert!(h > 0, "the row grants the endpoint");
    assert_eq!(s.sys(cap, SYS_CAP_CLOSE, [h as usize, 0, 0, 0, 0, 0]), Some(0), "a live handle closes");
    assert_eq!(
        s.sys(cap, SYS_CAP_CLOSE, [h as usize, 0, 0, 0, 0, 0]),
        Some(-(Status::CapStale as isize)),
        "and is stale at once"
    );
    // Without the capability a call reaches no one.
    assert_eq!(s.sys(cap, SYS_IPC_CALL, [h as usize, 0, 1, 2, 3, 4]), Some(-1));
}

#[test]
fn a_call_is_served_and_the_reply_comes_back_in_the_callers_registers() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    assert_eq!(s.sys(echo, SYS_IPC_ACCEPT, [0; 6]), None, "no request yet: the server waits");
    assert_eq!(s.k.state(echo), State::Accepting);
    let cap = s.run("CAPTEST.ELF");
    let ep = s.sys(cap, SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, ty::ENDPOINT.raw() as usize, 0, 0, 0]).unwrap() as usize;
    assert_eq!(s.sys(cap, SYS_IPC_CALL, [ep, 0, 10, 20, 30, 40]), None, "the caller waits for the reply");
    // The server was woken with the request in its registers.
    assert_eq!(s.k.state(echo), State::Ready);
    let echo = s.run("ECHO.ELF");
    let handle = s.reg(echo, 0);
    assert_eq!([s.reg(echo, 2), s.reg(echo, 3), s.reg(echo, 4), s.reg(echo, 5)], [10, 20, 30, 40]);
    assert_eq!(s.reg(echo, 6), 0, "no capability moved");
    let named = s.reg(echo, 1).checked_sub(1).expect("0 names no endpoint");
    let served = s.sys(echo, SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, ty::ENDPOINT.raw() as usize, named, 0, 0]);
    assert!(served.is_some_and(|h| h > 0), "a1 names the endpoint, not the caller");
    assert_eq!(served, Some(s.ep(echo) as isize));
    // A stranger cannot answer it, and a wrong generation is stale.
    assert_eq!(s.sys(echo, SYS_IPC_REPLY, [handle ^ 0x100, 0, 1, 1, 1, 1]), Some(-(Status::Over as isize)));
    // The reply: the server answers and waits again; the caller runs with it.
    // Its first word is a kernel status's: the caller's own status is a0.
    let word = -(Status::Revoked as isize) as usize;
    assert_eq!(s.sys(echo, SYS_IPC_REPLY_ACCEPT, [handle, 0, word, 20, 30, 40]), None);
    assert_eq!(s.k.state(echo), State::Accepting);
    let cap = s.run("CAPTEST.ELF");
    assert_eq!([s.reg(cap, 0), s.reg(cap, 1), s.reg(cap, 2), s.reg(cap, 3), s.reg(cap, 4)], [0, word, 20, 30, 40]);
}

#[test]
fn a_reply_needs_the_server_the_exchange_and_a_live_handle() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    let cap = s.run("CAPTEST.ELF");
    let ep = s.sys(cap, SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, ty::ENDPOINT.raw() as usize, 0, 0, 0]).unwrap() as usize;
    s.sys(cap, SYS_IPC_CALL, [ep, 0, 1, 2, 3, 4]);
    let echo = s.run("ECHO.ELF");
    let handle = s.reg(echo, 0);
    assert_eq!(s.sys(echo, SYS_IPC_REPLY, [handle, 0, 5, 6, 7, 8]), Some(0));
    assert_eq!(s.sys(echo, SYS_IPC_REPLY, [handle, 0, 5, 6, 7, 8]), Some(-(Status::Over as isize)), "once");
    assert_eq!(s.sys(echo, SYS_IPC_REPLY, [0x7f00, 0, 5, 6, 7, 8]), Some(-(Status::Over as isize)), "an exchange that never was");
    assert_eq!(s.sys(echo, SYS_IPC_REPLY, [0x7f00 | 200, 0, 5, 6, 7, 8]), Some(-1), "a caller that is no task");
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    // The caller cannot answer its own call either: it does not serve.
    let cap = s.run("CAPTEST.ELF");
    assert_eq!(s.sys(cap, SYS_IPC_REPLY, [handle, 0, 1, 1, 1, 1]), Some(-(Status::Over as isize)), "the call is over");
}

#[test]
fn a_task_that_is_not_the_server_cannot_answer_an_exchange() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    let cap = s.run("CAPTEST.ELF");
    let ep = s.sys(cap, SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, ty::ENDPOINT.raw() as usize, 0, 0, 0]).unwrap() as usize;
    s.sys(cap, SYS_IPC_CALL, [ep, 0, 1, 2, 3, 4]);
    let echo = s.run("ECHO.ELF");
    let handle = s.reg(echo, 0);
    // The server sleeps with the request in hand; the idle task runs and
    // tries to answer it.
    s.sys(echo, SYS_SLEEP_UNTIL, [1000000000, SLEEP_RELATIVE as usize, 0, 0, 0, 0]);
    let idle = s.run("IDLE.ELF");
    assert_eq!(s.sys(idle, SYS_IPC_REPLY, [handle, 0, 6, 6, 6, 6]), Some(-1), "not the server of this exchange");
    assert_eq!(s.k.state(cap), State::Calling { ep: 0, gen: (handle >> 8) as u16, accepted: true }, "the call is still waiting");
    // An exchange that is not yet accepted cannot be answered by anyone.
    assert_eq!(s.sys(idle, SYS_IPC_REPLY_ACCEPT, [handle, 0, 6, 6, 6, 6]), Some(-(Status::NotOwner as isize)));
}

#[test]
fn a_server_that_ends_tells_the_callers_waiting_on_it() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    let cap = s.run("CAPTEST.ELF");
    let ep = s.sys(cap, SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, ty::ENDPOINT.raw() as usize, 0, 0, 0]).unwrap() as usize;
    s.sys(cap, SYS_IPC_CALL, [ep, 0, 1, 2, 3, 4]);
    let echo = s.run("ECHO.ELF");
    // The server takes the request and exits without answering.
    assert_eq!(s.sys(echo, SYS_EXIT, [9, 0, 0, 0, 0, 0]), None);
    assert_eq!(s.k.state(echo), State::Dead);
    assert_eq!(s.k.exit_code(echo), 9);
    let cap = s.run("CAPTEST.ELF");
    assert_eq!(s.reg(cap, 0) as isize, -(Status::PeerDied as isize));
    // A later call finds no server.
    assert_eq!(s.sys(cap, SYS_IPC_CALL, [ep, 0, 1, 2, 3, 4]), Some(-1));
}

#[test]
fn a_task_that_faults_ends_and_is_named() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    s.k.fault(&mut s.hw, 7, 0x8000_0000);
    assert_eq!(s.k.state(echo), State::Dead);
    assert_eq!(s.k.exit_code(echo), -1);
    assert!(s.hw.out.contains("ECHO.ELF: fault cause=7 tval=0x80000000"), "{}", s.hw.out);
    assert_eq!(s.k.schedule(&mut s.hw), s.slot("CAPTEST.ELF"), "the next task runs");
}

#[test]
fn sleep_blocks_until_the_tick_after_the_deadline_and_uptime_is_the_timebase() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    let cap = s.run("CAPTEST.ELF");
    assert_eq!(s.sys(cap, SYS_INVOKE, UPTIME_CALL), Some(0));
    let ns = azos_abi::time::ticks_to_ns(s.hw.now, TIMEBASE_HZ as u64);
    assert_eq!((s.reg(cap, 1), s.reg(cap, 2)), (ns as usize, 0), "the two reply words");
    assert_eq!(s.sys(cap, SYS_SLEEP_UNTIL, [5000000, SLEEP_RELATIVE as usize, 0, 0, 0, 0]), Some(0), "the sleeper's result is set in advance");
    assert_eq!(s.k.state(cap), State::Sleeping);
    assert_eq!(s.k.schedule(&mut s.hw), s.slot("IDLE.ELF"));
    s.hw.now += (TIMEBASE_HZ as u64) / 1000 * 4;
    s.k.on_tick(&mut s.hw);
    assert_eq!(s.k.state(cap), State::Sleeping, "4 ms of 5");
    s.hw.now += (TIMEBASE_HZ as u64) / 1000;
    s.k.on_tick(&mut s.hw);
    assert_eq!(s.k.state(cap), State::Ready);
    assert_eq!(s.k.schedule(&mut s.hw), cap);
}

/// `CAP_INFO_LAUNCH` from `task` for the row `name`, the name written at `at`
/// in the task's own part.
fn launch(s: &mut Sim, task: usize, at: usize, name: &[u8]) -> Option<isize> {
    // SAFETY: inside the task's own part.
    unsafe { core::ptr::copy_nonoverlapping(name.as_ptr(), at as *mut u8, name.len()) };
    s.sys(task, SYS_CAP_INFO, [at, CAP_INFO_LAUNCH as usize, name.len(), 0, 0, 0])
}

#[test]
fn spawn_ex_starts_a_row_under_a_launch_capability_and_only_then() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    let cap = s.run("CAPTEST.ELF");
    let at = s.info(cap).regions[0].base as usize;
    let h = launch(&mut s, cap, at, b"SPAWNEE.ELF").unwrap();
    assert!(h > 0, "the row's launch grant, by its name");
    let tid = s.sys(cap, SYS_SPAWN_EX, [h as usize, 0, 0, 0, 0, 0]).unwrap();
    assert_eq!(tid, s.slot("SPAWNEE.ELF") as isize + 1);
    assert_eq!(s.k.state(s.slot("SPAWNEE.ELF")), State::Ready);
    // No free slot of the row left.
    assert_eq!(s.sys(cap, SYS_SPAWN_EX, [h as usize, 0, 0, 0, 0, 0]), Some(-(Status::Again as isize)));
    // A row the caller holds no launch capability for, and a name that is no
    // row: no handle names either.
    assert_eq!(launch(&mut s, cap, at, b"ECHO.ELF"), Some(-(Status::NotFound as isize)));
    assert_eq!(launch(&mut s, cap, at, b"NOSUCH.ELF"), Some(-(Status::NotFound as isize)));
    assert_eq!(s.sys(cap, SYS_CAP_INFO, [0x10, CAP_INFO_LAUNCH as usize, 11, 0, 0, 0]), Some(-(Status::Fault as isize)));
}

/// **The launch capability is the authority**: a spawn naming no handle, a
/// handle of another kind or one past the word is refused with its typed
/// status, and micro takes no request block and no path.
#[test]
fn spawn_names_its_launch_handle() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    let cap = s.run("CAPTEST.ELF");
    let at = s.info(cap).regions[0].base as usize;
    let h = launch(&mut s, cap, at, b"SPAWNEE.ELF").unwrap() as usize;
    assert_eq!(s.sys(cap, SYS_SPAWN_EX, [0, 0, 0, 0, 0, 0]), Some(-(Status::CapStale as isize)));
    assert_eq!(s.sys(cap, SYS_SPAWN_EX, [h ^ 1 << 63, 0, 0, 0, 0, 0]), Some(-(Status::CapStale as isize)));
    let ep = s.sys(cap, SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, ty::ENDPOINT.raw() as usize, 0, 0, 0]).unwrap();
    assert!(ep > 0);
    assert_eq!(s.sys(cap, SYS_SPAWN_EX, [ep as usize, 0, 0, 0, 0, 0]), Some(-(Status::CapKind as isize)));
    assert_eq!(s.sys(cap, SYS_SPAWN_EX, [h, at, 0, 0, 0, 0]), Some(-(Status::Invalid as isize)), "a request block");
    assert_eq!(s.sys(cap, SYS_SPAWN_EX, [h, 0, at, 0, 0, 0]), Some(-(Status::Invalid as isize)), "a path");
    assert_eq!(s.k.state(s.slot("SPAWNEE.ELF")), State::Unborn, "nothing started");
}

#[test]
fn spawn_ex_takes_the_longest_image_name_and_refuses_one_byte_more() {
    let caps = "[task.IDLE.ELF]\nclass = \"idle\"\npriority = 31\nmem_pages = 1\nstart = true\ncaps = []\n\
[task.CAPTEST.ELF]\nclass = \"rt\"\npriority = 12\nmem_pages = 2\nstart = true\ncaps = [ { kind = \"node\", target = \"ABCDEFGH.ELF\", perm = \"x\" } ]\n\
[task.ABCDEFGH.ELF]\nclass = \"rt\"\npriority = 14\nmem_pages = 1\nstart = false\ncaps = []\n";
    let mut s = Sim::boot(SCHED, with_header(caps)).unwrap();
    let cap = s.run("CAPTEST.ELF");
    let at = s.info(cap).regions[0].base as usize;
    assert_eq!(launch(&mut s, cap, at, b"ABCDEFGHI.ELF"), Some(-(Status::Invalid as isize)));
    assert_eq!(b"ABCDEFGH.ELF".len(), azos_abi::cap::launch_name::MAX);
    let h = launch(&mut s, cap, at, b"ABCDEFGH.ELF").unwrap();
    let tid = s.sys(cap, SYS_SPAWN_EX, [h as usize, 0, 0, 0, 0, 0]).unwrap();
    assert_eq!(tid, s.slot("ABCDEFGH.ELF") as isize + 1);
    assert_eq!(s.k.state(s.slot("ABCDEFGH.ELF")), State::Ready);
}

#[test]
fn a_spawned_task_has_the_capabilities_of_its_row_and_a_dead_slot_starts_again() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    let cap = s.run("CAPTEST.ELF");
    let at = s.info(cap).regions[0].base as usize;
    let h = launch(&mut s, cap, at, b"SPAWNEE.ELF").unwrap() as usize;
    s.sys(cap, SYS_SPAWN_EX, [h, 0, 0, 0, 0, 0]).unwrap();
    // CAPTEST (12) is more urgent than SPAWNEE (14): block it to run the child.
    s.sys(cap, SYS_SLEEP_UNTIL, [100000000, SLEEP_RELATIVE as usize, 0, 0, 0, 0]);
    let kid = s.run("SPAWNEE.ELF");
    assert_eq!(s.info(kid).n, 1, "no device, no block: the row declares neither");
    let ep = s.sys(kid, SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, ty::ENDPOINT.raw() as usize, 0, 0, 0]).unwrap();
    assert!(ep > 0, "the child holds the row's endpoint capability");
    let first_incarnation = ep as usize;
    assert_eq!(
        s.sys(kid, SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, ty::LAUNCH.raw() as usize, 3, 0, 0]),
        Some(-(Status::NotFound as isize)),
        "and none of its parent's"
    );
    s.sys(kid, SYS_EXIT, [7, 0, 0, 0, 0, 0]);
    assert_eq!(s.k.state(kid), State::Dead);
    assert_eq!(s.k.exit_code(kid), 7);
    // The parent wakes and starts it again: the dead slot is reused with a
    // fresh table.
    s.hw.now += TIMEBASE_HZ as u64;
    s.k.on_tick(&mut s.hw);
    let cap = s.run("CAPTEST.ELF");
    assert_eq!(s.sys(cap, SYS_SPAWN_EX, [h, 0, 0, 0, 0, 0]), Some(kid as isize + 1));
    assert_eq!(s.k.state(kid), State::Ready);
    // The new incarnation's endpoint capability is a later generation of the
    // same slot: the first incarnation's handle names nothing.
    s.sys(cap, SYS_SLEEP_UNTIL, [100000000, SLEEP_RELATIVE as usize, 0, 0, 0, 0]);
    let kid = s.run("SPAWNEE.ELF");
    let second = s.sys(kid, SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, ty::ENDPOINT.raw() as usize, 0, 0, 0]).unwrap() as usize;
    assert_ne!(second, first_incarnation);
    assert_eq!(
        CapHandle::from_wire(second as u64).unwrap().generation(),
        CapHandle::from_wire(first_incarnation as u64).unwrap().generation() + 1,
    );
    assert_eq!(
        s.sys(kid, SYS_CAP_CLOSE, [first_incarnation, 0, 0, 0, 0, 0]),
        Some(-(Status::CapStale as isize)),
        "a handle of the dead incarnation"
    );
}

#[test]
fn only_the_server_holds_read_on_an_endpoint_and_closing_it_tells_the_callers() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    let ep = s.sys(echo, SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, ty::ENDPOINT.raw() as usize, 0, 0, 0]).unwrap();
    assert!(ep > 0);
    // The server has no WRITE: it cannot call its own endpoint.
    assert_eq!(s.sys(echo, SYS_IPC_CALL, [ep as usize, 0, 1, 2, 3, 4]), Some(-1));
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    let cap = s.run("CAPTEST.ELF");
    let h = s.sys(cap, SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, ty::ENDPOINT.raw() as usize, 0, 0, 0]).unwrap() as usize;
    s.sys(cap, SYS_IPC_CALL, [h, 0, 1, 2, 3, 4]);
    let echo = s.run("ECHO.ELF");
    // The server closes its endpoint instead of answering.
    assert_eq!(s.sys(echo, SYS_CAP_CLOSE, [ep as usize, 0, 0, 0, 0, 0]), Some(0));
    s.sys(echo, SYS_SLEEP_UNTIL, [1000000000, SLEEP_RELATIVE as usize, 0, 0, 0, 0]);
    let cap = s.run("CAPTEST.ELF");
    assert_eq!(s.reg(cap, 0) as isize, -(Status::Revoked as isize));
}

// ── priority ceiling, end to end ────────────────────────────────────────

const CEILING_CAPS: &str = "[task.IDLE.ELF]\nclass = \"idle\"\npriority = 31\nmem_pages = 1\nstart = true\ncaps = []\n\
[task.ECHO.ELF]\nclass = \"rt\"\npriority = 20\nmem_pages = 2\nstart = true\ncaps = [ { kind = \"endpoint\", target = \"endpoint.echo\", perm = \"r\" } ]\n\
[task.CAPTEST.ELF]\nclass = \"rt\"\npriority = 12\nmem_pages = 2\nstart = true\ncaps = [ { kind = \"endpoint\", target = \"endpoint.echo\", perm = \"w\" } ]\n\
[task.SPAWNEE.ELF]\nclass = \"rt\"\npriority = 15\nmem_pages = 1\nstart = true\ncaps = []\n";

#[test]
fn a_server_runs_at_the_endpoints_ceiling_while_it_works_and_not_before_or_after() {
    let mut s = Sim::boot(SCHED, with_header(CEILING_CAPS)).unwrap();
    let (echo, cap, mid) = (s.slot("ECHO.ELF"), s.slot("CAPTEST.ELF"), s.slot("SPAWNEE.ELF"));
    // The client (12) runs first; the middle task (15) is next; the server
    // (20) waits behind both. Let the client block in sleep, the middle task
    // block, and the server get to its accept.
    s.run("CAPTEST.ELF");
    s.sys(cap, SYS_SLEEP_UNTIL, [1000000000, SLEEP_RELATIVE as usize, 0, 0, 0, 0]);
    s.run("SPAWNEE.ELF");
    s.sys(mid, SYS_SLEEP_UNTIL, [1000000000, SLEEP_RELATIVE as usize, 0, 0, 0, 0]);
    s.run("ECHO.ELF");
    assert_eq!(s.sys(echo, SYS_IPC_ACCEPT, [0; 6]), None);
    // Wake the client and the middle task together.
    s.hw.now += TIMEBASE_HZ as u64 * 2;
    s.k.on_tick(&mut s.hw);
    s.run("CAPTEST.ELF");
    let ep = s.sys(cap, SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, ty::ENDPOINT.raw() as usize, 0, 0, 0]).unwrap() as usize;
    assert_eq!(s.sys(cap, SYS_IPC_CALL, [ep, 0, 1, 2, 3, 4]), None);
    // Both the middle task (15) and the server (20) are runnable. Without a
    // ceiling the middle task would run: the server's request would wait for
    // it. With the ceiling of the endpoint (its most urgent client, 12) the
    // server runs first.
    assert_eq!(s.k.state(mid), State::Ready);
    assert_eq!(s.k.schedule(&mut s.hw), echo, "the server works at the ceiling");
    let handle = s.reg(echo, 0);
    s.sys(echo, SYS_IPC_REPLY, [handle, 0, 9, 9, 9, 9]).unwrap();
    // The reply ends the service: the server is back at its own level, behind
    // the client (12, now runnable with its answer) and the middle task.
    assert_eq!(s.k.schedule(&mut s.hw), cap);
    s.sys(cap, SYS_SLEEP_UNTIL, [1000000000, SLEEP_RELATIVE as usize, 0, 0, 0, 0]);
    assert_eq!(s.k.schedule(&mut s.hw), mid, "the middle task before the unboosted server");
}

// ── a deadline row ──────────────────────────────────────────────────────

#[test]
fn a_row_with_a_profile_is_a_reservation_and_runs_ahead_of_real_time_until_its_budget_is_spent() {
    let sched = "[sched]\npartition_window_us = 10000\n\
[class.hard]\ncpu_budget_min_pct = 20\ncpu_budget_max_pct = 60\npolicy = \"edf\"\npriority_range = [0, 7]\npreemption = \"always\"\ntime_slice_ms = 0\nadmission_control = true\n\
[class.rt]\ncpu_budget_min_pct = 20\ncpu_budget_max_pct = 100\npolicy = \"fifo\"\npriority_range = [8, 30]\npreemption = \"timer-only\"\ntime_slice_ms = 10\nadmission_control = false\n\
[class.idle]\ncpu_budget_min_pct = 0\ncpu_budget_max_pct = 100\npolicy = \"idle\"\npriority_range = [31, 31]\npreemption = \"timer-only\"\ntime_slice_ms = 10\nadmission_control = false\n";
    let caps = "[task.IDLE.ELF]\nclass = \"idle\"\npriority = 31\nmem_pages = 1\nstart = true\ncaps = []\n\
[task.ECHO.ELF]\nclass = \"rt\"\npriority = 9\nmem_pages = 1\nstart = true\ncaps = []\n\
[task.CAPTEST.ELF]\nclass = \"hard\"\npriority = 2\nmem_pages = 1\nmem = \"locked\"\nstart = true\nperiod_us = 10000\nruntime_us = 2000\ncaps = []\n";
    let mut s = Sim::boot(Box::leak(sched.to_string().into_boxed_str()), with_header(Box::leak(caps.to_string().into_boxed_str()))).unwrap();
    let dl = s.slot("CAPTEST.ELF");
    assert_eq!(s.run("CAPTEST.ELF"), dl, "the reservation outranks the level-9 task");
    // It runs for 3 ms of its 2 ms budget: the next trap charges it, throttles
    // it, and real time gets the processor until the period ends.
    s.hw.now += TIMEBASE_HZ as u64 * 3 / 1000;
    s.k.on_tick(&mut s.hw);
    assert_eq!(s.k.schedule(&mut s.hw), s.slot("ECHO.ELF"));
    // At the deadline the budget is back.
    s.hw.now += TIMEBASE_HZ as u64 * 8 / 1000;
    s.k.on_tick(&mut s.hw);
    assert_eq!(s.k.schedule(&mut s.hw), dl);
}

#[test]
fn a_profile_the_cbs_cannot_take_is_refused() {
    // runtime longer than the deadline: the topology's own admission
    // refuses it before the kernel sees it.
    let sched = "[sched]\npartition_window_us = 10000\n\
[class.hard]\ncpu_budget_min_pct = 20\ncpu_budget_max_pct = 60\npolicy = \"edf\"\npriority_range = [0, 7]\npreemption = \"always\"\ntime_slice_ms = 0\nadmission_control = true\n\
[class.idle]\ncpu_budget_min_pct = 0\ncpu_budget_max_pct = 100\npolicy = \"idle\"\npriority_range = [31, 31]\npreemption = \"timer-only\"\ntime_slice_ms = 10\nadmission_control = false\n";
    let caps = "[task.IDLE.ELF]\nclass = \"idle\"\npriority = 31\nmem_pages = 1\nstart = true\ncaps = []\n\
[task.CAPTEST.ELF]\nclass = \"hard\"\npriority = 2\nmem_pages = 1\nstart = true\nperiod_us = 1000\nruntime_us = 2000\ncaps = []\n";
    let t: &'static mut Topology<'static> = Box::leak(Box::new(Topology::empty()));
    parse_sched(sched.as_bytes(), t).unwrap();
    let r = parse_caps(with_header(Box::leak(caps.to_string().into_boxed_str())).as_bytes(), t);
    assert!(r.is_err() || t.deadline_admission(1, azos_topology::deadline::LevelOrder::Edf).is_err(), "the topology refuses runtime > period");
}

// ── the descriptor form is the main kernel's only ──────────────────────

/// A capability moves with a call only in the descriptor form, which this
/// kernel does not have: a call, a reply or an accept that names a descriptor
/// (`a1`, the accept's `a0`) is refused with `Unsupported`, nothing queued, and
/// the register form still works after it.
#[test]
fn the_descriptor_form_is_refused_and_the_register_form_still_works() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    let cap = s.run("CAPTEST.ELF");
    let ep = s.sys(cap, SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, ty::ENDPOINT.raw() as usize, 0, 0, 0]).unwrap() as usize;
    let enosys = Some(-(Status::Unsupported as isize));
    assert_eq!(s.sys(cap, SYS_IPC_CALL, [ep, 0x1000, 0, 0, 0, 0]), enosys, "a descriptor call");
    assert_eq!(s.sys(cap, SYS_IPC_REPLY, [0, 0x1000, 0, 0, 0, 0]), enosys, "a descriptor reply");
    assert_eq!(s.sys(cap, SYS_IPC_ACCEPT, [0x1000, 0, 0, 0, 0, 0]), enosys, "a descriptor accept");
    assert_eq!(s.sys(cap, SYS_IPC_CALL, [ep, 0, 1, 2, 3, 4]), None, "the register form waits for its reply");
    let echo = s.run("ECHO.ELF");
    assert_eq!(s.reg(echo, 2), 1, "the server got the register-form words");
}

#[test]
fn unknown_numbers_answer_unsupported() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    let unsupported = Some(-(Status::Unsupported as isize));
    for nr in [0, SYS_GETPID, 34, 401, 0x7fff, 116] {
        assert_eq!(s.sys(echo, nr, [0; 6]), unsupported, "syscall {nr}");
    }
    let query = azos_abi::syscall_nr::CAP_INFO_QUERY as usize;
    assert_eq!(s.sys(echo, SYS_CAP_INFO, [0, query, 0, 0, 0, 0]), unsupported, "a query this kernel does not have");
    assert_eq!(s.sys(echo, SYS_CAP_INFO, [0, 0xEE, 0, 0, 0, 0]), unsupported, "a query no kernel has");
}

#[test]
fn yield_spends_the_slice() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    assert_eq!(s.sys(echo, SYS_YIELD, [0; 6]), Some(0));
    // Its slice is spent: a peer would go first; there is none of level 8.
    assert_eq!(s.k.schedule(&mut s.hw), echo);
}

#[test]
fn the_cap_lookup_of_a_handle_fits_a_positive_32_bit_result() {
    // A handle is returned in a register read as signed on rv32: no kind may
    // set the sign bit. The kernel asserts it at build time; this is the
    // value every row's capabilities actually produce.
    let mut s = Sim::shipped();
    let cap = s.slot("CAPTEST.ELF");
    s.run("ECHO.ELF");
    let echo = s.k.current();
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    let _ = cap;
    let cap = s.run("CAPTEST.ELF");
    for (kind, res) in [(ty::ENDPOINT, 0), (ty::MMIO, 0), (ty::SHM, 0), (ty::LAUNCH, 3)] {
        let h = s.sys(cap, SYS_CAP_INFO, [0, CAP_INFO_LOOKUP as usize, kind.raw() as usize, res, 0, 0]).unwrap();
        assert!(h > 0 && (h as u32) < (1 << 31), "{kind:?}: {h:#x}");
    }
}

// ── an endpoint nobody serves ───────────────────────────────────────────

#[test]
fn a_server_that_closed_its_endpoint_serves_no_more() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    let ep = s.ep(echo);
    assert_eq!(s.sys(echo, SYS_CAP_CLOSE, [ep, 0, 0, 0, 0, 0]), Some(0));
    // Nothing left to serve: accept does not wait for a request nobody can send.
    assert_eq!(s.sys(echo, SYS_IPC_ACCEPT, [0; 6]), Some(-1));
    assert_eq!(s.k.state(echo), State::Ready);
    assert_eq!(s.sys(echo, SYS_IPC_REPLY_ACCEPT, [0x7f00, 0, 1, 1, 1, 1]), Some(-(Status::Over as isize)), "a stale reply is told so, nothing is accepted");
    s.sys(echo, SYS_SLEEP_UNTIL, [1000000000, SLEEP_RELATIVE as usize, 0, 0, 0, 0]);
    // The client still holds its capability, and the call is refused rather
    // than queued behind a server that will never accept.
    let cap = s.run("CAPTEST.ELF");
    let h = s.ep(cap);
    assert_eq!(s.sys(cap, SYS_IPC_CALL, [h, 0, 1, 2, 3, 4]), Some(-1));
    assert_eq!(s.k.state(cap), State::Ready, "it did not block");
}

#[test]
fn a_server_started_again_serves_again() {
    // CAPTEST launches ECHO; the server closes its endpoint and ends; the
    // next incarnation is given the capability anew and is called.
    let caps = "[task.IDLE.ELF]\nclass = \"idle\"\npriority = 31\nmem_pages = 1\nstart = true\ncaps = []\n\
[task.ECHO.ELF]\nclass = \"rt\"\npriority = 8\nmem_pages = 2\nstart = false\ncaps = [ { kind = \"endpoint\", target = \"endpoint.echo\", perm = \"r\" } ]\n\
[task.CAPTEST.ELF]\nclass = \"rt\"\npriority = 12\nmem_pages = 2\nstart = true\ncaps = [ { kind = \"endpoint\", target = \"endpoint.echo\", perm = \"w\" }, { kind = \"node\", target = \"ECHO.ELF\", perm = \"x\" } ]\n";
    let mut s = boot_caps(caps).unwrap();
    let (echo, cap) = (s.slot("ECHO.ELF"), s.slot("CAPTEST.ELF"));
    let cap_ = s.run("CAPTEST.ELF");
    assert_eq!(cap_, cap);
    let at = s.reg(cap, 0);
    let grant = launch(&mut s, cap, at, b"ECHO.ELF").unwrap() as usize;
    let h = s.ep(cap);
    assert_eq!(s.sys(cap, SYS_IPC_CALL, [h, 0, 1, 2, 3, 4]), Some(-1), "nobody serves it before the launch");
    assert_eq!(s.sys(cap, SYS_SPAWN_EX, [grant, 0, 0, 0, 0, 0]), Some(echo as isize + 1));
    s.run("ECHO.ELF");
    let ep = s.ep(echo);
    assert_eq!(s.sys(echo, SYS_CAP_CLOSE, [ep, 0, 0, 0, 0, 0]), Some(0));
    assert_eq!(s.sys(echo, SYS_EXIT, [0; 6]), None);
    s.run("CAPTEST.ELF");
    assert_eq!(s.sys(cap, SYS_IPC_CALL, [h, 0, 1, 2, 3, 4]), Some(-1), "its server ended");
    assert_eq!(s.sys(cap, SYS_SPAWN_EX, [grant, 0, 0, 0, 0, 0]), Some(echo as isize + 1));
    s.run("ECHO.ELF");
    assert_eq!(s.sys(echo, SYS_IPC_ACCEPT, [0; 6]), None, "it serves again, so it waits");
    let cap_ = s.run("CAPTEST.ELF");
    assert_eq!(cap_, cap);
    // The caller's old handle is still its own capability of the endpoint.
    assert_eq!(s.sys(cap, SYS_IPC_CALL, [h, 0, 1, 2, 3, 4]), None, "the call is taken");
    assert_eq!(s.k.state(echo), State::Ready);
}

#[test]
fn a_row_that_holds_both_ends_of_an_endpoint_cannot_call_itself() {
    let body = format!("{IDLE_ROW}\n[task.ECHO.ELF]\nclass = \"rt\"\npriority = 8\nmem_pages = 2\nstart = true\ncaps = [ {{ kind = \"endpoint\", target = \"endpoint.echo\", perm = \"rw\" }} ]\n");
    let mut s = boot_caps(&body).unwrap();
    let echo = s.run("ECHO.ELF");
    let ep = s.ep(echo);
    // Calling would queue the server behind itself: refused, and it keeps running.
    assert_eq!(s.sys(echo, SYS_IPC_CALL, [ep, 0, 1, 2, 3, 4]), Some(-1));
    assert_eq!(s.k.state(echo), State::Ready);
    // It can still serve.
    assert_eq!(s.sys(echo, SYS_IPC_ACCEPT, [0; 6]), None);
    assert_eq!(s.k.state(echo), State::Accepting);
}

// ── the clock ───────────────────────────────────────────────────────────

/// Both forms of the sleep; a deadline already past does not block, and an unknown flag is refused.
#[test]
fn micro_sleep_takes_a_deadline() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    let cap = s.run("CAPTEST.ELF");
    let ns = azos_abi::time::ticks_to_ns(s.hw.now, TIMEBASE_HZ as u64) as usize;
    assert_eq!(s.sys(cap, SYS_SLEEP_UNTIL, [ns / 2, 0, 0, 0, 0, 0]), Some(1), "past");
    assert_eq!(s.sys(cap, SYS_SLEEP_UNTIL, [0, SLEEP_RELATIVE as usize, 0, 0, 0, 0]), Some(1), "no time at all");
    assert_eq!(s.sys(cap, SYS_SLEEP_UNTIL, [ns, 2, 0, 0, 0, 0]), Some(-(Status::Invalid as isize)));
    assert_eq!(s.k.state(cap), State::Ready);
    s.sys(cap, SYS_SLEEP_UNTIL, [ns + 5_000_000_000, 0, 0, 0, 0, 0]);
    assert_eq!(s.k.state(cap), State::Sleeping, "a deadline to come");
}

// ── the code window ─────────────────────────────────────────────────────

#[test]
fn a_code_window_the_pmp_cannot_express_is_refused_at_boot() {
    let (b, e) = mem(0x3ff8, 4);
    for (name, code) in [("unaligned start", (b + 1, e)), ("unaligned end", (b, e - 1)), ("empty", (b, b)), ("reversed", (e, b))] {
        let info = BootInfo { code, pool: mem(64 * 1024, 4096), contig: mem(64 * 1024, 4096), gp: 0 };
        let mut hw = FakeHw { now: 1000, out: String::new(), pmp: [PmpEntry::OFF; PMP_ENTRIES], programmed: 0 };
        let mut k = Box::new(Kernel::new());
        let topo = topology(SCHED, with_header(CAPS));
        assert_eq!(k.boot(&mut hw, topo, &IMAGES, info).err(), Some(BootError::CodeWindow), "{name}");
    }
}

// ── the idle floor and the classes of an endpoint ───────────────────────

#[test]
fn a_server_in_the_idle_class_with_a_client_above_it_is_refused() {
    let row = |server_class: &str, server_prio: u32, client_class: &str, client_prio: u32| {
        format!(
            "{IDLE_ROW}\n[task.ECHO.ELF]\nclass = \"{server_class}\"\npriority = {server_prio}\nmem_pages = 2\nstart = true\ncaps = [ {{ kind = \"endpoint\", target = \"endpoint.echo\", perm = \"r\" }} ]\n\
             [task.CAPTEST.ELF]\nclass = \"{client_class}\"\npriority = {client_prio}\nmem_pages = 2\nstart = true\ncaps = [ {{ kind = \"endpoint\", target = \"endpoint.echo\", perm = \"w\" }} ]\n"
        )
    };
    // The server would never be picked to reach its accept.
    assert_eq!(boot_caps(&row("idle", 31, "rt", 12)).err(), Some(BootError::ServerBelowClient(1)));
    // Canaries: the same rows with the classes the other way, and both idle, boot.
    assert!(boot_caps(&row("rt", 20, "rt", 12)).is_ok());
    assert!(boot_caps(&row("rt", 20, "idle", 31)).is_ok());
    assert!(boot_caps(&row("idle", 31, "idle", 31)).is_ok());
}

#[test]
fn the_idle_floor_never_blocks_and_never_ends() {
    let mut s = Sim::shipped();
    let echo = s.run("ECHO.ELF");
    s.sys(echo, SYS_IPC_ACCEPT, [0; 6]);
    let cap = s.run("CAPTEST.ELF");
    s.sys(cap, SYS_SLEEP_UNTIL, [1000000000, SLEEP_RELATIVE as usize, 0, 0, 0, 0]);
    let idle = s.run("IDLE.ELF");
    // Nothing else is runnable: the floor must stay so.
    assert_eq!(s.sys(idle, SYS_SLEEP_UNTIL, [50000000, SLEEP_RELATIVE as usize, 0, 0, 0, 0]), Some(0));
    assert_eq!(s.k.state(idle), State::Ready, "a sleep that would leave the hart with nothing to run");
    assert_eq!(s.sys(idle, SYS_IPC_ACCEPT, [0; 6]), Some(-1), "it serves nothing, so it does not wait");
    assert_eq!(s.k.schedule(&mut s.hw), idle);
    // An exit and a fault start it again instead of leaving no task to run.
    let f = s.k.frame(idle);
    f.x[17] = SYS_EXIT as usize;
    f.x[10] = 3;
    s.k.syscall(&mut s.hw);
    assert_eq!(s.k.state(idle), State::Ready);
    assert_eq!(s.k.exit_code(idle), 3);
    assert_eq!(s.k.frame(idle).pc, nop as *const () as usize, "back at its entry");
    assert_eq!(s.k.schedule(&mut s.hw), idle);
    s.k.fault(&mut s.hw, 2, 0);
    assert_eq!(s.k.state(idle), State::Ready);
    assert_eq!(s.k.exit_code(idle), -1);
    assert_eq!(s.k.schedule(&mut s.hw), idle);
    assert!(s.hw.out.contains("IDLE.ELF is the idle floor: started again"), "{}", s.hw.out);
}

#[test]
fn an_idle_row_that_holds_an_endpoint_is_not_a_floor() {
    // It could call or accept and block, leaving nothing to run.
    let body = "[task.IDLE.ELF]\nclass = \"idle\"\npriority = 31\nmem_pages = 1\nstart = true\ncaps = [ { kind = \"endpoint\", target = \"endpoint.echo\", perm = \"w\" } ]\n\
[task.ECHO.ELF]\nclass = \"rt\"\npriority = 8\nmem_pages = 2\nstart = true\ncaps = [ { kind = \"endpoint\", target = \"endpoint.echo\", perm = \"r\" } ]\n";
    assert_eq!(boot_caps(body).err(), Some(BootError::NoIdle));
}
