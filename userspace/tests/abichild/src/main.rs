// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `argv[1]` names the mode. A fault exits as `128 + signal`.
//! An adopted orphan waits until its adopter starts a sentinel. No capability carries that release. A Domain handle comes only from a spawn.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("abichild: the fault, foreign-program and register-index arms know riscv64, aarch64 and x86_64: a new ISA names them here");

use azos_libsys as sys;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering as AO};

// Each program uses the half of it the other does not.
#[expect(dead_code, reason = "The child shares the task and spawn helpers used by the parent probe")]
#[path = "shared.rs"]
mod shared;
use shared::*;

/// Exit code when the orphan saw `want` adopt it.
const ORPHAN_ADOPTED: i32 = 0x5A;
/// Exit code when that did not happen before the deadline.
const ORPHAN_NOT_ADOPTED: i32 = 0x5B;
#[no_mangle]
pub extern "C" fn _start(_a0: usize, a1: usize) -> ! {
    sys::startup_init(a1);
    let mode = sys::arg(1).unwrap_or(b"");
    let arg = |i: usize| sys::arg(i).unwrap_or(b"");
    let num = |i: usize| parse_dec(arg(i)).unwrap_or(0);
    match mode {
        b"exit" => sys::exit(num(2) as i32),
        b"fault-udf" => fault_udf(),
        b"fault-regs" => fault_regs(),
        b"fault-null" => {
            unsafe { core::ptr::write_volatile(0x10 as *mut u32, 1) };
            sys::exit(0)
        }
        b"touch" => touch(num(2) as usize, num(3) as i32),
        b"nap" => {
            sys::sleep(num(2));
            sys::exit(0)
        }
        b"storm-spin" => {
            spawn_thread(t_spin, 0);
            spawn_thread(t_spin, 1);
            sys::sleep(1);
            sys::exit(7)
        }
        b"storm-fault" => {
            spawn_thread(t_spin, 0);
            spawn_thread(t_null_store, 1);
            sys::exit(7)
        }
        b"threads-exit" => {
            spawn_thread(t_spin, 0);
            sys::sleep(5);
            sys::exit(7)
        }
        b"store-code" => {
            unsafe { core::ptr::write_volatile(store_code as fn() as usize as *mut u8, 0x00) };
            sys::exit(0x77)
        }
        b"store-rodata" => {
            let ro = core::hint::black_box(&RO_WORD as *const u64 as usize);
            unsafe { core::ptr::write_volatile(ro as *mut u8, 0x00) };
            sys::exit(0x77)
        }
        b"read-into-code" => read_into_code(),
        b"call-rodata" => call_rodata(),
        b"mmap-ro" => mmap_store(sys::Prot::READ),
        b"mmap-none" => mmap_store(sys::Prot::NONE),
        b"udp-server" => udp_server(num(2) as u32, num(3) as u16),
        b"foreign" => foreign(),
        b"orphan-mid" => {
            let pid = spawn_child(&[b"orphan-leaf", arg(2)]);
            sys::exit(if pid > 0 { 0 } else { 1 })
        }
        b"orphan-leaf" => orphan_leaf(num(2) as u32),
        b"orphan-sentinel" => orphan_sentinel(num(2) as u32),
        b"subreaper" => subreaper(),
        b"ioport" => ioport(arg(2)),
        b"receipt" => receipt(),
        b"stream-child" | b"stream-leaf" => stream(mode, arg(2), arg(3)),
        b"stream-rekey" => wait_for_rekey(),
        b"seed" => sys::exit(i32::from(sys::rand::fill_any(&mut [0; 16]).is_err())),
        _ => sys::exit(99),
    }
}

fn stream(mode: &[u8], parent: &[u8], ancestor: &[u8]) -> ! {
    let Some(parent_print) = parse_dec(parent) else { sys::exit(1) };
    let Some(mine) = stream_print() else { sys::exit(2) };
    if mine == parent_print { sys::exit(3) }
    if mode == b"stream-leaf" {
        sys::exit(match parse_dec(ancestor) {
            Some(print) if mine != print => STREAMS_DISTINCT,
            _ => 4,
        });
    }
    let mut buf = [0; 20];
    let pid = spawn_child(&[b"stream-leaf", dec(mine, &mut buf), parent]);
    if pid <= 0 { sys::exit(5) }
    let (got, status) = reap_by_tid(pid);
    sys::exit(if got == pid { status } else { 6 })
}

/// After Entropy is closed, the startup slot still serves this generation.
/// The parent keeps drawing until a reseed invalidates that slot.
fn wait_for_rekey() -> ! {
    let Some(ep) = sys::dev::lookup(sys::dev::key::ENTROPY, 0) else { sys::exit(1) };
    if sys::close_typed(ep) != 0 || sys::dev::lookup(sys::dev::key::ENTROPY, 0).is_some() {
        sys::exit(2)
    }
    let mut out = [0; 16];
    if sys::rand::fill(&mut out).is_err() { sys::exit(3) }
    let mut deadline = Deadline::in_ms(75_000);
    while !deadline.expired() {
        out.fill(0xa5);
        match sys::rand::fill(&mut out) {
            Err(sys::rand::Error::NoKey) if out == [0xa5; 16] => sys::exit(0),
            Ok(()) | Err(sys::rand::Error::Busy) => sys::sleep(50),
            _ => sys::exit(4),
        }
    }
    sys::exit(5)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    sys::exit(2)
}

/// Ring-3 port I/O, x86_64 (`abitest`'s `check_ioports`). The row owns one
/// port, POST 0x80 (`ioport.128.1` on QEMU). `granted`: open it, read it,
/// exit 0. `stray`: open it, then read 0x84, which no range covers. #GP kills
/// the child (139), or 3 if the read returned. `closed`: read 0x80 with
/// nothing open. Same kill, or 3 if the read returned. `revoked`: open, read,
/// close the capability, read again. The close takes the port back. Same
/// kill, 3 if the second read returned, 5 if the close was refused. 4 means
/// the open was refused. Reads only, of ports QEMU leaves empty, so a check
/// that fails to fault changes no device.
fn ioport(which: &[u8]) -> ! {
    const POST: u16 = 0x80;
    const STRAY: u16 = 0x84;
    match which {
        b"revoked" => {
            let Ok(io) = sys::device::ioport_open(POST, 1) else { sys::exit(4) };
            core::hint::black_box(io.inb(POST));
            if sys::device::ioport_close(io).is_err() {
                sys::exit(5);
            }
            // Range is closed. Bare `in`: the `IoPorts` went with the close.
            #[cfg(target_arch = "x86_64")]
            unsafe {
                core::arch::asm!("in al, dx", in("dx") POST, out("al") _, options(nomem, nostack));
            }
            // No port space on this arch. The open above already refused; abitest only asks on x86_64.
            #[cfg(not(target_arch = "x86_64"))]
            sys::exit(99);
            #[allow(unreachable_code, reason = "Only the x86_64 port probe reaches the exit status for a port access that returned")]
            sys::exit(3)
        }
        b"granted" | b"stray" => {
            let Ok(io) = sys::device::ioport_open(POST, 1) else { sys::exit(4) };
            let port = if which == b"granted" { POST } else { STRAY };
            core::hint::black_box(io.inb(port));
            sys::exit(if which == b"granted" { 0 } else { 3 })
        }
        b"closed" => {
            // Never opened. Bare `in`: an `IoPorts` exists only for an open range.
            #[cfg(target_arch = "x86_64")]
            unsafe {
                core::arch::asm!("in al, dx", in("dx") POST, out("al") _, options(nomem, nostack));
            }
            // No port space on this arch, so nothing to probe. abitest only asks on x86_64.
            #[cfg(not(target_arch = "x86_64"))]
            sys::exit(99);
            #[allow(unreachable_code, reason = "Only the x86_64 port probe reaches the exit status for a port access that returned")]
            sys::exit(3)
        }
        _ => sys::exit(99),
    }
}

/// `fault_regs` loads 0x5ee1c0de0001 and 0x5ee1c0de0002. `tools/gate/core_check.py` looks for those two words.
const MARKER_BASE: u64 = 0xA5A5_0000_0000_0010;

/// NULL store with callee-saved registers pinned, so the core can be checked
/// register by register and against the stack bytes. Two fixed words, plus the
/// address of an eight-word marker. riscv64 `s2 s3 s4`, aarch64 `x23 x24 x25`,
/// x86_64 `r13 r14 r12`.
#[inline(never)]
fn fault_regs() -> ! {
    let marker: [u64; 8] = core::array::from_fn(|i| MARKER_BASE + i as u64);
    let m = core::hint::black_box(marker.as_ptr());
    unsafe {
        #[cfg(target_arch = "riscv64")]
        core::arch::asm!(
            "li s2, 0x5ee1c0de0001", "li s3, 0x5ee1c0de0002", "mv s4, {m}", "li t0, 0x10", "sd t0, 0(t0)",
            m = in(reg) m, out("s2") _, out("s3") _, out("s4") _, out("t0") _);
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!(
            "movz x23, #0x0001", "movk x23, #0xc0de, lsl #16", "movk x23, #0x5ee1, lsl #32",
            "movz x24, #0x0002", "movk x24, #0xc0de, lsl #16", "movk x24, #0x5ee1, lsl #32",
            "mov x25, {m}", "mov x9, #0x10", "str x9, [x9]",
            m = in(reg) m, out("x23") _, out("x24") _, out("x25") _, out("x9") _);
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "mov r13, 0x5ee1c0de0001", "mov r14, 0x5ee1c0de0002", "mov r12, {m}", "mov rax, 0x10", "mov qword ptr [rax], rax",
            m = in(reg) m, out("r12") _, out("r13") _, out("r14") _, out("rax") _);
    }
    sys::exit(1)
}

fn fault_udf() -> ! {
    unsafe {
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("udf #0");
        #[cfg(target_arch = "riscv64")]
        core::arch::asm!("unimp");
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("ud2");
    }
    sys::exit(0)
}

/// Map `pages` pages one at a time, write one byte in each granted page, exit `code`.
/// A bss `static` would be mapped at load and charged to the row budget. The parent measures these maps.
fn touch(pages: usize, code: i32) -> ! {
    for _ in 0..pages {
        let a = map_word(sys::PAGE_SIZE as u64, sys::Prot::READ_WRITE);
        if a <= 0 {
            break;
        }
        unsafe { core::ptr::write_volatile(a as *mut u8, 1) };
    }
    sys::exit(code)
}

#[repr(C, align(16))]
struct Stack([u8; 4096]);
static mut STACKS: [Stack; 2] = [const { Stack([0; 4096]) }; 2];
static SPIN: AtomicU64 = AtomicU64::new(0);

/// Exit 3 if the thread cannot be created. The parent treats 3 as a failed spawn.
fn spawn_thread(entry: sys::ThreadEntry, i: usize) {
    let top = core::ptr::addr_of_mut!(STACKS) as usize + (i + 1) * core::mem::size_of::<Stack>();
    if sys::thread::create(entry, top, 0, core::ptr::null_mut()).is_err() {
        sys::exit(3);
    }
}

/// Spins until the process exits. The thread itself never stops.
extern "C" fn t_spin(_z: u64, _stack: u64, _arg: u64) -> ! {
    loop {
        SPIN.fetch_add(1, AO::Relaxed);
    }
}

/// NULL store, right away. The fault should kill the whole process.
extern "C" fn t_null_store(_z: u64, _stack: u64, _arg: u64) -> ! {
    unsafe { core::ptr::write_volatile(0x8 as *mut u32, 1) };
    sys::thread_exit(0)
}

static RO_WORD: u64 = 0x5752_5f4f_5f4e_4c59; // in .rodata

/// `store-code` overwrites the first byte of this.
#[inline(never)]
fn store_code() {}

/// `read()` into this process's own code. The kernel's write is refused the
/// same way a user store is: code is not writable. Exit 0 when the read was refused.
fn read_into_code() -> ! {
    let code = store_code as fn() as usize;
    let f = open_root(sys::cstr!(b"/fat/CONFIG.INI"), sys::OpenFlags::READ);
    let code_buf = unsafe { core::slice::from_raw_parts_mut(code as *mut u8, 1) };
    let r = if f >= 0 { sys::posix::file_read_typed(f as u32, code_buf) } else { -1 };
    sys::exit(if f >= 0 && r < 0 { 0 } else { 1 })
}

/// Call a `ret` that lives in `.rodata`. Read-only data is never executable, so the process dies on the first fetch.
fn call_rodata() -> ! {
    #[cfg(target_arch = "riscv64")]
    static RET: [u32; 1] = [0x0000_8067]; // jalr x0, 0(ra)
    #[cfg(target_arch = "aarch64")]
    static RET: [u32; 1] = [0xd65f_03c0]; // ret
    #[cfg(target_arch = "x86_64")]
    static RET: [u32; 1] = [0x0000_00c3]; // ret (one byte, c3)
    let ro = core::hint::black_box(RET.as_ptr() as usize);
    // SAFETY: the point of the mode; on a correct kernel the call faults at
    // its first fetch and never returns.
    let f: extern "C" fn() = unsafe { core::mem::transmute(ro) };
    f();
    sys::exit(0x66)
}

/// Store to a page mapped with `prot`. `PROT_READ` and `PROT_NONE` should fault.
fn mmap_store(prot: sys::Prot) -> ! {
    let m = map_word(4096, prot);
    if m <= 0 {
        sys::exit(2);
    }
    unsafe { core::ptr::write_volatile(m as *mut u8, 1) };
    sys::exit(0x77)
}

/// Reply "pong" to the first datagram on `ip`:`port`. The sender is whoever wrote it.
fn udp_server(ip: u32, port: u16) -> ! {
    const REPLY: &[u8] = b"pong";
    let s = sys::socket_typed(sys::SocketKind::UDP4, None);
    if s < 0 {
        sys::exit(1);
    }
    if sys::bind_typed(s as u32, &sys::SockAddr::v4(ip.to_be_bytes(), port)) != 0 {
        sys::exit(1);
    }
    let mut buf = [0u8; 32];
    let mut sender = sys::SockAddr::v4([0; 4], 0);
    let mut deadline = Deadline::in_ms(30_000);
    while !deadline.expired() {
        let n = sys::recvfrom_typed(s as u32, &mut buf, Some(&mut sender));
        if n > 0 {
            let _ = sys::sendto_typed(s as u32, REPLY, Some(&sender));
            break;
        }
        sys::yield_now();
    }
    sys::exit(0)
}

/// How long an adopted orphan will wait for its adopter to release it. A stuck adopter hits this. A passing test should not.
const ORPHAN_CEILING_MS: u64 = 30_000;

/// Grandchild of an orphan test. Wait until the task list shows parent `want`,
/// then stay up until the adopter has listed this task and spawned the sentinel
/// (a second child of `want`; see [`release_orphan`]). Exit [`ORPHAN_ADOPTED`],
/// or [`ORPHAN_NOT_ADOPTED`] if the deadline hits first.
fn orphan_leaf(want: u32) -> ! {
    let me = sys::domain::self_id().map_or(0, |t| t.raw());
    let mut deadline = Deadline::in_ms(5_000);
    while !deadline.expired() {
        if parent_of(me) == want {
            let mut ceiling = Deadline::in_ms(ORPHAN_CEILING_MS);
            while child_count(want) < 2 && !ceiling.expired() {
                sys::sleep(5);
            }
            sys::exit(ORPHAN_ADOPTED);
        }
        sys::sleep(5);
    }
    sys::exit(ORPHAN_NOT_ADOPTED)
}

/// The adopter's release of `orphan`. Stays a child of the adopter until the
/// task list drops `orphan`, so the orphan can see the sentinel. Exit 0, or 1 at the ceiling.
fn orphan_sentinel(orphan: u32) -> ! {
    let mut ceiling = Deadline::in_ms(ORPHAN_CEILING_MS);
    while !task_exited(orphan) {
        if ceiling.expired() {
            sys::exit(1);
        }
        sys::sleep(5);
    }
    sys::exit(0)
}

/// Mark this task a subreaper, spawn a child that spawns the orphan and exits,
/// and check the orphan landed here rather than on init. One bit per failed step. 0 means every check held.
fn subreaper() -> ! {
    let sme = sys::domain::self_id().map_or(0, |t| t.raw());
    let mut bad = 0i32;
    if sys::domain::subreaper(sys::domain::Subreaper::Set) != Ok(true) { bad |= 1; }
    let mut sme_dec = [0u8; 20];
    let want = dec(sme as u64, &mut sme_dec);
    let mid = spawn_child(&[b"orphan-mid", want]);
    if mid <= 0 { sys::exit(bad | 2); }
    let (got, st) = reap_by_tid(mid);
    if got != mid || st != 0 { bad |= 4; }
    let orphan = only_child_of(sme);
    if orphan == 0 { bad |= 8; }
    if orphan != 0 {
        // Visible in the list, so start the sentinel.
        let sentinel = release_orphan(orphan);
        if sentinel <= 0 { bad |= 128; }
        let (got, st) = reap_by_tid(orphan as isize);
        if got != orphan as isize { bad |= 16; }
        if st != ORPHAN_ADOPTED { bad |= 32; }
        if sentinel > 0 && reap_by_tid(sentinel) != (sentinel, 0) { bad |= 128; }
    }
    if sys::domain::subreaper(sys::domain::Subreaper::Clear) != Ok(false) { bad |= 64; }
    sys::exit(bad)
}

// Registers a trap entry, then resumes into a small foreign program (assembly,
// its own stack) that traps three times. Each trap comes back to the entry
// with the program's registers in the frame. The entry writes an answer and
// resumes. One register holds a value the whole time, and the second trap
// uses the first answer, so a register lost on the way in or out shows up.
// On x86_64 the first answer also sets rcx and r11, which `syscall` clobbers.
// The program copies them for the second trap: resume has to hand back the
// runtime's values, not the RIP and RFLAGS a lean `sysret` leaves behind.
// Exit 0 when the exchange held. Otherwise exit the number of the step that failed.

type Frame = sys::foreign_abi::ForeignFrame;
const REG_NUMBER: usize = sys::foreign_abi::REG_NUMBER;
const REG_RESULT: usize = sys::foreign_abi::REG_RESULT;
const REG_FIRST_ARG: usize = sys::foreign_abi::REG_FIRST_ARG;
const REG_SP: usize = sys::foreign_abi::REG_SP;

/// Trap numbers the program raises, the argument it passes, and the value it keeps in a register.
const FOREIGN_CALL_A: u64 = 0x7001;
const FOREIGN_CALL_B: u64 = 0x7002;
const FOREIGN_CALL_DONE: u64 = 0x7003;
const FOREIGN_ARG: u64 = 20;
const FOREIGN_KEEP: u64 = 0x1234;

/// Frame index of the register held across traps, and of the one that receives the first answer.
#[cfg(target_arch = "riscv64")]
const FOREIGN_KEEP_REG: usize = 9; // s1
#[cfg(target_arch = "riscv64")]
const FOREIGN_COPY_REG: usize = 18; // s2
#[cfg(target_arch = "aarch64")]
const FOREIGN_KEEP_REG: usize = 19;
#[cfg(target_arch = "aarch64")]
const FOREIGN_COPY_REG: usize = 20;
#[cfg(target_arch = "x86_64")]
const FOREIGN_KEEP_REG: usize = 3; // rbx
#[cfg(target_arch = "x86_64")]
const FOREIGN_COPY_REG: usize = 12; // r12
/// x86_64 frame indices: rcx and r11 (set in the first answer), r13 and r14 (copies the second trap reports).
#[cfg(target_arch = "x86_64")]
const FOREIGN_RCX_REG: usize = 1;
#[cfg(target_arch = "x86_64")]
const FOREIGN_R11_REG: usize = 11;
#[cfg(target_arch = "x86_64")]
const FOREIGN_RCX_COPY_REG: usize = 13;
#[cfg(target_arch = "x86_64")]
const FOREIGN_R11_COPY_REG: usize = 14;
#[cfg(target_arch = "x86_64")]
const FOREIGN_RCX: u64 = 0x5a5a_0001;
#[cfg(target_arch = "x86_64")]
const FOREIGN_R11: u64 = 0x5a5a_0002;

static FOREIGN_STEP: AtomicU32 = AtomicU32::new(0);

// Foreign program, and the runtime's trap entry. The entry is reached with the
// frame address in the first argument register and in the stack pointer.
#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    ".globl foreign_probe_prog",
    "foreign_probe_prog:",
    "    li s1, 0x1234",
    "    li a0, 20",
    "    li a7, 0x7001",
    "    ecall",
    "    mv s2, a0",
    "    li a7, 0x7002",
    "    ecall",
    "    li a7, 0x7003",
    "    ecall",
    "1:  j 1b",
    ".globl foreign_probe_entry",
    "foreign_probe_entry:",
    "    call foreign_probe_handler",
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".globl foreign_probe_prog",
    "foreign_probe_prog:",
    "    mov x19, #0x1234",
    "    mov x0, #20",
    "    mov x8, #0x7001",
    "    svc #0",
    "    mov x20, x0",
    "    mov x8, #0x7002",
    "    svc #0",
    "    mov x8, #0x7003",
    "    svc #0",
    "1:  b 1b",
    ".globl foreign_probe_entry",
    "foreign_probe_entry:",
    "    bl foreign_probe_handler",
);
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl foreign_probe_prog",
    "foreign_probe_prog:",
    "    mov ebx, 0x1234",
    "    mov edi, 20",
    "    mov eax, 0x7001",
    "    syscall",
    "    mov r12, rax",
    "    mov r13, rcx",
    "    mov r14, r11",
    "    mov eax, 0x7002",
    "    syscall",
    "    mov eax, 0x7003",
    "    syscall",
    "1:  jmp 1b",
    ".globl foreign_probe_entry",
    "foreign_probe_entry:",
    "    call foreign_probe_handler",
);

unsafe extern "C" {
    fn foreign_probe_prog();
    fn foreign_probe_entry();
}

/// Runtime side of one reflected trap: answer and resume, or exit.
#[unsafe(no_mangle)]
unsafe extern "C" fn foreign_probe_handler(frame: *mut Frame) -> ! {
    // SAFETY: the frame the kernel pushed on this stack.
    let f = unsafe { &mut *frame };
    let num = f.gpr[REG_NUMBER];
    let step = FOREIGN_STEP.fetch_add(1, AO::Relaxed);
    match (step, num) {
        (0, FOREIGN_CALL_A) => {
            // Argument and kept register both survived the reflect.
            let arg = f.gpr[REG_FIRST_ARG];
            if arg != FOREIGN_ARG || f.gpr[FOREIGN_KEEP_REG] != FOREIGN_KEEP {
                sys::exit(11);
            }
            f.gpr[REG_RESULT] = arg * 2 + 1;
            #[cfg(target_arch = "x86_64")]
            {
                f.gpr[FOREIGN_RCX_REG] = FOREIGN_RCX;
                f.gpr[FOREIGN_R11_REG] = FOREIGN_R11;
            }
            // riscv64 and aarch64: the trap clobbers nothing, so there is no scratch pair to fill in.
            #[cfg(not(target_arch = "x86_64"))]
            {}
        }
        (1, FOREIGN_CALL_B) => {
            // First answer and kept register both survived the resume.
            if f.gpr[FOREIGN_COPY_REG] != FOREIGN_ARG * 2 + 1 || f.gpr[FOREIGN_KEEP_REG] != FOREIGN_KEEP {
                sys::exit(12);
            }
            // x86_64: resume restored the rcx and r11 the first answer set.
            #[cfg(target_arch = "x86_64")]
            if f.gpr[FOREIGN_RCX_COPY_REG] != FOREIGN_RCX || f.gpr[FOREIGN_R11_COPY_REG] != FOREIGN_R11 {
                sys::exit(17);
            }
            #[cfg(not(target_arch = "x86_64"))]
            {}
            f.gpr[REG_RESULT] = 0;
        }
        (2, FOREIGN_CALL_DONE) => sys::exit(0),
        _ => sys::exit(13),
    }
    // SAFETY: the frame, with the result in it.
    unsafe { sys::foreign_resume(frame) };
    sys::exit(14)
}

fn foreign() -> ! {
    // Own stack for the foreign program. The start frame sets pc and sp; every other register stays zero.
    #[repr(C, align(16))]
    struct ProbeStack {
        _bytes: [u8; 4096],
    }
    static mut PROBE_STACK: ProbeStack = ProbeStack { _bytes: [0; 4096] };

    let rc = sys::foreign_entry(foreign_probe_entry as *const () as usize as u64);
    if rc != 0 {
        sys::exit(10);
    }
    let mut f = Frame::ZERO;
    f.pc = foreign_probe_prog as *const () as usize as u64;
    // A static nothing else uses.
    f.gpr[REG_SP] = core::ptr::addr_of_mut!(PROBE_STACK) as u64 + 4096;
    // SAFETY: a frame that starts the program above on its own stack.
    let rc = unsafe { sys::foreign_resume(&f) };
    sys::exit(if rc < 0 { 15 } else { 16 })
}

/// `open_root` as the word these checks compare: a handle, or a negative status.
fn open_root(path: &[u8], flags: sys::OpenFlags) -> isize {
    sys::fs::open_root(path, flags).map_or_else(|e| e.word(), |f| f.into_raw() as isize)
}

/// `map_anon` as the word these checks compare: an address, or a negative status.
fn map_word(len: u64, prot: sys::Prot) -> isize {
    sys::mem::map_anon(len as usize, prot).map_or_else(|e| e.word(), |p| p.as_ptr() as isize)
}

/// Two refusals from a fresh Domain, recorded in that task's vDSO page as its
/// own receipts, 1 then 2. A receipt is this Domain's count, not a record id
/// (those number every Domain's decisions together).
fn receipt() -> ! {
    use azos_abi::invoke::{pledge_class, CLASS_READ, DOMAIN_SELF, DOMAIN_UPTIME, PLEDGE_ALL};
    if sys::vdso_task_map().is_err() {
        sys::exit(RECEIPT_NO_PAGE)
    }
    let me = sys::vdso_task_counters().map_or(0, |c| c.owner_tid);
    if sys::domain::pledge(PLEDGE_ALL & !pledge_class(CLASS_READ)).is_err() {
        sys::exit(RECEIPT_NO_PLEDGE)
    }
    let mut got = [0u64; 2];
    for g in got.iter_mut() {
        let _ = sys::invoke(DOMAIN_SELF.as_raw(), DOMAIN_UPTIME, [0; 4]);
        *g = match sys::vdso_last_decision() {
            Some((tid, id)) if tid == me => id,
            _ => u64::MAX,
        };
    }
    sys::exit(match got {
        [1, 2] => RECEIPT_OK,
        [0, _] => RECEIPT_NONE,
        _ => RECEIPT_WRONG,
    })
}
