// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `argv[1]` names the mode; with none, as a package's row starts it, it reads the entropy pool. A fault exits as `128 + signal`.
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

mod linux_fork_probe;

/// Exit code when the orphan saw `want` adopt it.
const ORPHAN_ADOPTED: i32 = 0x5A;
/// Exit code when that did not happen before the deadline.
const ORPHAN_NOT_ADOPTED: i32 = 0x5B;
#[no_mangle]
pub extern "C" fn _start(_a0: usize, a1: sys::StartupWord) -> ! {
    sys::startup_init(a1);
    let mode = sys::arg(1).unwrap_or(b"");
    let arg = |i: usize| sys::arg(i).unwrap_or(b"");
    let num = |i: usize| parse_dec(arg(i)).unwrap_or(0);
    match mode {
        _ if sys::arg(1).is_none() => entropy_probe(),
        b"exit" => sys::exit(num(2) as i32),
        b"fault-udf" => fault_udf(),
        b"fault-regs" => fault_regs(),
        b"fault-null" => {
            unsafe { core::ptr::write_volatile(0x10 as *mut u32, 1) };
            sys::exit(0)
        }
        b"stack" => use_stack(arg(2)),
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
        b"sqpoll" => {
            let Ok(ring) = sys::ring::setup() else { sys::exit(1) };
            let ok = ring.sqpoll_start(1) && sys::ring::enter(&ring).is_ok()
                && ring.pop().is_some_and(|c| c.tag() == 1 && c.result() == Ok(0)) && ring.polled();
            sys::exit(i32::from(!ok))
        }
        b"thread-refused" => thread_refused(),
        b"store-code" => {
            unsafe { core::ptr::write_volatile(store_code as fn() as usize as *mut u8, 0x00) };
            sys::exit(0x77)
        }
        b"store-rodata" => {
            let ro = core::hint::black_box(&RO_WORD as *const u64 as usize);
            unsafe { core::ptr::write_volatile(ro as *mut u8, 0x00) };
            sys::exit(0x77)
        }
        b"store-relro" => {
            let at = core::hint::black_box(&RELRO_WORD as *const u64 as usize);
            unsafe { core::ptr::write_volatile(at as *mut u64, 0) };
            sys::exit(0x77)
        }
        b"read-into-code" => read_into_code(),
        b"call-rodata" => call_rodata(),
        b"off-pad" => jump_off_pad(),
        b"aslr-where" => aslr_where(),
        b"aslr-stack" => {
            let local = 0u8;
            exit_with_bits(core::hint::black_box(&local as *const u8 as usize) >> 12)
        }
        b"aslr-mmap" => {
            use azos_abi::invoke::{DOMAIN_SELF, DOMAIN_VDSO_MAP};
            let (page, _) = sys::invoke_values::<DOMAIN_VDSO_MAP>(DOMAIN_SELF.to_word(), [0; 4]);
            if page > 0 { exit_with_bits(page as usize >> 12) } else { sys::exit(0x80) }
        }
        b"aslr-vdso" => vdso_where(),
        b"smash" => smash_return(),
        b"mmap-ro" => mmap_store(sys::Prot::READ),
        b"mmap-none" => mmap_store(sys::Prot::NONE),
        b"mmap-loop" => mmap_loop(),
        b"mmap-stale" => mmap_stale(),
        b"udp-server" => udp_server(num(2) as u32, num(3) as u16),
        b"foreign" => foreign(),
        b"foreign-fork" => linux_fork_probe::run(),
        b"orphan-mid" => {
            let pid = spawn_child(&[b"orphan-leaf", arg(2)]);
            sys::exit(if pid > 0 { 0 } else { 1 })
        }
        b"orphan-leaf" => orphan_leaf(num(2) as u32),
        b"orphan-sentinel" => orphan_sentinel(num(2) as u32),
        b"ioport" => ioport(arg(2)),
        b"receipt" => receipt(),
        b"from-offset" => from_offset(),
        b"file-back" => file_back(),
        b"relay" => relay(num(2) as i32),
        b"stream-child" | b"stream-leaf" => stream(mode, arg(2), arg(3)),
        b"stream-rekey" => wait_for_rekey(),
        b"seed" => sys::exit(i32::from(sys::rand::fill_any(&mut [0; 16]).is_err())),
        // arch-only: the vector register file of riscv64 V.
        #[cfg(target_arch = "riscv64")]
        b"vzero" => vzero(),
        _ => sys::exit(99),
    }
}

/// Two draws of the kernel's pool through the `entropy` endpoint of this program's row.
fn entropy_probe() -> ! {
    let Some(ep) = sys::dev::lookup(sys::dev::key::ENTROPY, 0) else {
        sys::println(b"[abichild] entropy: no endpoint in this row");
        sys::exit(1)
    };
    let (mut one, mut two) = ([0u8; 32], [0u8; 32]);
    for _ in 0..200 {
        match sys::dev::entropy_read(ep, &mut one).and_then(|()| sys::dev::entropy_read(ep, &mut two)) {
            Ok(()) if one != two && one != [0; 32] => {
                sys::println(b"[abichild] entropy: two draws read, and they differ");
                sys::exit(0)
            }
            Err(sys::dev::outcome::NOT_READY) => sys::sleep(100),
            _ => break,
        }
    }
    sys::println(b"[abichild] entropy: FAILED");
    sys::exit(1)
}

/// The first vector instruction of a new process is the CSR read in `dump`: it traps, and the kernel hands over a
/// file in which every register and CSR is zero, whatever the hart held for the task before.
// arch-only: the vector register file of riscv64 V.
#[cfg(target_arch = "riscv64")]
fn vzero() -> ! {
    if !vregs::present() {
        sys::exit(VZERO_NO_V)
    }
    let mut got = [0u64; 32 * vregs::ELEMS];
    let (vl, vtype, vcsr) = vregs::dump(&mut got);
    let zero = vl == 0 && vtype == 0 && vcsr == 0 && got.iter().all(|&x| x == 0);
    sys::exit(if zero { VZERO_OK } else { VZERO_DIRTY })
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
    if sys::call_error::word_of(sys::caps::close(ep)) != 0 || sys::dev::lookup(sys::dev::key::ENTROPY, 0).is_some() {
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

/// Ring-3 port I/O, x86_64 (`abitest`'s `check_ioports`). The row asks for port 0x300 (`ioport.768.1`) and for the DMA
/// page register 0x80 (`ioport.128.1`), which the kernel does not mint. `granted`: open 0x300, read it, exit 0. `stray`:
/// open it, then read 0x304, which no range covers. #GP kills the child (139), or 3 if the read returned. `closed`: read
/// 0x300 with nothing open. Same kill, or 3 if the read returned. `revoked`: open, read, close the capability, read again.
/// The close takes the port back. Same kill, 3 if the second read returned, 5 if the close was refused. 4 means the open
/// was refused. `dma-page`: 4 when 0x80 is not among the row's capabilities, 0 when it opened, 5 on another error. Reads
/// only, of ports QEMU leaves empty, so a check that fails to fault changes no device.
fn ioport(which: &[u8]) -> ! {
    const FREE: u16 = 0x300;
    const STRAY: u16 = 0x304;
    match which {
        b"revoked" => {
            let Ok(io) = sys::device::ioport_open(FREE, 1) else { sys::exit(4) };
            core::hint::black_box(io.inb(FREE));
            if sys::device::ioport_close(io).is_err() {
                sys::exit(5);
            }
            // Range is closed. Bare `in`: the `IoPorts` went with the close.
            #[cfg(target_arch = "x86_64")]
            unsafe {
                core::arch::asm!("in al, dx", in("dx") FREE, out("al") _, options(nomem, nostack));
            }
            // No port space on this arch. The open above already refused; abitest only asks on x86_64.
            #[cfg(not(target_arch = "x86_64"))]
            sys::exit(99);
            #[allow(unreachable_code, reason = "Only the x86_64 port probe reaches the exit status for a port access that returned")]
            sys::exit(3)
        }
        b"granted" | b"stray" => {
            let Ok(io) = sys::device::ioport_open(FREE, 1) else { sys::exit(4) };
            let port = if which == b"granted" { FREE } else { STRAY };
            core::hint::black_box(io.inb(port));
            sys::exit(if which == b"granted" { 0 } else { 3 })
        }
        b"closed" => {
            // Never opened. Bare `in`: an `IoPorts` exists only for an open range.
            #[cfg(target_arch = "x86_64")]
            unsafe {
                core::arch::asm!("in al, dx", in("dx") FREE, out("al") _, options(nomem, nostack));
            }
            // No port space on this arch, so nothing to probe. abitest only asks on x86_64.
            #[cfg(not(target_arch = "x86_64"))]
            sys::exit(99);
            #[allow(unreachable_code, reason = "Only the x86_64 port probe reaches the exit status for a port access that returned")]
            sys::exit(3)
        }
        b"dma-page" => sys::exit(match sys::device::ioport_open(0x80, 1) {
            Ok(_) => 0,
            Err(e) if e.code() as isize == sys::Status::NotFound as isize => 4,
            Err(_) => 5,
        }),
        _ => sys::exit(99),
    }
}

/// Uses `left` bytes of stack or a little more, a frame at a time: no page is stepped over.
#[inline(never)]
fn descend(left: usize) -> u8 {
    let mut frame = [0u8; 1024];
    core::hint::black_box(&mut frame);
    let below = if left > frame.len() { descend(left - frame.len()) } else { 0 };
    core::hint::black_box(&frame)[0].wrapping_add(below)
}

/// `inside`: more than the default stack and less than this image asked for. `past`: over its end, a fault.
fn use_stack(how: &[u8]) -> ! {
    let asked = parse_dec(env!("ABICHILD_STACK_BYTES").as_bytes()).unwrap_or(0) as usize;
    let page = sys::page_size();
    core::hint::black_box(descend(match how {
        b"inside" => asked / 16 * 9,
        _ => asked.next_multiple_of(page) + page,
    }));
    sys::exit(STACK_HELD)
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
        let a = map_word(sys::page_size() as u64, sys::Prot::READ_WRITE);
        if a <= 0 {
            break;
        }
        unsafe { core::ptr::write_volatile(a as *mut u8, 1) };
    }
    sys::exit(code)
}

static STACKS: [sys::Claim<sys::thread::Stack<4096>>; 2] = [const { sys::Claim::new(sys::thread::Stack::new()) }; 2];
static SPIN: AtomicU64 = AtomicU64::new(0);

/// Start `entry` on stack `i`, once each. Exit 3 if the thread cannot be created. The parent treats 3 as a failed spawn.
fn spawn_thread(entry: sys::ThreadEntry, i: usize) {
    if STACKS[i].take().is_none_or(|s| sys::thread::create(entry, s, 0).is_err()) {
        sys::exit(3);
    }
}

/// The clear word of the one thread [`thread_refused`] has at a time.
static ONE: AtomicU32 = AtomicU32::new(0);

#[repr(C, align(16))]
struct OneStack([u8; 4096]);
static mut ONE_STACK: OneStack = OneStack([0; 4096]);

extern "C" fn t_exit(_z: u64, _stack: u64, _arg: u64) -> ! {
    sys::thread_exit(0)
}

fn start_one() -> Result<sys::Cap<sys::targets::Thread>, azos_abi::call_error::ThreadError> {
    ONE.store(u32::MAX, AO::Release);
    let top = core::ptr::addr_of_mut!(ONE_STACK) as usize + core::mem::size_of::<OneStack>();
    // SAFETY: one thread at a time runs on ONE_STACK: the last one ended when `one_ended` saw its word, a static, cleared.
    unsafe { sys::thread::create_with_tls(t_exit, top, 0, ONE.as_ptr(), 0) }
}

/// Until the kernel cleared the word: the thread has ended, one that never ran a user instruction too.
fn one_ended() -> bool {
    let mut deadline = Deadline::in_ms(5_000);
    while ONE.load(AO::Acquire) != 0 {
        if deadline.expired() {
            return false;
        }
        let _ = sys::futex::wait(&ONE, u32::MAX, 100_000_000);
    }
    true
}

/// Keeps the handle of each thread it makes until the table is full. The thread refused then ends alone: this process goes on, and
/// once a slot is free it makes another. Exit 7; else which step failed. Ended by the refused thread, it exits with that thread's code.
fn thread_refused() -> ! {
    // No build has more slots (Kconfig MAX_CAPS_PER_TASK).
    const MOST: usize = 1024;
    let mut last = 0;
    for _ in 0..=MOST {
        match start_one() {
            Ok(t) if one_ended() => last = t.into_raw(),
            Ok(_) => sys::exit(4),
            Err(azos_abi::call_error::ThreadError::Cap(azos_abi::cap::CapError::NoSpace)) if last != 0 => {
                if !one_ended() { sys::exit(5) }
                if sys::caps::close(last).is_err() { sys::exit(6) }
                let again = start_one().is_ok();
                sys::exit(if again && one_ended() { 7 } else { 8 })
            }
            Err(_) => sys::exit(3),
        }
    }
    sys::exit(9)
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

/// In the RELRO segment: read-only once the loader has sealed it.
#[link_section = ".data.rel.ro"]
static RELRO_WORD: u64 = 0x5245_4c52_4f5f_5744;

/// `store-code` overwrites the first byte of this.
#[inline(never)]
fn store_code() {}

/// `read()` into this process's own code. The kernel's write is refused the
/// same way a user store is: code is not writable. Exit 0 when the read was refused.
fn read_into_code() -> ! {
    let code = store_code as fn() as usize;
    let f = open_root(sys::cstr!(b"/fat/CONFIG.INI"), sys::OpenFlags::READ);
    let code_buf = unsafe { core::slice::from_raw_parts_mut(code as *mut u8, 1) };
    let r = match sys::CapRef::from_raw(f as azos_abi::cap::HandleWord).filter(|_| f >= 0) {
        Some(file) => sys::fs::read_at(file, 0, code_buf).map_or_else(|e| e.word(), |n| n as isize),
        None => -1,
    };
    sys::exit(if f >= 0 && r < 0 { 0 } else { 1 })
}

/// Opens the file of [`FILE_BACK_PATH`] and moves it to its parent by a call on the endpoint lent as its first grant.
/// 0: moved, and its own word reads no more; 1: no file, no endpoint, or the call failed; 2: its word still reads.
fn file_back() -> ! {
    let Ok(file) = sys::fs::open_root(FILE_BACK_PATH, sys::OpenFlags::READ) else { sys::exit(1) };
    let word = file.raw();
    let Ok(parent) = sys::roles::cap::<sys::targets::Endpoint>(sys::roles::Role::Grant(0)) else { sys::exit(1) };
    if sys::ipc::call_moving(parent, [FILE_BACK_MAGIC, 0, 0, 0], file).is_err() {
        sys::exit(1);
    }
    let still = sys::CapRef::from_raw(word).is_some_and(|f| sys::fs::read_at(f, 0, &mut [0u8; 1]).is_ok());
    sys::exit(if still { 2 } else { 0 })
}

/// Reads the file lent as its input. 0: it began at `LENT_FROM`; 2: at the start of the file; 1: elsewhere, or no read.
fn from_offset() -> ! {
    let (mut lent, mut there, mut start) = ([0u8; 16], [0u8; 16], [0u8; 16]);
    let got = sys::roles::read(sys::roles::Role::In, &mut lent);
    let f = open_root(sys::cstr!(b"/fat/CONFIG.INI"), sys::OpenFlags::READ);
    let file = sys::CapRef::from_raw(f as azos_abi::cap::HandleWord).filter(|_| f >= 0);
    let at = |from: u64, buf: &mut [u8]| file.is_some_and(|file| sys::fs::read_at(file, from, buf) == Ok(16));
    let known = at(LENT_FROM, &mut there) && at(0, &mut start) && there != start;
    sys::exit(match got {
        Ok(16) if known && lent == there => 0,
        Ok(16) if known && lent == start => 2,
        _ => 1,
    })
}

/// Copy `In` to `Out` until its end, then exit with `code`.
fn relay(code: i32) -> ! {
    let mut buf = [0u8; 64];
    loop {
        match sys::roles::read(sys::roles::Role::In, &mut buf) {
            Ok(0) => sys::exit(code),
            Ok(n) if sys::roles::write_all(sys::roles::Role::Out, &buf[..n]).is_ok() => {}
            _ => sys::exit(98),
        }
    }
}

/// Exit with where this image sits: bit 6 set when it is still at its link address (below 4 MiB), the low bits the
/// page number of one of its statics.
fn aslr_where() -> ! {
    static MARK: u64 = 0x5eed;
    let at = core::hint::black_box(&MARK as *const u64 as usize);
    let near = (at < 0x40_0000) as i32;
    sys::exit((near << 6) | ((at >> 12) & 0x3f) as i32)
}

/// Exit with the slot of the vDSO window this process's vDSO is in, once its page gave a time that moved over a sleep
/// (a call taken from its code page): 128 when it did not.
fn vdso_where() -> ! {
    use azos_abi::vdso::{VDSO_SLOT_SHIFT, VDSO_WINDOW_BASE};
    let before = sys::vdso_uptime_ms();
    sys::sleep(50);
    if before == 0 || sys::vdso_uptime_ms() < before + 20 {
        sys::exit(128)
    }
    sys::exit(((sys::vdso_user_base() - VDSO_WINDOW_BASE) >> VDSO_SLOT_SHIFT) as i32)
}

/// The 7 low bits of a page or slot number: what `abitest`'s `aslr_probe` tells places apart by.
fn exit_with_bits(n: usize) -> ! {
    sys::exit((n & 0x7f) as i32)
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

/// Branch to an instruction of this program that is no landing pad. Where the kernel maps marked text guarded the process dies;
/// elsewhere it goes on and exits.
fn jump_off_pad() -> ! {
    // arch-only: riscv64's landing pads (Zicfilp) are not switched on for programs.
    #[cfg(target_arch = "aarch64")]
    // SAFETY: the target is the next instruction.
    unsafe {
        core::arch::asm!("adr {t}, 2f", "br {t}", "2:", "nop", t = out(reg) _, options(nostack))
    };
    #[cfg(target_arch = "x86_64")]
    // SAFETY: as above.
    unsafe {
        core::arch::asm!("lea {t}, [rip + 2f]", "jmp {t}", "2:", "nop", t = out(reg) _, options(nostack))
    };
    sys::exit(0x66)
}

/// Return to an address the call did not leave. With a shadow stack the process dies; elsewhere it goes on and exits.
fn smash_return() -> ! {
    // arch-only: a shadow stack is x86_64's (CET); the others sign the address or have none.
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `call 3f` pushes one word, which the block replaces with the address of `4:` and returns through.
    unsafe {
        core::arch::asm!("call 3f", "ud2", "3:", "lea {t}, [rip + 4f]", "mov [rsp], {t}", "ret", "4:", t = out(reg) _)
    };
    sys::exit(0x66)
}

/// Store to a page mapped with `prot`. `PROT_READ` and `PROT_NONE` should fault.
fn mmap_store(prot: sys::Prot) -> ! {
    let m = map_word(4096, prot);
    if m <= 0 {
        sys::exit(2);
    }
    store_and_exit(m as *mut u8)
}

fn store_and_exit(at: *mut u8) -> ! {
    // SAFETY: the kernel ends this process at the store, or the check that ran it fails.
    unsafe { core::ptr::write_volatile(at, 1) };
    sys::exit(0x77)
}

/// Two GiB of addresses reserved and given back, in an address space of half a GiB: every round has to get some of them again.
fn mmap_loop() -> ! {
    const LEN: usize = 32 << 20;
    for _ in 0..64 {
        let Ok(at) = sys::mem::map_anon(LEN, sys::Prot::NONE) else { sys::exit(2) };
        // SAFETY: mapped just above with no access; nothing points into it.
        if unsafe { sys::mem::unmap_anon(at, LEN) }.is_err() {
            sys::exit(3);
        }
    }
    sys::exit(0)
}

/// Store through a pointer to an unmapped page, with a new page mapped since. It should fault, not reach the new page.
fn mmap_stale() -> ! {
    let Ok(stale) = sys::mem::map_anon(4096, sys::Prot::READ_WRITE) else { sys::exit(2) };
    // SAFETY: the page is this function's own; the store below is the fault the test is about.
    if unsafe { sys::mem::unmap_anon(stale, 4096) }.is_err() || sys::mem::map_anon(4096, sys::Prot::READ_WRITE).is_err() {
        sys::exit(3);
    }
    store_and_exit(stale.as_ptr())
}

/// Reply "pong" to the first datagram on `ip`:`port`. The sender is whoever wrote it.
fn udp_server(ip: u32, port: u16) -> ! {
    const REPLY: &[u8] = b"pong";
    let Ok(s) = sys::net::datagram(&sys::SockAddr::v4(ip.to_be_bytes(), port)) else { sys::exit(1) };
    let mut buf = [0u8; 32];
    let mut sender = sys::SockAddr::v4([0; 4], 0);
    let mut deadline = Deadline::in_ms(30_000);
    while !deadline.expired() {
        if let Ok(1..) = sys::net::recv_from(&s, &mut buf, Some(&mut sender)) {
            let _ = sys::net::send_to(&s, REPLY, &sender);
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
    let me = sys::domain::task_id().map_or(0, |t| t.raw());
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

// Registers a trap entry, then resumes into a small foreign program (assembly,
// its own stack) that traps three times. Each trap comes back to the entry
// with the program's registers in the frame. The entry writes an answer and
// resumes. One register holds a value the whole time, and the second trap
// uses the first answer, so a register lost on the way in or out shows up.
// On x86_64 the first answer also sets rcx and r11, which `syscall` clobbers.
// The program copies them for the second trap: resume has to hand back the
// runtime's values, not the RIP and RFLAGS a lean `sysret` leaves behind.
// Exit 0 when the exchange held. Otherwise exit the number of the step that failed.

type Frame = azos_lx_sys::foreign_abi::ForeignFrame;
const REG_NUMBER: usize = azos_lx_sys::foreign_abi::REG_NUMBER;
const REG_RESULT: usize = azos_lx_sys::foreign_abi::REG_RESULT;
const REG_FIRST_ARG: usize = azos_lx_sys::foreign_abi::REG_FIRST_ARG;
const REG_SP: usize = azos_lx_sys::foreign_abi::REG_SP;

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
// frame address in the first argument register and in the stack pointer. Both start with a landing pad (`bti c`,
// `endbr64`): the program holds their addresses.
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
    "    hint #34",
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
    "    hint #34",
    "    bl foreign_probe_handler",
);
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".globl foreign_probe_prog",
    "foreign_probe_prog:",
    "    endbr64",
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
    "    endbr64",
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
    unsafe { azos_lx_sys::foreign_resume(frame) };
    sys::exit(14)
}

fn foreign() -> ! {
    // Own stack for the foreign program. The start frame sets pc and sp; every other register stays zero.
    #[repr(C, align(16))]
    struct ProbeStack {
        _bytes: [u8; 4096],
    }
    static mut PROBE_STACK: ProbeStack = ProbeStack { _bytes: [0; 4096] };

    // SAFETY: the entry above, written for the state the kernel leaves at a foreign call.
    let rc = unsafe { azos_lx_sys::foreign_entry(foreign_probe_entry as *const () as usize as u64) };
    if rc != 0 {
        sys::exit(if rc as isize == -(sys::Status::Unsupported as isize) { 10 } else { 17 });
    }
    let mut f = Frame::ZERO;
    f.pc = foreign_probe_prog as *const () as usize as u64;
    // A static nothing else uses.
    f.gpr[REG_SP] = core::ptr::addr_of_mut!(PROBE_STACK) as u64 + 4096;
    // SAFETY: a frame that starts the program above on its own stack.
    let rc = unsafe { azos_lx_sys::foreign_resume(&f) };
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
    let Ok(page) = sys::vdso_task_map() else { sys::exit(RECEIPT_NO_PAGE) };
    let me = page.counters().owner_tid;
    if sys::domain::pledge(PLEDGE_ALL & !pledge_class(CLASS_READ)).is_err() {
        sys::exit(RECEIPT_NO_PLEDGE)
    }
    let mut got = [0u64; 2];
    for g in got.iter_mut() {
        let _ = sys::invoke_values::<DOMAIN_UPTIME>(DOMAIN_SELF.to_word(), [0; 4]);
        *g = match page.last_decision() {
            (tid, id) if tid == me => id,
            _ => u64::MAX,
        };
    }
    sys::exit(match got {
        [1, 2] => RECEIPT_OK,
        [0, _] => RECEIPT_NONE,
        _ => RECEIPT_WRONG,
    })
}
