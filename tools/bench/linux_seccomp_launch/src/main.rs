// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PID 1 installs the seccomp allow-list (`SECCOMP_RET_KILL_PROCESS`), then `execve`s `/vsbench`.
//! The `[VSBENCH-SECCOMP]` prefix lets the comparison script identify launcher failures without changing vsbench.
//! The filter survives `execve` and is inherited by every `clone`. `PR_SET_NO_NEW_PRIVS` lets the install succeed without `CAP_SYS_ADMIN`.
//! Canary. `VSBENCH_SECCOMP_CANARY=1` calls `getppid` (173, not in the list) after the filter. The process must die by SIGSYS before printing anything else.

#![no_std]
#![no_main]

// host-tests reads `Syscall::name`, `Syscall::x86_64`, and `VDSO_FALLBACKS`. This binary does not.
#[expect(dead_code, reason = "The guest filters syscall numbers while the host suite also reads the audit metadata")]
mod allow;
mod bpf;

const LINUX_SYS_WRITE: usize = 64;
const LINUX_SYS_EXIT: usize = 93;
const LINUX_SYS_PRCTL: usize = 167;
const LINUX_SYS_GETPPID: usize = 173;
const LINUX_SYS_EXECVE: usize = 221;
const LINUX_SYS_SECCOMP: usize = 277;

const PR_SET_NO_NEW_PRIVS: usize = 38;
const SECCOMP_SET_MODE_FILTER: usize = 1;

static PROGRAM: [bpf::SockFilter; bpf::LEN] = bpf::program();

const TARGET: &[u8] = b"/vsbench\0";
const CANARY_ENV: &[u8] = b"VSBENCH_SECCOMP_CANARY=1";

#[inline(always)]
unsafe fn ecall(nr: usize, a0: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;
    unsafe {
        core::arch::asm!(
            "ecall",
            in("a7") nr,
            inlateout("a0") a0 => ret,
            in("a1") a1,
            in("a2") a2,
            in("a3") a3,
            in("a4") a4,
            options(nostack),
        );
    }
    ret
}

fn say(bytes: &[u8]) {
    unsafe { ecall(LINUX_SYS_WRITE, 2, bytes.as_ptr() as usize, bytes.len(), 0, 0) };
}

fn say_num(n: isize) {
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    let neg = n < 0;
    let mut u = n.unsigned_abs();
    loop {
        i -= 1;
        buf[i] = b'0' + (u % 10) as u8;
        u /= 10;
        if u == 0 { break; }
    }
    if neg {
        i -= 1;
        buf[i] = b'-';
    }
    say(&buf[i..]);
}

fn exit(code: usize) -> ! {
    unsafe { ecall(LINUX_SYS_EXIT, code, 0, 0, 0, 0) };
    loop {}
}

fn fail(step: &[u8], rc: isize, code: usize) -> ! {
    say(b"[VSBENCH-SECCOMP] launcher FAIL: ");
    say(step);
    say(b" rc=");
    say_num(rc);
    say(b"\n");
    exit(code)
}

/// `want` is a NUL-terminated string in the NULL-terminated array.
unsafe fn env_has(envp: *const *const u8, want: &[u8]) -> bool {
    let mut e = envp;
    unsafe {
        while !(*e).is_null() {
            let s = *e;
            let mut i = 0;
            while i < want.len() && *s.add(i) == want[i] {
                i += 1;
            }
            if i == want.len() && *s.add(i) == 0 {
                return true;
            }
            e = e.add(1);
        }
    }
    false
}

/// Naked so the first instruction sees the kernel's `sp` (`argc`, `argv[]`, `envp[]`).
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub extern "C" fn _start() -> ! {
    core::arch::naked_asm!("mv a0, sp", "j {0}", sym launch)
}

extern "C" fn launch(sp: usize) -> ! {
    let argc = unsafe { core::ptr::read(sp as *const usize) };
    let argv = (sp + 8) as *const *const u8;
    let envp = (sp + 8 + argc * 8 + 8) as *const *const u8;
    let canary = unsafe { env_has(envp, CANARY_ENV) };

    let vsbench = allow::ALLOWED.iter().filter(|s| s.by == allow::By::Vsbench).count();
    say(b"[VSBENCH-SECCOMP] launcher: allow-list ");
    say_num(allow::ALLOWED.len() as isize);
    say(b" syscalls (");
    say_num(vsbench as isize);
    say(b" vsbench, the launcher's execve among them), BPF ");
    say_num(bpf::LEN as isize);
    say(b" instructions, default KILL_PROCESS\n");

    let rc = unsafe { ecall(LINUX_SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        fail(b"prctl(PR_SET_NO_NEW_PRIVS)", rc, 2);
    }

    let fprog = bpf::SockFprog { len: bpf::LEN as u16, filter: PROGRAM.as_ptr() };
    let rc = unsafe {
        ecall(LINUX_SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, 0,
              &fprog as *const bpf::SockFprog as usize, 0, 0)
    };
    if rc != 0 {
        // Filter did not install. Never exec `/vsbench` unfiltered under the filtered label.
        fail(b"seccomp(SECCOMP_SET_MODE_FILTER)", rc, 2);
    }
    say(b"[VSBENCH-SECCOMP] filter installed; execve /vsbench\n");

    if canary {
        say(b"[VSBENCH-SECCOMP] canary: calling getppid (173), outside the allow-list; SIGSYS must kill this process now\n");
        let rc = unsafe { ecall(LINUX_SYS_GETPPID, 0, 0, 0, 0, 0) };
        fail(b"canary getppid returned; the filter did not kill", rc, 3);
    }

    // argv[0] has to be `/vsbench`. Handed `/init`, the `spawn+wait` child
    // re-runs this launcher and the filter kills its `prctl`/`seccomp`.
    let mut child_argv = [0usize; 16];
    child_argv[0] = TARGET.as_ptr() as usize;
    let mut n = 1;
    while n < argc && n < child_argv.len() - 1 {
        child_argv[n] = unsafe { core::ptr::read(argv.add(n)) } as usize;
        n += 1;
    }
    let rc = unsafe {
        ecall(LINUX_SYS_EXECVE, TARGET.as_ptr() as usize, child_argv.as_ptr() as usize,
              envp as usize, 0, 0)
    };
    fail(b"execve(/vsbench)", rc, 2)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(4)
}
