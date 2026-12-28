// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host checks for the Linux+seccomp column. `allow.rs` and `bpf.rs` are included by path, so the list and program are the guest's.
//! The list must equal what vsbench issues with `--features linux`. A classic-BPF interpreter and `seccomp_is_const_allow` check the kernel's rules.
//! vsbench's `idle.rs`, the Linux column's `/proc/interrupts` reader, is tested here too: it is `core` only.
#![forbid(unsafe_code)]

#[cfg(test)]
#[path = "../../src/allow.rs"]
mod allow;
#[cfg(test)]
#[path = "../../src/bpf.rs"]
mod bpf;
#[cfg(test)]
#[path = "../../../../../userspace/bench/vsbench/src/sched_stats.rs"]
mod sched_stats;

#[cfg(test)]
mod sched_tests {
    use super::sched_stats::*;

    #[test]
    fn p99_is_nearest_rank() {
        let v: Vec<u64> = (1..=100).collect();
        assert_eq!(quantile(&v, 990), 99);
        assert_eq!(quantile(&v, 500), 50);
        assert_eq!(quantile(&v, 1000), 100);
        assert_eq!(quantile(&[7], 990), 7);
        assert_eq!(quantile(&[], 990), 0);
    }

    #[test]
    fn rank_never_leaves_the_slice() {
        for n in 1..64 {
            for p in [0, 1, 500, 990, 999, 1000] {
                assert!(rank_index(n, p) < n);
            }
        }
    }

    #[test]
    fn cpus_come_from_distinct_ids() {
        assert_eq!(cpus_from_mask(0), 1);
        assert_eq!(cpus_from_mask(0b1), 1);
        assert_eq!(cpus_from_mask(0b1010), 2);
        assert_eq!(cpus_from_mask(u64::MAX), MAX_CPUS);
    }

    #[test]
    fn load_needs_spinner_per_cpu() {
        assert!(!load_ok(0, 1));
        assert!(!load_ok(3, 4));
        assert!(load_ok(4, 4));
        assert_eq!(hogs_for(4), 4 * HOGS_PER_CPU);
        assert_eq!(hogs_for(100), MAX_CPUS * HOGS_PER_CPU);
    }

    #[test]
    fn pipes_are_one_per_pair() {
        let (groups, n) = (2, 2);
        let mut seen = std::collections::BTreeSet::new();
        for g in 0..groups {
            for s in 0..n {
                for r in 0..n {
                    assert!(seen.insert(pipe_index(n, g, s, r)));
                }
            }
        }
        assert_eq!(seen.len(), groups * n * n);
        assert_eq!(*seen.last().unwrap(), groups * n * n - 1);
        assert_eq!(hackbench_messages(groups, n, 500), 4000);
    }

    #[test]
    fn a_late_wake_rebases_once() {
        assert_eq!(next_deadline(1000, 1200, 1000), (2000, false));
        assert_eq!(next_deadline(1000, 2500, 1000), (3500, true));
        assert_eq!(next_deadline(1000, 2000, 1000), (3000, true));
        assert_eq!(late_ns(900, 1000), 0);
        assert_eq!(late_ns(1300, 1000), 300);
    }
}

#[cfg(test)]
#[path = "../../../../../userspace/bench/vsbench/src/idle.rs"]
mod idle;

#[cfg(test)]
mod idle_tests {
    use super::idle::timer_irqs;

    const X86_64: &str = "           CPU0       CPU1       \n\
  0:         44          0   IO-APIC   2-edge      timer\n\
  4:        512          0   IO-APIC   4-edge      ttyS0\n\
NMI:          7          9   Non-maskable interrupts\n\
LOC:       1234       5678   Local timer interrupts\n\
RES:         10         20   Rescheduling interrupts\n\
CAL:          3          4   Function call interrupts\n\
ERR:          0\n\
MIS:          0\n";

    const AARCH64: &str = "           CPU0       CPU1       \n\
 10:       4321       8765     GICv3  27 Level     arch_timer\n\
 12:          5          0     GICv3  33 Level     uart-pl011\n\
IPI0:        11         12       Rescheduling interrupts\n\
IPI4:         6          6       Timer broadcast interrupts\n\
Err:          0\n";

    const RISCV64: &str = "           CPU0       CPU1       CPU2       CPU3       \n\
  5:        100        200        300        400  RISC-V INTC   5 Edge      riscv-timer\n\
 10:         88          0          0          0  SiFive PLIC  10 Edge      ttyS0\n\
IPI0:         1          2          3          4  Rescheduling interrupts\n\
IPI5:         5          6          7          8  IRQ work interrupts\n";

    #[test]
    fn timer_row_summed_per_isa() {
        assert_eq!(timer_irqs(X86_64.as_bytes()), Some(1234 + 5678));
        assert_eq!(timer_irqs(AARCH64.as_bytes()), Some(4321 + 8765));
        assert_eq!(timer_irqs(RISCV64.as_bytes()), Some(100 + 200 + 300 + 400));
        let one_cpu = "           CPU0       \n  5:        777  RISC-V INTC   5 Edge      riscv-timer\n";
        assert_eq!(timer_irqs(one_cpu.as_bytes()), Some(777));
    }

    #[test]
    fn other_rows_never_count() {
        let without = |text: &str, row: &str| -> String {
            let kept: String = text.lines().filter(|l| !l.trim_start().starts_with(row)).map(|l| format!("{l}\n")).collect();
            assert_eq!(kept.lines().count() + 1, text.lines().count(), "{row} names one row");
            kept
        };
        assert_eq!(timer_irqs(without(X86_64, "LOC:").as_bytes()), None);
        assert_eq!(timer_irqs(without(AARCH64, "10:").as_bytes()), None);
        assert_eq!(timer_irqs(without(RISCV64, "5:").as_bytes()), None);
    }

    #[test]
    fn column_count_must_match() {
        let short = X86_64.replace("LOC:       1234       5678", "LOC:       1234");
        assert_eq!(timer_irqs(short.as_bytes()), None);
        let long = AARCH64.replace("4321       8765", "4321       8765    1");
        assert_eq!(timer_irqs(long.as_bytes()), None);
    }

    #[test]
    fn cut_read_never_counts() {
        for sample in [X86_64, AARCH64, RISCV64] {
            let full = timer_irqs(sample.as_bytes()).unwrap();
            for end in 0..sample.len() {
                let got = timer_irqs(&sample.as_bytes()[..end]);
                assert!(got.is_none() || got == Some(full), "{got:?} from the first {end} bytes");
            }
        }
        assert_eq!(timer_irqs(X86_64.trim_end_matches('\n').as_bytes()), None);
    }

    #[test]
    fn garbage_is_refused() {
        assert_eq!(timer_irqs(b""), None);
        assert_eq!(timer_irqs(b"\n"), None);
        assert_eq!(timer_irqs(b"           CPU0       \n"), None);
        assert_eq!(timer_irqs(b"\nLOC:   Local timer interrupts\n"), None);
        assert_eq!(timer_irqs(b"\xff\x00LOC: 1 2\n\x01\n"), None);
        assert_eq!(timer_irqs(&X86_64.as_bytes()[X86_64.find('\n').unwrap() + 1..]), None);
        let big = X86_64.replace("1234", "18446744073709551615");
        assert_eq!(timer_irqs(big.as_bytes()), None);
        let huge = X86_64.replace("1234", "99999999999999999999999");
        assert_eq!(timer_irqs(huge.as_bytes()), None);
        let cpux = X86_64.replacen("CPU1", "CPUx", 1);
        assert_eq!(timer_irqs(cpux.as_bytes()), None);
    }
}

#[cfg(test)]
mod tests {
    use super::allow::{By, ALLOWED, VDSO_FALLBACKS};
    use super::bpf::*;
    use std::collections::{BTreeMap, BTreeSet};

    const ABI_LINUX: &str = include_str!("../../../../../userspace/bench/vsbench/src/abi_linux.rs");
    /// The one module `abi_linux.rs` declares: it calls numbers, and defines none.
    const ABI_LINUX_CGROUP: &str = include_str!("../../../../../userspace/bench/vsbench/src/abi_linux/cgroup.rs");
    const MAIN_RS: &str = include_str!("../../../../../userspace/bench/vsbench/src/main.rs");
    const BENCH_CORE: &str = include_str!("../../../../../userspace/bench/vsbench/src/bench_core.rs");
    /// Scanned, not merely allowed: one constant and no syscalls is a checked fact.
    const IPC_PROTO: &str = include_str!("../../../../../userspace/bench/vsbench/src/ipc_proto.rs");
    /// The lane modules `main.rs` declares: the Linux build compiles all of them, so each is scanned.
    const LANE_MODULES: [(&str, &str); 13] = [
        ("domains.rs", include_str!("../../../../../userspace/bench/vsbench/src/domains.rs")),
        ("idle.rs", include_str!("../../../../../userspace/bench/vsbench/src/idle.rs")),
        ("ioring.rs", include_str!("../../../../../userspace/bench/vsbench/src/ioring.rs")),
        ("ipc.rs", include_str!("../../../../../userspace/bench/vsbench/src/ipc.rs")),
        ("mem.rs", include_str!("../../../../../userspace/bench/vsbench/src/mem.rs")),
        ("net.rs", include_str!("../../../../../userspace/bench/vsbench/src/net.rs")),
        ("proc.rs", include_str!("../../../../../userspace/bench/vsbench/src/proc.rs")),
        ("scale.rs", include_str!("../../../../../userspace/bench/vsbench/src/scale.rs")),
        ("sched.rs", include_str!("../../../../../userspace/bench/vsbench/src/sched.rs")),
        ("sched_stats.rs", include_str!("../../../../../userspace/bench/vsbench/src/sched_stats.rs")),
        ("shell.rs", include_str!("../../../../../userspace/bench/vsbench/src/shell.rs")),
        ("threads.rs", include_str!("../../../../../userspace/bench/vsbench/src/threads.rs")),
        ("vdso.rs", include_str!("../../../../../userspace/bench/vsbench/src/vdso.rs")),
    ];

    /// `SYS_NAME -> (generic, x86_64)` for every `const SYS_*: usize = ...;`.
    /// `nr(generic, x86_64)` or a decimal literal, then the same on every ISA.
    fn source_consts(src: &str) -> BTreeMap<String, (u32, u32)> {
        let num = |name: &str, s: &str| -> u32 {
            s.trim()
                .parse()
                .unwrap_or_else(|_| panic!("SYS_{name}: {s:?} is not a decimal literal"))
        };
        let mut out = BTreeMap::new();
        for line in src.lines() {
            let t = line.trim_start();
            let t = t.strip_prefix("pub ").unwrap_or(t);
            let Some(rest) = t.strip_prefix("const SYS_") else { continue };
            let (name, value) = rest.split_once(':').expect("const without a type");
            let name = name.trim();
            let value = value
                .split_once('=')
                .expect("const without a value")
                .1
                .trim()
                .trim_end_matches(';')
                .trim();
            let nrs = match value.strip_prefix("nr(").and_then(|v| v.strip_suffix(')')) {
                Some(args) => {
                    let (g, x) = args
                        .split_once(',')
                        .unwrap_or_else(|| panic!("SYS_{name}: nr() takes (generic, x86_64): {value:?}"));
                    (num(name, g), num(name, x))
                }
                None => {
                    let n = num(name, value);
                    (n, n)
                }
            };
            assert!(out.insert(format!("SYS_{name}"), nrs).is_none(), "SYS_{name} twice");
        }
        out
    }

    /// The first argument of every `syscallN(` call site, excluding the helper
    /// definitions themselves.
    fn call_site_names(src: &str) -> BTreeSet<String> {
        let mut names = BTreeSet::new();
        let mut rest = src;
        while let Some(at) = rest.find("syscall") {
            let before = &rest[..at];
            let after = &rest[at + "syscall".len()..];
            rest = after;
            let mut chars = after.chars();
            let (Some(d), Some('(')) = (chars.next(), chars.next()) else { continue };
            if !d.is_ascii_digit() {
                continue;
            }
            if before.trim_end().ends_with("fn") {
                continue; // `unsafe fn syscallN(` — the helper itself
            }
            let arg: String = after[2..]
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            assert!(
                arg.starts_with("SYS_"),
                "a syscall{d}( call site whose number is not a named SYS_ constant \
                 ({arg:?}); the allow-list cannot be checked against it"
            );
            names.insert(arg);
        }
        names
    }

    #[test]
    fn the_allow_list_is_sorted_and_names_each_number_once() {
        for w in ALLOWED.windows(2) {
            assert!(w[0].nr < w[1].nr, "{} ({}) before {} ({})", w[0].name, w[0].nr, w[1].name, w[1].nr);
        }
        let names: BTreeSet<_> = ALLOWED.iter().map(|s| s.name).collect();
        assert_eq!(names.len(), ALLOWED.len(), "a name is listed twice");
        let x86: BTreeSet<_> = ALLOWED.iter().map(|s| s.x86_64).collect();
        assert_eq!(x86.len(), ALLOWED.len(), "an x86_64 number is listed twice");
    }

    #[test]
    fn the_allow_list_is_exactly_what_vsbench_linux_issues_including_the_launchers_execve() {
        let consts = source_consts(ABI_LINUX);
        assert!(source_consts(ABI_LINUX_CGROUP).is_empty(), "a number outside abi_linux.rs");
        let mut used = call_site_names(ABI_LINUX);
        used.extend(call_site_names(ABI_LINUX_CGROUP));

        // Every constant is called, and every call names a constant.
        let const_names: BTreeSet<String> = consts.keys().cloned().collect();
        assert_eq!(const_names, used, "abi_linux.rs: constants and call sites differ");

        // Both columns: the generic number (riscv64, aarch64) and x86-64's.
        let listed: BTreeMap<String, (u32, u32)> = ALLOWED
            .iter()
            .filter(|s| s.by == By::Vsbench)
            .map(|s| (s.name.to_string(), (s.nr, s.x86_64)))
            .collect();
        assert_eq!(
            listed, consts,
            "allow.rs (By::Vsbench) and userspace/bench/vsbench/src/abi_linux.rs differ"
        );

        // The launcher's one call after the install is `execve`, which
        // vsbench issues too (`spawn+wait`), so the entry is
        // vsbench's and no launcher-only entry is left.
        let launcher: Vec<_> = ALLOWED.iter().filter(|s| s.by == By::Launcher).collect();
        assert!(launcher.is_empty(), "a launcher-only entry: {launcher:?}");
        assert_eq!(consts.get("SYS_EXECVE"), Some(&(221, 59)), "the launcher's execve must stay listed");
    }

    #[test]
    fn every_ecall_in_the_linux_build_goes_through_a_named_helper() {
        // `syscall0`..`syscall6`, plus `syscall7` (the child leaves the asm itself): one `ecall` and one `in("a7")` each.
        // `syscall0`..`syscall6` come from one `syscall_fn!` per arity over a single `syscall_asm!` per ISA; `syscall7` is written by hand.
        let generated = ABI_LINUX.matches("syscall_fn!(syscall").count();
        let by_hand = ABI_LINUX.matches("unsafe fn syscall").count();
        assert_eq!((generated, by_hand), (7, 1), "abi_linux.rs helper count changed");
        let asm_sites = 2 + by_hand;
        assert_eq!(ABI_LINUX.matches("\"ecall\"").count(), asm_sites, "an ecall outside the helpers");
        assert_eq!(ABI_LINUX.matches("in(\"a7\")").count(), asm_sites, "an a7 load outside the helpers");
        // `bench_core.rs` mentions `ecall` in comments. `"svc #0"` / `in("x8")` are the aarch64 twin of `"ecall"` / `in("a7")`. `rdtime()` reads `cntvct_el0`, not a trap.
        let scanned = [("main.rs", MAIN_RS), ("bench_core.rs", BENCH_CORE), ("ipc_proto.rs", IPC_PROTO),
            ("abi_linux/cgroup.rs", ABI_LINUX_CGROUP)];
        for (file, src) in scanned.into_iter().chain(LANE_MODULES) {
            assert!(!src.contains("\"ecall\""), "{file} issues an ecall of its own");
            assert!(!src.contains("\"a7\""), "{file} loads a7");
            assert!(!src.contains("\"svc #0\""), "{file} issues an aarch64 svc of its own");
            assert!(!src.contains("in(\"x8\")"), "{file} loads x8");
        }
        // These are the only modules the Linux build compiles. `ipc_proto` is the shared constant; the server loop is in vssrv.
        let modules = |src: &'static str| -> BTreeSet<&'static str> {
            src.lines().map(str::trim).filter_map(|l| l.strip_prefix("mod ")?.strip_suffix(';')).collect()
        };
        assert_eq!(modules(ABI_LINUX), ["cgroup"].into(), "abi_linux.rs declares a module this test does not scan");
        let declared = modules(MAIN_RS);
        let mut expected: BTreeSet<&str> = ["bench_core", "abi_linux", "abi_azos", "ipc_proto"].into();
        expected.extend(LANE_MODULES.iter().map(|(f, _)| f.trim_end_matches(".rs")));
        assert_eq!(declared, expected, "main.rs declares a module this test does not scan, or scans one it does not declare");
    }

    #[test]
    fn the_vdso_functions_vsbench_calls_fall_back_to_listed_syscalls() {
        let mut resolved: Vec<&str> = ABI_LINUX
            .split("b\"")
            .skip(1)
            .filter_map(|s| s.split_once('"').map(|(name, _)| name))
            .filter(|name| name.starts_with("__vdso_") || name.starts_with("__kernel_"))
            .collect();
        resolved.sort();
        let mut known: Vec<&str> = VDSO_FALLBACKS.iter().map(|(f, _)| *f).collect();
        known.sort();
        assert_eq!(resolved, known, "vsbench resolves a vDSO function allow.rs has not accounted for");
        for (f, nr) in VDSO_FALLBACKS {
            assert!(ALLOWED.iter().any(|s| s.nr == nr), "{f} falls back to {nr}, which is not allowed");
        }
    }

    const SECCOMP_DATA_LEN: u32 = 64;
    const AUDIT_ARCH_RISCV32: u32 = 0x4000_00F3;
    const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;

    fn data(nr: u32, arch: u32) -> [u8; 64] {
        let mut d = [0u8; 64];
        d[0..4].copy_from_slice(&nr.to_le_bytes());
        d[4..8].copy_from_slice(&arch.to_le_bytes());
        // Arguments that would change a decision if the program read them.
        for i in 16..64 {
            d[i] = 0xA5;
        }
        d
    }

    /// Classic BPF with seccomp's semantics for the opcodes this program may
    /// use. Anything else panics rather than being guessed at.
    fn run(prog: &[SockFilter], d: &[u8; 64]) -> u32 {
        let mut acc: u32 = 0;
        let mut pc = 0usize;
        loop {
            let i = prog.get(pc).expect("ran off the end of the program");
            match i.code {
                BPF_LD_W_ABS => {
                    let k = i.k as usize;
                    acc = u32::from_le_bytes(d[k..k + 4].try_into().unwrap());
                    pc += 1;
                }
                BPF_JMP_JEQ_K => {
                    pc += 1 + if acc == i.k { i.jt as usize } else { i.jf as usize };
                }
                BPF_RET_K => return i.k,
                other => panic!("opcode {other:#x} is not modelled by this checker"),
            }
        }
    }

    /// Port of `seccomp_is_const_allow` (kernel/seccomp.c, 5.11+): the
    /// emulation that decides, per syscall number, whether the filter can be
    /// skipped. Only `nr` and `arch` loads are constant; anything else makes
    /// the number non-cacheable.
    fn const_allow(prog: &[SockFilter], nr: u32, arch: u32) -> bool {
        let mut reg: u32 = 0;
        let mut pc = 0usize;
        while pc < prog.len() {
            let i = prog[pc];
            match i.code {
                BPF_LD_W_ABS => match i.k {
                    SECCOMP_DATA_NR => reg = nr,
                    SECCOMP_DATA_ARCH => reg = arch,
                    _ => return false,
                },
                BPF_RET_K => return i.k == SECCOMP_RET_ALLOW,
                BPF_JMP_JEQ_K => {
                    pc += if reg == i.k { i.jt as usize } else { i.jf as usize };
                }
                _ => return false,
            }
            pc += 1;
        }
        false
    }

    fn listed(nr: u32) -> bool {
        ALLOWED.iter().any(|s| s.nr == nr)
    }

    #[test]
    fn the_program_passes_the_kernels_classic_bpf_checks() {
        let p = program();
        // bpf_check_classic + seccomp_check_filter.
        assert!(!p.is_empty() && p.len() <= 4096, "BPF_MAXINSNS");
        assert_eq!(p.last().unwrap().code, BPF_RET_K, "the last instruction must return");
        for (pc, i) in p.iter().enumerate() {
            match i.code {
                BPF_LD_W_ABS => {
                    assert!(i.k % 4 == 0 && i.k < SECCOMP_DATA_LEN, "pc {pc}: load outside seccomp_data");
                }
                BPF_JMP_JEQ_K => {
                    assert!(pc + 1 + (i.jt as usize) < p.len(), "pc {pc}: jt out of range");
                    assert!(pc + 1 + (i.jf as usize) < p.len(), "pc {pc}: jf out of range");
                }
                BPF_RET_K => {
                    assert!(
                        i.k == SECCOMP_RET_ALLOW || i.k == SECCOMP_RET_KILL_PROCESS,
                        "pc {pc}: unexpected action {:#x}", i.k
                    );
                }
                other => panic!("pc {pc}: opcode {other:#x} not expected in this program"),
            }
        }
    }

    #[test]
    fn the_structs_have_the_kernel_layout() {
        // `struct sock_filter` is 8 bytes; `struct sock_fprog` on LP64 is a
        // u16, padding, and a pointer at offset 8. The host is LP64 like the
        // guest, so the layout checked here is the one the launcher passes.
        assert_eq!(std::mem::size_of::<SockFilter>(), 8);
        assert_eq!(std::mem::offset_of!(SockFilter, k), 4);
        let p = program();
        let f = SockFprog { len: LEN as u16, filter: p.as_ptr() };
        assert_eq!(std::mem::size_of::<SockFprog>(), 16);
        assert_eq!(std::mem::offset_of!(SockFprog, filter), 8);
        assert_eq!(f.len as usize, p.len());
        assert_eq!(f.filter, p.as_ptr());
    }

    #[test]
    fn the_program_is_the_list_plus_five_instructions() {
        assert_eq!(LEN, ALLOWED.len() + 5);
        assert_eq!(program().len(), LEN);
    }

    #[test]
    fn every_listed_syscall_is_allowed_and_every_other_number_is_killed() {
        let p = program();
        let extra = [u32::MAX, 0x4000_0000, 0x8000_0000 | 64, 1024, 4096];
        for nr in (0..1024).chain(extra) {
            let want = if listed(nr) { SECCOMP_RET_ALLOW } else { SECCOMP_RET_KILL_PROCESS };
            assert_eq!(run(&p, &data(nr, AUDIT_ARCH_RISCV64)), want, "nr {nr}");
        }
    }

    #[test]
    fn a_foreign_arch_is_killed_even_for_a_listed_syscall() {
        let p = program();
        for arch in [AUDIT_ARCH_RISCV32, AUDIT_ARCH_AARCH64, 0] {
            for s in ALLOWED {
                assert_eq!(
                    run(&p, &data(s.nr, arch)),
                    SECCOMP_RET_KILL_PROCESS,
                    "{} under arch {arch:#x}", s.name
                );
            }
        }
    }

    #[test]
    fn every_allowed_syscall_is_constant_for_the_kernels_action_cache() {
        // A red result means allowed syscalls stop being cacheable and pay the interpreter on every call (no JIT).
        let p = program();
        for nr in 0..1024u32 {
            assert_eq!(const_allow(&p, nr, AUDIT_ARCH_RISCV64), listed(nr), "nr {nr}");
        }
    }
}
