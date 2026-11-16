// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// tls-hygiene, el0-state-audit: the user-visible per-CPU state no task owns
// is set on every CPU before ring 3 runs there, never left at its reset value
// (UNKNOWN on silicon). Late: a probe pinned to each CPU in turn asks its
// ISA's reader (`boot_hooks::user_visible_state_wrong`, one per ISA, which
// names each register in `boot_hooks::USER_STATE`). Canary cargo feature
// `el0-state-canary` (each ISA leaves its registers at a stand-in for the
// reset value): `not ok`, and the summary line names every register the
// canary left (the gate row matches it, so each register's check is seen to
// fire). Where QEMU resets a register to the right value only the canary
// shows its check can fail: aarch64 TPIDRRO_EL0, CNTKCTL_EL1, riscv64
// senvcfg. Where it does not, this test is red without the fix: aarch64
// SCTLR_EL1 (SPAN, TSCXT) and MDSCR_EL1 (TDCC) on a boot at EL1, x86_64
// IA32_TSC_AUX on every CPU but 0.

use core::sync::atomic::{AtomicU32, Ordering};

/// Bit i: some CPU held `USER_STATE[i]` wrong.
static BAD: AtomicU32 = AtomicU32::new(0);

fn check(cpu: usize) {
    crate::boot_hooks::user_visible_state_wrong(cpu, &mut |i, v| {
        if BAD.fetch_or(1 << i, Ordering::Relaxed) & (1 << i) == 0 {
            azos_records::kprintln!("# cpu {} holds {} = {:#x}", cpu, crate::boot_hooks::USER_STATE[i], v);
        }
    });
}

/// The registers of `bad`, in `USER_STATE` order.
struct Names(u32);

impl core::fmt::Display for Names {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for (i, name) in crate::boot_hooks::USER_STATE.iter().enumerate() {
            if self.0 & (1 << i) != 0 {
                write!(f, " {}", name)?;
            }
        }
        Ok(())
    }
}

azos_ktest::ktest_late! {
    fn user_visible_state_is_set_on_every_cpu() {
        BAD.store(0, Ordering::Relaxed);
        for cpu in 0..azos_percpu::nr_cpu_ids() {
            crate::ktest::probe("ktest-user-state", check, cpu, azos_sched::DEFAULT_PRIORITY, cpu as i8)?;
        }
        match BAD.load(Ordering::Relaxed) {
            0 => Ok(()),
            bad => {
                azos_records::kprintln!("# user-visible state left unset:{}", Names(bad));
                Err("a CPU holds user-visible state no task was given")
            }
        }
    }
}
