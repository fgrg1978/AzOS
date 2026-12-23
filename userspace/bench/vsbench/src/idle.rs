// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The Linux count behind `idle-wakeups/s`: the timer rows of `/proc/interrupts`, summed over every CPU.
//! `core` only: `tools/bench/linux_seccomp_launch/host-tests` includes this file by path.

/// x86_64 names the local APIC timer row `LOC:`; aarch64 and riscv64 name the timer's interrupt in the last column.
fn is_timer(label: &[u8], name: &[u8]) -> bool {
    label == b"LOC:" || name == b"arch_timer" || name == b"riscv-timer"
}

fn words(line: &[u8]) -> impl Iterator<Item = &[u8]> {
    line.split(|b| b.is_ascii_whitespace()).filter(|w| !w.is_empty())
}

fn count(word: &[u8]) -> Option<u64> {
    if word.is_empty() { return None; }
    word.iter().try_fold(0u64, |n, &b| {
        if !b.is_ascii_digit() { return None; }
        n.checked_mul(10)?.checked_add(u64::from(b - b'0'))
    })
}

/// Timer interrupts on all CPUs in one whole read of `/proc/interrupts`. `None` when the text is cut (no final
/// newline), the header names no CPU, a timer row has a count column more or fewer than the header has CPUs,
/// a count overflows, or there is no timer row.
pub fn timer_irqs(text: &[u8]) -> Option<u64> {
    let mut lines = text.strip_suffix(b"\n")?.split(|&b| b == b'\n');
    let cpus = words(lines.next()?).try_fold(0usize, |n, w| {
        let id = w.strip_prefix(b"CPU")?;
        count(id).map(|_| n + 1)
    })?;
    if cpus == 0 { return None; }
    let mut total = None;
    for line in lines {
        let mut ws = words(line);
        let (Some(label), Some(name)) = (ws.next(), words(line).last()) else { continue };
        if !is_timer(label, name) { continue; }
        let (mut columns, mut sum) = (0usize, 0u64);
        for c in ws.map_while(count) {
            columns += 1;
            sum = sum.checked_add(c)?;
        }
        if columns != cpus { return None; }
        total = Some(sum.checked_add(total.unwrap_or(0))?);
    }
    total
}
