// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where the kernel's own tasks run: a placement class (Kconfig `TASK_*_PLACE`), resolved against this boot's `nr_cpu_ids`. No call site writes a CPU number.
//!
//! For `n` CPUs whose first `rt` are the real-time cluster: `any` is unpinned; `boot` is logical 0; `rt.K` is the K-th cluster CPU, or the cluster's last (CPU 0 with no cluster); `general` is the first CPU after the cluster, or the last CPU; `last` is `n - 1`.

/// A kernel task's placement class (see the module doc).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Any,
    Boot,
    Rt(u8),
    General,
    Last,
}

const fn eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

impl Place {
    /// The class a `TASK_*_PLACE` string names. `rt.K` is one or two digits.
    pub const fn parse(s: &str) -> Option<Place> {
        let b = s.as_bytes();
        if eq(b, b"any") {
            return Some(Place::Any);
        }
        if eq(b, b"boot") {
            return Some(Place::Boot);
        }
        if eq(b, b"general") {
            return Some(Place::General);
        }
        if eq(b, b"last") {
            return Some(Place::Last);
        }
        if b.len() < 4 || b.len() > 5 || b[0] != b'r' || b[1] != b't' || b[2] != b'.' {
            return None;
        }
        let mut k: u8 = 0;
        let mut i = 3;
        while i < b.len() {
            if !b[i].is_ascii_digit() {
                return None;
            }
            k = k * 10 + (b[i] - b'0');
            i += 1;
        }
        Some(Place::Rt(k))
    }

    /// [`Place::parse`] of a Kconfig constant. An unknown spelling stops the build.
    pub const fn of_kconfig(s: &str) -> Place {
        match Place::parse(s) {
            Some(p) => p,
            None => panic!("a TASK_*_PLACE value is not a placement class: \
                            any, boot, rt.K, general or last (config/kernel/Kconfig.tasks)"),
        }
    }
}

/// CPU class `p` is pinned to, or `None` for [`Place::Any`]. Always below `ncpu` (a boot has at least the boot CPU). `rt` is the real-time cluster.
pub const fn resolve(p: Place, ncpu: usize, rt: usize) -> Option<usize> {
    let n = if ncpu == 0 { 1 } else { ncpu };
    let cluster = if rt > n { n } else { rt };
    match p {
        Place::Any => None,
        Place::Boot => Some(0),
        Place::Rt(k) => {
            let k = k as usize;
            let top = if cluster == 0 { 0 } else { cluster - 1 };
            Some(if k < top { k } else { top })
        }
        Place::General => Some(if cluster < n { cluster } else { n - 1 }),
        Place::Last => Some(n - 1),
    }
}

/// [`resolve`], moved off `avoid` (bit c = CPU c) for `general` (up) and `last` (down). A service task does not land on a real-time CPU while one is free. The other classes name their CPU on purpose. If every CPU is in `avoid`, the answer is [`resolve`]'s.
pub const fn resolve_outside(p: Place, ncpu: usize, rt: usize, avoid: usize) -> Option<usize> {
    let Some(c) = resolve(p, ncpu, rt) else { return None };
    let n = if ncpu == 0 { 1 } else { ncpu };
    let n = if n > usize::BITS as usize { usize::BITS as usize } else { n };
    let mut i = 0;
    match p {
        Place::General => {
            while i < n {
                let k = (c + i) % n;
                if avoid >> k & 1 == 0 {
                    return Some(k);
                }
                i += 1;
            }
        }
        Place::Last => {
            while i < n {
                let k = c - i;
                if avoid >> k & 1 == 0 {
                    return Some(k);
                }
                i += 1;
            }
        }
        _ => {}
    }
    Some(c)
}

/// [`pin`] with the CPUs of `avoid` avoided ([`resolve_outside`]).
pub fn pin_avoiding(p: Place, avoid: usize) -> i8 {
    match resolve_outside(p, crate::nr_cpu_ids(), azos_limits::TASK_RT_CLUSTER_CPUS as usize, avoid) {
        Some(cpu) => cpu as i8,
        None => -1,
    }
}

/// [`resolve`] against this boot, as `task_create_affinity`'s argument (`-1`: no pin). `nr_cpu_ids` is fixed before any task exists.
pub fn pin(p: Place) -> i8 {
    match resolve(p, crate::nr_cpu_ids(), azos_limits::TASK_RT_CLUSTER_CPUS as usize) {
        // `NR_CPUS` is at most 64 (config/limits/Kconfig.limits), so the id fits.
        Some(cpu) => cpu as i8,
        None => -1,
    }
}
