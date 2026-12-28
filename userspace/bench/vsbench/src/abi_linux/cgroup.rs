// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! The `domain` lanes on Linux: the cgroup v2 `cpu` controller through its files.

use super::*;

const CGROUP_DIR: &[u8] = b"/sys/fs/cgroup";
/// `cpu.max` period, microseconds: `cap_pct` percent of one CPU is `cap_pct * 1000` of it.
const CPU_MAX_PERIOD_US: u32 = 100_000;
const AT_CLKTCK: u64 = 17;

fn append(buf: &mut [u8], at: &mut usize, s: &[u8]) {
    buf[*at..*at + s.len()].copy_from_slice(s);
    *at += s.len();
}

fn append_dec(buf: &mut [u8], at: &mut usize, mut v: u64) {
    let mut d = [0u8; 20];
    let mut i = d.len();
    loop {
        i -= 1;
        d[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 { break; }
    }
    append(buf, at, &d[i..]);
}

/// `/sys/fs/cgroup[/vsb<g>][/<file>]`, NUL-terminated.
fn cg_path(buf: &mut [u8; 96], g: Option<u8>, file: &[u8]) {
    let mut n = 0;
    append(buf, &mut n, CGROUP_DIR);
    if let Some(g) = g {
        append(buf, &mut n, b"/vsb");
        append_dec(buf, &mut n, g as u64);
    }
    if !file.is_empty() {
        append(buf, &mut n, b"/");
        append(buf, &mut n, file);
    }
    buf[n] = 0;
}

/// The text of a group file or `/proc` file up to its first newline.
fn first_line(buf: &[u8], n: usize) -> &[u8] {
    let s = &buf[..n];
    &s[..s.iter().position(|&b| b == b'\n').unwrap_or(s.len())]
}

/// The cgroup v2 `cpu` controller: `cpu.weight` and `cpu.max` of the groups the bench makes.
impl crate::bench_core::Domains for LinuxAbi {
    fn domain_prepare(&self) -> Result<(), i64> {
        mkdir_ok(b"/sys\0")?;
        mkdir_ok(b"/sys/fs\0")?;
        mkdir_ok(b"/sys/fs/cgroup\0")?;
        mkdir_ok(b"/proc\0")?;
        mount_ok(b"cgroup2\0", b"/sys/fs/cgroup\0", b"cgroup2\0")?;
        mount_ok(b"proc\0", b"/proc\0", b"proc\0")?;
        let mut p = [0u8; 96];
        cg_path(&mut p, None, b"cgroup.subtree_control");
        file_write(&p, b"+cpu")
    }

    fn domain_group(&self, g: u8, weight: u32, cap_pct: u32) -> Result<(), i64> {
        let mut p = [0u8; 96];
        cg_path(&mut p, Some(g), b"");
        mkdir_ok(&p)?;
        let mut v = [0u8; 32];
        let mut n = 0;
        append_dec(&mut v, &mut n, weight as u64);
        cg_path(&mut p, Some(g), b"cpu.weight");
        file_write(&p, &v[..n])?;
        n = 0;
        if cap_pct == 0 { append(&mut v, &mut n, b"max"); } else { append_dec(&mut v, &mut n, cap_pct as u64 * 1000); }
        append(&mut v, &mut n, b" ");
        append_dec(&mut v, &mut n, CPU_MAX_PERIOD_US as u64);
        cg_path(&mut p, Some(g), b"cpu.max");
        file_write(&p, &v[..n])
    }

    fn domain_enter(&self, g: u8) -> Result<(), i64> {
        let mut p = [0u8; 96];
        cg_path(&mut p, Some(g), b"cgroup.procs");
        file_write(&p, b"0")
    }

    fn domain_id(&self) -> Option<u64> {
        let mut b = [0u8; 128];
        let n = file_read(b"/proc/self/cgroup\0", &mut b).ok()?;
        let line = first_line(&b, n);
        if line.is_empty() { return None; }
        Some(line.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &c| (h ^ c as u64).wrapping_mul(0x0000_0100_0000_01b3)))
    }

    fn domain_config(&self) {
        self.write(b"[VSBENCH] linux domain-config: kernel=");
        let mut b = [0u8; 256];
        match file_read(b"/proc/version\0", &mut b) {
            Ok(n) => self.write(first_line(&b, n)),
            Err(_) => self.write(b"unknown"),
        }
        self.write(b" HZ=");
        let mut a = [0u8; 512];
        let hz = file_read(b"/proc/self/auxv\0", &mut a).ok().and_then(|n| {
            a[..n].chunks_exact(16).find_map(|c| {
                let k = u64::from_ne_bytes(c[..8].try_into().unwrap());
                (k == AT_CLKTCK).then(|| u64::from_ne_bytes(c[8..].try_into().unwrap()))
            })
        });
        match hz { Some(h) => crate::put_u(self, h), None => self.write(b"unknown") }
        self.write(b" cgroup2.controllers=");
        let mut r = [0u8; 64];
        let mut p = [0u8; 96];
        cg_path(&mut p, None, b"cgroup.controllers");
        match file_read(&p, &mut r) {
            Ok(n) => self.write(first_line(&r, n)),
            Err(_) => self.write(b"absent"),
        }
        self.write(b" cpu.max.burst=");
        cg_path(&mut p, Some(0), b"cpu.max.burst");
        match file_read(&p, &mut r) {
            Ok(n) => self.write(first_line(&r, n)),
            Err(_) => self.write(b"absent"),
        }
        self.write(b"\n");
    }
}
