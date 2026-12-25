// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Inherited descriptors arrive from the shell at spawn. Opens use the row's read-only root grant.
//! A stop request breaks a wait, and the tool exits 130.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_libsys as sys;
use sys::roles::Role;

// `log` parses the text lines in here. The ring types go unused.
#[expect(dead_code, reason = "The log applet shares the wire definitions for text parsing only")]
#[path = "../../../../crates/drivers/console/src/klog/wire.rs"]
mod wire;

mod beep;
mod clock_cmd;
mod fsck;
mod host;
mod input;
#[path = "log_view.rs"]
mod log_view;
mod metrics_view;
mod ntp;
mod ps_view;
mod sensor_view;
mod sound;
mod swap;
mod vm;
mod window;

const PATH_MAX: usize = azos_coreutils::path::PATH_MAX;

fn put(to: Role, b: &[u8]) -> isize {
    match sys::roles::write_all(to, b) {
        Ok(()) => b.len() as isize,
        Err(e) => -(e.code() as isize),
    }
}

fn put_num(to: Role, mut v: u64) {
    let mut d = [0u8; 20];
    let mut i = d.len();
    loop {
        i -= 1;
        d[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let _ = put(to, &d[i..]);
}

fn fmt_num(mut v: u64, out: &mut [u8]) -> usize {
    let mut d = [0u8; 20];
    let mut i = d.len();
    loop {
        i -= 1;
        d[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let n = d.len() - i;
    out[..n].copy_from_slice(&d[i..]);
    n
}

fn fail(what: &[u8], why: &[u8]) {
    let _ = put(Role::Log, what);
    let _ = put(Role::Log, b": ");
    let _ = put(Role::Log, why);
    let _ = put(Role::Log, b"\n");
}

/// Where this task started (`fs::here`). `/` when it has no directory.
fn place() -> &'static [u8] {
    sys::fs::here().map_or(b"/", |h| h.at)
}

fn absolute(p: &[u8], out: &mut [u8; PATH_MAX + 1]) -> Option<usize> {
    let path = azos_coreutils::path::PathBuf::resolve(place(), p).ok()?;
    let b = path.as_bytes();
    out[..b.len()].copy_from_slice(b);
    out[b.len()] = 0;
    Some(b.len())
}

fn copy_input() -> i32 {
    let mut b = [0u8; 1024];
    loop {
        let r = match sys::roles::read(Role::In, &mut b) {
            Ok(0) => return 0,
            Ok(n) => n,
            Err(sys::call_error::IoError::Interrupted) => return 130,
            Err(_) => return 1,
        };
        let w = put(Role::Out, &b[..r]);
        if w == sys::E_PIPE {
            return 0;
        }
        if w < 0 {
            return if w == sys::E_INTR { 130 } else { 1 };
        }
    }
}

struct Out {
    buf: [u8; 256],
    n: usize,
    failed: bool,
}

impl Out {
    fn flush(&mut self) {
        if self.n > 0 && put(Role::Out, &self.buf[..self.n]) < 0 {
            self.failed = true;
        }
        self.n = 0;
    }
}

impl core::fmt::Write for Out {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for chunk in s.as_bytes().chunks(self.buf.len()) {
            if self.n + chunk.len() > self.buf.len() {
                self.flush();
            }
            self.buf[self.n..self.n + chunk.len()].copy_from_slice(chunk);
            self.n += chunk.len();
        }
        if self.failed { Err(core::fmt::Error) } else { Ok(()) }
    }
}


enum ViewErr {
    /// The row grants no public region, or the kernel was built with INSPECT off.
    Off,
    /// The mapped bytes are not a tree this build can read.
    Format,
}

/// Map the public region, and the admin region when the row has one.
/// Once mapped, later reads are ordinary loads.
fn open_view() -> Result<azos_inspect_lib::Inspector<'static>, ViewErr> {
    let public = sys::inspect_map(azos_abi::cap::SHM_INSPECT_PUBLIC).map_err(|_| ViewErr::Off)?;
    // Optional. A row with no task view has no admin region.
    let admin = sys::inspect_map(azos_abi::cap::SHM_INSPECT_ADMIN).ok();
    azos_inspect_lib::Inspector::from_words(public, admin).map_err(|_| ViewErr::Format)
}

fn parse_u64(a: &[u8]) -> Option<u64> {
    if a.is_empty() {
        return None;
    }
    let mut v = 0u64;
    for &c in a {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.saturating_mul(10).saturating_add((c - b'0') as u64);
    }
    Some(v)
}

struct InspectOpts {
    /// `-j`: counters as a Perfetto trace.
    json: bool,
    /// `-t`: how long to sample, in milliseconds.
    ms: u64,
    /// `-p`: sampling period. 0 means the kernel's refresh period.
    period_ms: u64,
    prefix: Option<&'static str>,
}

fn inspect_opts() -> Option<InspectOpts> {
    let mut o = InspectOpts { json: false, ms: 3000, period_ms: 0, prefix: None };
    let mut i = 1;
    while i < sys::argc() {
        let a = sys::arg(i)?;
        i += 1;
        match a {
            b"-j" => o.json = true,
            b"-t" | b"-p" => {
                let v = parse_u64(sys::arg(i)?)?;
                i += 1;
                if a == b"-t" {
                    o.ms = v;
                } else {
                    o.period_ms = v;
                }
            }
            _ if a.first() == Some(&b'-') || o.prefix.is_some() => return None,
            _ => o.prefix = Some(core::str::from_utf8(a).ok()?),
        }
    }
    Some(o)
}

/// A period of 0 follows the kernel refresh. The counters do not change any faster than that.
fn inspect() -> i32 {
    let Some(opts) = inspect_opts() else {
        fail(b"inspect", b"usage: inspect [-j [-t MS] [-p MS]] [PREFIX]");
        return 2;
    };
    let mut view = match open_view() {
        Ok(v) => v,
        Err(ViewErr::Off) => {
            fail(b"inspect", b"off (no introspection region granted)");
            return 1;
        }
        Err(ViewErr::Format) => {
            fail(b"inspect", b"the region is not a tree this build reads");
            return 1;
        }
    };
    let mut out = Out { buf: [0; 256], n: 0, failed: false };
    let ok = if opts.json {
        inspect_trace(&mut view, &opts, &mut out)
    } else if let Some(prefix) = opts.prefix {
        inspect_prefix(&mut view, prefix, &mut out)
    } else {
        view.render(&mut out).is_ok()
    };
    out.flush();
    if !ok || out.failed {
        fail(b"inspect", b"cannot read or print the tree");
        return 1;
    }
    0
}

fn inspect_prefix(view: &mut azos_inspect_lib::Inspector<'_>, prefix: &str, out: &mut Out) -> bool {
    use azos_inspect_lib::Value;
    let mut path = metrics_view::PathStack::new();
    let mut ok = true;
    let r = view.walk(&mut |_, info, v| {
        let p = path.enter(info.depth, info.name.as_str());
        if !ok || !metrics_view::under(prefix, p) {
            return;
        }
        let r = match v {
            Value::Dir => Ok(()),
            Value::U64(x) => metrics_view::flat(out, p, metrics_view::Val::U(*x)),
            Value::I64(x) => metrics_view::flat(out, p, metrics_view::Val::I(*x)),
            Value::Str(s) => metrics_view::flat(out, p, metrics_view::Val::S(s.as_str())),
            Value::Hist(h) => metrics_view::flat(out, p, metrics_view::Val::H(h.buckets())),
            Value::Bytes(b) => metrics_view::flat(out, p, metrics_view::Val::B(b.as_bytes())),
        };
        ok = r.is_ok();
    });
    ok && r.is_ok()
}

fn inspect_trace(view: &mut azos_inspect_lib::Inspector<'_>, opts: &InspectOpts, out: &mut Out) -> bool {
    use azos_inspect_lib::Value;
    let prefix = opts.prefix.unwrap_or("metrics");
    let period = match opts.period_ms {
        0 => view.read_u64("inspect/refresh_ms").ok().flatten().filter(|p| *p > 0).unwrap_or(250),
        p => p,
    };
    let samples = opts.ms / period + 1;
    let t0 = sys::vdso_now_ns();
    let mut ok = metrics_view::trace_begin(out).is_ok();
    for n in 0..samples {
        if n > 0 {
            sys::sleep(period);
        }
        let ts = sys::vdso_now_ns().saturating_sub(t0);
        let mut path = metrics_view::PathStack::new();
        let r = view.walk(&mut |_, info, v| {
            let p = path.enter(info.depth, info.name.as_str());
            if let Value::U64(x) = v {
                if ok && metrics_view::under(prefix, p) {
                    ok = metrics_view::trace_counter(out, p, ts, *x).is_ok();
                }
            }
        });
        if r.is_err() || !ok {
            return false;
        }
    }
    metrics_view::trace_end(out).is_ok()
}

/// Needs the admin region. Rows update on create and on exit, so this `ps` appears in its own listing.
/// State and priority are whatever the last refresh stored.
fn ps() -> i32 {
    if sys::argc() > 1 {
        fail(b"ps", b"takes no arguments");
        return 2;
    }
    let mut view = match open_view() {
        Ok(v) => v,
        Err(ViewErr::Off) => {
            fail(b"ps", b"off (no introspection region granted)");
            return 1;
        }
        Err(ViewErr::Format) => {
            fail(b"ps", b"the region is not a tree this build reads");
            return 1;
        }
    };
    if !view.has_admin() {
        fail(b"ps", b"off (no task view granted)");
        return 1;
    }
    static TABLE: sys::Claim<ps_view::Table> = sys::Claim::new(ps_view::Table::new());
    let Some(table) = TABLE.take() else { return 1 };
    let mut path = metrics_view::PathStack::new();
    let walked = view.walk(&mut |src, info, v| {
        use azos_inspect_lib::{Source, Value};
        if src != Source::Admin {
            return;
        }
        let p = path.enter(info.depth, info.name.as_str());
        if p == "sched/tasks" {
            // A retried walk starts over at the root and enters this directory again.
            table.clear();
        }
        match v {
            Value::U64(x) => table.feed(p, ps_view::Leaf::U64(*x)),
            Value::Str(s) => table.feed(p, ps_view::Leaf::Str(s.as_str())),
            _ => {}
        }
    });
    let mut out = Out { buf: [0; 256], n: 0, failed: false };
    let ok = walked.is_ok() && table.render(&mut out).is_ok();
    out.flush();
    if !ok || out.failed {
        fail(b"ps", b"cannot read or print the task list");
        return 1;
    }
    0
}

fn cat() -> i32 {
    if sys::argc() < 2 {
        return copy_input();
    }
    let Ok(here) = sys::fs::here() else {
        fail(b"cat", b"no root directory granted");
        return 1;
    };
    let mut st = 0;
    for i in 1..sys::argc() {
        let a = sys::arg(i).unwrap_or(b"");
        let mut p = [0u8; PATH_MAX + 1];
        let Some(n) = absolute(a, &mut p) else {
            fail(a, b"path too long");
            st = 1;
            continue;
        };
        let Ok(file) = sys::fs::open_at(here.dir, here.name(&p[..n + 1]), sys::OpenFlags::READ) else {
            fail(a, b"no such file");
            st = 1;
            continue;
        };
        let (mut at, mut b) = (0, [0u8; 1024]);
        loop {
            match sys::fs::read_next(file.as_ref(), &mut at, &mut b) {
                Ok(0) => break,
                Ok(r) if put(Role::Out, &b[..r]) < 0 => break,
                Ok(_) => {}
                Err(_) => {
                    fail(a, b"read error: the output is not complete");
                    st = 1;
                    break;
                }
            }
        }
    }
    st
}

fn echo() -> i32 {
    let mut line = [0u8; 1024];
    let mut n = 0;
    for i in 1..sys::argc() {
        let a = sys::arg(i).unwrap_or(b"");
        if i > 1 && n < line.len() {
            line[n] = b' ';
            n += 1;
        }
        let k = a.len().min(line.len() - n);
        line[n..n + k].copy_from_slice(&a[..k]);
        n += k;
    }
    if n < line.len() {
        line[n] = b'\n';
        n += 1;
    }
    if put(Role::Out, &line[..n]) < 0 { 1 } else { 0 }
}

fn ls() -> i32 {
    let target = if sys::argc() > 1 { sys::arg(1).unwrap_or(b".") } else { b"." };
    let mut p = [0u8; PATH_MAX + 1];
    let Some(n) = absolute(target, &mut p) else { return 1 };
    let mut idx = 0u32;
    let Ok(here) = sys::fs::here() else { return 1 };
    let (root, dir) = (here.dir, here.name(&p[..n + 1]));
    let Ok(mut list) = sys::fs::list::<1024>(root, dir) else {
        fail(target, b"empty or no such directory");
        return 1;
    };
    loop {
        let entry = match list.next() {
            Ok(Some(entry)) => entry,
            Ok(None) => break,
            Err(_) => {
                fail(target, b"read error: the listing is not complete");
                return 1;
            }
        };
        let mut line = [0u8; sys::READDIR_NAME_BYTES + 2];
        let mut k = entry.name.len();
        line[..k].copy_from_slice(entry.name);
        if entry.kind == sys::NodeKind::Dir {
            line[k] = b'/';
            k += 1;
        }
        line[k] = b'\n';
        if put(Role::Out, &line[..k + 1]) < 0 {
            return 1;
        }
        idx += 1;
    }
    if idx == 0 {
        fail(target, b"empty or no such directory");
        return 1;
    }
    0
}

fn wc() -> i32 {
    let (mut lines, mut words, mut bytes) = (0u64, 0u64, 0u64);
    let mut in_word = false;
    let mut b = [0u8; 1024];
    loop {
        let r = match sys::roles::read(Role::In, &mut b) {
            Ok(0) => break,
            Ok(n) => n,
            Err(sys::call_error::IoError::Interrupted) => return 130,
            Err(_) => break,
        };
        for &c in &b[..r] {
            bytes += 1;
            if c == b'\n' {
                lines += 1;
            }
            if c == b' ' || c == b'\n' || c == b'\t' {
                in_word = false;
            } else if !in_word {
                in_word = true;
                words += 1;
            }
        }
    }
    // One write, so kernel console output cannot split this line.
    let mut line = [0u8; 64];
    let mut n = 0usize;
    for (i, v) in [lines, words, bytes].into_iter().enumerate() {
        if i > 0 {
            line[n] = b' ';
            n += 1;
        }
        n += fmt_num(v, &mut line[n..]);
    }
    line[n] = b'\n';
    let _ = put(Role::Out, &line[..n + 1]);
    0
}

fn args() -> i32 {
    let _ = put(Role::Out, b"argc=");
    put_num(Role::Out, sys::argc() as u64);
    let _ = put(Role::Out, b"\n");
    for i in 0..sys::argc() {
        let _ = put(Role::Out, b"argv[");
        put_num(Role::Out, i as u64);
        let _ = put(Role::Out, b"]=");
        let _ = put(Role::Out, sys::arg(i).unwrap_or(b""));
        let _ = put(Role::Out, b"\n");
    }
    0
}

/// Built in memory, then written in one go.
struct Line {
    b: [u8; 256],
    n: usize,
}

impl core::fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let k = s.len().min(self.b.len() - self.n);
        self.b[self.n..self.n + k].copy_from_slice(&s.as_bytes()[..k]);
        self.n += k;
        Ok(())
    }
}

fn net_endpoint(who: &[u8]) -> Option<sys::dev::NetClient<sys::dev::Ep>> {
    match sys::dev::lookup(sys::dev::key::NET, 0) {
        Some(ep) => Some(sys::dev::NetClient::new(sys::dev::Ep(ep))),
        None => {
            fail(who, b"no net endpoint: this image's row does not grant it");
            None
        }
    }
}

fn net_failed(who: &[u8], code: u32) {
    let why: &[u8] = match code {
        sys::dev::outcome::DENIED => b"the net endpoint refused (rights, containment or the egress envelope)",
        sys::dev::outcome::BAD_ARGUMENT => b"not a name the resolver takes",
        sys::dev::outcome::NO_SERVER => b"the call did not reach the kernel's net interface",
        _ => b"the net interface failed the call",
    };
    fail(who, why);
}

fn host() -> i32 {
    use azos_devif::net::{FAMILY_V4, FAMILY_V6};
    use sys::dev::NetCall;
    let (Some(name), 2) = (sys::arg(1), sys::argc()) else {
        fail(b"host", b"usage: host NAME");
        return 2;
    };
    let Ok(text) = core::str::from_utf8(name) else {
        fail(b"host", b"the name is not text");
        return 2;
    };
    let Some(net) = net_endpoint(b"host") else { return 1 };
    let mut found = false;
    for family in [FAMILY_V4, FAMILY_V6] {
        let Some(q) = sys::dev::Query::new(family, name) else {
            fail(b"host", b"a name of 1 to 48 bytes");
            return 2;
        };
        match sys::dev::value(net.resolve(q)) {
            Ok(a) => {
                let mut l = Line { b: [0; 256], n: 0 };
                let _ = host::write_line(&mut l, text, &a);
                let _ = put(Role::Out, &l.b[..l.n]);
                found = true;
            }
            // No address in this family. Try the other, and only then say that nothing resolved.
            Err(sys::dev::outcome::NO_RESOURCE) => {}
            Err(code) => {
                net_failed(b"host", code);
                return 1;
            }
        }
    }
    if !found {
        let _ = put(Role::Log, b"host: ");
        let _ = put(Role::Log, name);
        let _ = put(Role::Log, b": no address\n");
        return 1;
    }
    0
}

fn fsck() -> i32 {
    use sys::dev::VolumeCall;
    const VOLUMES: u32 = sys::dev::volume::VOLUMES;
    let scrub = sys::arg(1) == Some(&b"-s"[..]);
    let first = if scrub { 2 } else { 1 };
    let mut asked = [false; VOLUMES as usize];
    for i in first..sys::argc() {
        let n = sys::arg(i).and_then(|a| core::str::from_utf8(a).ok()).and_then(|t| t.parse::<u32>().ok());
        match n {
            Some(n) if n < VOLUMES => asked[n as usize] = true,
            _ => {
                fail(b"fsck", b"usage: fsck [-s] [VOLUME...] (0 the boot volume, N the topology's N-th volume row)");
                return fsck::EXIT_USAGE;
            }
        }
    }
    let all = !asked.contains(&true);
    let (mut worst, mut ran) = (fsck::EXIT_CLEAN, 0u32);
    for n in 0..VOLUMES {
        if !all && !asked[n as usize] {
            continue;
        }
        let Some(ep) = sys::dev::lookup(sys::dev::key::VOLUME, sys::dev::volume::badge(n)) else {
            if !all {
                let _ = put(Role::Log, b"fsck: volume ");
                put_num(Role::Log, n as u64);
                let _ = put(Role::Log, b": this image's row does not grant its check\n");
                worst = worst.max(fsck::EXIT_ERROR);
            }
            continue;
        };
        ran += 1;
        let code = match sys::dev::value(sys::dev::VolumeClient::new(sys::dev::Ep(ep)).check(scrub)) {
            Ok(r) => {
                let mut l = Line { b: [0; 256], n: 0 };
                let _ = fsck::write_report(&mut l, n, &r);
                let _ = put(Role::Out, &l.b[..l.n]);
                fsck::status(&r)
            }
            Err(code) => {
                let why: &[u8] = match code {
                    sys::dev::outcome::NO_RESOURCE => b"not mounted",
                    sys::dev::outcome::UNSUPPORTED => b"the kernel has no check",
                    sys::dev::outcome::BUSY => b"a transaction is open on the volume; try again after its commit",
                    sys::dev::outcome::DENIED => b"the volume endpoint refused (rights or containment)",
                    sys::dev::outcome::NO_SERVER => b"the call did not reach the kernel's volume interface",
                    _ => b"the check could not read the volume",
                };
                let _ = put(Role::Log, b"fsck: volume ");
                put_num(Role::Log, n as u64);
                let _ = put(Role::Log, b": ");
                let _ = put(Role::Log, why);
                let _ = put(Role::Log, b"\n");
                fsck::EXIT_ERROR
            }
        };
        worst = worst.max(code);
    }
    if all && ran == 0 {
        fail(b"fsck", b"no volume endpoint: this image's row grants no check");
        return fsck::EXIT_ERROR;
    }
    worst
}

/// `clock step UNIX_SECONDS`: the operator moves the wall clock there. The kernel records it and writes the chip; no budget and no floor apply.
fn clock() -> i32 {
    use sys::dev::ClockCall;
    let secs = match (sys::argc(), sys::arg(1)) {
        (3, Some(b"step")) => sys::arg(2).and_then(clock_cmd::parse_secs),
        _ => None,
    };
    let Some(secs) = secs else {
        fail(b"clock", b"usage: clock step UNIX_SECONDS");
        return 2;
    };
    let Some(ep) = sys::dev::lookup(sys::dev::key::CLOCK, sys::dev::clock::ROLE_STEP) else {
        fail(b"clock", b"this image's row grants no clock.step");
        return 1;
    };
    match sys::dev::value(sys::dev::ClockClient::new(sys::dev::Ep(ep)).operator_step(secs)) {
        Ok(_) => {
            let _ = put(Role::Out, b"clock: stepped to unix second ");
            put_num(Role::Out, secs);
            let _ = put(Role::Out, b"\n");
            0
        }
        Err(code) => {
            fail(b"clock", clock_cmd::why(code));
            1
        }
    }
}

fn ntp() -> i32 {
    use sys::dev::{ClockCall, NetCall};
    if sys::argc() != 1 {
        fail(b"ntp", b"usage: ntp");
        return 2;
    }
    let Some(net) = net_endpoint(b"ntp") else { return 1 };
    let st = match sys::dev::value(net.ntp_status()) {
        Ok(s) => s,
        Err(code) => {
            net_failed(b"ntp", code);
            return 1;
        }
    };
    let clock = sys::dev::lookup(sys::dev::key::CLOCK, 0)
        .and_then(|ep| sys::dev::value(sys::dev::ClockClient::new(sys::dev::Ep(ep)).status()).ok());
    let mut l = Line { b: [0; 256], n: 0 };
    let _ = ntp::write_report(&mut l, &st, clock.as_ref());
    let _ = put(Role::Out, &l.b[..l.n]);
    0
}

/// Every sensor the row grants that has a reading now.
fn sensors() -> i32 {
    if sys::argc() != 1 {
        fail(b"sensors", b"usage: sensors");
        return 2;
    }
    let mut granted = false;
    for n in 0..azos_limits::SENSOR_INSTANCES as u32 {
        let Some(ep) = sys::dev::lookup(sys::dev::key::SENSOR, n) else { continue };
        granted = true;
        let mut rec = [0u8; sys::dev::sensor::SAMPLE_BYTES];
        let Ok(s) = sys::dev::sensor_read(ep, &mut rec) else { continue };
        let mut l = Line { b: [0; 256], n: 0 };
        let _ = sensor_view::write_line(&mut l, n, &s, |i| sys::dev::sensor_describe(ep, i).ok());
        if put(Role::Out, &l.b[..l.n]) < 0 {
            return 1;
        }
    }
    if !granted {
        fail(b"sensors", b"this image's row grants no sensor");
        return 1;
    }
    0
}

fn yes() -> i32 {
    let word = if sys::argc() > 1 { sys::arg(1).unwrap_or(b"y") } else { b"y" };
    let mut line = [0u8; 64];
    let n = word.len().min(62);
    line[..n].copy_from_slice(&word[..n]);
    line[n] = b'\n';
    loop {
        let r = put(Role::Out, &line[..n + 1]);
        if r == sys::E_PIPE {
            return 0;
        }
        if r == sys::E_INTR {
            return 130;
        }
        if r < 0 {
            return 1;
        }
    }
}

fn spin() -> i32 {
    let _ = put(Role::Out, b"spin: computing (no syscalls) until stopped\n");
    let mut x: u64 = 1;
    loop {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        core::hint::black_box(x);
    }
}

/// `hold SIZE`: say this program's memory limit, then take SIZE of memory at once (every page committed) and say
/// whether it was given. 0 given, 1 refused, 2 a bad SIZE.
fn hold() -> i32 {
    let Some((text, len)) = sys::arg(1).and_then(|a| Some((a, usize::try_from(azos_coreutils::util::size_bytes(a)?).ok()?))) else {
        fail(b"hold", b"usage: hold SIZE (bytes, or a number with K, M or G)");
        return 2;
    };
    let _ = put(Role::Out, b"hold: limit ");
    match sys::domain::own().ok().and_then(|o| o.page_limit) {
        Some(pages) => {
            put_num(Role::Out, (u64::from(pages) * sys::page_size() as u64) >> 10);
            let _ = put(Role::Out, b"K, ");
        }
        None => {
            let _ = put(Role::Out, b"none, ");
        }
    }
    let _ = put(Role::Out, text);
    match sys::mem::map_anon_with(len, sys::mem::Prot::READ_WRITE, sys::mem::MapFlags::POPULATE) {
        // The program ends here: its exit gives the pages back.
        Ok(_) => {
            let _ = put(Role::Out, b" given\n");
            0
        }
        Err(_) => {
            let _ = put(Role::Out, b" refused\n");
            1
        }
    }
}

fn sleep() -> i32 {
    let (2, Some(secs)) = (sys::argc(), sys::arg(1).and_then(parse_u64)) else {
        fail(b"sleep", b"usage: sleep SECONDS");
        return 2;
    };
    sys::sleep(secs.saturating_mul(1000));
    0
}

/// Only the logd files under the granted root.
/// `-n` defaults to 20, and 0 means every line. `-l` is e/w/i/d or 3–7 (default: all). `-m` is a module prefix.
fn log() -> i32 {
    let (mut n, mut level, mut module) = (20u64, wire::LEVEL_DEBUG, &b""[..]);
    let mut i = 1;
    while i < sys::argc() {
        let (Some(a), Some(v)) = (sys::arg(i), sys::arg(i + 1)) else {
            fail(b"log", b"usage: log [-n N] [-l LEVEL] [-m MODULE]");
            return 2;
        };
        i += 2;
        match a {
            b"-n" => match parse_u64(v) {
                Some(x) => n = x,
                None => return log_usage(),
            },
            b"-l" => match log_view::parse_level(v) {
                Some(x) => level = x,
                None => return log_usage(),
            },
            b"-m" => module = v,
            _ => return log_usage(),
        }
    }
    let Ok(root) = sys::fs::root() else {
        fail(b"log", b"no root directory granted");
        return 1;
    };
    // Each file's opening line carries a serial. That serial is the read order; slot numbers rotate.
    let mut files = [(0u64, 0u8); wire::FILE_SLOTS_MAX];
    let mut found = 0;
    for slot in 0..wire::FILE_SLOTS_MAX as u8 {
        let mut serial = None;
        read_log_file(root, slot, &mut |text: &[u8]| {
            if serial.is_none() {
                serial = wire::parse(text).and_then(|l| wire::head_serial(&l));
            }
            serial.is_none()
        });
        if let Some(s) = serial {
            files[found] = (s, slot);
            found += 1;
        }
    }
    if found == 0 {
        fail(b"log", b"no log files (logd is not running, or Kconfig KLOG is off)");
        return 1;
    }
    let filter = log_view::Filter { max_level: level, module };
    let mut total = 0u64;
    for slot in log_view::reading_order(&mut files[..found]) {
        read_log_file(root, slot, &mut |text: &[u8]| {
            if wire::parse(text).is_some_and(|l| filter.accepts(&l)) {
                total += 1;
            }
            true
        });
    }
    let mut skip = if n == 0 { 0 } else { total.saturating_sub(n) };
    let mut out = [0u8; log_view::RENDER_MAX];
    let mut broken = false;
    for slot in log_view::reading_order(&mut files[..found]) {
        read_log_file(root, slot, &mut |text: &[u8]| {
            let Some(l) = wire::parse(text).filter(|l| filter.accepts(l)) else { return true };
            if skip > 0 {
                skip -= 1;
                return true;
            }
            let k = log_view::render(&l, &mut out);
            broken = put(Role::Out, &out[..k]) < 0;
            !broken
        });
        if broken {
            return 1;
        }
    }
    0
}

fn log_usage() -> i32 {
    fail(b"log", b"usage: log [-n N] [-l LEVEL] [-m MODULE]");
    2
}

fn read_log_file(root: sys::CapRef<'_, sys::targets::Dir>, slot: u8, f: &mut dyn FnMut(&[u8]) -> bool) {
    let name = wire::file_name(slot);
    const DIR: &[u8] = b"fat/LOG/";
    let mut path = [0u8; DIR.len() + wire::FILE_NAME_BYTES];
    path[..DIR.len()].copy_from_slice(DIR);
    path[DIR.len()..].copy_from_slice(&name);
    let Ok(file) = sys::fs::open_at(root, &path, sys::OpenFlags::READ) else {
        return;
    };
    let mut lines = wire::Lines::new();
    let (mut at, mut buf) = (0, [0u8; 512]);
    let mut more = true;
    while more {
        let Ok(r @ 1..) = sys::fs::read_next(file.as_ref(), &mut at, &mut buf) else { break };
        lines.feed(&buf[..r], &mut |text: &[u8]| {
            if more {
                more = f(text);
            }
        });
    }
}

#[sys::main(panic_exit = 70)]
fn main() -> i32 {
    let name = sys::arg(0).unwrap_or(b"");
    // The shell may pass a path in `argv[0]`. The command name is the last component.
    let base = name.rsplit(|&b| b == b'/').next().unwrap_or(name);
    let code = match base {
        b"args" => args(),
        b"beep" => sound::run(),
        b"cat" => cat(),
        b"clock" => clock(),
        b"echo" => echo(),
        b"false" => 1,
        b"fsck" => fsck(),
        b"hold" => hold(),
        b"host" => host(),
        b"input" => input::run(),
        b"inspect" => inspect(),
        b"log" => log(),
        b"ls" => ls(),
        b"ntp" => ntp(),
        b"ps" => ps(),
        b"sensors" => sensors(),
        b"sleep" => sleep(),
        b"spin" => spin(),
        b"swapon" => swap::run(true),
        b"swapoff" => swap::run(false),
        b"true" => 0,
        b"vm" => vm::run(),
        b"wc" => wc(),
        b"window" => window::run(),
        b"yes" => yes(),
        _ => {
            fail(b"toolbox", b"run as one of: args beep cat clock echo false fsck hold host input inspect log ls ntp ps sensors sleep spin swapoff swapon true vm wc window yes");
            2
        }
    };
    code
}
