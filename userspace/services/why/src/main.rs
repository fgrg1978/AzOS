// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `WHY.ELF` prints which rule decided, and the numbers it used.
//!
//! Ring 3 calls `DECISD.ELF` with the row's capability on `endpoint.decisions`
//! and prints the chain from `ProvenanceRecord::write_chain`. A call site with
//! nothing recorded yet shows `-`. `--remote` uses the row's second endpoint,
//! `endpoint.rpc-decisions`, to ask the peer. A lost link is `NoConnection`.
//!
//! ```text
//! why [--remote]       latest decisions, one line each
//! why ID               chain behind that decision
//! why list [-r RULE] [-v VERDICT] [-s SUBJECT] [-a AFTER_ID]
//!                      decisions that pass the filter
//! why crash [TID]      minidump of a task a fault killed (`crash.rs`)
//! why woke [N]         last N logged wakes: source, Domain, age (`woke.rs`)
//! ```
//! Exit 0 on success, 1 when the decision or the dump is not held, 2 on a usage
//! error or a missing endpoint, 3 when the server failed.
//!
//! `crash` reads dump files under the row's `/fat`. `woke` maps `inspect.public`,
//! plus `inspect.admin` when it needs task ids. Neither calls the decision server.
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod cli;
mod crash;
mod woke;
#[expect(dead_code, reason = "The crash reader shares the dump layout with the kernel writer")]
#[path = "../../../../crates/core/recovery/src/crashdump.rs"]
mod crashdump;

use std::io::{self, Write};
use std::process::ExitCode;

use azos_decisions::{DecisionsClient, MsgDesc, Transport};
use azos_libsys as sys;

struct Ep(u32);

impl Transport for Ep {
    fn call(&self, msg: &mut MsgDesc) -> azos_idl::Result {
        azos_idl::Transport::call(&sys::dev::Ep(self.0), msg)
    }
}

struct Out<W: Write>(W);

impl<W: Write> core::fmt::Write for Out<W> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.0.write_all(s.as_bytes()).map_err(|_| core::fmt::Error)
    }
}

const NAMES: crashdump::Names = crashdump::Names {
    rule: |r| azos_decisions::RULES.get(r as usize).map_or("?", |x| x.name),
    verdict: |v| azos_decisions::VERDICTS.get(v as usize).copied().unwrap_or("?"),
};

/// Dump files from [`crashdump::DUMP_DIRS`] under the row's `/fat`, one slot at a time.
struct DirDumps;

const OWN: &str = "fat";

impl crash::Dumps for DirDumps {
    fn files(&self) -> Vec<Vec<u8>> {
        let mut all = Vec::new();
        let Ok(root) = sys::fs::own_dir() else {
            return all;
        };
        let beneath = |d: &'static str| if d == OWN { Some("") } else { d.strip_prefix(OWN).and_then(|r| r.strip_prefix('/')) };
        for dir in crashdump::DUMP_DIRS.into_iter().filter_map(beneath) {
            for slot in 0..crashdump::MAX_SLOTS {
                let mut path = [0u8; crashdump::PATH_MAX];
                let n = crashdump::slot_path(dir, slot, &mut path);
                let Ok(f) = sys::fs::open_at(root, sys::below_root(&path[..n + 1]), sys::OpenFlags::READ) else {
                    continue;
                };
                let (mut data, mut buf) = (Vec::new(), [0u8; 1024]);
                while data.len() <= crashdump::MAX_BYTES {
                    let Ok(got @ 1..) = sys::fs::read(f.as_ref(), &mut buf) else { break };
                    data.extend_from_slice(&buf[..got]);
                }
                all.push(data);
            }
        }
        all
    }
}

/// Endpoint capability `n` on this row. The local server comes first, then the peer's proxy.
fn find_endpoint(n: usize) -> Option<u32> {
    (0..16u32)
        .filter_map(|i| {
            let h = sys::cap_lookup(sys::ty::ENDPOINT.raw(), i);
            (h > 0).then_some(h as u32)
        })
        .nth(n)
}


fn woke_main(args: &[&[u8]], remote: bool) -> ExitCode {
    let mut err = io::stderr().lock();
    if remote {
        let _ = write!(err, "why: the wake log is this node's: no --remote\n");
        return ExitCode::from(2);
    }
    let words: Vec<&str> = args.iter().filter_map(|a| core::str::from_utf8(a).ok()).collect();
    let count = if words.len() == args.len() { woke::parse_count(&words) } else { None };
    let Some(count) = count else {
        let _ = write!(err, "why: {}\n{}", woke::USAGE, cli::USAGE);
        return ExitCode::from(2);
    };
    let Some(public) = sys::inspect_map(azos_abi::cap::SHM_INSPECT_PUBLIC).ok() else {
        let _ = write!(err, "why: no wake log (the row holds no introspection region, or the kernel has INSPECT off)\n");
        return ExitCode::from(1);
    };
    // Without the admin region the log has no task IDs.
    let admin = sys::inspect_map(azos_abi::cap::SHM_INSPECT_ADMIN).ok();
    // SAFETY: read-only mappings held for the life of the task; the reader only loads.
    let Ok(mut view) = (unsafe { azos_inspect_lib::Inspector::from_mapped(public, admin) }) else {
        let _ = write!(err, "why: the region is not a tree this build reads\n");
        return ExitCode::from(1);
    };
    let mut report = Box::new(woke::Report::new());
    match woke::read(&mut view, count, &mut report) {
        Ok(()) => {}
        Err(woke::ReadError::Off) => {
            let _ = write!(err, "why: no wake log (the kernel has WAKE_RING_ENTRIES 0)\n");
            return ExitCode::from(1);
        }
        Err(woke::ReadError::Tree) => {
            let _ = write!(err, "why: cannot read the tree\n");
            return ExitCode::from(1);
        }
    }
    match woke::render(&report, &mut Out(io::stdout().lock())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::from(3),
    }
}

fn main() -> ExitCode {
    let mut err = io::stderr().lock();
    let argv: Vec<_> = std::env::args_os().skip(1).take(12).collect();
    let args: Vec<&[u8]> = argv.iter().map(|a| a.as_encoded_bytes()).collect();
    let remote = args.first() == Some(&&b"--remote"[..]);
    let rest = &args[remote as usize..];
    if let [b"woke", more @ ..] = rest {
        return woke_main(more, remote);
    }
    if let Some(asked) = crash::parse(rest) {
        let tid = match asked {
            Ok(t) if !remote => t,
            Ok(_) => {
                let _ = write!(err, "why: crash dumps are this node's: no --remote\n");
                return ExitCode::from(2);
            }
            Err(why) => {
                let _ = write!(err, "why: {}\n{}", why, cli::USAGE);
                return ExitCode::from(2);
            }
        };
        return match crash::run(tid, &DirDumps, &NAMES, &mut Out(io::stdout().lock())) {
            Ok(code) => ExitCode::from(code as u8),
            Err(_) => ExitCode::from(3),
        };
    }
    let cmd = match cli::parse(rest) {
        Ok(c) => c,
        Err(why) => {
            let _ = write!(err, "why: {}\n{}", why, cli::USAGE);
            return ExitCode::from(2);
        }
    };
    let Some(ep) = find_endpoint(remote as usize) else {
        let _ = if remote {
            write!(err, "why: no remote decisions endpoint (the row holds no call capability on endpoint.rpc-decisions)\n")
        } else {
            write!(err, "why: no decisions endpoint (the row holds no call capability on endpoint.decisions)\n")
        };
        return ExitCode::from(2);
    };
    let client = DecisionsClient::new(Ep(ep));
    let mut out = Out(io::stdout().lock());
    match cli::run(&cmd, &client, &mut out) {
        Ok(code) => ExitCode::from(code as u8),
        Err(cli::Fail::Call(e)) => {
            let _ = write!(err, "why: the decision server did not answer: {:?}\n", e);
            ExitCode::from(3)
        }
        Err(cli::Fail::Out) => ExitCode::from(3),
    }
}
