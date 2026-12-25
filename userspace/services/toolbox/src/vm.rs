// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `vm` launches and ends a guest from the shell (Kconfig HV). It calls
//! `VmCtl` (`azos_devif::vmctl`), which `VMMD.ELF` serves.
//!
//! ```text
//! vm list
//! vm start <row|image> [--image NAME] [--cpus N] [--mem MIB]
//! vm stop <id>
//! vm pause <id>
//! vm resume <id>
//! vm console <id>
//! ```
//!
//! `start` builds the machine of a signed guest row and starts it. A number
//! names the row (its kernel is `KERNEL.ELF` under the guest directory). A
//! name is a kernel image under that directory, on row 0. `--image NAME`
//! spells the name out, for an image whose name is all digits. `--cpus` and
//! `--mem` shrink the guest relative to its row; they cannot grow it. A
//! refusal prints the monitor's receipt (the cause, the number that explains
//! it, the serial) and exits 1. If start fails after the machine was built,
//! the machine is given back.
//!
//! `pause` holds a running guest. Its vCPUs stop entering guest mode and
//! keep their state, and the guest clock does not count the time held. The
//! hold lands within a timer tick. The tool waits briefly for the monitor
//! to report `paused`, and prints `pausing` if it has not yet. `resume`
//! lets the guest run on. A refusal (the guest does not run, is already
//! paused, or is not paused) prints the receipt the same way.
//!
//! Authority is the row's `imports = ["vmctl"]`. The name server lends the
//! call right on the monitor's endpoint, and nothing else. The monitor holds
//! the guest's row, its memory, and its devices.
//!
//! `console` maps the ring the monitor lends and copies the guest's console
//! to stdout until the monitor closes the ring: the guest is over, or
//! another tool took the console and got a ring of its own
//! ([`vmctl::ConsoleRing`]). The ring is read with loads and stores. The
//! monitor offers no wakeup for a reader, so the tool sleeps between looks,
//! and now and then asks whether the monitor still answers. A monitor that
//! died closes nothing.

use super::{fail, put, put_num, Role};
use azos_devif::vmctl::{self, cause, ImageName, Info, Receipt};
use azos_devif::{outcome, VmCtlCall, VmCtlClient};
use azos_libsys as sys;
use azos_names::{Call, MsgDesc, Renewing};
use azos_rings::region::SpscStream;

/// v2 call and handle close, the two operations [`Renewing`] needs.
struct SysCall;

impl Call for SysCall {
    fn call(&self, handle: azos_abi::cap::HandleWord, msg: &mut MsgDesc) -> isize {
        sys::ipc::call_word(handle, msg).map_or_else(|e| e.word(), |()| 0)
    }

    fn close(&self, handle: azos_abi::cap::HandleWord) {
        let _ = sys::caps::close(handle);
    }
}

type Client = VmCtlClient<Renewing<SysCall>>;

/// Kernel file loaded when `start` is given a row number.
const DEFAULT_IMAGE: &[u8] = b"KERNEL.ELF";
/// Milliseconds between looks at an empty console ring. The monitor does not wake a reader.
const POLL_MS: u64 = 20;
/// Empty looks between questions to the monitor. A dead monitor never closes the ring.
const LOOKS_PER_CHECK: u32 = 50;

fn connect() -> Result<Client, &'static [u8]> {
    // At start the only endpoint is the call right on the name server.
    // The kernel gives that to a row which has `imports`.
    let names = (0..azos_limits::IPC_ENDPOINTS as u32)
        .find_map(|i| {
            sys::caps::find::<sys::targets::Endpoint>(i).ok().map(|h| h.raw())
        })
        .ok_or(&b"no name server (this row imports no `vmctl`)"[..])?;
    let name = azos_names::pack_name(vmctl::NAME).ok_or(&b"bad name"[..])?;
    let ep = Renewing::new(SysCall, names, name, 0);
    if !ep.renew() {
        return Err(b"the name server lends no vmctl endpoint (not imported, or the monitor is not running)");
    }
    Ok(VmCtlClient::new(ep))
}

fn number(a: &[u8]) -> Option<u32> {
    if a.is_empty() || a.len() > 9 || !a.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(a.iter().fold(0u32, |v, c| v * 10 + (c - b'0') as u32))
}

fn text(to: Role, parts: &[&[u8]]) {
    for p in parts {
        let _ = put(to, p);
    }
}

fn refused(op: &[u8], code: u32, r: &Receipt) -> i32 {
    text(Role::Log, &[b"vm: ", op, b" refused: ", cause::text(r.cause)]);
    if r.cause == cause::NONE {
        // No receipt on this code. The interface refused the call itself (`DENIED`, and the like).
        text(Role::Log, &[b" (outcome "]);
        put_num(Role::Log, code as u64);
        text(Role::Log, &[b")\n"]);
        return 1;
    }
    text(Role::Log, &[b" (cause "]);
    put_num(Role::Log, r.cause as u64);
    text(Role::Log, &[b", "]);
    put_num(Role::Log, r.arg);
    text(Role::Log, &[b", receipt #"]);
    put_num(Role::Log, r.serial as u64);
    text(Role::Log, &[b")\n"]);
    1
}

fn unreachable_monitor() -> i32 {
    fail(b"vm", b"the monitor did not answer");
    1
}

fn state_name(s: u32) -> &'static [u8] {
    match s {
        vmctl::STATE_FREE => b"free",
        vmctl::STATE_CREATED => b"created",
        vmctl::STATE_RUNNING => b"running",
        vmctl::STATE_PAUSING => b"pausing",
        vmctl::STATE_PAUSED => b"paused",
        _ => b"?",
    }
}

fn ended_name(e: u32) -> &'static [u8] {
    match e {
        vmctl::ENDED_NEVER => b"never ran",
        vmctl::ENDED_STOPPED => b"stopped",
        vmctl::ENDED_FAULTED => b"faulted",
        _ => b"?",
    }
}

fn list(c: &mut Client) -> i32 {
    text(Role::Out, &[b"ID  STATE    CPUS  MEM_MIB  LAST\n"]);
    for index in 0.. {
        let o = match c.list(index) {
            Ok(o) => o,
            Err(_) => return unreachable_monitor(),
        };
        if o.code == outcome::NO_RESOURCE {
            return 0;
        }
        if !o.is_ok() {
            return refused(b"list", o.code, &Receipt::default());
        }
        let Info { id, state, cpus, mem_mib, ended } = o.value;
        put_num(Role::Out, id as u64);
        text(Role::Out, &[b"   ", state_name(state)]);
        pad(8usize.saturating_sub(state_name(state).len()));
        put_num(Role::Out, cpus as u64);
        text(Role::Out, &[b"     "]);
        put_num(Role::Out, mem_mib as u64);
        text(Role::Out, &[b"      "]);
        text(Role::Out, &[ended_name(ended), b"\n"]);
    }
    0
}

fn pad(n: usize) {
    for _ in 0..n {
        let _ = put(Role::Out, b" ");
    }
}

const START_USAGE: &[u8] = b"usage: vm start <row|image | --image NAME> [--cpus N] [--mem MIB]";

fn start(c: &mut Client) -> i32 {
    let (mut target, mut named, mut cpus, mut mem) = (None, false, 0u32, 0u32);
    let mut i = 2;
    while i < sys::argc() {
        let a = sys::arg(i).unwrap_or(b"");
        match a {
            b"--cpus" | b"--mem" => {
                i += 1;
                let Some(v) = sys::arg(i).and_then(number) else {
                    fail(b"vm", START_USAGE);
                    return 2;
                };
                if a == b"--cpus" {
                    cpus = v;
                } else {
                    mem = v;
                }
            }
            b"--image" if target.is_none() => {
                i += 1;
                target = sys::arg(i).filter(|n| !n.is_empty());
                named = true;
                if target.is_none() {
                    fail(b"vm", START_USAGE);
                    return 2;
                }
            }
            _ if target.is_none() && !a.is_empty() && a[0] != b'-' => target = Some(a),
            _ => {
                fail(b"vm", START_USAGE);
                return 2;
            }
        }
        i += 1;
    }
    let Some(target) = target else {
        fail(b"vm", START_USAGE);
        return 2;
    };
    let (row, image) = match number(target) {
        Some(row) if !named => (row, DEFAULT_IMAGE),
        _ => (0, target),
    };
    let Some(image) = ImageName::pack(image) else {
        fail(b"vm", b"the image name is longer than the monitor accepts");
        return 2;
    };
    let id = match c.create(row, cpus, mem, image) {
        Err(_) => return unreachable_monitor(),
        Ok(o) if !o.is_ok() => return refused(b"create", o.code, &o.value),
        Ok(o) => o.value.id,
    };
    match c.start(id) {
        Err(_) => unreachable_monitor(),
        Ok(o) if !o.is_ok() => {
            let rc = refused(b"start", o.code, &o.value);
            // Start failed after create. Give the machine back.
            let _ = c.stop(id);
            rc
        }
        Ok(_) => {
            text(Role::Out, &[b"vm "]);
            put_num(Role::Out, id as u64);
            text(Role::Out, &[b" started\n"]);
            0
        }
    }
}

fn id_arg(usage: &[u8]) -> Option<u32> {
    let id = sys::arg(2).and_then(number);
    if id.is_none() || sys::argc() != 3 {
        fail(b"vm", usage);
        return None;
    }
    id
}

fn stop(c: &mut Client) -> i32 {
    let Some(id) = id_arg(b"usage: vm stop <id>") else { return 2 };
    match c.stop(id) {
        Err(_) => unreachable_monitor(),
        Ok(o) if !o.is_ok() => refused(b"stop", o.code, &o.value),
        Ok(_) => {
            text(Role::Out, &[b"vm "]);
            put_num(Role::Out, id as u64);
            text(Role::Out, &[b" stopped\n"]);
            0
        }
    }
}

/// Re-reads of the table, [`POLL_MS`] apart, waiting for the hold to show up.
const PAUSE_LOOKS: u32 = 50;

fn is_paused(c: &mut Client, id: u32) -> bool {
    matches!(c.list(id), Ok(o) if o.is_ok() && o.value.state == vmctl::STATE_PAUSED)
}

fn pause(c: &mut Client) -> i32 {
    let Some(id) = id_arg(b"usage: vm pause <id>") else { return 2 };
    match c.pause(id) {
        Err(_) => return unreachable_monitor(),
        Ok(o) if !o.is_ok() => return refused(b"pause", o.code, &o.value),
        Ok(_) => {}
    }
    let mut held = is_paused(c, id);
    for _ in 0..PAUSE_LOOKS {
        if held {
            break;
        }
        sys::sleep(POLL_MS);
        held = is_paused(c, id);
    }
    text(Role::Out, &[b"vm "]);
    put_num(Role::Out, id as u64);
    text(Role::Out, &[if held { &b" paused\n"[..] } else { &b" pausing (a vCPU has not yet taken the hold)\n"[..] }]);
    0
}

fn resume(c: &mut Client) -> i32 {
    let Some(id) = id_arg(b"usage: vm resume <id>") else { return 2 };
    match c.resume(id) {
        Err(_) => unreachable_monitor(),
        Ok(o) if !o.is_ok() => refused(b"resume", o.code, &o.value),
        Ok(_) => {
            text(Role::Out, &[b"vm "]);
            put_num(Role::Out, id as u64);
            text(Role::Out, &[b" resumed\n"]);
            0
        }
    }
}

fn answers(c: &mut Client, id: u32) -> bool {
    c.list(id).is_ok()
}

fn console(c: &mut Client) -> i32 {
    let Some(id) = id_arg(b"usage: vm console <id>") else { return 2 };
    let lease = match c.console(id) {
        Err(_) => return unreachable_monitor(),
        Ok(o) if !o.is_ok() => return refused(b"console", o.code, &o.value.receipt),
        Ok(o) => o.value,
    };
    let Some(cap) = lease.ring.get() else {
        fail(b"vm", b"the monitor lent no console ring");
        return 1;
    };
    // The monitor takes the ring back when the machine ends or its console is lent again.
    let Some(loan) = sys::CapRef::from_raw(cap.raw()).and_then(|r| sys::mem::borrow(r).ok()) else {
        fail(b"vm", b"the console ring cannot be mapped");
        return 1;
    };
    let Some(ring) = loan.shared().and_then(|m| SpscStream::new(m, vmctl::CONSOLE_RING_CAP)) else {
        fail(b"vm", b"the monitor lent no console ring");
        return 1;
    };
    let mut buf = [0u8; 256];
    let mut empty = 0;
    loop {
        let (n, _) = ring.read(&mut buf);
        if n > 0 {
            empty = 0;
            let w = put(Role::Out, &buf[..n]);
            if w == sys::E_PIPE {
                return 0;
            }
            if w < 0 {
                return if w == sys::E_INTR { 130 } else { 1 };
            }
            continue;
        }
        // The monitor closes the ring after its last byte. Drain once more:
        // what is still queued was published before the close.
        if vmctl::ConsoleRing::closed(ring.head()) || sys::caps::describe(cap.raw()).is_err() {
            loop {
                let (n, _) = ring.read(&mut buf);
                if n == 0 || put(Role::Out, &buf[..n]) < 0 {
                    return 0;
                }
            }
        }
        empty += 1;
        if empty == LOOKS_PER_CHECK {
            empty = 0;
            if !answers(c, id) {
                fail(b"vm", b"the monitor did not answer: the console is over");
                return 1;
            }
        }
        sys::sleep(POLL_MS);
    }
}

/// `vm list|start|stop|pause|resume|console`. Returns an exit code.
pub fn run() -> i32 {
    let sub = sys::arg(1).unwrap_or(b"");
    if !matches!(sub, b"list" | b"start" | b"stop" | b"pause" | b"resume" | b"console") {
        fail(
            b"vm",
            b"usage: vm list | start <row|image | --image NAME> [--cpus N] [--mem MIB] | stop <id> | pause <id> | resume <id> | console <id>",
        );
        return 2;
    }
    let mut c = match connect() {
        Ok(c) => c,
        Err(why) => {
            fail(b"vm", why);
            return 1;
        }
    };
    match sub {
        b"list" => list(&mut c),
        b"start" => start(&mut c),
        b"stop" => stop(&mut c),
        b"pause" => pause(&mut c),
        b"resume" => resume(&mut c),
        _ => console(&mut c),
    }
}
