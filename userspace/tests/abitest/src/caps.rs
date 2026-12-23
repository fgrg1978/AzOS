// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Capability and endpoint checks: exchange, caps on a handle, close, e-stop.

use crate::*;

/// Call `endpoint.demo` and check the ANSWER.
///
/// # What this proves that a return code cannot
///
/// From ring 3 an authority refusal and a failed exchange are both `-1`, so
/// "the call did not fail" says almost nothing. What separates them is the
/// payload: `epsrv` answers `w0 + 1`, so a reply that carries the successor of
/// the word THIS call sent cannot have come from zeroed registers, from a
/// stale slot, or from a different exchange. That is the property stage 2b is
/// for — a capability-addressed call reaching a server that was never named by
/// TID.
///
/// # Why it spawns its own server instead of reusing the `uhello` child
///
/// A ring-3 program's role on an endpoint is its capability permission, and
/// permissions come from the topology row looked up by IMAGE name — so the
/// server has to be its own image. `EPSRV.ELF` holds `READ` on
/// `endpoint.demo`; this program holds `WRITE`. See
/// `userspace/tests/epsrv/src/main.rs` for what happened to the version that put the
/// serve loop in `uhello` and chose at runtime.
///
/// # The index-0 assumption, stated because it is one
///
/// `cap_lookup` matches a packed kind on the object's POOL INDEX, and ring 3
/// has **no by-name endpoint lookup** — `endpoint.demo` is the first endpoint
/// grant of the topology's rows and the boot creates them in that order before
/// anything is spawned, so it is index 0 (`tests/host/topology-tests` asserts
/// the order). The day an endpoint is declared ahead of it, this finds the
/// wrong object and the payload check is what will catch it. A by-name lookup
/// is the honest fix and is not built.
pub(crate) fn check_endpoint_exchange() {
    let cap = sys::call_error::word_of(sys::caps::find::<sys::targets::Endpoint>(0));
    expect_pos(b"cap_lookup(Endpoint, 0) finds the seeded endpoint.demo cap", cap);
    if cap <= 0 {
        return;
    }

    let srv = spawn_under(b"EPSRV.ELF", sys::cstr!(b"/fat/EPSRV.ELF"));
    expect_pos(b"spawn_ex(/fat/EPSRV.ELF) returns the server TID", srv);
    if srv <= 0 {
        return;
    }

    // M1: `EPSRV.ELF`'s topology row declares no
    // `instances`, so one live instance is all it may have, and the one just
    // spawned is alive until it has served the call below. A second spawn of
    // the same image now must be refused (`-1`, not `Denied`: the image is
    // bound, its row is full). The kernel prints the refusal with its count.
    let again = spawn_under(b"EPSRV.ELF", sys::cstr!(b"/fat/EPSRV.ELF"));
    report(
        b"spawn_ex(/fat/EPSRV.ELF) again while it lives -> refused (row instances = 1)",
        again < 0 && again != E_ACCES,
        again,
    );

    // The capability this call MOVES to the server.
    //
    // A UDP port, because this program makes one with its row's network grant
    // and may hand it on, and holds `SYS_CAP_CLOSE`. The sensor and GPIO capabilities its topology row
    // grants would have needed syscalls outside its seccomp profile to prove
    // anything, and `sensor_info` is a kernel stub that always answers -1.
    let sock = sys::call_error::word_of(sys::net::datagram(&ANY_PORT));
    expect_pos(b"a UDP port is made to move", sock);
    let moving = if sock > 0 { sock as azos_abi::cap::HandleWord } else { 0 };

    // A value with no zero bytes and no small-integer look to it, so a reply
    // of 0, of 1, or of the request echoed back all read as failures.
    const REQ: u64 = 0x5A5A_1234_DEAD_0000;
    let mut answered = false;
    // The kernel blocks this task until the server replies, so one call is
    // normally the whole story. The retry covers only the window before
    // `epsrv` reaches its accept — it is a freshly spawned sibling and may not
    // have been scheduled yet — and the bound stops this from hanging the row
    // if the server never arrives at all.
    let mut deadline = Deadline::in_ms(20_000);
    let ep = sys::CapRef::<sys::targets::Endpoint>::from_raw(cap as azos_abi::cap::HandleWord);
    let mut held = sys::Cap::<sys::targets::NetDatagram>::from_raw(moving);
    while !deadline.expired() {
        let reply = match (ep, held.take()) {
            (Some(ep), Some(c)) => sys::ipc::call_moving(ep, [REQ, 0, 0, 0], c).map_err(|(_, back)| held = Some(back)),
            (Some(ep), None) => sys::ipc::call(ep, [REQ, 0, 0, 0]).map_err(|_| ()),
            (None, _) => Err(()),
        };
        match reply.map(|r| r[0]) {
            Ok(reply) => {
                expect_eq(
                    b"endpoint.demo answered w0+1 (the reply is THIS exchange's)",
                    reply as isize,
                    REQ.wrapping_add(1) as isize,
                );
                answered = true;
                break;
            }
            Err(()) => sys::yield_now(),
        }
    }
    report(b"endpoint.demo exchange completed", answered, answered as isize);

    // **The half that separates a MOVE from a COPY.** `epsrv` closed this very
    // capability, so if it were copied rather than moved this close would also
    // succeed. The rule is that the sender's entry is removed in the
    // same step the receiver's is installed; this is that sentence, asserted.
    if answered && moving != 0 {
        let after = sys::call_error::word_of(sys::caps::close(moving));
        report(
            b"the moved port no longer resolves for the SENDER",
            after < 0,
            after,
        );
    }

    // Reap the server, and read its verdict. `epsrv` exits 0 only after a
    // delivered request AND an accepted reply, so this is the server's own
    // half of the same exchange — the half the client cannot observe. A client
    // that somehow saw the right payload while the server reported a failure
    // would show up here and nowhere else.
    //
    // SLEEP, not yield, between looks (the child-footprint wait's reason):
    // this task (soft_rt 16) outranks `epsrv` (best_effort 24), and a yield
    // never hands the hart to a lower priority. Seen on an integration
    // boot: `epsrv`, Ready after its reply, printed its last line only after
    // 100 000 yields here had run out. 2 000 x 2 ms bounds the wait at 4 s.
    let mut status: i32 = -12345;
    let mut got = -1isize;
    for _ in 0..2_000 {
        got = domain_wait(srv as u32, &mut status as *mut i32);
        if got != STILL_RUNNING { break; }
        sys::sleep(2);
    }
    expect_eq(b"waitpid(epsrv) returns its TID", got, srv);
    expect_eq(b"epsrv exits 0: it served the exchange", status as isize, 0);
}

/// `Status::Denied` — the answer for a file bound to no image profile.
pub(crate) const E_ACCES: isize = -(sys::Status::Denied as isize);

/// From ring 3: the topology-seeded `Cap<Endpoint>` is REAL.
///
/// This program is granted `endpoint.demo` with `WRITE` by the topology
/// (`crates/core/topology/src/builder.rs`), and `UHELLO.ELF` the same name with
/// `READ`, which is what claims it as the server. Topology rows used not to be named after an image at all, so a spawned process was seeded
/// nothing and this capability could not have existed.
///
/// **What this deliberately does NOT assert, and why.** It does not call
/// `SYS_IPC_CALL`. The authority refusal and a failed exchange
/// are the SAME value at the ABI — `E_PERM` is `-1` (`dispatch.rs:14`) and the
/// fast-IPC failure path also answers `-1` — so a call with a forged handle
/// and a call with a real one whose server never replies are indistinguishable
/// from here. An assertion over them would pass without proving anything about
/// authority. The property becomes observable from ring 3 only once the happy
/// path works, i.e. once `UHELLO.ELF` accepts and replies; that is a separate
/// change, and the authority check itself is tested directly in
/// `crates/core/ipc/src/endpoint.rs`.
pub(crate) fn check_endpoint_cap() {
    // The seeded handle is not predictable, so find it the way this file
    // already finds a socket cap. `CapTable::lookup` compares
    // `objref::resource_index`, which for a packed kind is the pool INDEX with
    // the generation stripped, so a bounded scan finds it. 32 is
    // `endpoint::MAX_ENDPOINTS`.
    let mut ep = -1isize;
    for i in 0..32u32 {
        let h = sys::call_error::word_of(sys::caps::find::<sys::targets::Endpoint>(i));
        if h >= 0 { ep = h; break; }
    }
    expect_true(b"cap_lookup(Endpoint, ..) finds the topology-seeded cap", ep >= 0);
}

/// `Status::CapStale` — a handle that names nothing live.
pub(crate) const E_CAPSTALE: isize = -(sys::Status::CapStale as isize);

/// `Status::CapPerms` — a live handle without the permission the call needs.
const E_CAPPERMS: isize = -(sys::Status::CapPerms as isize);

/// `Status::NotFound` — the caller holds no such capability.
const E_NOTFOUND: isize = -(sys::Status::NotFound as isize);

/// Two objects of different kinds on one table index, and two sockets that had
/// one index one after the other: a close, or a lookup, reaches the one its
/// handle and kind name and leaves the other alone.
///
/// `cap_lookup` finds a port and a socket by table index, so ring 3 sees which
/// index each has and can build both cases. Ports are held first. Sockets take
/// the table's indexes in turn, so one of them lands on a port's index unless
/// other tasks' sockets sit on all of them. A case that cannot be built is a
/// failure: the lines after it would have proved nothing.
pub(crate) fn check_close_names_one_object() {
    const PORTS: usize = 3;
    let mut buf = [0u8; 16];
    let file = open_root(sys::cstr!(b"/fat/CONFIG.INI"), sys::OpenFlags::READ);
    report(b"open() returns a Cap<File> handle", file >= 0, file);

    let mut ports = [(-1isize, -1isize); PORTS]; // (handle, table index)
    for p in ports.iter_mut() {
        let h = sys::port::create().map_or(-1, |c| c.into_raw() as isize);
        *p = (h, if h > 0 { index_of(sys::ty::PORT.raw(), h) } else { -1 });
    }
    let pair = socket_on(&ports.map(|(_, n)| n));
    report(b"a port and a socket on one table index", pair.is_some(), ports[0].1);
    if let Some((sock, i)) = pair {
        let (port, n) = ports[i];
        expect_eq(b"cap_lookup(Port, n) names the port", sys::call_error::word_of(sys::caps::find::<sys::targets::Port>(n as u32)), port);
        expect_eq(b"cap_lookup(Socket, n) names the socket", sys::call_error::word_of(sys::caps::find::<sys::targets::NetDatagram>(n as u32)), sock);
        expect_eq(b"close(socket at index n) -> 0", sys::call_error::word_of(sys::caps::close(sock as azos_abi::cap::HandleWord)), 0);
        let alive = sys::CapRef::<sys::targets::Port>::from_raw(port as azos_abi::cap::HandleWord)
            .is_some_and(|p| matches!(sys::port::poll(p), Ok(None)));
        expect_true(b"the port at index n still answers after close(socket)", alive);
        expect_eq(b"cap_lookup(Socket, n) after the close", sys::call_error::word_of(sys::caps::find::<sys::targets::NetDatagram>(n as u32)), E_NOTFOUND);

        let again = socket_on(&[n]).map_or(-1, |(s, _)| s);
        report(b"a later socket on the index the closed one had", again >= 0, again);
        if again >= 0 {
            expect_true(b"the two sockets of one index have two handles", again != sock);
            expect_eq(b"close(the closed socket's handle) -> CapStale",
                      sys::call_error::word_of(sys::caps::close(sock as azos_abi::cap::HandleWord)), E_CAPSTALE);
            expect_eq(b"cap_lookup(Socket, n) still names the later socket",
                      sys::call_error::word_of(sys::caps::find::<sys::targets::NetDatagram>(n as u32)), again);
            expect_eq(b"close(the later socket) -> 0", sys::call_error::word_of(sys::caps::close(again as azos_abi::cap::HandleWord)), 0);
        }
    }
    for (h, _) in ports {
        if h > 0 {
            expect_eq(b"close(port) -> 0", sys::call_error::word_of(sys::caps::close(h as azos_abi::cap::HandleWord)), 0);
        }
    }

    if file >= 0 {
        let got = read_at_word(file as azos_abi::cap::HandleWord, 0, &mut buf);
        report(b"the file still reads after the sockets and ports closed", got > 0, got);
        expect_eq(b"write() to a READ-only file handle -> CapPerms",
                  write_at_word(file as azos_abi::cap::HandleWord, 0, b"x"), E_CAPPERMS);
        expect_eq(b"close(file) -> 0", sys::call_error::word_of(sys::caps::close(file as azos_abi::cap::HandleWord)), 0);
        expect_eq(b"read() after close(file) -> CapStale",
                  read_at_word(file as azos_abi::cap::HandleWord, 0, &mut buf), E_CAPSTALE);
    }
}

/// A new socket on one of the table `indexes`, and which: sockets are made and closed until one lands there.
fn socket_on(indexes: &[isize]) -> Option<(isize, usize)> {
    for _ in 0..INDEXES {
        let s = sys::call_error::word_of(sys::net::datagram(&ANY_PORT));
        if s < 0 {
            return None;
        }
        let on = |&n: &isize| n >= 0 && sys::call_error::word_of(sys::caps::find::<sys::targets::NetDatagram>(n as u32)) == s;
        if let Some(i) = indexes.iter().position(on) {
            return Some((s, i));
        }
        let _ = sys::caps::close(s as azos_abi::cap::HandleWord);
    }
    None
}

/// More than any of the tables these tests look an index up in holds on a preset.
const INDEXES: u32 = 4096;

/// The table index behind a capability handle of `kind`, or -1.
pub(crate) fn index_of(kind: u8, handle: isize) -> isize {
    for i in 0..INDEXES {
        if sys::call_error::word_of(sys::caps::lookup_kind(kind, i)) == handle {
            return i as isize;
        }
    }
    -1
}

/// The `Motor` interface's `estop` reaches its handler, and a machine on the ground answers that it stopped, not that it lands.
///
/// Destructive, so it runs last: the call latches the e-stop until an operator
/// `MODE_ID_ESTOP_RESET`, and every later motor write is clamped to zero.
///
/// Only an image that declares the drivetrain (robot images) grants `motor.0`,
/// so only there is the e-stop exercised here; the `userspace: ring-3 e-stop`
/// scenario checks that the latch holds. An image without a drivetrain must
/// grant no wheel at all, so a half-granted drivetrain fails the other arm.
pub(crate) fn check_estop_is_a_real_safety_path() {
    match sys::dev::lookup(sys::dev::key::MOTOR, 0) {
        Some(ep) => {
            // Register form, as the safety path is reached from the control loop.
            let stopped = sys::dev::value(MotorClient::new(Regs(ep)).estop()) == Ok(sys::dev::StopTaken::Stopped);
            expect_eq(b"robot_estop() IS implemented (latches; must run last)",
                      stopped as isize, 1);
        }
        None => {
            let no_wheel = sys::dev::lookup(sys::dev::key::MOTOR, 1).is_none();
            expect_eq(b"no motor grant on an image with no drivetrain (robot_estop has no endpoint here)",
                      no_wheel as isize, 1);
        }
    }
}
