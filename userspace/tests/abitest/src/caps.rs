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
    let cap = sys::cap_lookup(sys::ty::ENDPOINT.raw(), 0);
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
    // A `Cap<Socket>`, because `DOMAIN_SOCKET` mints one **into its
    // creator** — create-only minting, which was never
    // restricted — and this program already holds both that call and
    // `SYS_CAP_CLOSE`. The sensor and GPIO capabilities its topology row
    // grants would have needed syscalls outside its seccomp profile to prove
    // anything, and `sensor_info` is a kernel stub that always answers -1.
    let sock = sys::socket_typed(sys::SocketKind::UDP4, None);
    expect_pos(b"socket_typed mints a Cap<Socket> to move", sock);
    let moving = if sock > 0 { sock as u32 } else { 0 };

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
    let ep = sys::CapRef::<sys::targets::Endpoint>::from_raw(cap as u32);
    let mut held = sys::Cap::<sys::targets::Socket>::from_raw(moving);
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
        let after = sys::close_typed(moving);
        report(
            b"the moved Cap<Socket> no longer resolves for the SENDER",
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
        let h = sys::cap_lookup(sys::ty::ENDPOINT.raw(), i);
        if h >= 0 { ep = h; break; }
    }
    expect_true(b"cap_lookup(Endpoint, ..) finds the topology-seeded cap", ep >= 0);
}

/// `Status::CapStale` — a handle that names nothing live.
pub(crate) const E_CAPSTALE: isize = -(sys::Status::CapStale as isize);

/// `Status::CapPerms` — a live handle without the permission the call needs.
const E_CAPPERMS: isize = -(sys::Status::CapPerms as isize);

/// A file and a socket behind the same small number, and `close` of the socket
/// leaves the file alone.
///
/// **The hazard.** Descriptors count from 3 and sockets from 0 in two separate
/// tables, so a program routinely holds file N and socket N at once. When
/// libsys's `close` issued the untyped `SYS_CAP_CLOSE`, `close(socket N)` reached
/// the descriptor table and closed file N. `open` and `close` now speak
/// capability handles, whose kind is in the number, so the kernel releases
/// the object the handle names.
///
/// The collision is constructed, not assumed: sockets first, then files until
/// one lands on an index a socket holds, both found with `cap_lookup`. Both
/// tables hand out their lowest free slot, but they are shared with every
/// other task, so a boot in which no index is shared says so on its own line
/// instead of passing checks it never ran.
pub(crate) fn check_close_names_one_object() {
    const SOCKETS: usize = 8; // MAX_SOCKETS_PER_TASK
    const FILES: usize = 4;
    let mut buf = [0u8; 16];

    let mut socks = [(-1isize, -1isize); SOCKETS]; // (handle, socket index)
    for slot in socks.iter_mut() {
        let s = sys::socket_typed(sys::SocketKind::UDP4, None);
        if s < 0 {
            break;
        }
        *slot = (s, index_of(sys::ty::SOCKET.raw(), s));
    }
    let mut files = [-1isize; FILES];
    let mut pair = (-1isize, -1isize, -1isize); // (file, socket, shared index)
    for f in files.iter_mut() {
        let h = open_root(sys::cstr!(b"/fat/CONFIG.INI"), sys::OpenFlags::READ);
        if h < 0 {
            break;
        }
        *f = h;
        let n = index_of(sys::ty::FILE.raw(), h);
        if let Some(&(s, _)) = socks.iter().find(|&&(s, i)| s >= 0 && i == n) {
            pair = (h, s, n);
            break;
        }
    }
    report(b"open() returns a Cap<File> handle", files[0] >= 0, files[0]);

    let (file, sock, n) = pair;
    if file < 0 {
        outln(b"[ABITEST] (no file and socket share an index: close collision not constructed)");
    } else {
        out(b"[ABITEST]        file and socket share index ");
        print_i(n);
        out(b"\n");
        expect_true(b"the two handles differ where the indices collide", sock != file);
        expect_eq(b"close(socket at index n) -> 0", sys::close_typed(sock as u32), 0);
        let got = sys::posix::file_read_typed(file as u32, &mut buf);
        report(b"the file at index n still reads after close(socket)", got > 0, got);
        expect_eq(b"cap_lookup(File, n) still names the file",
                  sys::cap_lookup(sys::ty::FILE.raw(), n as u32), file);
        expect_eq(b"close(socket) again -> ECAPSTALE (it was the socket that closed)",
                  sys::close_typed(sock as u32), E_CAPSTALE);
        expect_eq(b"write() to a READ-only file handle -> ECAPPERMS",
                  sys::posix::file_write_typed(file as u32, b"x"), E_CAPPERMS);
    }

    for &(s, _) in socks.iter() {
        if s >= 0 && s != sock {
            sys::close_typed(s as u32);
        }
    }
    for &f in files.iter() {
        if f >= 0 && f != file {
            sys::close_typed(f as u32);
        }
    }
    if file >= 0 {
        expect_eq(b"close(file) -> 0", sys::close_typed(file as u32), 0);
        expect_eq(b"read() after close(file) -> ECAPSTALE",
                  sys::posix::file_read_typed(file as u32, &mut buf), E_CAPSTALE);
    }
}

/// The table index behind a capability handle of `kind`, or -1.
pub(crate) fn index_of(kind: u8, handle: isize) -> isize {
    for i in 0..32u32 {
        if sys::cap_lookup(kind, i) == handle {
            return i as isize;
        }
    }
    -1
}

/// The `Motor` interface's `estop` reaches its handler and reports success.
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
            let served = sys::dev::succeeded(MotorClient::new(Regs(ep)).estop());
            expect_eq(b"robot_estop() IS implemented (latches; must run last)",
                      served as isize, 1);
        }
        None => {
            let no_wheel = sys::dev::lookup(sys::dev::key::MOTOR, 1).is_none();
            expect_eq(b"no motor grant on an image with no drivetrain (robot_estop has no endpoint here)",
                      no_wheel as isize, 1);
        }
    }
}
