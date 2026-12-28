// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The other side of a phase: this image started again with `SYS_SPAWN_EX`, in the role its first argument says.
//!
//! A child holds what it is lent at the start and nothing else: the console, and a call right on root's mailbox
//! (`endpoint.ntest`, which the `autorun` row serves). A server child creates its own endpoint and moves a call right on
//! it to root with its first post; root moves that right on to the client of the phase, which asks for it.

use super::*;
use azos_abi::call_error::WaitError;
use azos_abi::cap::HandleWord;
use azos_abi::ipc_msg::{CapDesc, CAP_MODE_MOVE, CAP_MODE_SAME_RIGHTS, MSG_VERSION};
use core::cell::Cell;
use core::sync::atomic::AtomicUsize;
use sys::targets::{Domain, Endpoint};
use sys::{Cap, CapPerms, Move, Role};

/// The image every child runs, as `SYS_SPAWN_EX` and the launch grant name it.
const IMAGE: &[u8] = b"/fat/IPCTEST.ELF\0";
const NAME: &[u8] = b"ipctest\0";
const ARGV_MAX: usize = 128;
/// A client's request for its peer. No mailbox post has it.
const PEER_MAGIC: u64 = 0x00AC_0001;
/// Tries of a post that is refused, 2 ms apart.
pub const POST_TRIES: u32 = 400;

/// Exit codes of a child that did not get as far as its role.
const EXIT_NO_SERVER: i32 = 0x71;
const EXIT_NO_PEER: i32 = 0x72;

static MAILBOX: AtomicUsize = AtomicUsize::new(0);
/// The capability the last post moved here, until its phase takes it.
static MOVED: AtomicUsize = AtomicUsize::new(0);

/// Root finds the endpoint its children post to: its handle, or the refusal.
pub fn open_mailbox() -> isize {
    match sys::caps::lookup_endpoint(b"ntest", CapPerms::RW, CapPerms::NONE) {
        Ok(ep) => {
            let word = ep.into_raw();
            MAILBOX.store(word, Ordering::Relaxed);
            word as isize
        }
        Err(e) => e.word(),
    }
}

/// A started child. Dropped before it ended, it is stopped and reaped, so no phase leaves one to the next.
pub struct Child {
    task: Cap<Domain>,
    reaped: Cell<bool>,
}

impl Child {
    pub fn task(&self) -> sys::CapRef<'_, Domain> {
        self.task.as_ref()
    }

    /// The child's exit note, or `None` when it did not end within `ms`. Every look asks the kernel.
    pub fn end(&self, ms: u32) -> Option<i32> {
        let deadline = ms_deadline(ms);
        loop {
            match sys::domain::wait(self.task.as_ref(), 5_000_000) {
                Ok(note) => {
                    self.reaped.set(true);
                    return Some(note.code());
                }
                Err(WaitError::NotHeld) => return None,
                Err(_) if (sys::uptime() as isize) >= deadline => return None,
                Err(_) => sys::sleep(1),
            }
        }
    }

    pub fn stop(&self) -> bool {
        sys::domain::stop(&self.task, sys::domain::Stop::force(sys::StopReason::TEST)).is_ok()
    }

    /// Reports whether the child ended by itself with code 0.
    pub fn expect_done(self, name: &[u8]) {
        let code = self.end(WAIT_MS);
        expect_eq(name, code.map_or(-1, |c| c as isize), 0);
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if !self.reaped.get() {
            let _ = self.stop();
            let _ = self.end(WAIT_MS);
        }
    }
}

fn decimal(mut n: usize, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return &buf[i..];
        }
    }
}

/// Start this image as `role`, or the refusal's word.
pub fn start(role: u32, args: &[usize]) -> Result<Child, isize> {
    let mut argv = [0u8; ARGV_MAX];
    let mut n = NAME.len();
    argv[..n].copy_from_slice(NAME);
    for v in core::iter::once(role as usize).chain(args.iter().copied()) {
        let mut digits = [0; 20];
        let text = decimal(v, &mut digits);
        argv.get_mut(n..n + text.len()).ok_or(sys::E_INVAL)?.copy_from_slice(text);
        // The byte after it stays 0.
        n += text.len() + 1;
    }
    let argv = argv.get(..n).ok_or(sys::E_INVAL)?;
    let call = sys::caps::derive(MAILBOX.load(Ordering::Relaxed), CapPerms::WRITE.union(CapPerms::TRANSFER), role, 0)
        .map_err(|e| e.word())?;
    let moves = [Move::console(), Move::endpoint(Role::Grant(0), call.raw() as u64, false)];
    let mut storage = [0u8; azos_abi::ushell::SPAWN_REQ_SIZE + 2 * core::mem::size_of::<Move>() + ARGV_MAX];
    let flags = sys::SPAWN_F_DOMAIN_CAP | sys::SPAWN_F_DIE_WITH_PARENT;
    let req = sys::spawn::encode(&mut storage, flags, &moves, argv, &[]).ok_or(sys::E_INVAL)?;
    let launch = sys::domain::launch_for(IMAGE).map_err(|e| e.word())?;
    let child = sys::domain::spawn(launch, IMAGE, Some(req)).map_err(|e| e.word())?;
    let _moved = call.into_raw();
    Ok(Child { task: child.task.ok_or(sys::E_INVAL)?, reaped: Cell::new(false) })
}

/// [`start`], reported under `name` when it is refused.
pub fn start_or_fail(name: &[u8], role: u32, args: &[usize]) -> Option<Child> {
    start(role, args).map_err(|e| expect_pos(name, e)).ok()
}

/// Argument `i` of this child, after its role.
pub fn arg(i: usize) -> usize {
    number(i + 2).unwrap_or(0)
}

/// The role this process was started in; `None` for root.
pub fn role() -> Option<u32> {
    number(1).map(|r| r as u32)
}

fn number(i: usize) -> Option<usize> {
    sys::arg(i)?.iter().try_fold(0usize, |n, c| {
        let digit = c.checked_sub(b'0').filter(|d| *d <= 9)?;
        n.checked_mul(10)?.checked_add(digit as usize)
    })
}

/// This child's call right on root's mailbox, or 0.
pub fn root_endpoint() -> HandleWord {
    sys::roles::cap::<Endpoint>(Role::Grant(0)).map_or(0, |c| c.raw())
}

/// A server's start: an endpoint of its own, and a call right on it moved to root under `tag`.
pub fn open_server(tag: u8) -> Cap<Endpoint> {
    let words = [MBOX_MAGIC | tag as u64, self_tid() as u64, 0, 0];
    let Ok(ep) = sys::ipc::create_endpoint() else { sys::exit(EXIT_NO_SERVER) };
    let Ok(mut call) = sys::caps::derive(&ep, CapPerms::WRITE.union(CapPerms::TRANSFER), 1, 0) else { sys::exit(EXIT_NO_SERVER) };
    let Some(root) = ep_ref(root_endpoint()) else { sys::exit(EXIT_NO_SERVER) };
    for _ in 0..POST_TRIES {
        match sys::ipc::call_moving(root, words, call) {
            Ok(_) => return ep,
            Err((_, back)) => call = back,
        }
        sys::sleep(2);
    }
    sys::exit(EXIT_NO_SERVER)
}

/// The next register-form call on this server's endpoint: an accept that came back empty is made again until [`WAIT_MS`]. The
/// accept itself has no limit; root stops a server that is never called.
pub fn next_call() -> Option<sys::ipc::Request> {
    let deadline = ms_deadline(WAIT_MS);
    while (sys::uptime() as isize) < deadline {
        if let Some(req) = sys::ipc::accept() {
            return Some(req);
        }
    }
    None
}

/// The next descriptor-form call within [`WAIT_MS`], taking `caps` with it. Polled, so the deadline holds with no caller.
pub fn next_msg(req: &mut MsgDesc, caps: u8) -> Option<u64> {
    let deadline = ms_deadline(WAIT_MS);
    while (sys::uptime() as isize) < deadline {
        if let Ok(Some(call)) = sys::ipc::accept_msg_poll_taking(req, caps) {
            return Some(call);
        }
        sys::sleep(1);
    }
    None
}

/// Keep the capability a post moved here for [`server`].
pub fn keep_moved(cap: HandleWord) {
    if cap != 0 {
        drop(Cap::<Endpoint>::from_raw(MOVED.swap(cap, Ordering::Relaxed)));
    }
}

/// Start the server `role` and take the call right it posts under `tag`. Reported under `name` when either fails.
pub fn server(name: &[u8], role: u32, tag: u8) -> Option<(Child, Cap<Endpoint>)> {
    let child = start_or_fail(name, role, &[])?;
    let call = wait_tag(tag, WAIT_MS).and_then(|_| Cap::from_raw(MOVED.swap(0, Ordering::Relaxed)));
    if call.is_none() {
        expect_true(name, false, -1);
    }
    Some((child, call?))
}

/// Start the client `role` and move `call`, the right on its server, to it. Reported under `name` when either fails.
pub fn client(name: &[u8], role: u32, args: &[usize], call: Cap<Endpoint>) -> Option<Child> {
    let child = start_or_fail(name, role, args)?;
    let mut l = Line::new();
    l.s(b"[IPCTEST] root: role ").i(role as isize).s(b" started, root accepts its ask");
    l.flush();
    let given = introduce(call);
    if !given {
        expect_true(name, false, -1);
    }
    given.then_some(child)
}

/// Move `call` to the child that asks for its peer. Posts that come first are filed.
fn introduce(call: Cap<Endpoint>) -> bool {
    let deadline = ms_deadline(WAIT_MS);
    while (sys::uptime() as isize) < deadline {
        let mut m = MsgDesc::default();
        let Ok(Some(handle)) = sys::ipc::accept_msg_taking(&mut m, 1) else { continue };
        if m.words[0] != PEER_MAGIC {
            file_if_mailbox(m.words[0], m.words[1], if m.n_caps == 1 { m.caps[0].handle as HandleWord } else { 0 });
            reply_word(handle, [0, 0, 0, 0]);
            continue;
        }
        let mut rep = MsgDesc { version: MSG_VERSION, n_words: 1, n_caps: 1, ..MsgDesc::default() };
        rep.caps[0] = CapDesc { handle: call.raw() as u64, mode: CAP_MODE_MOVE | CAP_MODE_SAME_RIGHTS, ..CapDesc::default() };
        let moved = sys::ipc::reply_msg(handle, &mut rep).is_ok();
        if moved {
            let _moved = call.into_raw();
        }
        return moved;
    }
    false
}

/// The server of this client's phase: root moves the call right in its answer.
pub fn peer() -> Cap<Endpoint> {
    let mut m = MsgDesc { version: MSG_VERSION, n_words: 1, reply_caps: 1, ..MsgDesc::default() };
    m.words[0] = PEER_MAGIC;
    sys::println(b"[IPCTEST] child: asks root for its peer");
    let asked =ep_ref(root_endpoint()).is_some_and(|root| sys::ipc::call_msg(root, &mut m).is_ok());
    let given = if asked && m.n_caps == 1 { m.caps[0].handle as HandleWord } else { 0 };
    Cap::from_raw(given).unwrap_or_else(|| {
        let why: &[u8] = if asked { b"[IPCTEST] child: root answered without a peer" } else { b"[IPCTEST] child: root refused the call for a peer" };
        sys::println(why);
        sys::exit(EXIT_NO_PEER)
    })
}
