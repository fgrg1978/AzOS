// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's own check of an SSH public-key login: the client's Ed25519 signature over the RFC 4252 section 7 message, by a key the signed `[login.NAME]` row lists or the one the device's first user has, for the session id of a key exchange the kernel hashed itself with a cookie it chose. An admitted key login report spends the proof of the same task and user, once.

use azos_crypto::{ct::{ct_eq, secure_zero}, ed25519::sig_verify_message, sha256::Sha256};
use azos_devif::{keys::{COOKIE_BYTES, NAME_WORDS, PROOF_BYTES, SIGN_MSG_MAX}, outcome, Out};
use azos_sched::domain::Key;
use azos_sync::SpinLock;

use crate::keys::{bytes_of, name_account, Account, LoginRows, LOGIN_NAME_MAX};

const SSH_SERVICE: &[u8] = b"ssh-connection";
const SSH_METHOD: &[u8] = b"publickey";
const SSH_KEY_ALG: &[u8] = b"ssh-ed25519";
const MSG_KEXINIT: u8 = 20;
const MSG_USERAUTH_REQUEST: u8 = 50;
const SSH_BLOB: usize = 4 + SSH_KEY_ALG.len() + 4 + 32;
const AUTH_MSG_MAX: usize = 4 + 32 + 1 + (4 + LOGIN_NAME_MAX) + (4 + SSH_SERVICE.len()) + (4 + SSH_METHOD.len()) + 1 + (4 + SSH_KEY_ALG.len()) + (4 + SSH_BLOB);
/// Tasks that can hold SSH exchange state at once.
const LOGIN_TASKS_MAX: usize = 8;
/// The server KEXINIT is the fourth string of the exchange hash's input.
const SERVER_KEXINIT: usize = 3;
// V_C, V_S, I_C, I_S, K_S, Q_C, Q_S and the shared mpint K.
const EXCHANGE_FIELDS: usize = 8;

/// An open key session: its Domain, the user's root and the key that opened it.
pub(crate) type Session = (Key, u32, [u8; 32]);

/// What the key exchange and login of one task have so far.
#[derive(Clone, Copy)]
struct Slot {
    tid: u32,
    cookie: Option<[u8; COOKIE_BYTES]>,
    witnessed: Option<[u8; 32]>,
    /// The user and the key that proved it.
    proved: Option<(u32, [u8; 32])>,
    session: Option<Session>,
}

impl Slot {
    const fn new(tid: u32) -> Slot {
        Slot { tid, cookie: None, witnessed: None, proved: None, session: None }
    }

    fn idle(&self) -> bool {
        self.cookie.is_none() && self.witnessed.is_none() && self.proved.is_none() && self.session.is_none()
    }
}

/// One slot per task that holds the SSH server's ops; a task never reads or clears another's.
struct Proofs {
    slots: [Option<Slot>; LOGIN_TASKS_MAX],
}

const NO_PROOFS: Proofs = Proofs { slots: [None; LOGIN_TASKS_MAX] };
static PROOFS: SpinLock<Proofs> = SpinLock::new(NO_PROOFS);

impl Proofs {
    fn get(&mut self, tid: u32) -> Option<&mut Slot> {
        self.slots.iter_mut().flatten().find(|s| s.tid == tid)
    }

    /// The slot of `tid`, taking a free or idle one when it has none; `None` when every slot is in use.
    fn slot(&mut self, tid: u32) -> Option<&mut Slot> {
        let at = self
            .slots
            .iter()
            .position(|s| s.is_some_and(|s| s.tid == tid))
            .or_else(|| self.slots.iter().position(|s| s.is_none_or(|s| s.idle())))?;
        let slot = self.slots[at].filter(|s| s.tid == tid).unwrap_or(Slot::new(tid));
        Some(self.slots[at].insert(slot))
    }

    fn end_exchange(&mut self, tid: u32) {
        if let Some(s) = self.get(tid) {
            (s.cookie, s.witnessed, s.proved) = (None, None, None);
        }
    }
}

/// `tid` is gone, or closed its session: nothing of it stays.
pub(crate) fn end_task(tid: u32) {
    let mut p = PROOFS.lock();
    if let Some(at) = p.slots.iter().position(|s| s.is_some_and(|s| s.tid == tid)) {
        p.slots[at] = None;
    }
}

/// The key of `owner` changed: what the one before it proved or opened is over.
pub(crate) fn end_user(owner: u32) {
    for s in PROOFS.lock().slots.iter_mut().flatten() {
        if s.proved.is_some_and(|(o, _)| o == owner) {
            s.proved = None;
        }
        if s.session.is_some_and(|(_, o, _)| o == owner) {
            s.session = None;
        }
    }
}

pub(crate) fn discard_proof(tid: u32) {
    if let Some(s) = PROOFS.lock().get(tid) {
        s.proved = None;
    }
}

pub(crate) fn session(tid: u32) -> Option<Session> {
    PROOFS.lock().get(tid).and_then(|s| s.session)
}

pub(crate) fn close_session(tid: u32) {
    if let Some(s) = PROOFS.lock().get(tid) {
        s.session = None;
    }
}

/// Whether `key` logs `account` in now. Whoever keeps something of a login looks once more after keeping it: a change of the
/// key ends what is there at that moment ([`end_user`]), and what came later must see the new key.
pub(crate) fn is_listed(rows: LoginRows<'_>, account: Account, key: &[u8; 32]) -> bool {
    match account.at {
        Some(at) => rows.and_then(|r| r.get(at)).is_some_and(|l| l.keys().iter().fold(false, |a, k| a | ct_eq(k, key))),
        None => crate::first_user::held_ssh_key(rows).is_some_and(|(_, k)| ct_eq(k.key(), key)),
    }
}

/// A fresh cookie for `tid`'s next server KEXINIT: `NOT_READY` while the pool is unseeded, `BUSY` when every slot is in use.
pub(crate) fn issue_cookie(tid: u32) -> Result<[u8; COOKIE_BYTES], u32> {
    let mut c = [0u8; COOKIE_BYTES];
    let fresh = crate::entropy::fill_for(azos_crypto::seed_policy::Use::Transport, tid, &mut c);
    let mut p = PROOFS.lock();
    p.end_exchange(tid);
    if !fresh {
        return Err(outcome::NOT_READY);
    }
    p.slot(tid).ok_or(outcome::BUSY)?.cookie = Some(c);
    Ok(c)
}

/// Spend `tid`'s cookie and hash the `len` bytes `read` copies out, in the order they are hashed, so the cookie checked is in the bytes hashed.
pub(crate) fn kex_hash(tid: u32, len: usize, mut read: impl FnMut(usize, &mut [u8]) -> Result<(), u32>) -> Result<[u8; 32], u32> {
    let cookie = {
        match PROOFS.lock().get(tid).and_then(|s| s.cookie.take()) {
            Some(c) => c,
            None => return Err(outcome::DENIED),
        }
    };
    let mut scan = KexScan { cookie, field: 0, head: 0, len: 0, at: 0, seen: false, bad: false };
    let mut h = Sha256::new();
    let mut chunk = [0u8; SIGN_MSG_MAX];
    let mut off = 0;
    while off < len {
        let n = (len - off).min(SIGN_MSG_MAX);
        read(off, &mut chunk[..n])?;
        h.update(&chunk[..n]);
        chunk[..n].iter().for_each(|&b| scan.feed(b));
        secure_zero(&mut chunk[..n]);
        off += n;
    }
    if !scan.seen || scan.bad || scan.head != 0 || scan.field != EXCHANGE_FIELDS {
        return Err(outcome::DENIED);
    }
    Ok(h.finalize())
}

/// `tid` signed exchange hash `h`: the one session id its next proof may name.
pub(crate) fn witness(tid: u32, h: [u8; 32]) {
    if let Some(s) = PROOFS.lock().slot(tid) {
        s.witnessed = Some(h);
    }
}

/// Walks SSH strings (a 4-byte big-endian length, then the bytes) and checks the server KEXINIT starts with its message number and the cookie.
struct KexScan {
    cookie: [u8; COOKIE_BYTES],
    field: usize,
    head: u8,
    len: u32,
    at: u32,
    seen: bool,
    bad: bool,
}

impl KexScan {
    fn feed(&mut self, b: u8) {
        if self.head < 4 {
            self.len = self.len << 8 | u32::from(b);
            self.head += 1;
            if self.head == 4 && self.len == 0 {
                self.next();
            }
            return;
        }
        if self.field == SERVER_KEXINIT && self.at as usize <= COOKIE_BYTES {
            let want = if self.at == 0 { MSG_KEXINIT } else { self.cookie[self.at as usize - 1] };
            self.bad |= b != want;
            self.seen |= self.at as usize == COOKIE_BYTES;
        }
        self.at += 1;
        if self.at == self.len {
            self.next();
        }
    }

    fn next(&mut self) {
        self.field += 1;
        self.head = 0;
        self.len = 0;
        self.at = 0;
    }
}

/// The caller checks the right and copies the proof out: the key, the session id and the signature. Any call drops the proof before it.
pub(crate) fn prove_in(
    rows: LoginRows<'_>,
    tid: u32,
    user: &[u64; NAME_WORDS],
    proof: &[u8; PROOF_BYTES],
) -> Out<()> {
    discard_proof(tid);
    let Some(account) = name_account(rows, user) else { return Out::err(outcome::BAD_ARGUMENT) };
    let (key, rest) = proof.split_at(32);
    let (sid, sig) = rest.split_at(32);
    let key: &[u8; 32] = key.try_into().unwrap_or(&[0; 32]);
    let sid: &[u8; 32] = sid.try_into().unwrap_or(&[0; 32]);
    let sig: &[u8; 64] = sig.try_into().unwrap_or(&[0; 64]);
    let name: [u8; LOGIN_NAME_MAX] = bytes_of(user);
    let len = name.iter().position(|&b| b == 0).unwrap_or(LOGIN_NAME_MAX);
    let listed = || account.is_some_and(|a| is_listed(rows, a, key));
    let listed_first = listed();
    let mut msg = [0u8; AUTH_MSG_MAX];
    let n = userauth_message(sid, &name[..len], key, &mut msg);
    let verified = sig_verify_message(key, sig, &msg[..n]);
    let mut p = PROOFS.lock();
    let slot = p.slot(tid);
    let witnessed = cfg!(feature = "kex-witness-skip-canary") || slot.as_ref().is_some_and(|s| s.witnessed == Some(*sid));
    let Some(slot) = slot.filter(|_| listed_first && verified && witnessed) else { return Out::err(outcome::DENIED) };
    slot.witnessed = None;
    slot.proved = account.map(|a| (a.id, *key));
    drop(p);
    if !listed() {
        discard_proof(tid);
        return Out::err(outcome::DENIED);
    }
    Out::ok(())
}

/// Spend the proof of `tid`, by the user whose root is `owner`, and open the key session of its Domain `dom`, replacing its own. The key, or `None`:
/// no such proof, and nothing opened. One step: a slot whose proof is spent and has no session yet is free for any task.
pub(crate) fn admit(tid: u32, owner: u32, dom: Key) -> Option<[u8; 32]> {
    let mut p = PROOFS.lock();
    let slot = p.get(tid)?;
    let (_, key) = slot.proved.take().filter(|(o, _)| *o == owner)?;
    if !cfg!(feature = "login-session-canary") {
        slot.session = Some((dom, owner, key));
    }
    Some(key)
}

/// RFC 4252 section 7: what the client signs for a public-key request.
fn userauth_message(sid: &[u8; 32], user: &[u8], key: &[u8; 32], out: &mut [u8; AUTH_MSG_MAX]) -> usize {
    let mut n = 0;
    let mut put = |b: &[u8]| {
        out[n..n + b.len()].copy_from_slice(b);
        n += b.len();
    };
    let string = |put: &mut dyn FnMut(&[u8]), b: &[u8]| {
        put(&(b.len() as u32).to_be_bytes());
        put(b);
    };
    string(&mut put, sid);
    put(&[MSG_USERAUTH_REQUEST]);
    string(&mut put, user);
    string(&mut put, SSH_SERVICE);
    string(&mut put, SSH_METHOD);
    put(&[1]);
    string(&mut put, SSH_KEY_ALG);
    put(&(SSH_BLOB as u32).to_be_bytes());
    string(&mut put, SSH_KEY_ALG);
    string(&mut put, key);
    n
}

#[cfg(test)]
pub(crate) fn clear() {
    *PROOFS.lock() = NO_PROOFS;
}

/// Is the port of `tid`'s row shut: does the row log people in by key while nobody has one? With nobody to let in, a listener is
/// only a parser open to the network, so the kernel makes none, whatever the program thinks.
pub(crate) fn port_shut(tid: u32) -> bool {
    azos_topology::get().is_some_and(|topo| shut_in(topo, tid, crate::first_user::has_ssh_key))
}

/// [`port_shut`] in `topo`. `first`: does the user this device made have a key?
pub(crate) fn shut_in(topo: &azos_topology::Topology<'_>, tid: u32, first: impl FnOnce() -> bool) -> bool {
    use azos_abi::{cap::CapKind, keys_ops::op::LOGIN_PROVE};
    let row = crate::seed_row::row_of(azos_sched::group::proc_tid(tid)).and_then(|at| topo.tasks().get(at));
    let by_key = row.is_some_and(|row| {
        // No mask is every op.
        topo.caps_of(row).iter().any(|c| c.kind == CapKind::Endpoint && c.target.as_bytes() == b"keys" && (c.ops == 0 || c.ops >> LOGIN_PROVE & 1 != 0))
    });
    by_key && topo.logins().iter().all(|l| l.keys().is_empty()) && !first()
}
