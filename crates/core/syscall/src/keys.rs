// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A Keys endpoint handle authorizes operations. Containment blocks fresh secrets but allows named keys to reopen.
//! Each served key use records an admit. Policy refusals use the durable recorder up to its per-second budget,
//! then the in-memory ring. A missing handle does not count as a use.
//! Login verifies against the signed topology and retains nothing derived from the credential.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use azos_abi::cap::CapPerms;
use azos_crypto::ct::secure_zero;
use azos_crypto::keystore::{self as ks, Backend, Envelope, Keystore, Op, Principal, Reason, Refusal};
use azos_decision::numbers::{LoginMethod, LoginWhy};
use azos_decision::{Rule, Verdict};
use azos_devif::keys::{self as wire, KeyBuf, BLOCK_WORDS, NAME_WORDS, PUBLIC_WORDS, SEALED_WORDS, SIGN_BUF_MIN, SIGN_MSG_MAX};
use azos_devif::{outcome, Cap as WireCap, Out};
use azos_sched::domain::{LoginGrant, LoginOrigin};
use azos_sync::SpinLock;
use azos_topology::accounts::Accounts;

use crate::khost::Caller;

const SLOTS: usize = azos_limits::KEYSTORE_KEYS as usize;
const PER_OWNER: usize = azos_limits::KEYSTORE_KEYS_PER_OWNER as usize;
const _: () = assert!(PER_OWNER <= SLOTS, "KEYSTORE_KEYS_PER_OWNER is more than KEYSTORE_KEYS");

const _: () = assert!(
    wire::purpose::SIGN == ks::purpose::SIGN
        && wire::purpose::SEAL == ks::purpose::SEAL
        && wire::purpose::DERIVE == ks::purpose::DERIVE
        && wire::purpose::WRAP == ks::purpose::WRAP
        && wire::envelope::OWNER == Envelope::Owner as u8
        && wire::envelope::IMAGE == Envelope::Image as u8
        && wire::backend::VOLATILE == Backend::Volatile as u8
        && wire::backend::BOOT == Backend::Boot as u8
        && wire::backend::TPM_NV == Backend::TpmNv as u8
        && wire::backend::VOLUME == Backend::Volume as u8
        && wire::backend::DEVICE == Backend::Device as u8
        && wire::SIG_MAX == ks::SIG_MAX
        && wire::PUBLIC_MAX == ks::PUBLIC_MAX
        && wire::alg::SERVED.len() == ks::Alg::SERVED.len()
);

const _: () = {
    let mut i = 0;
    while i < ks::Alg::SERVED.len() {
        let a = ks::Alg::SERVED[i];
        assert!(
            a.id() == wire::alg::SERVED[i]
                && a.sig_len() == wire::alg::sig_bytes(a.id())
                && a.public_len() == wire::alg::public_bytes(a.id()),
            "the keys contract and the keystore name another algorithm"
        );
        i += 1;
    }
    assert!(wire::alg::NONE == 0 && matches!(ks::Alg::from_id(wire::alg::ML_DSA_65), Err(ks::AlgRefusal::Unserved(_))));
};

/// Leaf lock. Release before signing, drawing entropy, or reading storage.
static STORE: SpinLock<Keystore<SLOTS>> = SpinLock::new(Keystore::new(PER_OWNER));

/// A vaulted root lives in the resident monitor. The kernel retains only its slot.
#[derive(Clone, Copy)]
enum Slot {
    Mem([u8; ks::KEY_LEN]),
    Vaulted,
}

/// The roots, by [`Backend::root_index`]; `None` while the board has none.
static ROOTS: SpinLock<[Option<Slot>; ks::ROOTS]> = SpinLock::new([None; ks::ROOTS]);

azos_common::ro_hook! {
    /// A monitor refusal leaves the root uninstalled. Falling back to kernel memory would expose it.
    static VAULT_STORE: fn(usize, &[u8; ks::KEY_LEN]) -> bool;
}

azos_common::ro_hook! {
    /// `HKDF-SHA256(salt, ikm = the vaulted root, info)` by the monitor: `(root index, salt, info, out) -> done`.
    static VAULT_KDF: fn(usize, &[u8], &[u8], &mut [u8; ks::KEY_LEN]) -> bool;
}

/// Install the monitor's root vault. Called once at boot, before the roots.
pub fn set_root_vault(
    store: fn(usize, &[u8; ks::KEY_LEN]) -> bool,
    kdf: fn(usize, &[u8], &[u8], &mut [u8; ks::KEY_LEN]) -> bool,
) {
    VAULT_STORE.set(store);
    VAULT_KDF.set(kdf);
}

/// A root as the policy uses it: asked to run HKDF, never read.
pub(crate) enum Root {
    Mem([u8; ks::KEY_LEN]),
    Vault(usize),
}

impl ks::RootKdf for Root {
    fn is_set(&self) -> bool {
        match self {
            Root::Mem(r) => ks::RootKdf::is_set(r),
            Root::Vault(_) => true,
        }
    }

    fn kdf(&self, salt: &[u8], info: &[u8], out: &mut [u8; ks::KEY_LEN]) -> bool {
        match self {
            Root::Mem(r) => ks::RootKdf::kdf(r, salt, info, out),
            Root::Vault(i) => VAULT_KDF.get().is_some_and(|f| f(*i, salt, info, out)),
        }
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        if let Root::Mem(r) = self {
            secure_zero(r);
        }
    }
}

impl Slot {
    fn root(self, i: usize) -> Root {
        match self {
            Slot::Mem(r) => Root::Mem(r),
            Slot::Vaulted => Root::Vault(i),
        }
    }
}

/// With `replace` clear, concurrent initializers share the first installed root. The caller wipes its copy.
fn put_root(i: usize, root: &[u8; ks::KEY_LEN], replace: bool) -> Option<Slot> {
    let mut roots = ROOTS.lock();
    if !replace {
        if let Some(have) = roots[i] {
            return Some(have);
        }
    }
    let slot = match VAULT_STORE.get() {
        Some(store) => store(i, root).then_some(Slot::Vaulted)?,
        None => Slot::Mem(*root),
    };
    roots[i] = Some(slot);
    Some(slot)
}

/// The accounts this device holds, read or made by the boot once the signed topology is in; `None` without a record store.
static ACCOUNTS: SpinLock<Option<Accounts>> = SpinLock::new(None);

/// Called by the boot, and again when the confirmed boot writes new accounts, with the record already on the medium.
pub fn install_accounts(accounts: Accounts) {
    *ACCOUNTS.lock() = Some(accounts);
}

/// Whether the device holds the account `id` of `name`. False without a record store.
pub(crate) fn account_kept(id: u32, name: &[u8; ks::NAME_LEN]) -> bool {
    ACCOUNTS.lock().as_ref().is_some_and(|a| a.holds(id, name))
}

/// Whether the device still honours the account of `row`. Without a record store the signed row alone says who logs in,
/// and [`bind_to_account`] gives such a user no persistent key.
pub(crate) fn account_held(row: &azos_topology::LoginSpec<'_>) -> bool {
    ACCOUNTS.lock().as_ref().is_none_or(|a| a.holds(row.id, &row.padded_name()))
}

/// Tie a user's derived key to the account's secret. False, with the key wiped, when the device holds no such account.
pub(crate) fn bind_to_account(owner: u64, key: &mut [u8; ks::KEY_LEN]) -> bool {
    // **Canary** `account-key-unbound-canary`: the board's root alone gives a user's key.
    if owner == 0 || cfg!(feature = "account-key-unbound-canary") {
        return true;
    }
    let bound = ACCOUNTS.lock().as_ref().and_then(|a| a.secret(u32::try_from(owner).ok()?)).map(|s| ks::bind_account(key, s)).is_some();
    if !bound {
        secure_zero(key);
    }
    bound
}

const DURABLE_PER_SEC: u32 = 8;
static WINDOW_S: AtomicU64 = AtomicU64::new(u64::MAX);
static WINDOW_N: AtomicU32 = AtomicU32::new(0);

/// Install the root of `backend` (the TPM-index secret, or the sealed file). An all-zero root, or the volatile backend, installs nothing.
/// Called once by the boot, which reads the secret and wipes its copy.
pub fn install_root(backend: Backend, root: &[u8; ks::KEY_LEN]) -> bool {
    let Some(i) = backend.root_index() else { return false };
    if root.iter().all(|&b| b == 0) {
        return false;
    }
    put_root(i, root, true).is_some()
}

pub fn root_vaulted(backend: Backend) -> bool {
    backend.root_index().is_some_and(|i| matches!(ROOTS.lock()[i], Some(Slot::Vaulted)))
}

pub fn roots_in_kernel() -> usize {
    ROOTS.lock().iter().filter(|r| matches!(r, Some(Slot::Mem(_)))).count()
}

/// Is the root of `backend` installed (or, for the board seed, readable)?
pub fn has_root(backend: Backend) -> bool {
    root_for(backend).is_some()
}

/// The root of `backend`. The `boot` root is the board seed's keystore key, read the first time it is asked for.
pub(crate) fn root_for(backend: Backend) -> Option<Root> {
    let i = backend.root_index()?;
    let have = *ROOTS.lock().get(i)?;
    if let Some(slot) = have {
        return Some(slot.root(i));
    }
    if backend != Backend::Boot {
        return None;
    }
    let mut root = crate::link_key::seed_key(crate::link_key::Use::Keystore)?;
    let slot = put_root(i, &root, false);
    secure_zero(&mut root);
    slot.map(|s| s.root(i))
}

/// A key the kernel keeps for itself: `HKDF-SHA256(salt, ikm = the root of `backend`, info)`. The salt of the handles' keys is refused, so no keystore handle can name a key made here.
/// `None` while the backend has no root.
pub fn derive_kernel_key(backend: Backend, salt: &[u8], info: &[u8]) -> Option<[u8; ks::KEY_LEN]> {
    if salt == ks::ROOT_INFO {
        return None;
    }
    let root = root_for(backend)?;
    let mut out = [0u8; ks::KEY_LEN];
    if ks::RootKdf::kdf(&root, salt, info, &mut out) {
        Some(out)
    } else {
        secure_zero(&mut out);
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolumeRoot {
    /// `KEYSTORE_VOLUME_ROOT_PATH` is empty: no volume backend.
    Off,
    /// The file was there and its secret is the root.
    Read,
    /// The file was not there: a secret from the entropy pool was written to it and read back.
    Created,
    /// No file system, an unseeded pool, or a file that cannot be read or written. The backend answers `NOT_READY`.
    Failed,
}

const VOLUME_ROOT_BYTES: usize = ks::KEY_LEN;

const OPEN_CREATE_TRUNC: azos_abi::fs::OpenFlags = azos_abi::fs::OpenFlags::WRITE
    .union(azos_abi::fs::OpenFlags::CREATE)
    .union(azos_abi::fs::OpenFlags::TRUNCATE);

/// Read the volume backend's secret from `KEYSTORE_VOLUME_ROOT_PATH` and install it, creating the file from the entropy pool if it is not there.
/// After the mounts (the path is below a mount point) and the entropy step.
pub fn install_volume_root() -> VolumeRoot {
    install_volume_root_at(azos_limits::KEYSTORE_VOLUME_ROOT_PATH.as_bytes())
}

pub(crate) fn install_volume_root_at(path: &[u8]) -> VolumeRoot {
    if path.is_empty() {
        return VolumeRoot::Off;
    }
    let Some(ops) = crate::file_ops::file_ops() else { return VolumeRoot::Failed };
    let mut buf = [0u8; VOLUME_ROOT_BYTES + 1];
    // One byte of room more than the secret. A longer file reads as 0, not as a prefix, and is not a root.
    let got = ops.read_whole(path, &mut buf);
    let outcome = if got == VOLUME_ROOT_BYTES {
        VolumeRoot::Read
    } else if got == 0 && matches!(ops.stat(path), Err(e) if e == azos_abi::error::Status::NotFound.to_syscall_ret()) {
        let mut fresh = [0u8; VOLUME_ROOT_BYTES];
        let drawn = crate::entropy::fill_for(azos_crypto::seed_policy::Use::Key, 0, &mut fresh);
        let written = drawn && write_file(ops, path, &fresh);
        secure_zero(&mut fresh);
        if !written {
            secure_zero(&mut buf);
            return VolumeRoot::Failed;
        }
        // What is installed is what the medium now holds.
        if ops.read_whole(path, &mut buf) != VOLUME_ROOT_BYTES {
            secure_zero(&mut buf);
            return VolumeRoot::Failed;
        }
        VolumeRoot::Created
    } else {
        secure_zero(&mut buf);
        return VolumeRoot::Failed;
    };
    let mut root = [0u8; ks::KEY_LEN];
    root.copy_from_slice(&buf[..VOLUME_ROOT_BYTES]);
    secure_zero(&mut buf);
    let ok = install_root(Backend::Volume, &root);
    secure_zero(&mut root);
    if ok { outcome } else { VolumeRoot::Failed }
}

fn write_file(ops: &dyn crate::file_ops::FileOps, path: &[u8], data: &[u8]) -> bool {
    let fd = ops.open_at(crate::file_ops::ROOT_DIR, path, OPEN_CREATE_TRUNC);
    if fd < 0 {
        return false;
    }
    let fd = fd as i32;
    let ok = ops.write(fd, azos_abi::fs::Place::At(0), data) == data.len() as i64;
    let _ = ops.close(fd);
    ok
}

/// The owner and image of task `tid`; `None` for a task in no Domain.
fn principal(tid: u32) -> Option<Principal> {
    let key = azos_sched::tid_domain(tid)?;
    let info = azos_sched::domain::info(key)?;
    Some(Principal { owner_root: info.owner_root, measurement: info.measurement })
}

/// The monotonic clock in whole seconds: a handle's time to live runs on it.
pub(crate) fn now_s() -> u64 {
    azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ) / 1_000_000_000
}

/// Unmeasured images share the all-zero measurement, so it cannot identify an image.
fn bindable(who: &Principal, policy: &ks::Policy) -> bool {
    policy.envelope != Envelope::Image || who.measurement.iter().any(|&b| b != 0)
}

/// The signed topology's login rows; `None` until a topology is read.
pub(crate) type LoginRows<'a> = Option<&'a [azos_topology::LoginSpec<'a>]>;

pub(crate) fn login_rows() -> LoginRows<'static> {
    azos_topology::get().map(|t| t.logins())
}

/// A user this device honours.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Account {
    /// The place of its row in the signed topology; `None` for the user the device made.
    pub at: Option<usize>,
    /// The account's number. The principal is the same number, 64 bits wide.
    pub id: u32,
}

fn account_of(rows: &[azos_topology::LoginSpec<'_>], name: &[u8]) -> Option<Account> {
    let at = rows.iter().position(|l| !name.is_empty() && l.name.as_bytes() == name).filter(|&i| account_held(&rows[i]))?;
    // **Canary** `login-owner-by-row-canary`: the account is the row's place, so removing a row moves the ones after it.
    let id = if cfg!(feature = "login-owner-by-row-canary") { at as u32 + 1 } else { rows[at].id };
    Some(Account { at: Some(at), id })
}

/// Login name in the interface's words, and the account it names (inner `None`: empty, or nobody who may log in with a key). `None`: not a login name.
pub(crate) fn name_account(rows: LoginRows<'_>, user: &[u64; NAME_WORDS]) -> Option<Option<Account>> {
    let name: [u8; ks::NAME_LEN] = bytes_of(user);
    let len = name.iter().position(|&b| b == 0).unwrap_or(LOGIN_NAME_MAX);
    if name[len..].iter().any(|&b| b != 0) || !login_name_ok(&name[..len]) {
        return None;
    }
    let listed = rows.and_then(|r| account_of(r, &name[..len]));
    Some(listed.or_else(|| {
        let (user, _) = crate::first_user::held_ssh_key(rows).filter(|(u, _)| u.name == name)?;
        Some(Account { at: None, id: user.id })
    }))
}

/// Refusals for one account by one way in. The last two counters are every name nobody has, together, and the user the device made.
#[derive(Clone, Copy)]
struct Tries {
    fails: u32,
    /// The second the lock lapses; 0: not locked.
    locked_until_s: u64,
}

const NO_TRIES: Tries = Tries { fails: 0, locked_until_s: 0 };
const UNKNOWN: usize = azos_topology::MAX_LOGINS;
const FIRST_USER: usize = UNKNOWN + 1;
/// At the console, then over SSH: who guesses at one locks nobody out of the other.
static TRIES: SpinLock<[[Tries; FIRST_USER + 1]; 2]> = SpinLock::new([[NO_TRIES; FIRST_USER + 1]; 2]);

pub(crate) const LOGIN_NAME_MAX: usize = ks::NAME_LEN;

pub(crate) fn login_name_ok(n: &[u8]) -> bool {
    n.len() <= LOGIN_NAME_MAX && (n.is_empty() || azos_topology::types::import_name_ok(n))
}

/// Consume the one-shot grant `tid` armed, for `SPAWN_F_USER`.
pub fn take_grant(tid: u32) -> Option<LoginGrant> {
    let key = azos_sched::tid_domain(tid)?;
    azos_sched::domain::take_login_grant(key, tid, now_s())
}

/// [`take_grant`], for who asks only whose it is. Root zero denotes the unenrolled system console.
pub fn take_login_grant(tid: u32) -> Option<u64> {
    take_grant(tid).map(|g| g.root)
}

/// `tid`, a task of the Domain `dom`, may start one session of `root` from second `now`. `false`: another task's grant stands there.
pub(crate) fn arm(dom: azos_sched::domain::Key, tid: u32, root: u64, origin: LoginOrigin, now: u64) -> bool {
    let until_s = now + azos_limits::LOGIN_GRANT_TTL_S as u64;
    azos_sched::domain::arm_login_grant(dom, LoginGrant { task: tid, root, origin, until_s }, now)
}

/// The `login` decision for an attempt at the console: the session's root (0 before one exists), how many refusals preceded it, and why.
pub(crate) fn record_login(verdict: Verdict, session: u32, attempt: u32, reason: LoginWhy) {
    record_attempt(LoginMethod::Console, verdict, session, attempt, reason);
}

fn record_attempt(method: LoginMethod, verdict: Verdict, session: u32, attempt: u32, reason: LoginWhy) {
    azos_decision::record(Rule::Login, verdict, session, [method.code(), u64::from(attempt), reason.code()]);
}

fn record(tid: u32, handle: u32, op: Op, reason: Reason) {
    let verdict = if reason == Reason::Allowed {
        Verdict::Admit
    } else if durable_budget(now_s()) {
        Verdict::Refuse
    } else {
        Verdict::Deny
    };
    azos_decision::record(Rule::KeyUse, verdict, tid, [u64::from(handle), op as u64, reason as u64]);
}

fn durable_budget(second: u64) -> bool {
    if WINDOW_S.swap(second, Ordering::Relaxed) != second {
        WINDOW_N.store(0, Ordering::Relaxed);
    }
    WINDOW_N.fetch_add(1, Ordering::Relaxed) < DURABLE_PER_SEC
}

pub(crate) fn bytes_of<const W: usize, const B: usize>(w: &[u64; W]) -> [u8; B] {
    let mut out = [0u8; B];
    for (c, w) in out.chunks_exact_mut(8).zip(w.iter()) {
        c.copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// The bytes `f` reads are wiped after it.
fn with_credential<T>(credential: &wire::Credential, f: impl FnOnce(&[u8; ks::KEY_LEN]) -> T) -> T {
    let mut cred: [u8; ks::KEY_LEN] = bytes_of(credential.words());
    let r = f(&cred);
    secure_zero(&mut cred);
    r
}

fn words_of<const W: usize>(b: &[u8]) -> [u64; W] {
    let mut out = [0u64; W];
    for (o, c) in out.iter_mut().zip(b.chunks_exact(8)) {
        *o = u64::from_le_bytes(c.try_into().unwrap_or([0; 8]));
    }
    out
}

/// The policy, or the outcome that refuses it: an unnamed algorithm is malformed, one not served is unsupported, and so is a device key while no key device is in the build.
fn to_policy(p: &wire::Policy) -> Result<ks::Policy, u32> {
    let alg = ks::Alg::from_id(p.alg).map_err(|why| match why {
        ks::AlgRefusal::Unnamed => outcome::BAD_ARGUMENT,
        ks::AlgRefusal::Unserved(_) => outcome::UNSUPPORTED,
    })?;
    let (Some(envelope), Some(backend)) = (Envelope::from_u8(p.envelope), Backend::from_u8(p.backend)) else {
        return Err(outcome::BAD_ARGUMENT);
    };
    let policy = ks::Policy { purpose: p.purpose, alg, envelope, backend, wrappable: p.wrappable, max_uses: p.max_uses, ttl_s: p.ttl_s };
    if !policy.purpose_ok() {
        return Err(outcome::BAD_ARGUMENT);
    }
    if backend == Backend::Device {
        return Err(outcome::UNSUPPORTED);
    }
    Ok(policy)
}

/// No key device is in the build: a device key is never admitted, and would get no signature.
const NO_KEY_DEVICE: Option<&dyn ks::KeyDevice> = None;

fn use_error(e: ks::UseError) -> u32 {
    match e {
        ks::UseError::NotSigner => outcome::BAD_ARGUMENT,
        ks::UseError::NoDevice => outcome::NOT_READY,
        ks::UseError::DeviceFault | ks::UseError::Unverified => outcome::FAULT,
    }
}

/// The bytes of a key the keystore holds; a device key's are nobody's to read.
fn bytes_or<T: Default>(adm: &ks::Admit) -> Result<&[u8; ks::KEY_LEN], Out<T>> {
    adm.secret().ok_or_else(|| Out::err(outcome::UNSUPPORTED))
}

fn make_error<T: Default>(e: ks::MakeError) -> Out<T> {
    Out::err(match e {
        ks::MakeError::BadPolicy => outcome::BAD_ARGUMENT,
        ks::MakeError::Full => outcome::BUSY,
        ks::MakeError::Mismatch => outcome::REFUSED,
    })
}

pub struct Server(pub Caller);

impl Server {
    fn who<T: Default>(&self) -> Result<Principal, Out<T>> {
        principal(self.0.tid).ok_or_else(|| Out::err(outcome::NOT_READY))
    }

    /// Admit `handle` for the caller and write its record. No such handle is `NO_RESOURCE`. A policy refusal is `DENIED`.
    fn admit<T: Default>(
        &self,
        who: &Principal,
        handle: u32,
        op: Op,
        need: u8,
        counts: bool,
    ) -> Result<ks::Admit, Out<T>> {
        let r = STORE.lock().admit(who, now_s(), handle, need, counts);
        match r {
            Ok(a) => {
                record(self.0.tid, handle, op, Reason::Allowed);
                Ok(a)
            }
            Err(Refusal::NoKey) => Err(Out::err(outcome::NO_RESOURCE)),
            Err(Refusal::Refused(reason)) => {
                record(self.0.tid, handle, op, reason);
                Err(Out::err(outcome::DENIED))
            }
        }
    }

    /// Make a key from `secret` (wiped here) and return its handle.
    fn put(&self, who: &Principal, policy: ks::Policy, name: &[u8; ks::NAME_LEN], secret: &mut [u8; ks::KEY_LEN], parent_expires: u64) -> Out<u32> {
        let r = STORE.lock().insert_before(who, now_s(), policy, name, secret, parent_expires);
        secure_zero(secret);
        match r {
            Ok(h) => Out::ok(h),
            Err(e) => make_error(e),
        }
    }

    fn read_message(&self, buf: azos_abi::cap::HandleWord, off: usize, msg: &mut [u8]) -> Result<(), u32> {
        self.0.copy_from_buffer(buf, SIGN_BUF_MIN, off, msg)
    }

    /// Sign `msg` with `key` into the start of `buf`. The signature is computed with no lock held.
    fn sign_into(&self, who: &Principal, key: u32, buf: azos_abi::cap::HandleWord, msg: &[u8]) -> Out<u32> {
        let adm = match self.admit::<u32>(who, key, Op::Sign, ks::purpose::SIGN, true) {
            Ok(a) => a,
            Err(e) => return e,
        };
        let mut sig = [0u8; ks::SIG_MAX];
        let signed = ks::sign_with(&adm, NO_KEY_DEVICE, msg, &mut sig);
        drop(adm);
        let n = match signed {
            Ok(n) => n,
            Err(e) => return Out::err(use_error(e)),
        };
        let wrote = self.0.copy_to_buffer(buf, SIGN_BUF_MIN, &sig[..n]);
        secure_zero(&mut sig);
        match wrote {
            Ok(()) => Out::ok(n as u32),
            Err(_) => Out::err(outcome::FAULT),
        }
    }
}

impl azos_devif::Keys for Server {
    /// Reopening a named key during containment restores existing signing authority.
    fn generate(&mut self, name: [u64; NAME_WORDS], policy: wire::Policy) -> Out<u32> {
        if !self.0.holds(CapPerms::WRITE) {
            self.0.deny(CapPerms::WRITE);
            return Out::err(outcome::DENIED);
        }
        let policy = match to_policy(&policy) {
            Ok(p) => p,
            Err(code) => return Out::err(code),
        };
        let who = match self.who::<u32>() {
            Ok(w) => w,
            Err(e) => return e,
        };
        if !bindable(&who, &policy) {
            return Out::err(outcome::NOT_READY);
        }
        let name: [u8; ks::NAME_LEN] = bytes_of(&name);
        let named = name != [0u8; ks::NAME_LEN];
        if named == (policy.backend == Backend::Volatile) {
            // A name asks for a key that is the same at the next call or boot. A volatile one is drawn anew each time.
            return Out::err(outcome::BAD_ARGUMENT);
        }
        if !named && !self.0.allows(CapPerms::WRITE) {
            self.0.deny(CapPerms::WRITE);
            return Out::err(outcome::DENIED);
        }
        let mut secret = [0u8; ks::KEY_LEN];
        if named {
            let Some(root) = root_for(policy.backend) else { return Out::err(outcome::NOT_READY) };
            let derived = ks::derive_persistent(&root, &who, &policy, &name);
            drop(root);
            match derived {
                Some(s) => secret = s,
                None => return Out::err(outcome::NOT_READY),
            }
            if !bind_to_account(who.owner_root, &mut secret) {
                return Out::err(outcome::NOT_READY);
            }
        } else if !crate::entropy::fill_for(azos_crypto::seed_policy::Use::Key, self.0.tid, &mut secret) {
            secure_zero(&mut secret);
            return Out::err(outcome::NOT_READY);
        }
        self.put(&who, policy, &name, &mut secret, 0)
    }

    /// The secret is stored volatile and unnamed. A non-volatile policy is `BAD_ARGUMENT`.
    fn import(&mut self, policy: wire::Policy, secret: [u64; BLOCK_WORDS]) -> Out<u32> {
        if let Err(e) = self.0.gate::<u32>(CapPerms::WRITE) {
            return e;
        }
        let policy = match to_policy(&policy) {
            Ok(p) => p,
            Err(code) => return Out::err(code),
        };
        if policy.backend != Backend::Volatile {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let who = match self.who::<u32>() {
            Ok(w) => w,
            Err(e) => return e,
        };
        if !bindable(&who, &policy) {
            return Out::err(outcome::NOT_READY);
        }
        let mut words = secret;
        let mut bytes: [u8; ks::KEY_LEN] = bytes_of(&words);
        secure_zero(&mut words);
        self.put(&who, policy, &[0; ks::NAME_LEN], &mut bytes, 0)
    }

    /// A child outside the parent's policy is `BAD_ARGUMENT` and is not a use of the parent. A refusal of the parent is that parent's `key-use` record.
    fn derive(&mut self, parent: u32, label: [u64; NAME_WORDS], policy: wire::Policy) -> Out<u32> {
        if let Err(e) = self.0.gate::<u32>(CapPerms::WRITE) {
            return e;
        }
        let req = match to_policy(&policy) {
            Ok(p) => p,
            Err(code) => return Out::err(code),
        };
        let who = match self.who::<u32>() {
            Ok(w) => w,
            Err(e) => return e,
        };
        if !bindable(&who, &req) {
            return Out::err(outcome::NOT_READY);
        }
        let now = now_s();
        let peek = STORE.lock().admit(&who, now, parent, ks::purpose::DERIVE, false);
        let child = match peek {
            Ok(a) => match ks::child_policy(&a.policy, a.expires_s.saturating_sub(now), &req) {
                Some(c) => Some(c),
                None => return Out::err(outcome::BAD_ARGUMENT),
            },
            // Let the counted admission record the refusal.
            Err(_) => None,
        };
        let adm = match self.admit::<u32>(&who, parent, Op::Derive, ks::purpose::DERIVE, true) {
            Ok(a) => a,
            Err(e) => return e,
        };
        let Some(child) = child else { return Out::err(outcome::BAD_ARGUMENT) };
        let parent_key = match bytes_or(&adm) {
            Ok(k) => k,
            Err(e) => return e,
        };
        let label: [u8; ks::NAME_LEN] = bytes_of(&label);
        let mut secret = ks::derive_child(parent_key, &label, child.purpose);
        self.put(&who, child, &[0; ks::NAME_LEN], &mut secret, adm.expires_s)
    }

    /// Public half of a `SIGN` key. Not a use of the secret, and not charged.
    fn public(&mut self, key: u32) -> Out<[u64; PUBLIC_WORDS]> {
        if let Err(e) = self.0.gate::<[u64; PUBLIC_WORDS]>(CapPerms::READ) {
            return e;
        }
        let who = match self.who::<[u64; PUBLIC_WORDS]>() {
            Ok(w) => w,
            Err(e) => return e,
        };
        let adm = match self.admit(&who, key, Op::Export, ks::purpose::SIGN, false) {
            Ok(a) => a,
            Err(e) => return e,
        };
        let mut public = [0u8; ks::PUBLIC_MAX];
        match ks::public_of(&adm, &mut public) {
            Ok(_) => Out::ok(words_of(&public)),
            Err(e) => Out::err(use_error(e)),
        }
    }

    /// Copy the message out before the key is looked at. A bad buffer costs the key nothing.
    fn sign(&mut self, key: u32, buf: WireCap<KeyBuf>, len: u32) -> Out<u32> {
        if let Err(e) = self.0.gate::<u32>(CapPerms::READ) {
            return e;
        }
        if len == 0 || len as usize > SIGN_MSG_MAX {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let who = match self.who::<u32>() {
            Ok(w) => w,
            Err(e) => return e,
        };
        let mut msg = [0u8; SIGN_MSG_MAX];
        if let Err(code) = self.read_message(buf.raw(), 0, &mut msg[..len as usize]) {
            return Out::err(code);
        }
        self.sign_into(&who, key, buf.raw(), &msg[..len as usize])
    }

    fn seal(&mut self, key: u32, data: [u64; BLOCK_WORDS]) -> Out<[u64; SEALED_WORDS]> {
        if let Err(e) = self.0.gate::<[u64; SEALED_WORDS]>(CapPerms::READ) {
            return e;
        }
        let who = match self.who::<[u64; SEALED_WORDS]>() {
            Ok(w) => w,
            Err(e) => return e,
        };
        let adm = match self.admit(&who, key, Op::Crypt, ks::purpose::SEAL, true) {
            Ok(a) => a,
            Err(e) => return e,
        };
        let key = match bytes_or(&adm) {
            Ok(k) => k,
            Err(e) => return e,
        };
        let mut plain: [u8; ks::KEY_LEN] = bytes_of(&data);
        let blob = ks::siv_seal(key, ks::AAD_DATA, &plain);
        secure_zero(&mut plain);
        Out::ok(words_of(&blob))
    }

    /// Open under a `SEAL` key. A block that does not open is `BAD_ARGUMENT`, and the use was counted.
    fn unseal(&mut self, key: u32, sealed: [u64; SEALED_WORDS]) -> Out<[u64; BLOCK_WORDS]> {
        if let Err(e) = self.0.gate::<[u64; BLOCK_WORDS]>(CapPerms::READ) {
            return e;
        }
        let who = match self.who::<[u64; BLOCK_WORDS]>() {
            Ok(w) => w,
            Err(e) => return e,
        };
        let adm = match self.admit(&who, key, Op::Crypt, ks::purpose::SEAL, true) {
            Ok(a) => a,
            Err(e) => return e,
        };
        let key = match bytes_or(&adm) {
            Ok(k) => k,
            Err(e) => return e,
        };
        let blob: [u8; ks::SEALED_LEN] = bytes_of(&sealed);
        match ks::siv_open(key, ks::AAD_DATA, &blob) {
            Some(mut plain) => {
                let out = words_of(&plain);
                secure_zero(&mut plain);
                Out::ok(out)
            }
            None => Out::err(outcome::BAD_ARGUMENT),
        }
    }

    /// Wrap a `wrappable` key under a `WRAP` key. The target's purpose is the block's associated data.
    fn wrap(&mut self, key: u32, target: u32) -> Out<[u64; SEALED_WORDS]> {
        if let Err(e) = self.0.gate::<[u64; SEALED_WORDS]>(CapPerms::EXEC) {
            return e;
        }
        let who = match self.who::<[u64; SEALED_WORDS]>() {
            Ok(w) => w,
            Err(e) => return e,
        };
        let wrapping = match self.admit(&who, key, Op::Wrap, ks::purpose::WRAP, true) {
            Ok(a) => a,
            Err(e) => return e,
        };
        let victim = match self.admit(&who, target, Op::Wrap, ks::NEED_WRAPPABLE, true) {
            Ok(a) => a,
            Err(e) => return e,
        };
        let (w, v) = match (bytes_or(&wrapping), bytes_or(&victim)) {
            (Ok(w), Ok(v)) => (w, v),
            (Err(e), _) | (_, Err(e)) => return e,
        };
        let blob = ks::wrap_key(w, &victim.policy, v);
        Out::ok(words_of(&blob))
    }

    /// Unwrap under a `WRAP` key. The purpose it was wrapped with is the one that opens it.
    /// The new key is the owner's, volatile, not wrappable, and lives as long as the wrapping key has left.
    fn unwrap(&mut self, key: u32, sealed: [u64; SEALED_WORDS]) -> Out<u32> {
        if let Err(e) = self.0.gate::<u32>(CapPerms::WRITE) {
            return e;
        }
        let who = match self.who::<u32>() {
            Ok(w) => w,
            Err(e) => return e,
        };
        let wrapping = match self.admit::<u32>(&who, key, Op::Wrap, ks::purpose::WRAP, true) {
            Ok(a) => a,
            Err(e) => return e,
        };
        let w = match bytes_or(&wrapping) {
            Ok(w) => w,
            Err(e) => return e,
        };
        let blob: [u8; ks::SEALED_LEN] = bytes_of(&sealed);
        match ks::unwrap_key(w, &blob) {
            Ok((purpose, alg, mut secret)) => {
                let policy = ks::Policy {
                    purpose,
                    alg,
                    envelope: Envelope::Owner,
                    backend: Backend::Volatile,
                    wrappable: false,
                    max_uses: 0,
                    ttl_s: wrapping.expires_s.saturating_sub(now_s()).min(u64::from(u32::MAX)) as u32,
                };
                self.put(&who, policy, &[0; ks::NAME_LEN], &mut secret, wrapping.expires_s)
            }
            Err(ks::UnwrapRefusal::OldShape) => Out::err(outcome::REFUSED),
            Err(ks::UnwrapRefusal::NotOpen) => Out::err(outcome::BAD_ARGUMENT),
        }
    }

    /// The key must be its owner's, and its image's when bound. Containment does not stop this: letting go of a secret is always safe.
    fn destroy(&mut self, key: u32) -> Out<()> {
        if !self.0.holds(CapPerms::WRITE) {
            self.0.deny(CapPerms::WRITE);
            return Out::err(outcome::DENIED);
        }
        let who = match self.who::<()>() {
            Ok(w) => w,
            Err(e) => return e,
        };
        let r = STORE.lock().destroy(&who, key);
        match r {
            Ok(()) => Out::ok(()),
            Err(Refusal::NoKey) => Out::err(outcome::NO_RESOURCE),
            Err(Refusal::Refused(reason)) => {
                record(self.0.tid, key, Op::Export, reason);
                Out::err(outcome::DENIED)
            }
        }
    }

    /// Check the credential against the signed topology's row. Containment does not apply: letting a person in is not a new secret.
    /// The verifier always runs, including for an unlisted name, and the key comparison is constant time. A success arms the caller's Domain grant.
    fn login(&mut self, user: [u64; NAME_WORDS], credential: wire::Credential) -> Out<u64> {
        if !self.0.holds(CapPerms::EXEC) {
            self.0.deny(CapPerms::EXEC);
            return Out::err(outcome::DENIED);
        }
        with_credential(&credential, |cred| login_in(login_rows(), self.0.tid, &user, cred))
    }

    /// Make the first user. Containment does not apply, as for a login.
    fn first_user(&mut self, user: [u64; NAME_WORDS], credential: wire::Credential, code: u64) -> Out<u64> {
        if !self.0.holds(CapPerms::EXEC) {
            self.0.deny(CapPerms::EXEC);
            return Out::err(outcome::DENIED);
        }
        with_credential(&credential, |cred| crate::first_user::first_in(azos_limits::CONSOLE_FIRST_USER, login_rows(), self.0.tid, &user, cred, code))
    }

    fn ssh_key(&mut self, key: [u64; BLOCK_WORDS]) -> Out<()> {
        if !self.0.holds(CapPerms::EXEC) {
            self.0.deny(CapPerms::EXEC);
            return Out::err(outcome::DENIED);
        }
        crate::first_user::set_ssh_key(azos_limits::CONSOLE_FIRST_USER, login_rows(), self.0.tid, &bytes_of(&key))
    }

    fn device_answer(&mut self, device: u64, yes: u32, credential: wire::Credential) -> Out<()> {
        if !self.0.holds(CapPerms::EXEC) {
            self.0.deny(CapPerms::EXEC);
            return Out::err(outcome::DENIED);
        }
        with_credential(&credential, |cred| crate::device_answer::answer_in(azos_limits::SSHD_USB_APPROVE, login_rows(), self.0.tid, device, yes, cred))
    }

    /// Record a key login, or a refused key exchange or request. The record names the user's row. An admitted login opens the key session.
    fn login_report(&mut self, kind: u32, admitted: u32, attempt: u32, reason: u32, user: [u64; NAME_WORDS]) -> Out<()> {
        if !self.0.holds(CapPerms::WRITE) {
            self.0.deny(CapPerms::WRITE);
            return Out::err(outcome::DENIED);
        }
        let rows = login_rows();
        report_in(rows, self.0.tid, kind, admitted != 0, attempt, u64::from(reason), &user)
    }

    /// Arm the Domain grant for the open key session of this task and user.
    fn login_grant(&mut self, user: [u64; NAME_WORDS]) -> Out<u64> {
        if !self.0.holds(CapPerms::WRITE) {
            self.0.deny(CapPerms::WRITE);
            return Out::err(outcome::DENIED);
        }
        let rows = login_rows();
        grant_in(rows, self.0.tid, &user)
    }

    /// The passphrase of the user the grant names, for the one `order`.
    fn login_confirm(&mut self, order: [u64; 2], credential: wire::Credential) -> Out<()> {
        if !self.0.holds(CapPerms::WRITE) {
            self.0.deny(CapPerms::WRITE);
            return Out::err(outcome::DENIED);
        }
        with_credential(&credential, |cred| confirm_in(crate::exec_grant::ASKS_PASSPHRASE, login_rows(), self.0.tid, order, cred))
    }

    /// Copy the proof out of the buffer, then check it against the signed login rows.
    fn login_prove(&mut self, buf: WireCap<KeyBuf>, user: [u64; NAME_WORDS]) -> Out<()> {
        if !self.0.holds(CapPerms::WRITE) {
            self.0.deny(CapPerms::WRITE);
            return Out::err(outcome::DENIED);
        }
        let mut proof = [0u8; wire::PROOF_BYTES];
        if let Err(code) = self.read_message(buf.raw(), 0, &mut proof) {
            crate::login_proof::discard_proof(self.0.tid);
            return Out::err(code);
        }
        let rows = login_rows();
        crate::login_proof::prove_in(rows, self.0.tid, &user, &proof)
    }

    fn kex_cookie(&mut self) -> Out<[u64; 2]> {
        if !self.0.holds(CapPerms::WRITE) {
            self.0.deny(CapPerms::WRITE);
            return Out::err(outcome::DENIED);
        }
        match crate::login_proof::issue_cookie(self.0.tid) {
            Ok(c) => Out::ok(words_of(&c)),
            Err(code) => Out::err(code),
        }
    }

    /// The kernel hashes the exchange itself, so the session id it witnesses is the hash it signed.
    fn sign_kex(&mut self, key: u32, buf: WireCap<KeyBuf>, len: u32) -> Out<u32> {
        if let Err(e) = self.0.gate::<u32>(CapPerms::READ) {
            return e;
        }
        if len == 0 || len as usize > wire::KEX_INPUT_MAX {
            return Out::err(outcome::BAD_ARGUMENT);
        }
        let who = match self.who::<u32>() {
            Ok(w) => w,
            Err(e) => return e,
        };
        let tid = self.0.tid;
        let h = match crate::login_proof::kex_hash(tid, len as usize, |off, out| self.read_message(buf.raw(), off, out)) {
            Ok(h) => h,
            Err(code) => return Out::err(code),
        };
        let signed = self.sign_into(&who, key, buf.raw(), &h);
        if signed.is_ok() {
            crate::login_proof::witness(tid, h);
        }
        signed
    }

    fn login_drop(&mut self, end_session: u32) -> Out<()> {
        if !self.0.holds(CapPerms::WRITE) && !self.0.holds(CapPerms::EXEC) {
            self.0.deny(CapPerms::EXEC);
            return Out::err(outcome::DENIED);
        }
        drop_in(self.0.tid, end_session != 0);
        Out::ok(())
    }
}

/// The caller checks the reporting right before consulting the signed login rows.
pub(crate) fn report_in(
    rows: LoginRows<'_>,
    tid: u32,
    kind: u32,
    admitted: bool,
    attempt: u32,
    reason: u64,
    user: &[u64; NAME_WORDS],
) -> Out<()> {
    use wire::report_kind;
    let method = match kind {
        report_kind::KEY => LoginMethod::Key,
        report_kind::KEX => LoginMethod::SshKex,
        report_kind::REQUEST => LoginMethod::SshRequest,
        _ => return Out::err(outcome::BAD_ARGUMENT),
    };
    let refusal_only = kind != report_kind::KEY;
    if reason > LoginWhy::NotAllowed.code()
        || admitted != (reason == LoginWhy::Admitted.code())
        || (refusal_only && reason != LoginWhy::NotAllowed.code())
    {
        return Out::err(outcome::BAD_ARGUMENT);
    }
    let account = name_account(rows, user).flatten();
    let verdict = if admitted { Verdict::Admit } else { Verdict::Refuse };
    // The server's word is not enough: an admission needs the kernel's own check of the client's signature, for a user the current signed table lists.
    // The verdict is chosen once the session is open.
    let dom = azos_sched::tid_domain(tid).unwrap_or(azos_sched::domain::NONE);
    let opened = account.filter(|_| admitted).is_some_and(|a| {
        let Some(key) = crate::login_proof::admit(tid, a.id, dom) else { return cfg!(feature = "login-proof-skip-canary") };
        let listed = crate::login_proof::is_listed(rows, a, &key);
        if !listed {
            crate::login_proof::close_session(tid);
        }
        listed
    });
    let unlisted = admitted && !opened;
    let (verdict, reason) = if unlisted { (Verdict::Refuse, LoginWhy::WrongSecret.code()) } else { (verdict, reason) };
    // The rate cap's share is the caller's root Domain (`NONE` for a task already gone, which no live Domain is).
    let domain = azos_sched::domain::root_of(dom);
    azos_decision::record_keyed_with(Rule::Login, verdict, tid, domain, [method.code(), u64::from(attempt), reason], account.and_then(|a| a.at).map_or(0, |at| at as u32 + 1));
    if unlisted { Out::err(outcome::DENIED) } else { Out::ok(()) }
}

/// The caller checks the grant right before looking up the session.
pub(crate) fn grant_in(rows: LoginRows<'_>, tid: u32, user: &[u64; NAME_WORDS]) -> Out<u64> {
    let Some(account) = name_account(rows, user) else { return Out::err(outcome::BAD_ARGUMENT) };
    let Some(account @ Account { id: owner, .. }) = account else { return Out::err(outcome::DENIED) };
    let open = crate::login_proof::session(tid);
    let Some(dom) = azos_sched::tid_domain(tid) else {
        return Out::err(outcome::NOT_READY);
    };
    let session_ok = matches!(open, Some((d, o, _)) if d == dom && o == owner)
        || cfg!(feature = "login-session-canary");
    if !session_ok {
        return Out::err(outcome::DENIED);
    }
    if !arm(dom, tid, owner.into(), LoginOrigin::Ssh, now_s()) {
        return Out::err(outcome::NOT_READY);
    }
    if open.is_some_and(|(_, _, key)| !crate::login_proof::is_listed(rows, account, &key)) {
        drop_in(tid, true);
        return Out::err(outcome::DENIED);
    }
    Out::ok(owner.into())
}

/// [`Keys::login_confirm`](azos_devif::Keys::login_confirm). The caller checks the right and wipes `cred`. `on` is
/// [`ASKS_PASSPHRASE`](crate::exec_grant::ASKS_PASSPHRASE): without it nobody tries a passphrase here.
pub(crate) fn confirm_in(on: bool, rows: LoginRows<'_>, tid: u32, order: [u64; 2], cred: &[u8; ks::KEY_LEN]) -> Out<()> {
    let grant = take_grant(tid);
    if !on {
        return Out::err(outcome::UNSUPPORTED);
    }
    let (Some(grant), Some(dom)) = (grant.filter(|g| g.origin == LoginOrigin::Ssh), azos_sched::tid_domain(tid)) else {
        return Out::err(outcome::DENIED);
    };
    if let Err(by) = crate::device_answer::administrator(rows, grant.root) {
        crate::exec_grant::refuse_unread(tid, by);
        return Out::err(outcome::DENIED);
    }
    if !proves_owner(rows, grant.root, cred) {
        return Out::err(outcome::REFUSED);
    }
    // The order may never come, and a right passphrase is not tried unseen.
    record_attempt(LoginMethod::PassphraseAgain, Verdict::Admit, grant.root as u32, 0, LoginWhy::Admitted);
    if !arm(dom, tid, grant.root, LoginOrigin::SshConfirmed(order), now_s()) {
        return Out::err(outcome::NOT_READY);
    }
    // The check takes long. A key that changed meanwhile ended the session, and nothing of it is armed again.
    if crate::login_proof::session(tid).is_none_or(|(_, owner, _)| u64::from(owner) != grant.root) {
        drop_in(tid, false);
        return Out::err(outcome::DENIED);
    }
    Out::ok(())
}

/// [`Keys::login_drop`](azos_devif::Keys::login_drop): the grant `tid` armed, and with `end_session` its key session.
pub(crate) fn drop_in(tid: u32, end_session: bool) {
    let _ = take_login_grant(tid);
    if !end_session {
        return;
    }
    crate::login_proof::end_task(tid);
}

/// The task is gone: its grant, exchange, proof and key session go with it.
pub fn login_task_exit(tid: u32) {
    drop_in(tid, true);
}

/// [`login_under`] with this build's Kconfig `CONSOLE_FIRST_USER`.
pub(crate) fn login_in(rows: LoginRows<'_>, tid: u32, user: &[u64; NAME_WORDS], cred: &[u8; ks::KEY_LEN]) -> Out<u64> {
    login_under(azos_limits::CONSOLE_FIRST_USER, rows, tid, user, cred)
}

/// The caller checks the login right and wipes its credential copy. Missing topology fails closed.
/// `first_user_asked`: a console with no user opens for nobody but the one who makes the first.
pub(crate) fn login_under(
    first_user_asked: bool,
    rows: LoginRows<'_>,
    tid: u32,
    user: &[u64; NAME_WORDS],
    cred: &[u8; ks::KEY_LEN],
) -> Out<u64> {
    let Some(dom) = azos_sched::tid_domain(tid) else {
        return Out::err(outcome::NOT_READY);
    };
    let name: [u8; ks::NAME_LEN] = bytes_of(user);
    let len = name.iter().position(|&b| b == 0).unwrap_or(LOGIN_NAME_MAX);
    // Padded with NULs and nothing else after the name. A name the rows could not carry is no name.
    if name[len..].iter().any(|&b| b != 0) || !login_name_ok(&name[..len]) {
        return Out::err(outcome::BAD_ARGUMENT);
    }
    let Some(rows) = rows else {
        record_login(Verdict::Refuse, 0, 0, LoginWhy::NoTopology);
        return Out::err(outcome::NOT_READY);
    };
    let now = now_s();
    if rows.is_empty() && len == 0 {
        if first_user_asked {
            record_login(Verdict::Refuse, 0, 0, LoginWhy::NotAllowed);
            return Out::err(outcome::DENIED);
        }
        // Nobody is enrolled: the console session is the system's own.
        let ok = arm(dom, tid, 0, LoginOrigin::Unproven, now);
        record_login(Verdict::Admit, 0, 0, LoginWhy::Admitted);
        return if ok { Out::ok(0) } else { Out::err(outcome::NOT_READY) };
    }
    match prove(rows, &name, cred, LoginMethod::Console, now) {
        Ok((owner, fails)) => {
            let armed = arm(dom, tid, owner.into(), LoginOrigin::Console, now);
            record_login(Verdict::Admit, owner, fails, LoginWhy::Admitted);
            if armed { Out::ok(owner.into()) } else { Out::err(outcome::NOT_READY) }
        }
        Err(code) => Out::err(code),
    }
}

/// Is `cred` the credential of the user `owner`? The tries have their own count, apart from the console's, and a wrong one is a `login` refusal. A right one opens no session, arms nothing and leaves its record to the act it is for.
pub(crate) fn proves_owner(rows: LoginRows<'_>, owner: u64, cred: &[u8; ks::KEY_LEN]) -> bool {
    let Some(rows) = rows else { return false };
    let listed = rows.iter().find(|r| u64::from(r.id) == owner && account_held(r)).map(|r| r.padded_name());
    let made = || root_for(Backend::Boot).as_ref().and_then(crate::first_user::held).filter(|u| u64::from(u.id) == owner).map(|u| u.name);
    let Some(name) = listed.or_else(made) else { return false };
    matches!(prove(rows, &name, cred, LoginMethod::PassphraseAgain, now_s()), Ok((id, _)) if u64::from(id) == owner)
}

/// The account whose name and credential these are, and how many tries failed before. A refusal is recorded here, as one by `method`.
fn prove(
    rows: &[azos_topology::LoginSpec<'_>],
    name: &[u8; ks::NAME_LEN],
    cred: &[u8; ks::KEY_LEN],
    method: LoginMethod,
    now: u64,
) -> Result<(u32, u32), u32> {
    let len = name.iter().position(|&b| b == 0).unwrap_or(LOGIN_NAME_MAX);
    let refuse = |fails, why| record_attempt(method, Verdict::Refuse, 0, fails, why);
    let found = account_of(rows, &name[..len]);
    let root = root_for(Backend::Boot);
    // The user the device made, for a name the topology does not list.
    let made = root.as_ref().filter(|_| found.is_none()).and_then(crate::first_user::held).filter(|u| u.name == *name);
    let slot = found.and_then(|a| a.at).unwrap_or(if made.is_some() { FIRST_USER } else { UNKNOWN });
    let way = usize::from(!matches!(method, LoginMethod::Console));
    let (root, fails) = {
        let mut t = TRIES.lock();
        let e = &mut t[way][slot];
        if e.locked_until_s != 0 && now >= e.locked_until_s {
            *e = NO_TRIES;
        }
        if e.locked_until_s != 0 {
            let fails = e.fails;
            drop(t);
            refuse(fails, LoginWhy::LockedOut);
            return Err(outcome::DENIED);
        }
        let Some(root) = root else {
            drop(t);
            refuse(0, LoginWhy::NoSecretToVerify);
            return Err(outcome::NOT_READY);
        };
        e.fails = e.fails.saturating_add(1);
        if e.fails as usize >= azos_limits::LOGIN_MAX_FAILURES {
            e.locked_until_s = now + azos_limits::LOGIN_LOCKOUT_S as u64;
        }
        (root, e.fails)
    };
    // A name nobody listed is checked as an id no account has, against no key.
    let owner = found.map(|a| a.id).or(made.map(|u| u.id)).unwrap_or(u32::MAX);
    let none: &[[u8; 32]] = &[];
    let keys = match (&found, &made) {
        (Some(a), _) => a.at.map_or(none, |at| rows[at].keys()),
        (None, Some(u)) => core::slice::from_ref(&u.public),
        (None, None) => none,
    };
    let public = ks::login_public(&root, owner.into(), name, cred);
    drop(root);
    let mut good = false;
    if let Some(p) = &public {
        for k in keys {
            good |= azos_crypto::ct::ct_eq(k, p);
        }
    }
    if good && (found.is_some() || made.is_some()) {
        TRIES.lock()[way][slot] = NO_TRIES;
        return Ok((owner, fails - 1));
    }
    refuse(fails, LoginWhy::WrongSecret);
    Err(outcome::DENIED)
}

#[cfg(test)]
pub fn __root_bytes_in_kernel(backend: Backend) -> Option<[u8; ks::KEY_LEN]> {
    match (*ROOTS.lock())[backend.root_index()?] {
        Some(Slot::Mem(r)) => Some(r),
        _ => None,
    }
}

#[cfg(test)]
pub fn __keys_count_of(owner: u64) -> usize {
    STORE.lock().count_of(owner)
}

#[cfg(test)]
pub fn __keys_clear_for_tests() {
    *STORE.lock() = Keystore::new(PER_OWNER);
    *ROOTS.lock() = [None; ks::ROOTS];
    VAULT_STORE.clear_for_tests();
    VAULT_KDF.clear_for_tests();
    WINDOW_S.store(u64::MAX, Ordering::Relaxed);
    WINDOW_N.store(0, Ordering::Relaxed);
    *TRIES.lock() = [[NO_TRIES; FIRST_USER + 1]; 2];
    crate::first_user::clear_for_tests();
    crate::device_answer::clear_for_tests();
    *ACCOUNTS.lock() = None;
    crate::login_proof::clear();
}
