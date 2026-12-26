// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Launch check of every exec, and its decision record. The bytes resolve to an image. The path the caller typed is never consulted. Native names the `ty::LAUNCH` grant by handle ([`launch_grant`]). Linux `execve` has no handle, so it uses the grant the task holds ([`held_grant`]). Both call [`decide`].
//! Every answer is one [`Rule::ExecGrant`] record: digest prefix, the [`Basis`], the [`Site`]. A package below its security floor (`PKG_SEC_FLOOR_ENFORCE`) is refused before any grant is looked at: [`Basis::BelowSecFloor`].

use core::sync::atomic::{AtomicBool, Ordering};

use azos_abi::cap::{ty, CapPerms};
use azos_abi::invoke::CLASS_CTL;
use azos_abi::ssh_orders::{self, Judged};
use azos_decision::{Rule, Verdict};
use azos_caps::cap::{targets, Cap, CapError};
use azos_crypto::keystore::order_mark;
use azos_sched::domain::{LoginGrant, LoginOrigin};

use crate::invoke::{class_op, errno_cap};

pub use azos_decision::numbers::{ExecBasis as Basis, ExecSite as Site};

/// Runtime canary `exec-grant-skip` (set by the kernel at boot): the check
/// finds a grant on every image. Read only in a `canary-runtime` build.
pub static SKIP_CHECK: AtomicBool = AtomicBool::new(false);

/// A use of a held grant, discharged as [`launch_grant`] discharges a named one.
#[cfg(any(test, feature = "personality-linux", feature = "ktest"))]
fn holds(tid: u32, resource: u32) -> bool {
    azos_caps::cap_store::with_table(tid, |t| {
        t.use_kind_resource_uncontained(ty::LAUNCH, resource, CapPerms::EXEC, Some(class_op(ty::LAUNCH, CLASS_CTL)))
    })
    .unwrap_or(false)
}

/// The launch grant `raw` names in task `tid`'s table: its resource, or the
/// typed refusal of a word that is no `Cap<Launch>` with `EXEC` (`CapStale`
/// for 0, a word past 32 bits or a handle the task does not hold, `CapKind`,
/// `CapPerms`). Canary `spawn-launch-unchecked-canary`: the word is not
/// resolved, and any word passes.
pub fn launch_grant(tid: u32, raw: u64) -> Result<u32, i64> {
    if cfg!(feature = "spawn-launch-unchecked-canary") {
        return Ok(u32::MAX);
    }
    let r = match crate::caps::peek_handle(tid, raw) {
        Some(h) => {
            let cap: Cap<targets::Launch> = Cap::from_raw(h);
            azos_caps::cap_store::read_table(tid, |t| t.get_op(cap, CapPerms::EXEC, class_op(ty::LAUNCH, CLASS_CTL)))
                .unwrap_or(Err(CapError::Stale))
        }
        None => Err(CapError::Stale),
    };
    r.map_err(|e| {
        crate::handlers::note_typed_denial_for(tid, ty::LAUNCH, e);
        errno_cap(e)
    })
}

/// May the child the launch grant `raw` names starts have its Domain lent (`DUP`)? Asks no use of the grant: [`launch_grant`] does.
pub fn launch_lends(tid: u32, raw: u64) -> bool {
    let Some(h) = crate::caps::peek_handle(tid, raw) else { return false };
    azos_caps::cap_store::read_table(tid, |t| t.peek_raw(h)).flatten()
        .is_some_and(|(kind, perms, _)| kind == ty::LAUNCH && perms.contains(CapPerms::DUP))
}

/// The grant task `tid` holds that covers `image`, whose bytes hash to
/// `digest`: on the image, else on its package. What the Linux `execve`
/// names, having no handle to name one by.
#[cfg(any(test, feature = "personality-linux", feature = "ktest"))]
pub fn held_grant(tid: u32, image: &str, digest: &[u8; 32]) -> Option<u32> {
    let on_image = azos_ipc::launch_cap::launch_resource_of(image.as_bytes()).filter(|&r| holds(tid, r));
    on_image.or_else(|| {
        azos_caps::seccomp::package_of_digest(digest)
            .and_then(|id| azos_ipc::launch_cap::package_resource_of(&id))
            .filter(|&r| holds(tid, r))
    })
}

/// What grant `grant` admits of `image`, whose bytes hash to `digest`.
/// Canary `spawn-launch-any-grant-canary`: any grant admits any image.
fn covers(grant: u32, image: &str, digest: &[u8; 32]) -> Option<Basis> {
    if cfg!(feature = "spawn-launch-any-grant-canary") {
        return Some(Basis::Image);
    }
    if azos_ipc::launch_cap::launch_resource_of(image.as_bytes()) == Some(grant) {
        return Some(Basis::Image);
    }
    azos_caps::seccomp::package_of_digest(digest)
        .and_then(|id| azos_ipc::launch_cap::package_resource_of(&id))
        .filter(|&r| r == grant)
        .map(|_| Basis::Package)
}

/// `SYS_CAP_INFO` with `CAP_INFO_LAUNCH`: the caller's handle on the launch
/// grant of the target named at `name_ptr` (`len` bytes: an image name, or
/// `pkg.` and a package id; `launch_name::parse`). A program file of a
/// package's set is looked up by the row it runs under
/// ([`crate::package_files::row_of_file`]). `NotFound` when it holds none,
/// `Invalid` for a spelling that names no target, `Fault`.
pub fn sys_lookup(name_ptr: u64, len: u64) -> i64 {
    use azos_abi::cap::launch_name::{parse, Target, TARGET_MAX};
    use azos_abi::error::Status;
    if len == 0 || len > TARGET_MAX as u64 {
        return Status::Invalid.to_syscall_ret();
    }
    let mut buf = [0u8; TARGET_MAX];
    let name = &mut buf[..len as usize];
    if let Err(e) = azos_sched::UserSlice::<u8>::new(name_ptr, name.len()).read_into(name) {
        return e.to_syscall_ret();
    }
    let resource = match parse(crate::package_files::row_of_file(name)) {
        Some(Target::Image(image)) => azos_ipc::launch_cap::launch_resource_of(image),
        Some(Target::Package(id)) => azos_ipc::launch_cap::package_resource_of(&id),
        None => return Status::Invalid.to_syscall_ret(),
    };
    match resource {
        Some(r) => crate::handlers::cap_lookup_in_own_table(ty::LAUNCH, r),
        None => Status::NotFound.to_syscall_ret(),
    }
}

/// The topology row (1-based, 0 for none) of the image whose bytes hash to
/// `digest`.
fn image_row(digest: &[u8; 32]) -> u32 {
    let Some(p) = azos_caps::seccomp::image_for_digest(digest) else { return 0 };
    let name = azos_topology::MaybeStr::from_bytes(p.image.as_bytes());
    azos_topology::get().and_then(|t| t.tasks().iter().position(|r| r.name == name)).map_or(0, |i| i as u32 + 1)
}

/// Write the record of one exec by task `tid`; its id (0 when nothing kept it).
/// An admitted exec's image is named in full first, once a boot
/// (`azos_decision::image_admitted`).
pub fn record(tid: u32, site: Site, basis: Basis, digest: &[u8; 32]) -> u64 {
    record_by(tid, site, basis, digest, None)
}

/// [`record`], with the user who came in over SSH and asked for one of the administrator's tools: their `[login.NAME]` row from 1, or
/// 0 for the user the device made.
fn record_by(tid: u32, site: Site, basis: Basis, digest: &[u8; 32], by: Option<u32>) -> u64 {
    let verdict = if basis.admitted() { Verdict::Admit } else { Verdict::Refuse };
    if basis.admitted() {
        azos_decision::image_admitted(digest, basis.code() as u8, || {
            (azos_caps::seccomp::package_of_digest(digest).unwrap_or([0; 32]), image_row(digest))
        });
    }
    let prefix = u64::from_be_bytes([digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]]);
    azos_decision::record_keyed(
        Rule::ExecGrant,
        verdict,
        tid,
        crate::handlers::durable_bucket(tid),
        [prefix, basis.code(), azos_decision::numbers::exec_site(site, by)],
    )
}

/// The record of a module refused a place in its host's executable
/// space: `first` is the digest prefix for [`Basis::ModuleUnlisted`] and the
/// address asked for the others. Canary `module-refusal-silent-canary`: the
/// refusal leaves a console line and an errno only, as before.
pub fn record_module_refusal(tid: u32, basis: Basis, first: u64) -> u64 {
    if cfg!(feature = "module-refusal-silent-canary") {
        return 0;
    }
    azos_decision::record_keyed(
        Rule::ExecGrant,
        Verdict::Refuse,
        tid,
        crate::handlers::durable_bucket(tid),
        [first, basis.code(), Site::Module.code()],
    )
}

/// Task `tid` exited: one record for each start it never confirmed. `next` hands them out, by epoch.
pub fn record_unconfirmed(tid: u32, mut next: impl FnMut() -> Option<u32>) {
    while let Some(epoch) = next() {
        record_module_refusal(tid, Basis::ModuleUnconfirmed, u64::from(epoch));
    }
}

/// `SAFETY_EXEC_REFUSED` action code of a `SYS_SPAWN_EX` or `execve` without the
/// launch grant (`ushell::SPAWN_REFUSED_ACTION_NO_LAUNCH`).
pub const ACTION_NO_LAUNCH: u8 = 5;
/// The action code of one of a package installed below its security floor.
pub const ACTION_BELOW_FLOOR: u8 = 8;

/// An exec that was refused: the id of its record (0 when nothing kept it) and
/// the basis that decided, so the caller can say why.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Refused {
    /// The record's id.
    pub receipt: u64,
    /// What decided.
    pub basis: Basis,
}

impl Refused {
    /// The `SAFETY_EXEC_REFUSED` action code for this refusal.
    pub const fn action(&self) -> u8 {
        match self.basis {
            Basis::BelowSecFloor => ACTION_BELOW_FLOOR,
            _ => ACTION_NO_LAUNCH,
        }
    }

    /// What the caller prints after "REFUSED:".
    pub const fn why(&self) -> &'static str {
        match self.basis {
            Basis::BelowSecFloor => "its package is below its security floor (azpkg upgrade)",
            Basis::OtherPrincipal => "its row acts as another principal, which only a spawn starts",
            Basis::RowRefused => "its row does not take this process",
            Basis::NotAdministrator => "over SSH only an administrator starts it",
            Basis::OrderRefused => "over SSH it does not take this order",
            Basis::NoPassphrase => "over SSH this order needs the administrator's passphrase",
            _ => "no launch grant",
        }
    }
}

/// An exec never changes who a process acts as: `Err` (and its record) when the
/// row it enters names the principal kind `named` and the process, whose label
/// bits are `held`, does not act as exactly that. A row that names none takes
/// the process as it is.
#[cfg(any(test, feature = "personality-linux"))]
pub fn principal_check(tid: u32, site: Site, held: u32, named: Option<u8>, digest: &[u8; 32]) -> Result<(), Refused> {
    match named {
        Some(kind) if held != azos_abi::ipc_msg::principal_bit(kind) && !cfg!(feature = "exec-any-principal-canary") => {
            Err(Refused { receipt: record(tid, site, Basis::OtherPrincipal, digest), basis: Basis::OtherPrincipal })
        }
        _ => Ok(()),
    }
}

/// Why the row of an image cannot replace the one a process runs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RowRefusal {
    Reserved,
    OtherTrust,
    Shadow,
    LockedForks,
    Partition,
    NoRoom,
}

impl RowRefusal {
    /// What the caller prints after "row NAME".
    pub const fn why(self) -> &'static str {
        match self {
            Self::Reserved => "declares a real-time reservation, which only a spawn admits",
            Self::OtherTrust => "is of another trust class, which only a spawn starts",
            Self::Shadow => "or the one it leaves is a shadow row, whose table only a spawn marks",
            Self::LockedForks => "is locked, but its profile can duplicate the process or demand-page",
            Self::Partition => "declares a partition this machine cannot isolate",
            Self::NoRoom => "gives more capabilities than the process has room for",
        }
    }
}

/// What a row asks of a process that would exec into it: each `true` refuses.
pub struct RowAsks {
    pub reserved: bool,
    pub other_trust: bool,
    pub shadow: bool,
    pub locked_forks: bool,
    pub partition: bool,
    pub no_room: bool,
}

impl RowAsks {
    pub const fn refusal(&self) -> Option<RowRefusal> {
        Some(match self {
            Self { reserved: true, .. } => RowRefusal::Reserved,
            Self { other_trust: true, .. } => RowRefusal::OtherTrust,
            Self { shadow: true, .. } => RowRefusal::Shadow,
            Self { locked_forks: true, .. } => RowRefusal::LockedForks,
            Self { partition: true, .. } => RowRefusal::Partition,
            Self { no_room: true, .. } => RowRefusal::NoRoom,
            _ => return None,
        })
    }
}

/// The record of an `execve` the row it enters refuses. Of one already admitted too, whose process ends because the row's capabilities
/// found no room once the old image was gone.
#[cfg(any(test, feature = "personality-linux"))]
pub fn refuse_row(tid: u32, digest: &[u8; 32]) -> Refused {
    Refused { receipt: record(tid, Site::Execve, Basis::RowRefused, digest), basis: Basis::RowRefused }
}

/// The row an `execve` enters, when it is not the caller's own.
pub struct OtherRow {
    /// The principal kind it names.
    pub principal: Option<u8>,
    pub refusal: Option<RowRefusal>,
}

/// May `tid` go on as `image`, whose bytes hash to `digest`, by a Linux `execve`? One record says so, after every check made here: an exec into
/// `into` needs a row that takes the process as it is, then a launch grant, whose use a refusal of the row does not spend. The Linux
/// ABI names no grant, so it is the one the task holds. Into an image of its own row it needs none (`seccomp::narrow_to_image`), and
/// still not a program of a package below its security floor.
#[cfg(any(test, feature = "personality-linux"))]
pub fn admit_execve(tid: u32, image: &str, digest: &[u8; 32], into: Option<OtherRow>) -> Result<Basis, Refused> {
    let Some(row) = into else {
        floor_check(tid, Site::Execve, digest)?;
        record(tid, Site::Execve, Basis::OwnRow, digest);
        return Ok(Basis::OwnRow);
    };
    principal_check(tid, Site::Execve, azos_ipc::endpoint::label::principal_of(tid), row.principal, digest)?;
    if row.refusal.is_some() {
        return Err(refuse_row(tid, digest));
    }
    decide(tid, Site::Execve, held_grant(tid, image, digest), image, digest)
}

/// The floor check alone: `Err` (and its record) for a program of a package
/// below its security floor, whatever the caller holds. Compiled out of a
/// build whose Kconfig `PKG_SEC_FLOOR_ENFORCE` is n: nothing is marked there.
pub fn floor_check(tid: u32, site: Site, digest: &[u8; 32]) -> Result<(), Refused> {
    #[cfg(feature = "pkg-sec-floor")]
    if !cfg!(feature = "exec-floor-canary") && azos_caps::seccomp::package_below_floor(digest) {
        return Err(Refused { receipt: record(tid, site, Basis::BelowSecFloor, digest), basis: Basis::BelowSecFloor });
    }
    let _ = (tid, site, digest);
    Ok(())
}

/// The check and the record: `Ok` with the basis on which the grant `grant`
/// (`None`: the exec names none) admits `tid`'s exec of `image`, `Err` with
/// the refusal.
pub fn decide(tid: u32, site: Site, grant: Option<u32>, image: &str, digest: &[u8; 32]) -> Result<Basis, Refused> {
    decide_by(tid, site, grant, image, digest, None)
}

/// `by`: [`record_by`]'s.
fn decide_by(tid: u32, site: Site, grant: Option<u32>, image: &str, digest: &[u8; 32], by: Option<u32>) -> Result<Basis, Refused> {
    floor_check(tid, site, digest)?;
    let basis = if cfg!(feature = "canary-runtime") && SKIP_CHECK.load(Ordering::Relaxed) { Some(Basis::Image) } else { grant.and_then(|g| covers(g, image, digest)) };
    match basis {
        Some(basis) => {
            record_by(tid, site, basis, digest, by);
            Ok(basis)
        }
        None => Err(Refused { receipt: record_by(tid, site, Basis::NoGrant, digest, by), basis: Basis::NoGrant }),
    }
}

/// Does task `tid` start programs for whoever came in over the network? The SSH server's tasks do, and one of no known row is taken
/// for one.
fn starts_over_ssh(topo: Option<&azos_topology::Topology<'_>>, tid: u32) -> bool {
    let row = topo.and_then(|t| t.tasks().get(crate::seed_row::row_of(azos_sched::group::proc_tid(tid))?));
    row.is_none_or(|r| r.name.as_bytes() == azos_topology::builder::TASK_SSHD_IMAGE)
}

/// What a spawn asks of the program it starts.
#[derive(Clone, Copy)]
pub struct Asked<'a> {
    /// The image the bytes are, and their hash.
    pub image: &'a str,
    pub digest: &'a [u8; 32],
    /// `argc` strings, each ended by a NUL.
    pub argv: &'a [u8],
    pub argc: u32,
    /// `SPAWN_F_*`.
    pub flags: u32,
}

/// What the SSH server starts for an administrator (Kconfig).
#[derive(Clone, Copy)]
pub(crate) struct OverSsh {
    /// `SSHD_ADMIN_TOOLS`.
    pub tools: bool,
    pub orders: ssh_orders::Options,
}

const OVER_SSH: OverSsh = OverSsh {
    tools: azos_limits::SSHD_ADMIN_TOOLS,
    orders: ssh_orders::Options {
        passphrase: azos_limits::SSHD_ADMIN_PASSPHRASE,
        remove: azos_limits::SSHD_ADMIN_PKG_REMOVE,
        admit: azos_limits::SSHD_ADMIN_PKG_ADMIT,
    },
};

/// Does this build ask for the passphrase? A server that starts none of the tools has no order to ask it for.
pub(crate) const ASKS_PASSPHRASE: bool = OVER_SSH.tools && OVER_SSH.orders.passphrase;

/// What the order needs over SSH, and its [`order_mark`]. The tool ends with the task that started it. That cuts nothing in two: a package or an update is
/// the installer's to finish, and a switch is one boot record.
fn judge_order(options: ssh_orders::Options, asked: &Asked<'_>) -> (Judged, [u64; 2]) {
    let mut words: [&[u8]; 3] = [&[]; 3];
    let argc = asked.argc as usize;
    if argc > words.len() || asked.flags & azos_abi::ushell::SPAWN_F_DIE_WITH_PARENT == 0 {
        return (Judged::Refused, [0; 2]);
    }
    for (word, arg) in words[..argc].iter_mut().zip(asked.argv.split(|&b| b == 0)) {
        *word = arg;
    }
    let (image, words) = (asked.image.as_bytes(), words.get(1..argc).unwrap_or_default());
    (ssh_orders::judge(options, image, words), order_mark(image, words))
}

/// The record of a passphrase refused to somebody who is no administrator, before any image is read: the digest prefix is 0. `by` is
/// [`record_by`]'s.
pub(crate) fn refuse_unread(tid: u32, by: u32) {
    record_by(tid, Site::SpawnEx, Basis::NotAdministrator, &[0; 32], Some(by));
}

/// The SSH server starts `builder::SSH_ADMIN_IMAGES` for an administrator alone, whatever launch grants it holds, and with the orders
/// of [`ssh_orders`]: `session`, the login grant this spawn spent, says who came in, and the server's word for it is not asked.
/// `Ok(Some(row))`: the administrator who starts one of them, for its record.
pub(crate) fn administrator_check(
    on: OverSsh, topo: Option<&azos_topology::Topology<'_>>, rows: crate::keys::LoginRows<'_>, tid: u32, session: Option<LoginGrant>,
    asked: &Asked<'_>,
) -> Result<Option<u32>, Refused> {
    let named = azos_topology::builder::SSH_ADMIN_IMAGES.iter().any(|(name, _)| *name == asked.image.as_bytes());
    if !named || !starts_over_ssh(topo, tid) {
        return Ok(None);
    }
    // The key may have been changed or taken away since the grant was armed: that ends the session and leaves the grant.
    let is_in = |root: u64| crate::login_proof::session(tid).is_some_and(|(_, owner, _)| u64::from(owner) == root);
    let who = session.map(|login| crate::device_answer::administrator(rows, login.root));
    let by = who.map(|row| row.unwrap_or_else(|row| row));
    let admitted = on.tools && session.is_some_and(|login| is_in(login.root)) && who.is_some_and(|row| row.is_ok());
    let (judged, order) = judge_order(on.orders, asked);
    // The passphrase was given for one order and starts no other.
    let confirmed = session.is_some_and(|login| login.origin == LoginOrigin::SshConfirmed(order));
    let basis = match (admitted, judged) {
        (true, Judged::Taken) => return Ok(by),
        (true, Judged::WithPassphrase) if confirmed => return Ok(by),
        (true, Judged::WithPassphrase) => Basis::NoPassphrase,
        (true, Judged::Refused) => Basis::OrderRefused,
        (false, _) => Basis::NotAdministrator,
    };
    Err(Refused { receipt: record_by(tid, Site::SpawnEx, basis, asked.digest, by), basis })
}

/// May `tid` spawn what is `asked` by the launch grant `grant`, having spent the login grant `session`?
pub fn admit_spawn(tid: u32, grant: u32, session: Option<LoginGrant>, asked: &Asked<'_>) -> Result<Basis, Refused> {
    admit_in(OVER_SSH, azos_topology::get(), crate::keys::login_rows(), tid, grant, session, asked)
}

/// [`admit_spawn`] with what [`administrator_check`] looks at.
pub(crate) fn admit_in(
    on: OverSsh, topo: Option<&azos_topology::Topology<'_>>, rows: crate::keys::LoginRows<'_>, tid: u32, grant: u32,
    session: Option<LoginGrant>, asked: &Asked<'_>,
) -> Result<Basis, Refused> {
    let by = administrator_check(on, topo, rows, tid, session, asked)?;
    decide_by(tid, Site::SpawnEx, Some(grant), asked.image, asked.digest, by)
}

/// The login grant a `SPAWN_F_USER` spawn spends, or the refusal and its
/// record; no image is read yet, so the digest prefix is 0.
pub fn take_session(tid: u32) -> Result<LoginGrant, Refused> {
    crate::keys::take_grant(tid)
        .ok_or_else(|| Refused { receipt: record(tid, Site::SpawnEx, Basis::NoGrant, &[0; 32]), basis: Basis::NoGrant })
}

/// `child`, which has not run, starts on a login grant of `origin`. It is a person's session, and clean of what the login service
/// was working on, only if they proved who they are at the console and its own row in `topo` names the user. Any other keeps
/// what its starter had read: an SSH connection's data stay marked, and nobody vouches for a console with no user.
pub fn begin_session(topo: Option<&azos_topology::Topology<'_>>, child: u32, origin: LoginOrigin) {
    let names_user = || {
        let topo = topo?;
        let row = topo.tasks().get(crate::seed_row::row_of(child)?)?;
        topo.named_principal(row.name.as_bytes())
    };
    if origin == LoginOrigin::Console && names_user() == Some(azos_topology::PrincipalKind::User) {
        azos_ipc::endpoint::label::begin_session(child);
    }
}
