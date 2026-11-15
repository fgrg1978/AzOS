// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The launch check of every exec a process makes, and its decision record.
//!
//! `SYS_SPAWN_EX` and the Linux `execve` both resolve the bytes they are about
//! to load to an image (`azos_caps::seccomp::image_for_digest`) and ask here
//! whether the caller holds `EXEC` on a launch grant (`ty::LAUNCH`) for that
//! image, or for the signed package that carries it. The path the caller typed
//! is never consulted. Every answer, admitted or refused, is one
//! to load to an image (`azos_caps::seccomp::image_for_digest`) and ask here
//! whether the launch grant (`ty::LAUNCH`, `EXEC`) the exec names covers that
//! image, or the signed package that carries it. The native caller names it by
//! handle ([`launch_grant`]); the Linux `execve`, whose ABI has no handle, by
//! the grant its task holds on the image ([`held_grant`]). Both then take the
//! one decision, [`decide`]. The path the caller typed is never consulted.
//! Every answer, admitted or refused, is one
//! [`Rule::ExecGrant`] record: the digest prefix, the [`Basis`] that decided
//! and the [`Site`]. A program of a package below its security floor
//! (`azos_caps::seccomp::package_below_floor`, set by the boot-time apply when
//! Kconfig `PKG_SEC_FLOOR_ENFORCE` is on) is refused before any grant is looked
//! at: [`Basis::BelowSecFloor`].

use core::sync::atomic::{AtomicBool, Ordering};

use azos_abi::cap::{ty, CapHandle, CapPerms};
use azos_abi::invoke::CLASS_CTL;
use azos_decision::{Rule, Verdict};
use azos_caps::cap::{targets, Cap, CapError};

use crate::invoke::{class_op, errno_cap};

/// Where the exec was asked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Site {
    /// `SYS_SPAWN_EX`.
    SpawnEx = 0,
    /// The Linux `execve`.
    Execve = 1,
    /// `DOMAIN_MODULE_VERIFY` / `DOMAIN_MODULE_MAP_X`: a relocatable Linux
    /// module asked a place in the server's executable space
    /// ([`record_module_refusal`]).
    Module = 2,
}

/// What decided; the second number of the record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Basis {
    /// Admitted: the caller holds a launch grant on the image.
    Image = 1,
    /// Admitted: the caller holds a launch grant on the package that carries it.
    Package = 2,
    /// Admitted: an `execve` into the image of the caller's own row.
    OwnRow = 3,
    /// Refused: the grant the exec names (or, for an `execve`, any the task
    /// holds) is on neither the image nor its package.
    NoGrant = 4,
    /// Refused: the bytes are bound to no image.
    Unbound = 5,
    /// Refused: an `execve` into a native row.
    NotLinuxRow = 6,
    /// Refused: the image has no topology row.
    NoRow = 7,
    /// Refused: the image belongs to a package installed below the security
    /// floor the signed repository index names for it, whatever grant the
    /// caller holds. `pkg upgrade` is the way out.
    BelowSecFloor = 8,
    /// Refused (site `Module`): the module's name or digest is in no row of the
    /// kernel's module table; the first number is the digest's first 8 bytes.
    ModuleUnlisted = 9,
    /// Refused (site `Module`): more pages than the verification allowed; the
    /// first number is the address asked.
    ModulePages = 10,
    /// Refused (site `Module`): outside the module window or beyond the user
    /// space; the first number is the address asked.
    ModuleWindow = 11,
    /// Refused (site `Module`): the range is not the caller's own private
    /// read-write memory; the first number is the address asked.
    ModuleMemory = 12,
    /// Refused (site `Module`): a page was still writable after the flip and
    /// the range was unmapped; the first number is the address asked.
    ModuleWx = 13,
    /// Refused (site `Module`, Kconfig `LX_MODULE_POSTRELOC_DIGEST`): the range
    /// is not the text placement the build computed for the module, or the
    /// text about to run is not the relocated text it computed; the first
    /// number is the address asked.
    ModulePostReloc = 14,
}

impl Basis {
    /// Did the exec go ahead?
    pub const fn admitted(self) -> bool {
        (self as u8) < Basis::NoGrant as u8
    }
}

/// Runtime canary `exec-grant-skip` (set by the kernel at boot): the check
/// finds a grant on every image.
pub static SKIP_CHECK: AtomicBool = AtomicBool::new(false);

fn holds(tid: u32, resource: u32) -> bool {
    azos_caps::cap_store::with_table(tid, |t| t.holds_kind_resource_uncontained(ty::LAUNCH, resource, CapPerms::EXEC))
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
    let r = match u32::try_from(raw) {
        Ok(w) => {
            let cap: Cap<targets::Launch> = Cap::from_raw(CapHandle::from_raw(w));
            azos_caps::cap_store::read_table(tid, |t| t.get_op(cap, CapPerms::EXEC, class_op(ty::LAUNCH, CLASS_CTL)))
                .unwrap_or(Err(CapError::Stale))
        }
        Err(_) => Err(CapError::Stale),
    };
    r.map_err(|e| {
        crate::handlers::note_typed_denial_for(tid, ty::LAUNCH, e);
        errno_cap(e)
    })
}

/// The grant task `tid` holds that covers `image`, whose bytes hash to
/// `digest`: on the image, else on its package. What the Linux `execve`
/// names, having no handle to name one by.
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
/// `pkg.` and a package id; `launch_name::parse`). `NotFound` when it holds
/// none, `Invalid` for a spelling that names no target, `Fault`.
pub fn sys_lookup(name_ptr: u64, len: u64) -> i64 {
    use azos_abi::cap::launch_name::{parse, Target, TARGET_MAX};
    use azos_abi::error::Status;
    if len == 0 || len > TARGET_MAX as u64 {
        return Status::Invalid.to_syscall_ret();
    }
    let mut buf = [0u8; TARGET_MAX];
    let name = &mut buf[..len as usize];
    if azos_sched::UserSlice::<u8>::new(name_ptr, name.len()).read_into(name).is_err() {
        return Status::Fault.to_syscall_ret();
    }
    let resource = match parse(name) {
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
    let verdict = if basis.admitted() { Verdict::Admit } else { Verdict::Refuse };
    if basis.admitted() {
        azos_decision::image_admitted(digest, basis as u8, || {
            (azos_caps::seccomp::package_of_digest(digest).unwrap_or([0; 32]), image_row(digest))
        });
    }
    let prefix = u64::from_be_bytes([digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]]);
    azos_decision::record_keyed(
        Rule::ExecGrant,
        verdict,
        tid,
        crate::handlers::durable_bucket(tid),
        [prefix, basis as u64, site as u64],
    )
}

/// The record of a Linux module refused a place in the server's executable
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
        [first, basis as u64, Site::Module as u64],
    )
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
            Basis::BelowSecFloor => "its package is below its security floor (pkg upgrade)",
            _ => "no launch grant",
        }
    }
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
    floor_check(tid, site, digest)?;
    let basis = if SKIP_CHECK.load(Ordering::Relaxed) { Some(Basis::Image) } else { grant.and_then(|g| covers(g, image, digest)) };
    match basis {
        Some(basis) => {
            record(tid, site, basis, digest);
            Ok(basis)
        }
        None => Err(Refused { receipt: record(tid, site, Basis::NoGrant, digest), basis: Basis::NoGrant }),
    }
}
