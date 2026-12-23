// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The resource is the interned image name, matched against the digest's profile, not the path the caller typed.
//! A package grant sets [`PACKAGE_RESOURCE`] so it cannot collide with an image-name slot.

use crate::cap::{targets, Cap, CapPerms};
use azos_abi::cap::launch_name::{parse, Target};
use azos_abi::cap::CapKind;
use azos_decision::{numbers::DenialWhy, Rule, Verdict};
use azos_sync::SpinLock;

pub const MAX_LAUNCH_NAMES: usize = 32;
pub use azos_abi::cap::launch_name::{is_valid as name_is_valid, MAX as LAUNCH_NAME_MAX};

/// Packages the launch grants of one boot can name. An id is never dropped, so a resource never changes its package.
pub const MAX_LAUNCH_PACKAGES: usize = 8;

/// Bit 31. An image-name resource never has it.
pub const PACKAGE_RESOURCE: u32 = 1 << 31;

struct Packages {
    ids: [[u8; 32]; MAX_LAUNCH_PACKAGES],
    count: usize,
}

static PACKAGES: SpinLock<Packages> = SpinLock::new(Packages { ids: [[0; 32]; MAX_LAUNCH_PACKAGES], count: 0 });

struct Names {
    names: [[u8; LAUNCH_NAME_MAX]; MAX_LAUNCH_NAMES],
    lens: [u8; MAX_LAUNCH_NAMES],
    count: usize,
}

static NAMES: SpinLock<Names> = SpinLock::new(Names {
    names: [[0; LAUNCH_NAME_MAX]; MAX_LAUNCH_NAMES],
    lens: [0; MAX_LAUNCH_NAMES],
    count: 0,
});

/// The resource for image `name`, interning it; `None` for a name
/// [`name_is_valid`] refuses or a full table.
pub fn launch_resource(name: &[u8]) -> Option<u32> {
    if !name_is_valid(name) {
        return None;
    }
    let mut t = NAMES.lock();
    for i in 0..t.count {
        if &t.names[i][..t.lens[i] as usize] == name {
            return Some(i as u32);
        }
    }
    if t.count >= MAX_LAUNCH_NAMES {
        return None;
    }
    let i = t.count;
    t.names[i][..name.len()].copy_from_slice(name);
    t.lens[i] = name.len() as u8;
    t.count += 1;
    Some(i as u32)
}

/// The resource image `name` was interned under, without interning it. An
/// image no row grants launch rights on has none, and no capability can name
/// it.
pub fn launch_resource_of(name: &[u8]) -> Option<u32> {
    let t = NAMES.lock();
    (0..t.count).find(|&i| &t.names[i][..t.lens[i] as usize] == name).map(|i| i as u32)
}

/// The resource for package `id`, interning it; `None` on a full table.
pub fn package_resource(id: &[u8; 32]) -> Option<u32> {
    let mut t = PACKAGES.lock();
    if let Some(i) = t.ids[..t.count].iter().position(|p| p == id) {
        return Some(PACKAGE_RESOURCE | i as u32);
    }
    if t.count >= MAX_LAUNCH_PACKAGES {
        return None;
    }
    let i = t.count;
    t.ids[i] = *id;
    t.count += 1;
    Some(PACKAGE_RESOURCE | i as u32)
}

/// The resource package `id` was interned under, without interning it. A
/// package no row grants launch rights on has none.
pub fn package_resource_of(id: &[u8; 32]) -> Option<u32> {
    let t = PACKAGES.lock();
    t.ids[..t.count].iter().position(|p| p == id).map(|i| PACKAGE_RESOURCE | i as u32)
}

/// Mint a `Cap<Launch>` on `target` (an image name, or `pkg.` and a package
/// id, `launch_name::parse`) into `tid`: `EXEC`, and `DUP` when the row says
/// `transfer` (its holder may lend the Domain of the child it starts), never
/// `TRANSFER`: who may start an image is the topology's to say, not a holder's.
/// Any other right is refused. A target past its table is refused with a
/// `cap-denial` record against `tid`.
pub fn launch_grant_cap(tid: u32, target: &str, perms: CapPerms) -> Option<Cap<targets::Launch>> {
    let perms = match perms {
        CapPerms::EXEC => CapPerms::EXEC,
        p if p == CapPerms::EXEC.union(CapPerms::DELEGATE) => CapPerms::EXEC.union(CapPerms::DUP),
        _ => return None,
    };
    let resource = match parse(target.as_bytes())? {
        Target::Image(name) => launch_resource(name),
        Target::Package(id) => package_resource(&id),
    };
    // `parse` admits only valid names, so `None` is a full table.
    let Some(resource) = resource else {
        azos_decision::record(
            Rule::CapDenial,
            Verdict::Refuse,
            tid,
            [CapKind::Node.denial_code() as u64, DenialWhy::LaunchTableFull.code(), 0],
        );
        return None;
    };
    crate::cap_store::grant::<targets::Launch>(tid, perms, resource)
}

/// Empty the table (host tests only).
#[doc(hidden)]
pub fn reset_for_tests() {
    let mut t = NAMES.lock();
    t.count = 0;
    t.lens = [0; MAX_LAUNCH_NAMES];
    PACKAGES.lock().count = 0;
}
