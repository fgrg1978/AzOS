// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! **A program an applied package carries starts under the profile its own row
//! gives it, and nothing else does** (plan D14, `register_package_images`).
//!
//! The boot-time apply verifies a package and merges its rows; without a
//! digest bound to those rows, `plan_spawn` answered `Denied` for every package
//! program, so the apply wrote programs that could never run. One test, because
//! the table is registered once per process, as once per boot.

use crate::filter::FilterVerdict;
use crate::seccomp::*;
use crate::spawn_policy::plan_spawn;
use azos_abi::syscall_nr as nr;

const PACKAGE_ID: [u8; 32] = [0x5A; 32];
const OWNER: [u8; 32] = [0x6B; 32];

/// **Canary.** Make `package_of_digest` answer for a shipped digest: the
/// last assertion goes red; make it answer `None`: the first does.
#[test]
fn a_registered_package_program_is_planned_under_its_own_row() {
    let digest = image_digest(b"a package's program");
    assert!(image_for_digest(&digest).is_none(), "nothing is bound before the apply registers it");
    assert!(plan_spawn(&digest).is_err(), "so a spawn of those bytes is refused (EACCES)");

    // The row grants an endpoint of a kernel-hosted interface.
    let key = azos_devif::by_name("entropy").expect("an interface of the registry").key;
    let ifaces: &'static [u16] = Box::leak(vec![key].into_boxed_slice());
    let shipped = IMAGE_SHA256[0].1;
    let low = image_digest(b"a program of a package below its floor");
    let table: &'static [PackageImage] = Box::leak(
        vec![
            PackageImage { digest, package: PACKAGE_ID, owner: OWNER, below_floor: false, profile: package_profile("PKGAPP.ELF", ifaces) },
            // Bytes the build already binds: the shipped binding stands.
            PackageImage { digest: shipped, package: PACKAGE_ID, owner: OWNER, below_floor: true, profile: package_profile("SHIPPED.ELF", &[]) },
            PackageImage { digest: low, package: PACKAGE_ID, owner: OWNER, below_floor: true, profile: package_profile("PKGLOW.ELF", &[]) },
        ]
        .into_boxed_slice(),
    );
    assert!(register_package_images(table), "the first registration is taken");
    assert!(!register_package_images(table), "a second one is refused: the table is bound once per boot");

    let plan = plan_spawn(&digest).expect("the package's bytes are bound to its row");
    assert_eq!(plan.profile.image, "PKGAPP.ELF");
    assert_eq!(plan.topology_key, "PKGAPP.ELF", "the capabilities are those of the package's own row");
    let f = plan.filter;
    assert!(f.enabled && !f.audit, "the package runs confined, never in audit mode");
    for n in [nr::SYS_EXIT, nr::SYS_INVOKE, nr::SYS_MO_MAP, nr::SYS_IPC_CALL, nr::SYS_RING_ENTER, nr::SYS_FUTEX_WAIT] {
        assert_eq!(f.verdict(n as u16), FilterVerdict::Allow, "a service's call {n}");
    }
    for n in [nr::SYS_SPAWN_EX, nr::SYS_STOP, nr::SYS_SCHEDCTL, nr::SYS_FOREIGN_FORK, nr::SYS_FOREIGN_ENTRY] {
        assert_eq!(f.verdict(n as u16), FilterVerdict::Deny, "call {n} starts, signals, schedules or translates");
    }
    assert!(f.iface_listed(key), "its row's endpoint is the interface it may call");
    let other = azos_devif::by_name("pwm").expect("another interface").key;
    assert!(!f.iface_listed(other), "and no interface its row does not grant");
    assert!(locked_compatible(plan.profile), "it can take a locked row: it cannot fork");

    // A byte of difference is a different program: the swap after the apply.
    let mut swapped = digest;
    swapped[0] ^= 1;
    assert!(plan_spawn(&swapped).is_err(), "bytes swapped into APPS/ after the apply are not bound");

    // The shipped table is asked first: a package cannot take a shipped image's name.
    let p = image_for_digest(&shipped).expect("a shipped image");
    assert_ne!(p.image, "SHIPPED.ELF");

    // The apply asks "is this shipped?" with the table already registered or not;
    // the answer is the same, so no boot order can turn a package's program into one.
    assert!(image_for_digest(&digest).is_some(), "the registered package program resolves");
    assert!(!is_shipped_digest(&digest), "but it is not shipped, registered or not");
    assert!(!is_shipped_digest(&low), "a below-floor package program is not shipped either");
    assert!(is_shipped_digest(&shipped), "a shipped digest stays shipped when a package carries it");
    assert!(!is_shipped_digest(&swapped), "unknown bytes are not shipped");

    // The package that carries a program is the one that registered it; a
    // shipped program and unknown bytes belong to none.
    assert_eq!(package_of_digest(&digest), Some(PACKAGE_ID));
    assert_eq!(package_of_digest(&swapped), None);
    assert_eq!(package_of_digest(&shipped), None, "a shipped program is no package's");
    assert_eq!(package_owner(&digest), Some(OWNER), "the owner is the one the apply registered");
    assert_eq!(package_owner(&swapped), None);
    assert_eq!(package_owner(&shipped), None, "a shipped program has no package owner");

    // The floor mark is the package's, and only the package's.
    assert!(!package_below_floor(&digest), "a package program not marked is not below its floor");
    assert!(package_below_floor(&low), "a marked one is");
    assert!(!package_below_floor(&swapped), "unknown bytes are not");
    assert!(!package_below_floor(&shipped), "a shipped program is never below a floor, whatever a package says");
}
