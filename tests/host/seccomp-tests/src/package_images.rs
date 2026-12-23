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

/// The profile of a package's program that declares no call.
pub(crate) fn whole_profile(image: &'static str, ifaces: &'static [u16]) -> ImageProfile {
    package_profile(image, ifaces, azos_abi::package::SYSCALLS, azos_abi::package::OPS).expect("the ceiling is within itself")
}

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
    let set = image_digest(b"another program of the set PKGAPP.ELF leads");
    let table = || Box::leak(
        vec![
            PackageImage { digest: set, package: PACKAGE_ID, owner: OWNER, below_floor: false, profile: whole_profile("PKGAPP.ELF", ifaces) },
            PackageImage { digest, package: PACKAGE_ID, owner: OWNER, below_floor: false, profile: whole_profile("PKGAPP.ELF", ifaces) },
            // Bytes the build already binds: the shipped binding stands.
            PackageImage { digest: shipped, package: PACKAGE_ID, owner: OWNER, below_floor: true, profile: whole_profile("SHIPPED.ELF", &[]) },
            PackageImage { digest: low, package: PACKAGE_ID, owner: OWNER, below_floor: true, profile: whole_profile("PKGLOW.ELF", &[]) },
        ]
        .into_boxed_slice(),
    );
    let twice: Vec<PackageImage> = [PACKAGE_ID, [0x5B; 32]]
        .map(|package| PackageImage { digest, package, owner: OWNER, below_floor: false, profile: whole_profile("PKGAPP.ELF", &[]) })
        .into();
    assert!(!register_package_images(Box::leak(twice.into_boxed_slice())), "one program bound twice");
    assert!(image_for_digest(&digest).is_none(), "and nothing of that table is");
    assert!(register_package_images(table()), "the first registration is taken");
    assert!(!register_package_images(table()), "a second one is refused: the table is bound once per boot");
    assert_eq!(plan_spawn(&set).expect("bound").topology_key, "PKGAPP.ELF", "a program of the set has its leader's capabilities");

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

/// A process that execs another program of its row keeps the calls it had and that program has: it gains none. Mutants
/// `exec-set-keeps-calls`, `exec-set-gains-calls`.
#[test]
fn set_exec_only_narrows() {
    use crate::scheduler::{current_syscall_filter, set_current_syscall_filter};
    use azos_abi::invoke::{op_class, op_kind, LOG_CONSOLE_WRITE, NODE_READ};
    use azos_abi::package::{ops, syscalls};
    let program = |calls: &[u16], declared: &[u16], ifaces: &[u16]| {
        let ifaces: &'static [u16] = Box::leak(ifaces.to_vec().into_boxed_slice());
        let calls: &'static [u16] = Box::leak(syscalls(Some(calls)).collect());
        let ops: &'static [u16] = Box::leak(ops(Some(declared)).collect());
        package_profile("PKGSET.ELF", ifaces, calls, ops).expect("within the ceiling")
    };
    let (invoke, sleep, call) = (nr::SYS_INVOKE as u16, nr::SYS_SLEEP_UNTIL as u16, nr::SYS_IPC_CALL as u16);
    let leader = program(&[invoke, sleep], &[LOG_CONSOLE_WRITE], &[1, 2]);
    let helper = program(&[invoke, call], &[LOG_CONSOLE_WRITE, NODE_READ], &[2, 3]);
    let _g = crate::activation::fresh();
    assert_eq!(install_image_profile(&leader), 0);
    narrow_to_image(&leader);
    assert_eq!(current_syscall_filter(), image_filter(&leader), "into itself it keeps what it has");
    narrow_to_image(&helper);
    let f = current_syscall_filter();
    assert!(f.enabled && !f.audit);
    assert!(f.is_allowed(invoke) && f.is_allowed(nr::SYS_EXIT as u16));
    assert!(!f.is_allowed(sleep), "a call the new program gave up");
    assert!(!f.is_allowed(call), "a call the process did not have");
    let listed = |op: u16| f.op_listed(op_kind(op), op_class(op));
    assert!(listed(LOG_CONSOLE_WRITE) && !listed(NODE_READ));
    assert_eq!([1, 2, 3].map(|k| f.iface_listed(k)), [false, true, false]);
    set_current_syscall_filter(crate::filter::SyscallFilter::disabled());
    narrow_to_image(&helper);
    assert_eq!(current_syscall_filter(), image_filter(&helper), "with no filter in force it is the program's own");
}

/// A package lowers the calls of its program and never raises them: what it declares is what the filter allows, a call past the
/// ceiling makes no profile, and the calls that end the program stay whatever it says. Mutants `package-calls-union`,
/// `package-calls-lose-exit`.
#[test]
fn package_only_gives_calls_up() {
    use azos_abi::invoke::{op_class, op_kind, LOG_CONSOLE_WRITE, NODE_READ, NODE_WRITE};
    use azos_abi::package::{ops, syscalls, OPS, SYSCALLS};
    let filter = |calls: Option<&[u16]>, declared: Option<&[u16]>| {
        let calls: &'static [u16] = Box::leak(syscalls(calls).collect());
        let ops: &'static [u16] = Box::leak(ops(declared).collect());
        image_filter(&package_profile("PKGLOW.ELF", &[], calls, ops).expect("within the ceiling"))
    };
    let listed = |f: &crate::task::SyscallFilter, op: u16| f.op_listed(op_kind(op), op_class(op));
    let few = [nr::SYS_INVOKE as u16, nr::SYS_YIELD as u16, nr::SYS_SPAWN_EX as u16];
    let f = filter(Some(&few), Some(&[LOG_CONSOLE_WRITE]));
    for &n in SYSCALLS {
        let kept = few.contains(&n) || n == nr::SYS_EXIT as u16 || n == nr::SYS_THREAD_EXIT as u16;
        assert_eq!(f.is_allowed(n), kept, "call {n}");
    }
    assert!(!f.is_allowed(nr::SYS_SPAWN_EX as u16), "a call past the ceiling");
    assert!(listed(&f, LOG_CONSOLE_WRITE) && !listed(&f, NODE_READ) && !listed(&f, NODE_WRITE));
    let whole = filter(None, None);
    assert!(SYSCALLS.iter().all(|&n| whole.is_allowed(n)) && OPS.iter().all(|&o| listed(&whole, o)), "nothing declared, nothing lost");
    assert!(!listed(&filter(None, Some(&[])), LOG_CONSOLE_WRITE), "an empty list is no op");
    let spawn: &'static [u16] = Box::leak(vec![nr::SYS_SPAWN_EX as u16].into_boxed_slice());
    assert!(package_profile("PKGLOW.ELF", &[], spawn, &[]).is_none());
    assert!(package_profile("PKGLOW.ELF", &[], &[], Box::leak(vec![azos_abi::invoke::NET_CONNECT].into_boxed_slice())).is_none());
}
