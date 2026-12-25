// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which shipped images memory admission counts as
//! forking (`seccomp::profile_can_fork`), pinned against the real profile
//! table: a row pays for a COW copy per instance only when its image lists
//! `SYS_FOREIGN_FORK` or runs in audit mode.

use crate::row;
use crate::seccomp::{profile_can_fork, profile_named, IMAGE_PROFILES};

#[test]
fn the_shipped_forkers_and_non_forkers() {
    for img in ["ABITEST.ELF", "CAPTEST.ELF"] {
        assert!(profile_can_fork(row(img)), "{img} forks (or is audit mode)");
    }
    for img in ["ABICHILD.ELF", "VSBENCH.ELF"] {
        assert_eq!(profile_can_fork(row(img)), cfg!(feature = "personality-foreign"), "{img}: it forks only with the personality");
    }
    for img in ["GPIODRV.ELF", "REFLEX.ELF", "COMPCLI.ELF", "EPSRV.ELF", "VSSRV.ELF", "UHELLO.ELF", "NTEST.ELF", "IPCTEST.ELF"] {
        assert!(!profile_can_fork(row(img)), "{img} cannot fork");
    }
    assert!(profile_named(b"NOSUCH.ELF").is_none());
}

#[test]
fn fork_capability_is_audit_or_the_foreign_fork_call() {
    for p in IMAGE_PROFILES {
        let forks = p.syscalls.contains(&(azos_abi::syscall_nr::SYS_FOREIGN_FORK as u16));
        assert_eq!(profile_can_fork(p), p.audit || forks, "{}", p.image);
    }
}

/// Canary `native-profile-foreign-canary`, under `--no-default-features` as this test.
#[cfg(not(feature = "personality-foreign"))]
#[test]
fn native_profiles_exclude_foreign_calls() {
    use azos_abi::syscall_nr::{SYS_FOREIGN_ENTRY, SYS_FOREIGN_FORK};
    for (img, calls) in [("ABICHILD.ELF", &[SYS_FOREIGN_FORK][..]), ("VSBENCH.ELF", &[SYS_FOREIGN_ENTRY, SYS_FOREIGN_FORK])] {
        let p = row(img);
        for n in calls {
            assert!(!p.syscalls.contains(&(*n as u16)), "{img} lists call {n} without the personality");
        }
    }
}

/// A Linux image's row is compiled only with the option that runs the image. Run under `--no-default-features`.
#[cfg(not(any(feature = "personality-linux", feature = "lx-server")))]
#[test]
fn native_table_names_no_linux() {
    for img in ["LXHELLO.ELF", "LXTHR.ELF", "LXSRV.ELF"] {
        assert!(profile_named(img.as_bytes()).is_none(), "{img} has a row in a native build");
    }
}
