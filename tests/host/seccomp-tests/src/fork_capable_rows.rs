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
    for img in ["ABITEST.ELF", "CAPTEST.ELF", "IPCTEST.ELF", "VSBENCH.ELF"] {
        assert!(profile_can_fork(row(img)), "{img} forks (or is audit mode)");
    }
    for img in ["GPIODRV.ELF", "REFLEX.ELF", "COMPCLI.ELF", "EPSRV.ELF", "VSSRV.ELF", "UHELLO.ELF"] {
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
