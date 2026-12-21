// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which shipped images may run under a `mem = "locked"`
//! topology row (`seccomp::locked_compatible`), pinned against the real
//! profile table.
//!
//! **Canary** (run by hand): drop `!p.audit &&` from
//! `locked_compatible` — `ABITEST.ELF`/`CAPTEST.ELF` (audit mode, which lets
//! any unlisted call through) are reported compatible and the test fails.

use crate::row;
use crate::seccomp::{locked_compatible, IMAGE_PROFILES};

#[test]
fn locked_compatibility_follows_the_profile() {
    // `mem-locked-smoke` puts UHELLO.ELF under a locked row: it must pass.
    assert!(locked_compatible(row("UHELLO.ELF")));
    // Audit mode cannot promise the absence of a call.
    assert!(!locked_compatible(row("ABITEST.ELF")));
    assert!(!locked_compatible(row("CAPTEST.ELF")));
    for p in IMAGE_PROFILES {
        let forks = p.syscalls.contains(&(azos_abi::syscall_nr::SYS_FOREIGN_FORK as u16));
        assert_eq!(locked_compatible(p), !p.audit && !forks, "{}", p.image);
    }
}
