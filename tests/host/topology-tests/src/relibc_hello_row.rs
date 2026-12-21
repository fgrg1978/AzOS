// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The gate's `HELLOC.ELF` row (feature `relibc-hello-test`): C linked with
//! relibc on the native ABI, started from the shell.

use azos_abi::cap::{CapKind, CapPerms};
use azos_abi::personality::PersonalityId;
use azos_topology::builder::{default_minimal, TASK_SH_IMAGE};
use azos_topology::neverallow::{self, Env};

const HELLOC: &[u8] = b"HELLOC.ELF";
const ON: bool = cfg!(feature = "relibc-hello-test");

/// **The row exists only under the feature, native, holding nothing.** The
/// console it writes to is lent by the shell's spawn, not by the row; a build
/// without the feature has no such row.
///
/// **Canary.** Give the row `ROOT_RO` in `builder.rs`: the feature build goes red.
#[test]
fn helloc_row_native_holds_nothing() {
    let topo = default_minimal();
    let row = topo.tasks().iter().find(|t| t.name.as_bytes() == HELLOC);
    if !ON {
        assert!(row.is_none(), "HELLOC.ELF has a row without relibc-hello-test");
        return;
    }
    let row = row.expect("relibc-hello-test: no HELLOC.ELF row");
    assert!(topo.caps_of(row).is_empty(), "HELLOC.ELF's row holds a capability");
    assert_eq!(row.abi, PersonalityId::NATIVE);
    assert_eq!(row.instance_count(), 1);
    assert!(!row.start, "HELLOC.ELF is started from the shell, not at boot");
    assert!(row.mem_pages > 0);
}

/// **Only the shell may start it, and only under the feature**, outside
/// `CONSOLE_LOCKDOWN` (the lockdown shell starts no test image).
///
/// **Canary.** Make the feature's `SH_CAPS_UNLOCKED` plain `SH_CAPS_ROWS`: the
/// feature build goes red.
#[test]
fn only_shell_may_start_helloc() {
    let topo = default_minimal();
    let holders: Vec<&[u8]> = topo
        .tasks()
        .iter()
        .filter(|r| topo.caps_of(r).iter().any(|c| c.kind == CapKind::Node && c.target.as_bytes() == HELLOC))
        .map(|r| r.name.as_bytes())
        .collect();
    let expect: Vec<&[u8]> =
        if ON && azos_limits::USERSPACE_SH && !azos_limits::CONSOLE_LOCKDOWN { vec![TASK_SH_IMAGE] } else { vec![] };
    assert_eq!(holders, expect);
    for r in topo.tasks() {
        for c in topo.caps_of(r).iter().filter(|c| c.target.as_bytes() == HELLOC) {
            assert_eq!(c.perms, CapPerms::EXEC);
            assert!(!c.transfer);
        }
    }
}

/// **The built-in topology still passes every neverallow rule** with the row.
#[test]
fn topology_with_helloc_passes_neverallow() {
    assert_eq!(neverallow::check(&default_minimal(), &Env::BUILD), Ok(()));
}
