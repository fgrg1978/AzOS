// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::cap::CapPerms;
use crate::cap_seed::seed_one_cap;
use crate::ioport_cap::ioport_resolve;
use azos_abi::cap::{ioport_bounds, ioport_range, CapKind};

use super::cap_seed_bridge_tests::fresh_tid;

/// `ioport.<first>.<count>`: the range, packed first | last << 16.
#[test]
fn a_target_resolves_to_its_range() {
    assert_eq!(ioport_resolve("66.2", CapPerms::RW, 1024), Some(0x42 | 0x43 << 16));
    assert_eq!(ioport_resolve("97.1", CapPerms::RW, 1024), Some(0x61 | 0x61 << 16));
    assert_eq!(ioport_resolve("1016.8", CapPerms::RW, 1024), Some(1016 | 1023 << 16), "up to the last port");
    assert_eq!(ioport_bounds(0x42 | 0x43 << 16), Some((0x42, 0x43)));
    assert_eq!(ioport_bounds(0x43 | 0x42 << 16), None, "last below first");
    assert_eq!(ioport_range(0xFFFF, 1), Some(0xFFFF_FFFF));
    assert_eq!(ioport_range(0xFFFF, 2), None);
    assert_eq!(ioport_range(5, 0), None);
}

/// Past the port space, empty, or not decimal: nothing. A port space of
/// 0 (riscv64, aarch64) refuses every range.
///
/// **Canary.** Drop the `count > ports - first` test: "1020.8" resolves.
#[test]
fn a_range_past_the_space_resolves_to_nothing() {
    for (spec, ports) in [("1020.8", 1024), ("1024.1", 1024), ("0.1025", 1024), ("5.0", 1024),
                          ("0.1", 0), ("97.1", 0), ("0x61.1", 1024), ("97", 1024), ("97.1.1", 1024),
                          ("-1.1", 1024), ("", 1024)] {
        assert_eq!(ioport_resolve(spec, CapPerms::RW, ports), None, "{spec} in {ports} ports");
    }
}

/// The bitmap opens a port for `in` and `out` together: READ alone,
/// WRITE alone, or any right beyond the two cannot be honoured.
#[test]
fn only_read_write_resolves() {
    for perms in [CapPerms::READ, CapPerms::WRITE, CapPerms::NONE, CapPerms::ALL, CapPerms::RW_DELEGATE] {
        assert_eq!(ioport_resolve("97.1", perms, 1024), None, "{:#x}", perms.bits());
    }
    assert!(ioport_resolve("97.1", CapPerms::RW, 1024).is_some(), "positive control");
}

/// The kernel's own ports are never granted, whatever a signed row asks,
/// and each refusal is recorded: a row asking for COM1 (0x3F8) gets
/// nothing and leaves an `ioport-reserved` record naming the range and
/// the first kernel port in it. The speaker's ranges, next to the PIT's
/// channel 0, still mint: 0x43 and 0x61 are granted by rule
/// (`ioport_cap.rs`'s module doc).
///
/// **Canary.** Drop the `reserved` test of `ioport_grant_in`: the COM1
/// row mints, and no record is written.
#[test]
fn a_row_asking_for_a_kernel_port_is_refused_and_recorded() {
    use crate::ioport_cap::ioport_grant_in;
    use azos_arch_api::ioport::PortSet;
    use azos_decision::{Rule, Verdict};
    // The machine the kernel bound: COM1, the PIT's channel 0, the CMOS pair.
    let kernel: PortSet<32> = PortSet::new();
    kernel.insert(0x3F8, 0x3FF);
    kernel.insert(0x40, 0x40);
    kernel.insert(0x70, 0x71);
    let reserved = |f, l| kernel.first_in(f, l);
    let records = |tid: u32| {
        let mut got = Vec::new();
        azos_decision::for_each(|r| {
            if r.rule == Rule::IoportReserved as u8 && r.subject == tid {
                got.push((r.verdict, r.n));
            }
        });
        got
    };
    // One task (the suite's pool is small): each step's records after the last's.
    let tid = fresh_tid();
    let refused = |n: [u64; 3]| (Verdict::Refuse as u8, n);
    assert!(ioport_grant_in(tid, "1016.1", CapPerms::RW, 1024, reserved).is_none(), "COM1's data port");
    crate::assert_recorded(records(tid), vec![refused([0x3F8, 0x3F8, 0x3F8])], "COM1's refusal");
    assert!(ioport_grant_in(tid, "1008.16", CapPerms::RW, 1024, reserved).is_none(), "a range over COM1");
    assert!(ioport_grant_in(tid, "64.4", CapPerms::RW, 1024, reserved).is_none(), "the PIT with channel 0");
    let all = vec![refused([0x3F8, 0x3F8, 0x3F8]), refused([0x3F0, 0x3FF, 0x3F8]), refused([0x40, 0x43, 0x40])];
    crate::assert_recorded(records(tid), all.clone(), "the three refusals");
    // The positive controls: no kernel port in the range, a grant and no record.
    for spec in ["66.2", "97.1", "160.1", "1000.8"] {
        assert!(ioport_grant_in(tid, spec, CapPerms::RW, 1024, reserved).is_some(), "{spec}");
    }
    // A target the minter refuses first is not a kernel-port refusal.
    assert!(ioport_grant_in(tid, "1016.1", CapPerms::READ, 1024, reserved).is_none());
    assert!(ioport_grant_in(tid, "1020.8", CapPerms::RW, 1024, reserved).is_none());
    crate::assert_recorded(records(tid), all.clone(), "no record but the kernel-port refusals");
    // The seed arm reaches the minter (the same task: the pool is small):
    // on this build's port space (the host suite's .config, 0 off x86_64)
    // a grant mints exactly when the space holds the range.
    let got = seed_one_cap(tid, CapKind::Device, CapPerms::RW, "ioport.97.1");
    assert_eq!(got.is_some(), azos_arch_api::ioport::PORTS > 0x61, "{got:?}");
    assert!(seed_one_cap(tid, CapKind::Device, CapPerms::RW, "ioport.65535.2").is_none());
    crate::assert_recorded(records(tid), all, "the seed arm wrote no kernel-port record");
}

/// `abitest`'s child asks for one port that no DMA page register and no kernel driver holds, so the check of ring-3 port I/O
/// can pass, and for one DMA page register, which is refused while no IOMMU confines what it aims.
///
/// **Canary.** `ioport-master-canary`: 0x80 is granted with no policy.
#[cfg(feature = "ipc-endpoint-canary")]
#[test]
fn child_ports_free_and_refused() {
    use crate::ioport_cap::ioport_grant_in;
    let _g = crate::harness::serial();
    crate::mmio_cap::set_writable_master_policy(|_| false);
    let row = azos_topology::builder::test_rows::TEST_ROWS.iter().find(|r| r.image == b"ABICHILD.ELF").expect("the child's row");
    let asked: Vec<_> = row.gated.iter().filter_map(|g| g.cap.target.as_str().strip_prefix("ioport.")).collect();
    assert_eq!(asked, ["768.1", "128.1"], "the ports abichild opens");
    let tid = fresh_tid();
    let mints = |spec: &str| ioport_grant_in(tid, spec, CapPerms::RW, 1024, |_, _| None).is_some();
    assert!(mints(asked[0]), "the free port");
    assert!(!mints(asked[1]), "the DMA page register");
}
