// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The network grant of a row: what it spells, what it mints, and that it stays.

use azos_abi::cap::{targets::Net, ty, CapKind, CapPerms};
use azos_abi::invoke::{NET_CONNECT, NET_DGRAM, NET_GETIP, NET_LISTEN};
use azos_topology::neverallow::{self, Env, RULES};
use azos_topology::parser::NET_GRANT_MINOR;
use azos_topology::{CapSpec, MaybeStr, ParseError, Topology};

use crate::cap::{Cap, CapError};
use crate::cap_seed::seed_one_cap;
use crate::cap_store;
use crate::topo_rows::{parse_with, round_trip, SCHED};

fn parse(minor: u16, grant: &str) -> (Box<Topology<'static>>, Result<(), ParseError>) {
    let text = format!("format = \"1.{minor}\"\n[task.NETS.ELF]\nclass = \"best_effort\"\npriority = 20\ncaps = [{grant}]\n");
    parse_with(SCHED, Box::leak(text.into_boxed_str()))
}

/// The grant is read and written back; a word it does not have, a right past read and write, `transfer`, and a file older than
/// the kind are refused.
#[test]
fn net_grant_is_spelled_whole() {
    let row = |target: &str, more: &str| parse(NET_GRANT_MINOR, &format!("{{ kind = \"net\", target = \"{target}\"{more} }}")).1;
    let (t, r) = parse(NET_GRANT_MINOR, "{ kind = \"net\", target = \"connect+dgram\", perm = \"rw\" }");
    assert_eq!(r, Ok(()));
    assert_eq!(round_trip(&t), None, "the emitter writes the grant back");
    for good in ["listen:22", "listen:22>10.0.0.0/8", "connect>[fd00::]/8:443", "dgram:319-320>224.0.1.129:319-320+connect>*:53"] {
        assert_eq!(row(good, ", perm = \"rw\""), Ok(()), "{good:?}");
    }
    for bad in ["", "raw", "connect+raw", "connect+connect", "connect+", "CONNECT", "connect,listen", "all"] {
        assert_eq!(row(bad, ", perm = \"rw\""), Err(ParseError::BadValue), "{bad:?}");
    }
    for perm in ["", ", perm = \"r\"", ", perm = \"rwd\"", ", perm = \"rwt\"", ", perm = \"rw\", transfer = true"] {
        assert_eq!(row("listen", perm), Err(ParseError::BadValue), "{perm:?}");
    }
    let old = parse(NET_GRANT_MINOR - 1, "{ kind = \"net\", target = \"listen\", perm = \"rw\" }").1;
    assert_eq!(old, Err(ParseError::UnknownEnumValue));
}

/// Each word opens its constructor and no other; the raw class is opened by none. Mutant `net-raw-default`.
#[test]
fn net_grant_opens_only_named() {
    let _g = crate::harness::serial();
    let ops = [("connect", NET_CONNECT), ("listen", NET_LISTEN), ("dgram", NET_DGRAM)];
    let raw = azos_abi::invoke::op(CapKind::Net, azos_abi::registry::op_class::net::RAW, 1);
    for (word, own) in ops {
        let tid = crate::cap_seed_bridge_tests::fresh_tid();
        let h = seed_one_cap(tid, CapKind::Net, CapPerms::RW, word).expect("minted");
        assert_eq!(h.kind(), ty::NET.raw());
        let ask = |op| cap_store::with_table(tid, |t| t.get_op(Cap::<Net>::from_raw(h), CapPerms::WRITE, op)).unwrap();
        for (_, op) in ops {
            assert_eq!(ask(op), if op == own { Ok(0) } else { Err(CapError::MissingPerms) }, "{word}: op {op:#x}");
        }
        assert_eq!(ask(raw), Err(CapError::MissingPerms), "{word}: raw");
        assert_eq!(ask(NET_GETIP), Ok(0), "{word}: the address");
    }
}

/// A limited grant carries its scope: rows with the same limit share one number, and an op that names an address is refused by a
/// resolve that does not hold it to the scope. Mutant `net-scope-unasked`.
#[test]
fn limited_grant_carries_its_scope() {
    use azos_abi::net::SockAddr;
    let _g = crate::harness::serial();
    let scoped = |target: &str| {
        let tid = crate::cap_seed_bridge_tests::fresh_tid();
        let h = seed_one_cap(tid, CapKind::Net, CapPerms::RW, target).expect("minted");
        let of = |op| cap_store::get_op_scoped(tid, Cap::<Net>::from_raw(h), CapPerms::WRITE, op).unwrap().map(|r| r.1);
        let plain = cap_store::with_table(tid, |t| t.get_op(Cap::<Net>::from_raw(h), CapPerms::WRITE, NET_CONNECT)).unwrap();
        (of(NET_CONNECT).expect("scoped"), plain)
    };
    let (home, plain) = scoped("connect>10.0.0.0/8:443+listen:22");
    assert_eq!(plain, Err(CapError::MissingPerms), "a dial nobody held to the scope");
    assert!(home.dials(&SockAddr::v4([10, 1, 2, 3], 443)) && home.listens(22));
    assert!(!home.dials(&SockAddr::v4([11, 1, 2, 3], 443)) && !home.dials(&SockAddr::v4([10, 1, 2, 3], 80)) && !home.listens(23));
    assert_eq!(scoped("listen:22+connect>10.0.0.0/8:443").0.limits(), home.limits(), "the same limits are one scope");
    assert_ne!(scoped("connect>10.0.0.0/8:444+listen:22").0.limits(), home.limits());
    let (free, plain) = scoped("connect");
    assert_eq!((free.limits(), plain), (cap_store::net_scope::Under::NONE, Ok(0)), "no limit, nothing to hold");
}

/// The authority stays in the row: it is minted without `DUP` and `TRANSFER`, a row asking for them mints nothing, and no
/// topology with such a row is admitted. Mutants `net-grant-delegable` and `net-grant-leaves`.
#[test]
fn net_grant_never_leaves() {
    let _g = crate::harness::serial();
    let (a, b) = (crate::cap_seed_bridge_tests::fresh_tid(), crate::cap_seed_bridge_tests::fresh_tid());
    let h = seed_one_cap(a, CapKind::Net, CapPerms::RW, "connect").expect("minted");
    assert!(cap_store::move_cap(a, b, h, None).is_err(), "moved");
    assert!(cap_store::derive_copy(a, h, CapPerms::RW, 0, &crate::cap::Caveats::NONE, None).is_err(), "copied");
    for more in [CapPerms::DUP, CapPerms::TRANSFER, CapPerms::DELEGATE] {
        assert_eq!(seed_one_cap(a, CapKind::Net, CapPerms::RW.union(more), "connect"), None, "{more:?}");
        let grant = CapSpec { kind: CapKind::Net, perms: CapPerms::RW.union(more), target: MaybeStr::from_bytes(b"connect"), ..CapSpec::empty() };
        let mut t = Box::new(Topology::empty());
        t.push_task(MaybeStr::from_bytes(b"NETS.ELF"), MaybeStr::from_bytes(b"best_effort"), 20, &[grant]).expect("a row");
        let refusal = neverallow::check_always(&t, &Env { desktop: false, certifiable: false }).expect_err("admitted");
        assert_eq!(RULES[refusal.rule as usize].id, "net-grant-stays");
    }
}

/// Which rows of the built-in topology have a network, and for what. A row that is not here has none, and a new one is added here with
/// its reason. Mutant `net-row-listens`.
#[test]
fn network_rows_are_listed() {
    use azos_topology::builder::AUTORUN_NET;
    let fetch = if azos_limits::PKG_FETCH_TFTP { "connect+dgram" } else { "connect" };
    let (ssh, link) = (format!("listen:{}", azos_limits::SSHD_PORT), format!("dgram:{}", azos_limits::RPC_UDP_PORT));
    let listed = [
        ("PKGD.ELF", fetch, "a fetch dials its source"),
        ("RPCSRV.ELF", link.as_str(), "the link to the peer, on its one port"),
        ("RPCQUIC.ELF", "dgram", "the relay of that link"),
        ("ZENOHD.ELF", "connect", "the router"),
        ("MCPD.ELF", "connect", "the client over the link"),
        ("SSHD.ELF", ssh.as_str(), "the login port; it dials nobody"),
        ("PTPD.ELF", "dgram:319-320>224.0.1.129:319-320", "the event and general ports, sending to the group alone"),
        ("NTPD.ELF", "dgram", "the one port its requests leave from"),
        ("ABICHILD.ELF", "dgram", "the other end of the UDP checks"),
        ("NTFILES.ELF", "connect>*:7340-7342+listen:7340-7341", "the stream checks dial the node itself, on their ports alone"),
    ];
    let t = azos_topology::default_minimal();
    for row in t.tasks() {
        let name = row.name.as_str();
        let held: Vec<_> = t.caps_of(row).iter().filter(|c| c.kind == CapKind::Net).map(|c| c.target.as_str()).collect();
        let want = match name {
            "autorun" => AUTORUN_NET.map(|c| c.target.as_str()),
            "PTPD.ELF" if azos_limits::PTPD_NIC_QUEUE != 0 || !azos_limits::PTPD_NIC_PATH.is_empty() => None,
            _ => listed.iter().find(|l| l.0 == name).map(|l| l.1),
        };
        assert_eq!(held, want.into_iter().collect::<Vec<_>>(), "{name}");
    }
}

#[cfg(feature = "captest-row")]
#[test]
fn captest_has_no_network() {
    let t = azos_topology::default_minimal();
    for name in ["autorun", "CAPTEST.ELF"] {
        let row = t.tasks().iter().find(|r| r.name.as_str() == name).unwrap();
        assert!(t.caps_of(row).iter().all(|c| c.kind != CapKind::Net), "{name}");
    }
}
