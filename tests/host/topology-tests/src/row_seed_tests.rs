// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `crates/core/syscall/src/row_seed.rs`, the real file, over the real table and minters: what a spawn, the autorun loader and a
//! Linux `execve` mint for a row, and what an `execve` with inherited descriptors keeps of the row it leaves.

use azos_abi::cap::{ty, CapHandle, CapPerms, CapType, CAP_NULL};
use azos_topology::Topology;

use crate::cap::{targets, MAX_CAPS_PER_TASK};
use crate::cap_seed::SeedOutcome;
use crate::cap_store;
use crate::row_seed::{any_shadow, fits, in_session, reseat, seed, sound_withheld, Grant, Kept, Seeded};
use azos_sched::domain::LoginOrigin;

const ROWS: &[u8] = b"format = 1\n\
[task.OLD.ELF]\ncaps = [ { kind = \"endpoint\", target = \"endpoint.old\", perm = \"w\" } ]\n\
[task.NEW.ELF]\nimports = [\"term\"]\ncaps = [\n  { kind = \"endpoint\", target = \"endpoint.new_a\", perm = \"w\" },\n  { kind = \"endpoint\", target = \"endpoint.new_b\", perm = \"w\" },\n]\n\
[task.SHADOW.ELF]\nshadow = true\ncaps = [ { kind = \"endpoint\", target = \"endpoint.new_a\", perm = \"w\" } ]\n\
[task.HOSTED.ELF]\ncaps = [\n  { kind = \"endpoint\", target = \"entropy\", perm = \"r\" },\n  { kind = \"endpoint\", target = \"endpoint.packages\", perm = \"w\" },\n]\n\
[task.TOOLBOX.ELF]\ncaps = [\n  { kind = \"endpoint\", target = \"endpoint.audio\", perm = \"w\" },\n  { kind = \"endpoint\", target = \"sound.0\", perm = \"rw\" },\n  { kind = \"endpoint\", target = \"endpoint.new_a\", perm = \"w\" },\n]\n\
[task.PLAYER.ELF]\ncaps = [ { kind = \"endpoint\", target = \"endpoint.audio\", perm = \"w\" } ]\n";
const OLD: usize = 0;
const NEW: usize = 1;
const SHADOW: usize = 2;
const HOSTED: usize = 3;
const TOOLBOX: usize = 4;
const PLAYER: usize = 5;
/// What `NEW.ELF` mints: two endpoints, the name service and the console.
const NEW_GRANTS: usize = 4;

/// The rows and a task `n` with an empty table, in a pool slot no counter of this suite reaches. The caller holds the serial lock.
fn scene(n: u32) -> (Box<Topology<'static>>, u32) {
    crate::endpoint::__endpoint_reset_for_tests();
    let mut topo = Box::new(Topology::empty());
    azos_topology::parse_caps(ROWS, &mut topo).expect("the rows parse");
    let tid = 60_000 + n;
    azos_sched::shim_bind(tid, azos_sched::task::MAX_TASKS - 1);
    cap_store::reset(tid);
    (topo, tid)
}

fn held(tid: u32) -> Vec<(CapHandle, CapType, u32)> {
    let mut all = vec![(CAP_NULL, CapPerms::NONE, 0); MAX_CAPS_PER_TASK];
    let n = cap_store::with_table(tid, |t| t.scan(0, &mut all, |_| true).0).unwrap_or(0);
    all[..n].iter().map(|&(h, _, res)| (h, CapType::from_raw(h.kind()).unwrap(), res)).collect()
}

fn kinds(tid: u32) -> Vec<(CapType, u32)> {
    held(tid).into_iter().map(|(_, kind, res)| (kind, res)).collect()
}

fn quiet(_: Grant<'_>, _: Option<SeedOutcome>) {}

const NOBODY: (u64, LoginOrigin) = (0, LoginOrigin::Unproven);

/// Mutants `exec-old-caps-kept`, `exec-pipes-dropped`, `exec-seeds-before-stop`.
#[test]
fn exec_keeps_inherited_only() {
    let _g = crate::harness::serial();
    let (topo, tid) = scene(1);
    assert!(seed(&topo, tid, OLD, false, None, quiet).whole().is_ok());
    cap_store::grant::<targets::Shm>(tid, CapPerms::RW, 7).unwrap();
    cap_store::grant::<targets::Shm>(tid, CapPerms::RW, 8).unwrap();
    cap_store::grant::<targets::File>(tid, CapPerms::RW, 3).unwrap();
    cap_store::grant::<targets::File>(tid, CapPerms::RW, crate::file_cap::TREE_RESOURCE_BASE).unwrap();
    let before = held(tid).len();

    let mut between = Vec::new();
    let (gone, seeded) = reseat(&topo, tid, NEW, &Kept { pipes: &[7] }, || between = kinds(tid), quiet);
    assert_eq!(between, [(ty::SHM, 7), (ty::FILE, 3)], "the old row's go before anything of the new one comes");
    assert_eq!(gone, before - 2);
    assert_eq!(seeded.whole(), Ok((NEW_GRANTS as u32, 0)));
    let now = kinds(tid);
    assert_eq!(now.len(), 2 + NEW_GRANTS);
    assert!(now.contains(&(ty::SHM, 7)) && now.contains(&(ty::FILE, 3)));
}

/// An image never runs with fewer capabilities than its row gives: known before the exec commits, and told after it if not.
/// Mutants `exec-room-not-asked`, `short-seed-runs`.
#[test]
fn full_table_refuses_the_row() {
    let _g = crate::harness::serial();
    let (topo, tid) = scene(2);
    let mut files = 0;
    while cap_store::grant::<targets::File>(tid, CapPerms::READ, files).is_some() {
        files += 1;
    }
    let none = Kept { pipes: &[] };
    for free in 0..NEW_GRANTS as u32 {
        assert_eq!(cap_store::with_table(tid, |t| t.free_slots()), Some(free as usize));
        assert!(!fits(&topo, tid, NEW, &none), "{free} slots");
        let (_, seeded) = reseat(&topo, tid, NEW, &none, || {}, quiet);
        assert_eq!(seeded, Seeded::NoRoom { minted: free });
        assert_eq!(seeded.whole(), Err(seeded), "the image does not run");
        cap_store::with_table(tid, |t| t.delete_where(|kind, res| kind != ty::FILE || res == free));
    }
    assert!(fits(&topo, tid, NEW, &none));
    assert!(reseat(&topo, tid, NEW, &none, || {}, quiet).1.whole().is_ok());
    // What the exec drops makes room too.
    let (topo, tid) = scene(3);
    while cap_store::grant::<targets::Shm>(tid, CapPerms::RW, 9).is_some() {}
    assert!(fits(&topo, tid, NEW, &none));
    assert!(!fits(&topo, tid, NEW, &Kept { pipes: &[9] }), "every one is an inherited pipe's");
    assert!(!fits(&topo, tid, topo.tasks().len(), &none), "no such row");
}

/// What an exec would free counts as room, a capability whose time is over too. Mutant `exec-void-caps-uncounted`.
#[test]
fn expired_caps_make_room() {
    let _g = crate::harness::serial();
    let (topo, tid) = scene(9);
    let over = crate::cap::Warrant { expiry_ns: 1, ..crate::cap::Warrant::ROOT };
    let full = |t: &crate::cap::CapTable| while t.grant_warranted(ty::PORT, CapPerms::READ, 0, crate::cap::CapExt::NONE, over).is_some() {};
    cap_store::with_table(tid, full).unwrap();
    assert!(held(tid).is_empty(), "precondition: every one is over");
    assert_eq!(cap_store::with_table(tid, |t| t.free_slots()), Some(0));
    let none = Kept { pipes: &[] };
    assert!(fits(&topo, tid, NEW, &none));
    assert!(reseat(&topo, tid, NEW, &none, || {}, quiet).1.whole().is_ok());
}

/// A charge another Domain is refused while a row is seeded says nothing of the row's room; one of its own Domain does.
/// Mutants `seed-reads-every-refusal`, `seed-without-table-declines`.
#[test]
fn foreign_refusal_is_no_shortage() {
    use crate::cap_seed::{seed_with_room_check, Seeding};
    use crate::cap_store::{domain_key_of, kmem_charge, kmem_fake, KMEM_PORT};
    let _g = crate::harness::serial();
    let (_, tid) = scene(10);
    let other = 60_100;
    azos_sched::shim_bind(other, azos_sched::task::MAX_TASKS - 2);
    cap_store::reset(other);
    assert!(cap_store::with_table(tid, |t| t.has_free_slot()).unwrap());
    kmem_fake::install();
    let keys = [domain_key_of(tid), domain_key_of(other)];
    keys.iter().for_each(|&k| kmem_fake::set_limit(k, 1));
    let meanwhile = |key| {
        seed_with_room_check(tid, || {
            assert!(!kmem_charge(key, KMEM_PORT, 2), "precondition: the charge is refused");
            SeedOutcome::Refused
        })
    };
    let said = [meanwhile(keys[1]), meanwhile(keys[0])];
    keys.into_iter().for_each(kmem_fake::forget);
    assert_eq!(said, [Seeding::Outcome(SeedOutcome::Refused), Seeding::NoRoom]);
    assert_eq!(seed_with_room_check(60_200, || SeedOutcome::Refused), Seeding::NoRoom, "no table at all");
}

/// Mutants `exec-shadow-entered`, `shadow-table-strong`, `autorun-shadow-image-strong`.
#[test]
fn shadow_row_starts_empty() {
    let _g = crate::harness::serial();
    let (topo, tid) = scene(4);
    assert!(any_shadow(&topo, &["OLD.ELF", "SHADOW.ELF"]) && any_shadow(&topo, &["SHADOW.ELF", "OLD.ELF"]));
    assert!(!any_shadow(&topo, &["OLD.ELF", "NEW.ELF", "NONE.ELF"]));
    let weak_ones = |tid: u32| {
        let all = held(tid);
        let weak = |h| cap_store::with_table(tid, |t| t.warrant_of(h).is_some_and(|w| w.is_weak())).unwrap();
        (all.iter().filter(|(h, ..)| weak(*h)).count(), all.len())
    };
    assert!(seed(&topo, tid, NEW, false, None, quiet).whole().is_ok());
    assert_eq!(weak_ones(tid), (0, NEW_GRANTS));
    assert_eq!(seed(&topo, tid, SHADOW, false, None, quiet), Seeded::NoRoom { minted: 0 }, "a table in use is not marked, nor seeded strong");
    for (n, row, weak) in [(5, SHADOW, false), (6, NEW, true)] {
        let (topo, tid) = scene(n);
        assert!(seed(&topo, tid, row, weak, None, quiet).whole().is_ok());
        let (weak, all) = weak_ones(tid);
        assert!(all >= 2 && weak == all, "row {row}: {weak} of {all} grants are weak");
    }
}

/// The autorun loader's row names no image: an endpoint the kernel hosts goes only to a profile that lists it. The installer reads
/// the `ota` ceiling of the row off the badge. Mutants `autorun-iface-not-withheld`, `row-grant-unbadged`.
#[test]
fn hosted_grant_needs_the_profile() {
    let _g = crate::harness::serial();
    for (n, ifaces, minted) in [(7, &[][..], false), (8, &[azos_devif::key::ENTROPY][..], true)] {
        let (topo, tid) = scene(n);
        let mut told = Vec::new();
        let seeded = seed(&topo, tid, HOSTED, false, Some(ifaces), |grant, outcome| {
            if let Grant::Row(cap) = grant {
                told.push((cap.target.as_str().to_string(), outcome.is_some()));
            }
        });
        assert_eq!(told, [("entropy".to_string(), minted), ("endpoint.packages".to_string(), true)]);
        assert_eq!(seeded.whole(), Ok((2 + u32::from(minted), u32::from(!minted))), "the installer's, the console's and the listed one");
        let row = &topo.tasks()[HOSTED];
        let level = topo.effect_ceiling(row.class_name.as_bytes(), azos_topology::EffectKind::Ota) as u8;
        let badges: Vec<_> = held(tid).iter().filter_map(|&(h, ..)| cap_store::with_table(tid, |t| t.ext_of(h).map(|e| e.badge)).flatten()).collect();
        assert!(badges.contains(&azos_common::envelope::ota_badge(level)), "{badges:?}");
    }
}

#[test]
fn seeded_row_sets_poller_permit() {
    let _g = crate::harness::serial();
    let (mut topo, tid) = scene(11);
    assert!(topo.set_last_task_sqpoll_idle_ms(37));
    for (row, want) in [(PLAYER, 37), (OLD, 0)] {
        assert!(seed(&topo, tid, row, false, None, quiet).whole().is_ok());
        assert_eq!(crate::ioring_sqpoll::PERMIT.with(|p| p.take()), Some((tid, want)));
    }
}

/// The targets of the row's grants that `tid` got, with user `owner` logged in where it runs, known as `origin` says.
fn given(topo: &Topology<'_>, tid: u32, row: usize, (owner, origin): (u64, LoginOrigin)) -> Vec<String> {
    assert!(azos_sched::domain::begin_login(azos_sched::domain_of_tid(tid), owner, origin));
    let mut given = Vec::new();
    let seeded = seed(topo, tid, row, false, None, |grant, outcome| {
        if let (Grant::Row(cap), Some(SeedOutcome::Minted(_))) = (grant, outcome) {
            given.push(cap.target.as_str().to_string());
        }
    });
    assert!(seeded.whole().is_ok(), "{seeded:?}");
    given
}

/// On a locked console the tools' sound, by the server or the device, is asked of who logged in; no other row's, and no other grant.
/// Mutants `session-sound-nobody-asked`, `session-sound-of-any-row`, `session-sound-any-grant`.
#[test]
fn locked_console_sound_asks_who() {
    let _g = crate::harness::serial();
    let (topo, _) = scene(12);
    let withheld = |locked, row: usize, logged_in| -> Vec<&str> {
        let task = &topo.tasks()[row];
        topo.caps_of(task).iter().filter(|c| sound_withheld(locked, task, c, || logged_in)).map(|c| c.target.as_str()).collect()
    };
    assert_eq!(withheld(true, TOOLBOX, false), ["endpoint.audio", "sound.0"]);
    assert!(withheld(true, TOOLBOX, true).is_empty());
    assert!(withheld(false, TOOLBOX, false).is_empty(), "no lockdown: the row decides alone");
    assert!(withheld(true, PLAYER, false).is_empty(), "a program the topology lets play");
}

/// A program takes sound at its start from the session it starts in: none before the login, none after the logout, none in a
/// session over SSH.
/// Mutants `session-sound-lock-unread`, `session-sound-owner-unread`.
// covers: CONFIG_CONSOLE_LOGIN_SOUND test
#[test]
fn seeded_sound_follows_the_session() {
    let _g = crate::harness::serial();
    let all: &[&str] = &["endpoint.audio", "sound.0", "endpoint.new_a"];
    let nobody = if azos_limits::CONSOLE_LOCKDOWN { &all[2..] } else { all };
    for (n, login) in [(13, NOBODY), (14, (7, LoginOrigin::Console)), (15, NOBODY), (19, (7, LoginOrigin::Ssh))] {
        let (topo, tid) = scene(n);
        assert!(!in_session(tid), "a program of the same slot leaves no session behind");
        let got = given(&topo, tid, TOOLBOX, login);
        assert_eq!(in_session(tid), login.1 == LoginOrigin::Console);
        assert_eq!(got, if in_session(tid) { all } else { nobody }, "{login:?}");
    }
}

/// The built-in row of the shell tools: a person who logged in plays, with nobody logged in it does not, and nobody records.
/// Run on the three desktop cells, and on one with `CONSOLE_LOGIN_SOUND` off, where nobody plays.
/// What it reads is broken by the mutants of the two tests above.
#[test]
fn desktop_sound_needs_a_login() {
    let _g = crate::harness::serial();
    let topo = azos_topology::builder::default_minimal();
    host_needs!(crate::optional_row(&topo, b"TOOLBOX.ELF", azos_limits::USERSPACE_TOOLBOX).is_some(), "CONFIG_USERSPACE_TOOLBOX=y");
    let tb = crate::shipped_row(&topo, b"TOOLBOX.ELF");
    let row = topo.tasks().iter().position(|t| t.name == tb.name).unwrap();
    let locked = azos_limits::CONSOLE_LOCKDOWN;
    let declared = azos_topology::builder::AUDIOD_ROW && (!locked || azos_limits::CONSOLE_LOGIN_SOUND);
    for (n, login) in [(16, NOBODY), (17, (7, LoginOrigin::Console)), (18, NOBODY), (20, (7, LoginOrigin::Ssh))] {
        let (_, tid) = scene(n);
        let plays = given(&topo, tid, row, login).iter().any(|t| t == "endpoint.audio");
        assert_eq!(plays, declared && (!locked || login.1 == LoginOrigin::Console), "{login:?}");
    }
    if azos_limits::CONSOLE_LOGIN_SOUND {
        let records = |e: &azos_topology::EnvelopeSpec<'_>| {
            e.kind == azos_topology::EffectKind::Mic && e.class == tb.class_name && e.level != azos_topology::Envelope::Contained
        };
        assert!(!topo.envelopes().iter().any(records), "the right to play is not the microphone");
    }
}
