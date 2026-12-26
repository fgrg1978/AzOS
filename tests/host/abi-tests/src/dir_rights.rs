// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The classes of a directory capability and what an open asks of them.

use azos_abi::fs::OpenFlags;

/// **What an open asks of the directory.** Canary-like rows: a cut and a write anywhere change bytes, a write at the end adds,
/// and a name that has to be free asks for nothing of a file that is not there.
#[test]
fn open_asks_for_its_classes() {
    use azos_abi::cap::DirRights as D;
    use OpenFlags as F;
    for (f, want) in [
        (F::READ, D::READ),
        (F::WRITE, D::MODIFY),
        (F::READ_WRITE, D::READ | D::MODIFY),
        (F::WRITE | F::APPEND, D::APPEND),
        (F::WRITE | F::APPEND | F::TRUNCATE, D::MODIFY),
        (F::WRITE | F::CREATE, D::MODIFY | D::CREATE),
        (F::WRITE | F::APPEND | F::CREATE, D::APPEND | D::CREATE),
        (F::READ | F::TRUNCATE, D::READ | D::MODIFY),
        (F::WRITE | F::CREATE | F::NEW, D::CREATE),
        (F::READ_WRITE | F::CREATE | F::NEW | F::TRUNCATE, D::READ | D::CREATE),
    ] {
        assert_eq!(f.needs(), Some(want), "{f:?}");
    }
    assert_eq!((F::WRITE | F::NEW).needs(), None, "a name to be free, and nothing to make");
}

/// **The classes of a directory.** The word round trips, a bit that names none is refused, the two halves a slot stores join
/// again, and to modify covers to add, never the other way.
#[test]
fn dir_rights_word_and_halves() {
    use azos_abi::cap::{DirRights as D, DIR_LETTERS};
    for w in 0..=u64::from(u16::MAX) {
        match D::from_bits(w) {
            Some(r) => {
                assert_eq!(u64::from(r.bits()), w);
                assert_eq!(D::from_parts(r.perms(), r.above()), r);
            }
            None => assert_ne!(w & !u64::from(D::ALL.bits()), 0, "{w:#x}"),
        }
    }
    assert_eq!(D::from_bits(1 << 16 | 1), None);
    assert!(D::MODIFY.allows(D::APPEND) && !D::APPEND.allows(D::MODIFY));
    for (_, one) in DIR_LETTERS {
        assert!(D::ALL.allows(one) && !D::ALL.without(one).without(D::MODIFY).allows(one), "{one:?}");
    }
    assert!(!D::VIEW.changes() && !D::LEND.changes() && !D::WORK.allows(D::LEND));
    let lent = azos_abi::ushell::Move::handle(azos_abi::ushell::Role::Dir, 9).with_dir_rights(D::ALL);
    assert_eq!(lent.dir_rights(), Some(D::ALL));
    assert_eq!(format!("{:?} {:?}", D::ALL, D::NONE), "lracwdt -");
}

/// **A directory entry says which words it speaks.** One of minor 0 has no flag and keeps its meaning: `READ` looks and reads, `WRITE`
/// makes every change, and neither lends on. One that names classes carries a flag minor 0 did not know, so its kernel refuses the
/// entry whole and never gives the names with `READ` alone. Mutants `dir-old-word-as-classes`, `dir-classes-unsaid`, `dir-classes-any-role`.
#[test]
fn older_dir_entry_keeps_meaning() {
    use azos_abi::cap::{CapPerms, DirRights};
    use azos_abi::ushell::*;
    const MINOR_0_FLAGS: u8 = MOVE_F_OFFER | MOVE_F_SAME_RIGHTS;
    let take = |m: Move, minor: u16| {
        let fixed = SpawnReq { version: azos_abi::version::Header::new(SPAWN_REQ_MAJOR, minor, 0), ..SpawnReq::default() }.fixed_len();
        let version = azos_abi::version::Header::new(SPAWN_REQ_MAJOR, minor, fixed + core::mem::size_of::<Move>());
        let r = SpawnReq { version, nmoves: 1, ..SpawnReq::default() };
        r.check_shape(&[m], b"", b"", 1, 0).map(|()| m.dir_rights())
    };
    let base = Move::handle(Role::Dir, 9);
    for (perms, means) in [(CapPerms::READ, DirRights::VIEW), (CapPerms::WRITE, DirRights::CHANGES), (CapPerms::RW, DirRights::WORK)] {
        let old = base.with_perms(perms);
        assert_eq!(old.mflags & !MINOR_0_FLAGS, 0);
        assert_eq!(take(old, 0), Ok(Some(means)), "{perms:?}");
        assert_eq!(base.with_dir_rights(DirRights::ALL).with_perms(perms), old, "the last word given is the one that speaks");
    }
    for bits in [CapPerms::READ.bits() as u16 | CapPerms::TRANSFER.bits() as u16, DirRights::VIEW.bits(), DirRights::ALL.bits()] {
        assert!(take(Move { perms: bits, ..base.with_perms(CapPerms::READ) }, 0).is_err(), "{bits:#x} was refused by minor 0");
    }
    for rights in [DirRights::READ, DirRights::MODIFY, DirRights::VIEW, DirRights::ALL] {
        let new = base.with_dir_rights(rights);
        assert_ne!(new.mflags & !MINOR_0_FLAGS, 0, "{rights:?} passes for a word of minor 0");
        assert_eq!(take(new, SPAWN_REQ_MINOR), Ok(Some(rights)));
    }
    let file = Move { mflags: MOVE_F_DIR_CLASSES, ..Move::handle(Role::In, 9).with_perms(CapPerms::READ) };
    assert!(take(file, SPAWN_REQ_MINOR).is_err(), "only a directory has classes");
    assert!(take(Move { mflags: 8, ..base.with_perms(CapPerms::READ) }, SPAWN_REQ_MINOR + 1).is_err(), "a flag of a later minor");
}
