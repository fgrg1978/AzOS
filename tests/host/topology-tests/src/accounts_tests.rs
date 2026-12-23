// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::accounts::{floor_sector, Accounts, Record, Refused, MAX_HELD, RECORD_AT, RECORD_END};
use azos_topology::device_record::topo_floor_decode;
use azos_topology::{ErasedLogin, LoginSpec, MaybeStr};

fn row(id: u32, name: &str) -> LoginSpec<'_> {
    LoginSpec { name: MaybeStr::from_bytes(name.as_bytes()), id, ..LoginSpec::empty() }
}

fn gone(id: u32, name: &str) -> ErasedLogin<'_> {
    ErasedLogin { name: MaybeStr::from_bytes(name.as_bytes()), id }
}

/// Settle `rows` with secrets `[tag; 32]`, `[tag + 1; 32]`, ...; why each row was refused.
fn settle(a: &mut Accounts, rows: &[LoginSpec<'_>], tag: u8) -> Vec<Option<Refused>> {
    let mut n = tag;
    let s = a.settle(rows, |out| {
        *out = [n; 32];
        n += 1;
        true
    });
    s.refused[..rows.len()].to_vec()
}

fn read_back(a: &Accounts) -> Accounts {
    let mut sector = [0u8; 512];
    a.encode(&mut sector);
    match Accounts::decode(&sector) {
        Record::Whole(b) => b,
        _ => panic!("the record does not read back"),
    }
}

#[test]
fn accounts_survive_the_medium() {
    let mut a = Accounts::new();
    assert_eq!(settle(&mut a, &[row(5, "alice"), row(3, "bob")], 1), [None, None], "ids of one topology come in any order");
    let mut b = read_back(&a);
    assert_eq!((b.last_id(), b.secret(5), b.secret(3)), (5, Some(&[1; 32]), Some(&[2; 32])));
    assert!(b.holds(5, &row(5, "alice").padded_name()) && !b.holds(5, &row(5, "bob").padded_name()));
    let again = b.settle(&[row(3, "bob")], |_| panic!("a known account draws nothing"));
    assert!(!again.changed && again.refused.iter().all(|r| r.is_none()));
    assert_eq!(b.secret(5), Some(&[1; 32]), "a removed row leaves the entry");
}

/// **Canary.** `account-id-reuse-canary`: mallory is account 5 and has alice's secret.
#[test]
fn known_id_needs_same_name() {
    let mut a = Accounts::new();
    settle(&mut a, &[row(5, "alice")], 1);
    assert_eq!(settle(&mut a, &[row(5, "mallory")], 9), [Some(Refused::OtherName)]);
    assert_eq!(settle(&mut a, &[row(4, "mallory")], 9), [Some(Refused::OldId)], "below the highest id given");
    assert_eq!(a.secret(5), Some(&[1; 32]));
    assert_eq!(settle(&mut a, &[row(6, "mallory")], 9), [None]);
}

/// **Canary.** `account-erase-skip-canary`: the secret is still in the sector.
#[test]
fn erased_account_leaves_no_secret() {
    let mut a = Accounts::new();
    settle(&mut a, &[row(1, "alice"), row(2, "bob")], 0xA1);
    let mut sector = [0u8; 512];
    a.encode(&mut sector);
    assert!(sector.windows(32).any(|w| w == [0xA1; 32]));
    assert_eq!(a.erase(&[gone(1, "bob"), gone(9, "alice")]), 0, "the id and the name must be one account's");
    assert_eq!(a.erase(&[gone(1, "alice")]), 1);
    a.encode(&mut sector);
    assert!(!sector.windows(32).any(|w| w == [0xA1; 32]), "the secret is off the medium");
    assert_eq!((a.secret(1), a.secret(2)), (None, Some(&[0xA2; 32])));
    // The id stays used, for the same name too.
    let mut b = read_back(&a);
    assert_eq!(settle(&mut b, &[row(1, "alice")], 9), [Some(Refused::OldId)]);
    assert_eq!(b.erase(&[gone(1, "alice")]), 0, "once");
}

/// The boot takes an erased account out of reach and leaves its secret on the medium, also when it writes a new account beside it;
/// what a confirmed boot does then takes it off. A record that was not written gives no new account.
///
/// Mutants `account-erased-at-boot`, `account-used-unwritten`.
#[test]
fn erase_waits_for_the_confirmation() {
    let mut old = Accounts::new();
    settle(&mut old, &[row(1, "alice"), row(2, "bob")], 0xA1);
    let mut medium = [0u8; 512];
    old.encode(&mut medium);
    let boot = |medium: &mut [u8; 512], rows: &[LoginSpec<'_>], writes: bool| {
        let Record::Whole(held) = Accounts::decode(medium) else { panic!("the record reads") };
        let mut wrote = 0;
        let draw = |out: &mut [u8; 32]| {
            *out = [0xC3; 32];
            true
        };
        let (now, _) = held.at_boot(rows, &[gone(1, "alice")], draw, |next| {
            wrote += 1;
            if writes { next.encode(medium); }
            writes
        });
        (now, wrote)
    };
    let on_medium = |medium: &[u8; 512], tag: u8| medium.windows(32).any(|w| w == [tag; 32]);

    let (now, wrote) = boot(&mut medium, &[row(2, "bob")], true);
    assert_eq!((now.secret(1), now.secret(2), wrote), (None, Some(&[0xA2; 32]), 0), "nothing new, nothing written");
    let (now, wrote) = boot(&mut medium, &[row(2, "bob"), row(3, "carol")], false);
    assert_eq!((now.secret(3), wrote), (None, 1), "an account no record holds");
    let (now, _) = boot(&mut medium, &[row(2, "bob"), row(3, "carol")], true);
    assert_eq!((now.secret(1), now.secret(3)), (None, Some(&[0xC3; 32])));
    assert!(on_medium(&medium, 0xA1) && on_medium(&medium, 0xC3), "a boot nobody confirmed destroyed alice's keys");

    // `erase_retired`, once the boot is confirmed.
    let Record::Whole(mut held) = Accounts::decode(&medium) else { panic!("the record reads") };
    assert_eq!(held.erase(&[gone(1, "alice")]), 1);
    held.encode(&mut medium);
    assert!(!on_medium(&medium, 0xA1) && on_medium(&medium, 0xA2));
}

/// The kernel erases on the confirmed side of the mark, and at once only where no boot is ever confirmed.
///
/// Mutant `account-erase-every-boot`.
#[test]
fn the_kernel_erases_once_confirmed() {
    let code = |src: &str| -> String {
        src.lines().map(|l| l.split("//").next().unwrap()).flat_map(str::chars).filter(|c| !c.is_whitespace()).collect()
    };
    let ota = code(include_str!("../../../../kernel/src/boot/ota.rs"));
    assert!(ota.contains("ifmark.confirmed(){super::accounts::erase_retired();}"), "the erasure is not the confirmed boot's");
    assert_eq!(ota.matches("erase_retired").count(), 1);
    let accounts = code(include_str!("../../../../kernel/src/boot/accounts.rs"));
    let settle = &accounts[accounts.find("fnsettle()").unwrap()..accounts.find("fnerase_retired()").unwrap()];
    assert_eq!(settle.matches("erase_retired();").count(), 1);
    assert!(settle.contains("if!cfg!(feature=\"boot-slots\"){erase_retired();}"));
}

/// **Canary.** `account-floor-wipe-canary`: the record is gone with the first raise.
#[test]
fn floor_raise_keeps_the_accounts() {
    let mut a = Accounts::new();
    settle(&mut a, &[row(1, "alice")], 7);
    let mut sector = [0u8; 512];
    a.encode(&mut sector);
    let raised = floor_sector(&sector, 9);
    assert_eq!(topo_floor_decode(&raised), Some(9));
    assert!(matches!(Accounts::decode(&raised), Record::Whole(b) if b.secret(1) == Some(&[7; 32])));
    // And the accounts leave the floor alone.
    let mut next = raised;
    settle(&mut a, &[row(2, "bob")], 8);
    a.encode(&mut next);
    assert_eq!(topo_floor_decode(&next), Some(9));
}

#[test]
fn failed_draw_burns_no_id() {
    let mut a = Accounts::new();
    let mut n = 0;
    let s = a.settle(&[row(5, "alice"), row(3, "bob")], |out| {
        n += 1;
        *out = [n; 32];
        n == 1
    });
    assert_eq!((s.changed, s.refused[0], s.refused[1]), (false, Some(Refused::NoSecret), Some(Refused::NoSecret)));
    assert_eq!((a.last_id(), a.secret(5)), (0, None));
    let zero = a.settle(&[row(5, "alice")], |_| true);
    assert_eq!(zero.refused[0], Some(Refused::NoSecret), "a secret of zeros is none");
    assert_eq!(settle(&mut a, &[row(5, "alice"), row(3, "bob")], 1), [None, None]);
}

#[test]
fn full_record_takes_no_account() {
    let names: Vec<String> = (0..=MAX_HELD).map(|i| format!("u{i}")).collect();
    let mut a = Accounts::new();
    for (i, n) in names[..MAX_HELD].iter().enumerate() {
        assert_eq!(settle(&mut a, &[row(i as u32 + 1, n)], 1), [None]);
    }
    let last = row(MAX_HELD as u32 + 1, &names[MAX_HELD]);
    assert_eq!(settle(&mut a, &[last], 1), [Some(Refused::Full)]);
    assert_eq!(a.erase(&[gone(1, "u0")]), 1);
    assert_eq!(settle(&mut a, &[last], 1), [None], "an erased account makes room");
}

#[test]
fn damaged_record_not_empty() {
    let mut sector = [0u8; 512];
    assert!(matches!(Accounts::decode(&sector), Record::Absent));
    let mut a = Accounts::new();
    settle(&mut a, &[row(1, "alice")], 7);
    a.encode(&mut sector);
    for at in [RECORD_AT, RECORD_AT + 4, RECORD_AT + 5, RECORD_AT + 20, RECORD_END - 1] {
        let mut torn = sector;
        torn[at] ^= 0x80;
        assert!(matches!(Accounts::decode(&torn), Record::Damaged), "byte {at}");
    }
}

/// The provisioning tool clears exactly the record.
#[test]
fn the_tool_knows_the_record() {
    let text = include_str!("../../../../tools/sign/device_provision.py");
    assert!(text.contains(&format!("ACCOUNTS_AT = {RECORD_AT}\n")));
    assert!(text.contains(&format!("ACCOUNTS_BYTES = {}\n", RECORD_END - RECORD_AT)));
}
