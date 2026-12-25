// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::accounts::{floor_sector, Accounts, Confirmed, Record, Refused, MAX_HELD, RECORD_AT, RECORD_END};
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
    assert!(ota.contains("mark.settles(||{super::accounts::erase_retired();"), "the erasure is not the confirmed boot's");
    assert_eq!(ota.matches("erase_retired").count(), 1);
    let accounts = code(include_str!("../../../../kernel/src/boot/accounts.rs"));
    let settle = &accounts[accounts.find("fnsettle()").unwrap()..accounts.find("fnerase_retired()").unwrap()];
    assert_eq!(settle.matches("erase_retired();").count(), 1);
    assert!(settle.contains("if!cfg!(feature=\"boot-slots\"){erase_retired();}"));
}

/// The kernel says which erase it could not do and which ids no row names, and hands the keystore the accounts a confirmed
/// boot added.
///
/// Mutants `account-kernel-other-name-silent`, `account-kernel-added-unused`, `account-kernel-half-erase-not`.
#[test]
fn kernel_names_failed_erases() {
    let code: String = include_str!("../../../../kernel/src/boot/accounts.rs")
        .lines()
        .map(|l| l.split("//").next().unwrap())
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .collect();
    let settle = &code[code.find("fnsettle()").unwrap()..code.find("fnerase_retired()").unwrap()];
    let confirm = &code[code.find("fnerase_retired()").unwrap()..];
    assert!(settle.contains("held.unnamed(topo.logins(),topo.erased_logins(),|id,name|{azos_records::kwarn!("));
    assert!(settle.contains("erased=trueinthesigned\\topologyfreesitsentryanddestroysitskeysforgood"), "the boot says how to free an entry");
    assert!(settle.contains("Some(Refused::Full)=>azos_records::kerr!("));
    assert!(confirm.contains(".filter(|r|held.held_by_other_name(r)){azos_records::kerr!("));
    assert!(confirm.contains("NOTerased"));
    // An erase whose second write failed is done in the current copy (half_erase_is_told).
    let half = between(confirm, "Durability::Failedifn>0&&", "Durability::Failed=>");
    assert!(half.contains("matches!(read(),Some(Record::Whole(now))ifnow.none_held(topo.erased_logins()))"));
    assert!(half.contains("thenextbootfinishesit"));
    assert!(confirm.contains("ifdone.full{azos_records::kerr!("));
    assert!(confirm.contains("ifdone.added>0&&durable{") && confirm.contains("azos_syscall::keys::install_accounts(held);"));
}

/// Kernel text: `code` from `from` up to the first `to` after it.
fn between<'a>(code: &'a str, from: &str, to: &str) -> &'a str {
    let at = code.find(from).unwrap_or_else(|| panic!("{from} is not in the kernel"));
    let rest = &code[at..];
    &rest[..rest.find(to).unwrap_or_else(|| panic!("{to} does not follow {from}"))]
}

/// Every boot, whatever its topology says, finishes an erase that was cut between its two writes (`paired::finish`, tested in
/// `cut_erase_is_finished`). A record written with its durability unconfirmed keys nothing at that boot.
///
/// Mutants `account-kernel-cut-erase-left`, `account-kernel-unconfirmed-used`, `account-kernel-confirm-unconfirmed-used`.
#[test]
fn kernel_keys_durable_accounts_only() {
    let code: String = include_str!("../../../../kernel/src/boot/accounts.rs")
        .lines()
        .map(|l| l.split("//").next().unwrap())
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .collect();
    let confirm = &code[code.find("fnerase_retired()").unwrap()..];
    assert!(code.contains("fnsettle(){finish_cut_erase();settle_rows();"), "before any row is looked at");
    assert!(code.contains("fnfinish_cut_erase(){ifmatches!(read(),Some(Record::Whole(_)))&&finish_pair(Paired::TopologyFloor)=="));
    assert!(confirm.contains("rewrite_claimed(&writing,Paired::TopologyFloor,true,"), "both copies");
    let boot = between(&code, "letwrite=|next:&Accounts|", "let(held,settled)=held.at_boot(");
    let boot = &boot[boot.find("Durability::Unconfirmed=>").expect("the write says unconfirmed")..];
    assert!(boot.ends_with("false}};"), "a boot keys an account its medium may lose");
    let late = between(confirm, "Durability::Unconfirmed=>", "Durability::Failed");
    assert!(late.ends_with("false}"), "a confirmed boot keys an account its medium may lose");
    // The console's first user goes through `first_user::make` (first_user_keeps_erased_entries).
    assert!(between(&code, "fnkeep_first_user(", "fnsay_console_shut").contains("letmutmade=make_first_user(add);"));
    let pair: String = include_str!("../../../../kernel/src/boot/record_pair.rs").chars().filter(|c| !c.is_whitespace()).collect();
    assert!(pair.contains("first_user::make(&Paired::TopologyFloor,&Paired::Device,&RECORDS,add)"));
}

/// **The console's first user and the erase of a confirmed boot never change the account record together** (`paired::Claim`,
/// tested in `a_held_claim_makes_nobody`): the erase and the boot's settle hold the claim from their read to their write, every
/// other write of a pair takes it, and the first user's accounts in memory lose what the topology erases.
///
/// Mutants `account-kernel-erase-unclaimed`, `account-kernel-pair-unclaimed`, `first-user-keeps-erased-in-memory`.
#[test]
fn kernel_writes_records_in_turn() {
    let strip = |src: &str| -> String {
        src.lines().map(|l| l.split("//").next().unwrap()).flat_map(str::chars).filter(|c| !c.is_whitespace()).collect()
    };
    let code = strip(include_str!("../../../../kernel/src/boot/accounts.rs"));
    let confirm = &code[code.find("fnerase_retired()").unwrap()..];
    assert!(confirm.contains("letwriting=records();letSome(Record::Whole(mutheld))=read()"), "the erase reads unclaimed");
    assert!(!confirm.contains("rewrite_pair("));
    let settle = between(&code, "fnsettle_rows()", "fnerase_retired()");
    assert!(settle.contains("letwriting=records();letheld=matchread()"), "the boot reads unclaimed");
    assert!(settle.contains("rewrite_claimed(&writing,Paired::TopologyFloor,false,") && !settle.contains("rewrite_pair("));
    let first = between(&code, "fnkeep_first_user(", "fnsay_console_shut");
    assert!(first.contains("Made::Now(held)=>{ifletSome(topo)=azos_topology::get(){held.erase(topo.erased_logins());}"));
    let pair = strip(include_str!("../../../../kernel/src/boot/record_pair.rs"));
    assert!(pair.contains("rewrite_claimed(&records(),p,both,change)"));
    assert!(between(&pair, "pub(crate)fnfinish_pair(", "durability(").contains("let_writing=records();"));
    assert!(between(&pair, "pub(crate)fnrecords()", "Durability").contains("RECORDS.take(||azos_sched::task_block("), "a waiter that spins");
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

/// An erase whose id the device holds under another name is told apart from one already done, and the ids no row names are
/// listed.
///
/// Mutants `account-other-name-silent`, `account-unnamed-silent`.
#[test]
fn unnamed_accounts_are_told() {
    let mut a = Accounts::new();
    settle(&mut a, &[row(1, "alice"), row(2, "bob"), row(3, "carol")], 1);
    assert!(a.held_by_other_name(&gone(1, "alicia")), "a mistyped name erases nothing and must be said");
    assert!(!a.held_by_other_name(&gone(1, "alice")) && !a.held_by_other_name(&gone(9, "alice")));
    assert_eq!(a.erase(&[gone(1, "alicia")]), 0);
    let mut ids = Vec::new();
    a.unnamed(&[row(1, "alice")], &[gone(2, "bob")], |id, name| ids.push((id, name.to_string())));
    assert_eq!(ids, [(3, "carol".to_string())], "carol is held and no row names her");
}

const NAMES: [&str; MAX_HELD + 1] = ["u0", "u1", "u2", "u3", "u4", "u5", "u6", "u7", "u8"];

/// `MAX_HELD` accounts `NAMES[i]`, id `i + 1`, secret `[0x10 + i; 32]`, on a medium.
fn full_medium() -> [u8; 512] {
    let mut a = Accounts::new();
    for (i, n) in NAMES[..MAX_HELD].iter().enumerate() {
        assert_eq!(settle(&mut a, &[row(i as u32 + 1, n)], 0x10 + i as u8), [None]);
    }
    let mut medium = [0u8; 512];
    a.encode(&mut medium);
    medium
}

/// A boot of `rows` and `erased` on `medium`, then its confirmation: why the last row was refused at boot, what the
/// confirmation did, and the accounts after it.
fn boot_then_confirm(medium: &mut [u8; 512], rows: &[LoginSpec<'_>], erased: &[ErasedLogin<'_>]) -> (Option<Refused>, Confirmed, Accounts) {
    let draw = |out: &mut [u8; 32]| {
        *out = [0xE7; 32];
        true
    };
    let Record::Whole(held) = Accounts::decode(medium) else { panic!("the record reads") };
    let (_, settled) = held.at_boot(rows, erased, draw, |next| {
        next.encode(medium);
        true
    });
    let Record::Whole(mut held) = Accounts::decode(medium) else { panic!("the record reads") };
    assert!(medium.windows(32).any(|w| w == [0x10; 32]), "the boot destroyed u0's keys before the confirmation");
    let done = held.at_confirm(rows, erased, draw);
    held.encode(medium);
    (settled.refused[rows.len() - 1], done, held)
}

fn on_medium(medium: &[u8; 512], tag: u8) -> bool {
    medium.windows(32).any(|w| w == [tag; 32])
}

/// A full record takes a new account once the boot is confirmed only in the room of an erased account; new accounts that do
/// not all fit are all refused.
///
/// Mutants `account-confirm-no-settle`, `account-confirm-full-silent`.
#[test]
fn only_erase_makes_room() {
    let new = MAX_HELD as u32 + 1;
    let rows = [row(2, NAMES[1]), row(new, NAMES[MAX_HELD])];

    let mut medium = full_medium();
    let (at_boot, done, held) = boot_then_confirm(&mut medium, &rows, &[gone(1, NAMES[0])]);
    assert_eq!(at_boot, Some(Refused::Full), "the boot writes nothing it has no room for");
    assert_eq!(done, Confirmed { erased: 1, added: 1, full: false }, "erased u0 makes the room");
    assert_eq!(held.secret(new), Some(&[0xE7; 32]));
    assert!(!on_medium(&medium, 0x10) && on_medium(&medium, 0x12), "only u0 goes");

    let mut medium = full_medium();
    let two = [row(new, NAMES[MAX_HELD]), row(new + 1, "u9")];
    let (_, done, held) = boot_then_confirm(&mut medium, &two, &[gone(1, NAMES[0])]);
    assert_eq!(done, Confirmed { erased: 1, added: 0, full: true }, "two new accounts, room for one: neither");
    assert_eq!((held.secret(new), held.secret(new + 1)), (None, None));

    let mut medium = full_medium();
    let (_, done, _) = boot_then_confirm(&mut medium, &rows[..1], &[]);
    assert_eq!(done, Confirmed { erased: 0, added: 0, full: false }, "nothing new");
    assert!((0..MAX_HELD as u8).all(|i| on_medium(&medium, 0x10 + i)));
}

/// A row whose id was mistyped (u4's 5 written 50) leaves u4 unnamed and asks for a new account in a full record: the new
/// one is refused and u4 keeps its keys, at the boot and once it is confirmed. The ids no row names are told with their names.
///
/// Mutant `account-unnamed-freed`.
#[test]
fn missing_row_frees_nothing() {
    let rows = [row(2, NAMES[1]), row(50, NAMES[4])];
    for erased in [&[][..], &[gone(77, "nobody")][..]] {
        let mut medium = full_medium();
        let (at_boot, done, held) = boot_then_confirm(&mut medium, &rows, erased);
        assert_eq!(at_boot, Some(Refused::Full));
        assert_eq!(done, Confirmed { erased: 0, added: 0, full: true });
        assert_eq!((held.secret(5), held.secret(50)), (Some(&[0x14; 32]), None));
        assert!((0..MAX_HELD as u8).all(|i| on_medium(&medium, 0x10 + i)), "an entry no erased row names was freed");
        let mut told = Vec::new();
        held.unnamed(&rows, erased, |id, name| told.push((id, name.to_string())));
        assert_eq!(told.len(), MAX_HELD - 1);
        assert!(told.contains(&(5, NAMES[4].to_string())), "u4 is told with its name");
    }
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
