// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::accounts::{Accounts, Record};
use azos_topology::device_record::{boot_count_get, bump_boot_count, device_sector, topo_floor_decode, DeviceRecord};
use azos_topology::first_user::Made;
use azos_topology::operator_record;
use azos_topology::paired::{agrees, finish, read, rewrite, rewrite_both, seal, Claim, Fault, Flush, Medium, CONTENT};
use azos_topology::{ErasedLogin, LoginSpec, MaybeStr};
use std::cell::{Cell, RefCell};

/// Two sectors, with the ways a medium lets one down.
struct Disk {
    copies: RefCell<[[u8; 512]; 2]>,
    unread: Cell<Option<usize>>,
    /// Bytes of the next write that reach the medium before the power goes; the write then fails.
    cut: Cell<Option<usize>>,
    /// Writes that go through before that one.
    whole: Cell<usize>,
    flush: Cell<Flush>,
    /// Flushes that fail, the writes before them on the medium, before `flush` answers.
    failing: Cell<usize>,
}

impl Disk {
    fn new() -> Self {
        Self { copies: RefCell::new([[0; 512]; 2]), unread: Cell::new(None), cut: Cell::new(None), whole: Cell::new(0), flush: Cell::new(Flush::Durable), failing: Cell::new(0) }
    }

    fn holding(content: &[u8]) -> Self {
        let d = Self::new();
        assert_eq!(rewrite(&d, |s| s[..content.len()].copy_from_slice(content)), Flush::Durable);
        d
    }

    fn content(&self) -> [u8; 4] {
        read(self).map(|c| [c.sector[0], c.sector[1], c.sector[2], c.sector[3]]).unwrap_or_else(|e| panic!("{e:?}"))
    }

    fn has(&self, what: &[u8]) -> bool {
        self.copies.borrow().iter().any(|c| c.windows(what.len()).any(|w| w == what))
    }
}

impl Medium for Disk {
    fn read(&self, copy: usize, out: &mut [u8; 512]) -> bool {
        *out = self.copies.borrow()[copy];
        self.unread.get() != Some(copy)
    }

    fn write(&self, copy: usize, data: &[u8; 512]) -> bool {
        let n = match self.whole.get() {
            0 => self.cut.take(),
            left => {
                self.whole.set(left - 1);
                None
            }
        };
        self.copies.borrow_mut()[copy][..n.unwrap_or(512)].copy_from_slice(&data[..n.unwrap_or(512)]);
        n.is_none()
    }

    fn flush(&self) -> Flush {
        match self.failing.get() {
            0 => self.flush.get(),
            n => {
                self.failing.set(n - 1);
                Flush::Failed
            }
        }
    }
}

#[test]
fn writes_alternate_and_newest_wins() {
    let d = Disk::new();
    assert_eq!(d.content(), [0; 4], "never written: zeros, no fault");
    for n in 1..=5u8 {
        assert_eq!(rewrite(&d, |s| s[0] = n), Flush::Durable);
        assert_eq!(d.content()[0], n);
        assert_eq!(rewrite(&d, |s| s[1] = s[0]), Flush::Durable, "the change starts from what is there");
        assert_eq!(d.content()[..2], [n, n]);
    }
}

/// **A power cut at any byte of any write leaves the state before it, or the state after it.** From the first write on, the two copies
/// in either order, and the next write works.
///
/// **Canary.** `records-bank-inplace-canary`: the write goes over the only whole copy, and a cut leaves none.
#[test]
fn cut_leaves_before_or_after() {
    for writes in 1..4u8 {
        for at in 0..512 {
            let d = Disk::new();
            for n in 1..=writes {
                assert_eq!(rewrite(&d, |s| s[..4].fill(n)), Flush::Durable);
            }
            d.cut.set(Some(at));
            assert_eq!(rewrite(&d, |s| s[..4].fill(0xEE)), Flush::Failed, "a cut write is not reported");
            let got = d.content();
            assert!(got == [writes; 4] || got == [0xEE; 4], "{writes} writes, cut at {at}: {got:?}");
            assert_eq!(rewrite(&d, |s| s[..4].fill(0x77)), Flush::Durable);
            assert_eq!(d.content(), [0x77; 4]);
        }
    }
}

/// **Canary.** `floor-write-blind-canary`: the write starts from zeros and the boot count beside the floor is gone.
#[test]
fn unread_copy_refuses_a_write() {
    let rec = DeviceRecord { device_id: [7; 16], floor: 9 };
    for copy in [0, 1] {
        let d = Disk::holding(b"");
        assert_eq!(rewrite(&d, |s| *s = bump_boot_count(s, 41)), Flush::Durable);
        d.unread.set(Some(copy));
        let before = *d.copies.borrow();
        assert_eq!(rewrite(&d, |s| *s = device_sector(s, &rec)), Flush::Failed, "copy {copy} may be the newer one");
        assert_eq!(*d.copies.borrow(), before, "nothing was written");
        d.unread.set(None);
        assert_eq!(rewrite(&d, |s| *s = device_sector(s, &rec)), Flush::Durable);
        let now = read(&d).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!((DeviceRecord::decode(&now.sector), boot_count_get(&now.sector)), (Some(rec), Some(41)));
    }
}

#[test]
fn faults_choose_no_copy() {
    let fault = |d: &Disk| read(d).err();
    let d = Disk::holding(b"abcd");
    d.copies.borrow_mut()[0][9] ^= 1;
    assert_eq!(fault(&d), Some(Fault::Damaged), "one copy written, and broken");
    assert_eq!(rewrite(&d, |s| s[0] = 1), Flush::Failed, "nothing starts it again by itself");
    d.unread.set(Some(1));
    assert_eq!(fault(&d), Some(Fault::Unreadable));

    // The same generation twice: equal is one state, different is none.
    let d = Disk::holding(b"abcd");
    let one = d.copies.borrow()[0];
    d.copies.borrow_mut()[1] = one;
    assert_eq!(d.content(), *b"abcd");
    let mut other = one;
    other[0] = b'x';
    seal(&mut other, 1);
    d.copies.borrow_mut()[1] = other;
    assert_eq!(fault(&d), Some(Fault::Conflict));
}

#[test]
fn flush_told_as_it_was() {
    let d = Disk::new();
    d.flush.set(Flush::Unconfirmed);
    assert_eq!(rewrite(&d, |s| s[0] = 1), Flush::Unconfirmed);
    assert_eq!(rewrite_both(&d, |s| s[0] = 2), Flush::Unconfirmed);
    d.flush.set(Flush::Failed);
    assert_eq!(rewrite(&d, |s| s[0] = 3), Flush::Failed);
}

/// **An erased account's secret is in neither copy.**
///
/// **Canary.** `account-erase-one-bank-canary`: the copy the erasure replaced still holds it.
#[test]
fn erased_secret_in_no_copy() {
    let d = Disk::new();
    let alice = MaybeStr::from_bytes(b"alice");
    let mut held = Accounts::new();
    assert!(held.settle(&[LoginSpec { name: alice, id: 1, ..LoginSpec::empty() }], |s| { *s = [0xA1; 32]; true }).changed);
    assert_eq!(rewrite(&d, |s| held.encode(s)), Flush::Durable);
    assert!(d.has(&[0xA1; 32]));
    assert_eq!(held.erase(&[ErasedLogin { name: alice, id: 1 }]), 1);
    assert!(!agrees(&d));
    // Cut between the two writes: the old copy still has it, and that is told, so a later boot finishes.
    assert_eq!(rewrite(&d, |s| held.encode(s)), Flush::Durable);
    assert!(d.has(&[0xA1; 32]) && !agrees(&d));
    assert_eq!(rewrite_both(&d, |s| held.encode(s)), Flush::Durable);
    assert!(!d.has(&[0xA1; 32]) && agrees(&d), "the secret is off the medium");
    let now = read(&d).unwrap_or_else(|e| panic!("{e:?}"));
    assert!(matches!(Accounts::decode(&now.sector), Record::Whole(a) if a.last_id() == 1), "the id stays used");
}

/// **An erase cut at any byte of its second write is finished by the next boot**, which knows only the medium. A pair that agrees, or
/// was never written, is left alone, and so is one with a copy that does not read.
///
/// Mutant `account-cut-erase-left`.
#[test]
fn cut_erase_is_finished() {
    for at in [0, 100, 300, 511] {
        let d = Disk::holding(b"");
        assert_eq!(rewrite(&d, |s| s[64..96].fill(0xA1)), Flush::Durable);
        d.whole.set(1);
        d.cut.set(Some(at));
        assert_eq!(rewrite_both(&d, |s| s[64..96].fill(0)), Flush::Failed, "cut at {at}");
        assert_eq!(d.has(&[0xA1; 32]), at < 96, "cut at {at}");
        d.unread.set(Some(0));
        let before = *d.copies.borrow();
        assert_eq!(finish(&d), Flush::Failed, "the copy that does not read may be the newer one");
        assert_eq!(*d.copies.borrow(), before);
        d.unread.set(None);
        assert_eq!(finish(&d), Flush::Durable);
        assert!(!d.has(&[0xA1; 32]) && agrees(&d), "cut at {at}: the secret is still on the medium");
        let done = *d.copies.borrow();
        assert_eq!(finish(&d), Flush::Durable);
        assert_eq!(*d.copies.borrow(), done, "nothing left to finish");
    }
    let blank = Disk::new();
    assert_eq!(finish(&blank), Flush::Durable);
    assert_eq!(*blank.copies.borrow(), [[0; 512]; 2]);
}

/// The kernel, the host tools and the image recipes agree on the store, and a pair the tool writes is one the kernel reads.
#[test]
fn tools_match_the_kernel() {
    let kernel = include_str!("../../../../kernel/src/reserved_tail.rs");
    let tool = include_str!("../../../../tools/image/azos_records.py");
    let vars = include_str!("../../../../mk/vars.mk");
    let n = kernel.split("pub const TAIL_SECTORS: u32 = ").nth(1).and_then(|r| r.split(';').next()).expect("the kernel's size");
    assert!(tool.contains(&format!("\nTAIL_SECTORS = {n}\n")) && vars.contains(&format!("\nTAIL_SECTORS := {n}\n")));
    assert!(kernel.contains("const DEVICE_COPY: u32 = 8 + DEVICE;") && kernel.contains("pub const FLOOR_COPY: u32 = 8 + DEVICE + 1;"));
    assert!(tool.contains("\nDEVICE_COPIES = (2, 10)\n") && tool.contains("\nFLOOR_COPY = 11\n"));

    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tools/image");
    let script = "import sys; sys.path.insert(0, sys.argv[1]); import azos_records as r; sys.stdout.write(r.seal(b'KDEV', 5).hex())";
    let out = std::process::Command::new("python3").arg("-c").arg(script).arg(&dir).output().expect("python3");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let mut want = [0u8; 512];
    want[..4].copy_from_slice(b"KDEV");
    seal(&mut want, 5);
    assert_eq!(String::from_utf8(out.stdout).unwrap(), want.iter().map(|b| format!("{b:02x}")).collect::<String>());
    assert!(tool.contains(&format!("\nPAIR_CONTENT = {CONTENT}\n")));
}

/// **A power cut at any byte of either write of a new operator key leaves the old key or the new one**, with the floor and the accounts
/// beside it, and the next boot can store it again.
///
/// **Canary.** `records-bank-inplace-canary`: a cut leaves no key at all.
#[test]
fn cut_key_change_leaves_one() {
    use operator_record::Record as Key;
    let (old, new) = (Key::Whole([0x11; 16], 1), Key::Whole([0x22; 16], 2));
    let alice = LoginSpec { name: MaybeStr::from_bytes(b"alice"), id: 1, keys: [[1; 32]; azos_topology::LOGIN_KEYS], keys_len: 1, admin: false };
    let held = |d: &Disk| {
        let cur = read(d).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(topo_floor_decode(&cur.sector), Some(7), "the floor stays");
        assert!(matches!(Accounts::decode(&cur.sector), Record::Whole(a) if a.last_id() == 1), "the accounts stay");
        operator_record::decode(&cur.sector)
    };
    for whole in [0, 1] {
        for at in 0..512 {
            let d = Disk::new();
            let mut accounts = Accounts::new();
            assert!(accounts.settle(&[alice], |s| { s.fill(0x5A); true }).changed);
            assert_eq!(rewrite_both(&d, |s| {
                *s = azos_topology::accounts::floor_sector(s, 7);
                accounts.encode(s);
                operator_record::encode(s, &[0x11; 16], 1);
            }), Flush::Durable);
            assert_eq!(held(&d), old);
            d.whole.set(whole);
            d.cut.set(Some(at));
            assert_eq!(rewrite_both(&d, |s| operator_record::encode(s, &[0x22; 16], 2)), Flush::Failed, "a cut write is not reported");
            let got = held(&d);
            assert!(got == new || (got == old && whole == 0), "write {whole} cut at {at}: {got:?}");
            assert_eq!(rewrite_both(&d, |s| operator_record::encode(s, &[0x22; 16], 2)), Flush::Durable);
            assert_eq!(held(&d), new);
            assert!(agrees(&d) && !d.has(&[0x11; 16]), "the old key is in neither copy");
        }
    }
}

/// A floor holding alice (id 5, secret 0xA1), a device sector, and what `make` came to with bob added as id 6.
fn first_user_made(floor: &Disk, device: &Disk) -> (Made, Option<u32>) {
    first_user_claimed(floor, device, &Claim::new())
}

fn first_user_claimed(floor: &Disk, device: &Disk, claim: &Claim) -> (Made, Option<u32>) {
    use azos_topology::first_user::{make, FirstUser};
    let mut seen = None;
    let made = make(floor, device, claim, |held| {
        seen = Some(held.last_id());
        let bob = LoginSpec { name: MaybeStr::from_bytes(b"bob"), id: held.last_id() + 1, ..LoginSpec::empty() };
        held.settle(&[bob], |s| { s.fill(0xB2); true }).changed.then(|| FirstUser { id: bob.id, name: bob.padded_name(), public: [3; 32] }.seal(&[5; 32]))
    });
    (made, seen)
}

fn alice() -> LoginSpec<'static> {
    LoginSpec { name: MaybeStr::from_bytes(b"alice"), id: 5, ..LoginSpec::empty() }
}

fn alice_on(d: &Disk) {
    let mut held = Accounts::new();
    assert!(held.settle(&[alice()], |s| { s.fill(0xA1); true }).changed);
    assert_eq!(rewrite(d, |s| held.encode(s)), Flush::Durable);
}

fn record_of(d: &Disk) -> Option<Accounts> {
    match Accounts::decode(&read(d).ok()?.sector) {
        Record::Whole(a) => Some(a),
        _ => None,
    }
}

/// **A first user is added to the accounts the medium holds, not to a set in memory, and keys nothing before both writes are
/// durable.** An entry the memory no longer has (an erase a boot not yet confirmed ordered) stays on the medium; with a flush the
/// device cannot confirm, both records are written for the next boot and none is handed out now.
///
/// Mutants `first-user-base-memory`, `first-user-unconfirmed-now`.
#[test]
fn first_user_keeps_erased_entries() {
    use azos_topology::first_user::{of_sector, FirstUser, Record as Said};
    for flush in [Flush::Durable, Flush::Unconfirmed] {
        let (floor, device) = (Disk::new(), Disk::holding(b""));
        alice_on(&floor);
        floor.flush.set(flush);
        let (made, seen) = first_user_made(&floor, &device);
        assert_eq!(seen, Some(5), "the id follows the record on the medium");
        let on = record_of(&floor).expect("the accounts are on the medium");
        assert!(on.holds(5, &alice().padded_name()) && on.secret(5) == Some(&[0xA1; 32]), "{flush:?}: alice is gone");
        assert!(on.secret(6) == Some(&[0xB2; 32]), "{flush:?}: bob is not on the medium");
        let said = FirstUser::open(&of_sector(&read(&device).unwrap_or_else(|e| panic!("{e:?}")).sector), &[5; 32]);
        assert!(matches!(said, Some(Said::User(u)) if u.id == 6), "{flush:?}: the record names bob");
        match (flush, made) {
            (Flush::Durable, Made::Now(a)) => assert!(a.holds(5, &alice().padded_name()) && a.secret(6).is_some()),
            (Flush::Unconfirmed, Made::NextBoot) => {}
            (f, _) => panic!("{f:?}: wrong outcome"),
        }
    }
}

/// **A record on the medium that does not read whole makes nobody, and nothing is written.** A write that fails hands out nothing.
///
/// Mutant `first-user-damaged-base`.
#[test]
fn damaged_record_makes_no_user() {
    let (floor, device) = (Disk::new(), Disk::holding(b""));
    alice_on(&floor);
    floor.copies.borrow_mut()[0][100] ^= 1;
    let (before, dev) = (*floor.copies.borrow(), *device.copies.borrow());
    let (made, seen) = first_user_made(&floor, &device);
    assert!(matches!(made, Made::Not) && seen.is_none(), "a damaged record is not a fresh one");
    assert_eq!((*floor.copies.borrow(), *device.copies.borrow()), (before, dev), "nothing was written");
    let (floor, device) = (Disk::new(), Disk::holding(b""));
    alice_on(&floor);
    device.flush.set(Flush::Failed);
    assert!(matches!(first_user_made(&floor, &device).0, Made::Not), "the record did not reach the medium");
}

/// **A held claim makes nobody and touches nothing; given back, the first user is made on what its holder wrote.** The erase of a
/// confirmed boot holds it from its read to its write (`kernel_writes_records_in_turn`), so a user made after it never
/// brings an erased entry back, and an erase after a user reads the record with the user in it.
///
/// Mutants `paired-claim-always-free`, `first-user-busy-ignored`.
#[test]
fn a_held_claim_makes_nobody() {
    let gone = [ErasedLogin { name: alice().name, id: 5 }];
    let erase = |d: &Disk| {
        let mut held = record_of(d).expect("the accounts read whole");
        assert_eq!(held.erase(&gone), 1);
        assert_eq!(rewrite_both(d, |s| held.encode(s)), Flush::Durable);
    };
    let (floor, device, claim) = (Disk::new(), Disk::holding(b""), Claim::new());
    alice_on(&floor);
    let writing = claim.try_take().expect("nobody holds it");
    assert!(claim.try_take().is_none(), "two writers");
    let before = (*floor.copies.borrow(), *device.copies.borrow());
    let (made, seen) = first_user_claimed(&floor, &device, &claim);
    assert!(matches!(made, Made::Busy) && seen.is_none(), "a user made beside a writer");
    assert_eq!((*floor.copies.borrow(), *device.copies.borrow()), before, "written beside a writer");
    erase(&floor);
    drop(writing);
    let (made, seen) = first_user_claimed(&floor, &device, &claim);
    assert!(matches!(made, Made::Now(_)) && seen == Some(5), "the second try");
    let on = record_of(&floor).expect("the accounts read whole");
    assert!(on.none_held(&gone) && !floor.has(&[0xA1; 32]), "the erased entry came back");
    assert_eq!(on.secret(6), Some(&[0xB2; 32]));
    let (floor, device) = (Disk::new(), Disk::holding(b""));
    alice_on(&floor);
    assert!(matches!(first_user_claimed(&floor, &device, &claim).0, Made::Now(_)));
    let _writing = claim.try_take().expect("given back");
    erase(&floor);
    let on = record_of(&floor).expect("the accounts read whole");
    assert!(on.none_held(&gone) && on.secret(6) == Some(&[0xB2; 32]), "the erase lost the user");
}

/// **A record that cannot be written takes its entry back:** the record before it goes back on the device, then the accounts
/// before it on the floor, so the next try gets the same id and no entry is left that no record names. When the record cannot
/// be put back for sure (it may name the user), the entry stays.
///
/// Mutants `first-user-orphan-left`, `first-user-record-not-restored`, `first-user-rollback-unconditional`.
#[test]
fn unwritten_record_takes_entry_back() {
    use azos_topology::first_user::{of_sector, FirstUser, Record as Said};
    let names_bob = |d: &Disk| {
        let said = read(d).ok().and_then(|c| FirstUser::open(&of_sector(&c.sector), &[5; 32]));
        matches!(said, Some(Said::User(u)) if u.id == 6)
    };
    for failing in [1, 2] {
        let (floor, device) = (Disk::new(), Disk::holding(b""));
        alice_on(&floor);
        device.failing.set(failing);
        assert!(matches!(first_user_made(&floor, &device).0, Made::Not), "{failing}: the record did not reach the medium");
        let on = record_of(&floor).expect("the accounts read whole");
        assert!(on.holds(5, &alice().padded_name()), "{failing}: alice is gone");
        if failing == 2 {
            assert_eq!(on.secret(6), Some(&[0xB2; 32]), "the entry went while the record may name it");
            continue;
        }
        assert!(!names_bob(&device), "the record names an entry taken back");
        assert!(on.last_id() == 5 && on.secret(6).is_none() && !floor.has(&[0xB2; 32]), "the entry is left");
        let (made, seen) = first_user_made(&floor, &device);
        assert!(matches!(made, Made::Now(_)) && seen == Some(5), "the next try");
        assert!(names_bob(&device));
    }
}

/// **An erase that reports a failure is told apart by the current copy:** cut in its second write the entry is gone from it (and
/// the next boot finishes the older copy), cut in its first the entry is still held.
///
/// Mutant `account-none-held-always`.
#[test]
fn half_erase_is_told() {
    let gone = [ErasedLogin { name: alice().name, id: 5 }];
    for (whole, erased) in [(0, false), (1, true)] {
        let d = Disk::new();
        alice_on(&d);
        let mut held = record_of(&d).expect("alice is on the medium");
        assert!(!held.none_held(&gone));
        assert_eq!(held.erase(&gone), 1);
        d.whole.set(whole);
        d.cut.set(Some(200));
        assert_eq!(rewrite_both(&d, |s| held.encode(s)), Flush::Failed);
        assert_eq!(record_of(&d).expect("a whole copy").none_held(&gone), erased, "cut in write {}", whole + 1);
    }
}

#[test]
fn key_record_decodes_or_refuses() {
    use operator_record::{decode, encode, Record};
    let mut s = [0u8; 512];
    assert_eq!(decode(&s), Record::Absent);
    encode(&mut s, &[9; 16], 0xFF_FFFF);
    assert_eq!(decode(&s), Record::Whole([9; 16], 0xFF_FFFF));
    s[31] = 1;
    assert_eq!(decode(&s), Record::Damaged, "a sequence the recorder cannot hold");
    s[31] = 0;
    s[24] ^= 1;
    assert_eq!(decode(&s), Record::Damaged);
}

/// **A replaced or removed SSH key is in neither copy, a held claim writes nothing, and the next first user finds no key of an
/// earlier one.**
///
/// Mutants `ssh-key-one-copy`, `ssh-key-kept-for-next`.
#[test]
fn removed_ssh_key_leaves_nothing() {
    use azos_topology::ssh_key::{both, into_sector, write, SshKey, NONE};
    let of = |seed: u8| SshKey::of(6, &azos_crypto::ed25519::public_from_seed(&[seed; 32])).unwrap();
    let rec = |k: SshKey| both(None, Some(k.seal(1, &[9; 16], &[5; 32])));
    let (device, claim) = (Disk::holding(b""), Claim::new());
    assert_eq!(write(&device, &claim, &mut |put| put(&rec(of(1)))), Some(Flush::Durable));
    assert_eq!(write(&device, &claim, &mut |put| put(&rec(of(2)))), Some(Flush::Durable));
    assert!(device.has(of(2).key()) && !device.has(of(1).key()), "the replaced key");
    let writing = claim.try_take().unwrap();
    assert_eq!(write(&device, &claim, &mut |_| panic!("counted beside another writer")), None, "beside another writer");
    drop(writing);
    assert_eq!(write(&device, &claim, &mut |_| Flush::Failed), Some(Flush::Failed), "a change that was not counted");
    assert!(device.has(of(2).key()));
    assert_eq!(write(&device, &claim, &mut |put| put(&NONE)), Some(Flush::Durable));
    assert!(!device.has(of(2).key()), "the removed key");

    let (floor, device) = (Disk::new(), Disk::holding(b""));
    alice_on(&floor);
    assert_eq!(rewrite(&device, |s| into_sector(s, &rec(of(3)))), Flush::Durable);
    assert!(matches!(first_user_made(&floor, &device).0, Made::Now(_)));
    let now = read(&device).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(azos_topology::ssh_key::of_sector(&now.sector), NONE, "bob has the key of an earlier user");
}
