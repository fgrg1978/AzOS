// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Caveats on a warrant: `narrow_warrant` and `CapTable::gate`. Included first from `cap_store_tests`, so the caveat clock is never swapped under a running test. The last test arms the caveat-walk canary.

use super::*;
use crate::cap::targets::{Endpoint, Mmio, NicQueue, Port};
use crate::cap::{caveat, narrow_warrant, Caveat, Caveats, DeriveSpec, CAVEATS_MAX};
use azos_abi::cap::CapKind;

fn cav(list: &[(u8, u64)]) -> Caveats {
    list.iter().fold(Caveats::NONE, |c, &(k, a)| c.with(Caveat::new(k, a)).expect("a known kind"))
}

fn with_caveats(list: &[(u8, u64)]) -> Warrant {
    Warrant { caveats: cav(list), ..Warrant::ROOT }
}

/// A fresh table with one port capability carrying `w`.
fn table_with(w: Warrant) -> (Box<crate::cap::CapTable>, CapHandle) {
    crate::cap::set_clock(clock);
    let t = Box::new(crate::cap::CapTable::empty());
    let h = t.grant_warranted(ty::PORT, CapPerms::RW_DELEGATE, 7, CapExt::NONE, w).expect("a free slot and block");
    (t, h)
}

fn op_in_class(class: u8) -> u16 {
    azos_abi::invoke::op(CapKind::Port, class, 0)
}

fn use_op(t: &crate::cap::CapTable, h: CapHandle, class: u8) -> Result<u32, CapError> {
    t.get_op(Cap::<Port>::from_raw(h), CapPerms::READ, op_in_class(class))
}

fn use_plain(t: &crate::cap::CapTable, h: CapHandle) -> Result<u32, CapError> {
    t.get(Cap::<Port>::from_raw(h), CapPerms::READ)
}

/// The kernel uses the ABI's kind numbers and chain limit.
#[test]
fn caveat_kinds_are_one_table() {
    use azos_abi::cap::caveat as table;
    assert_eq!(
        [caveat::EXPIRY, caveat::QUOTA, caveat::NODE, caveat::OP_MASK, caveat::RECEIPT, caveat::DECLASSIFY,
         caveat::CONFIRM, caveat::RANGE, caveat::CEILING, caveat::PLAN, caveat::WINDOW, caveat::NET, caveat::METHOD_MASK],
        [table::EXPIRY, table::QUOTA, table::NODE, table::OP_MASK, table::RECEIPT, table::DECLASSIFY,
         table::CONFIRM, table::RANGE, table::CEILING, table::PLAN, table::WINDOW, table::NET, table::METHOD_MASK]
    );
    assert_eq!(CAVEATS_MAX, table::CAVEATS_MAX);
}

/// Disarms the caveat-walk canary when the test ends, however it ends.
struct Armed;

impl Armed {
    fn new() -> Self {
        crate::cap::canary_skip_caveats(true);
        Armed
    }
}

impl Drop for Armed {
    fn drop(&mut self) {
        crate::cap::canary_skip_caveats(false);
    }
}

/// The list only grows: `narrow_warrant` returns the source's caveats followed
/// by the ones asked, never fewer or reordered.
#[test]
fn caveats_are_append_only() {
    let _g = wguard();
    let src = with_caveats(&[(caveat::OP_MASK, 0b110), (caveat::QUOTA, 9)]);
    let ask = cav(&[(caveat::EXPIRY, 777)]);
    let (_, w) = narrow_warrant(CapPerms::RW_DELEGATE, &src, &DeriveSpec { caveats: ask, ..DeriveSpec::SAME }).unwrap();
    assert_eq!(
        w.caveats.as_slice(),
        &[Caveat::new(caveat::OP_MASK, 0b110), Caveat::new(caveat::QUOTA, 9), Caveat::new(caveat::EXPIRY, 777)],
        "the source's caveats, whole and in order, then the ones asked",
    );
    // Asking for none changes none.
    let (_, same) = narrow_warrant(CapPerms::RW_DELEGATE, &src, &DeriveSpec::SAME).unwrap();
    assert_eq!(same.caveats, src.caveats);
    // Nothing removes or replaces an entry: a chain of narrows is a prefix chain.
    let (_, w2) = narrow_warrant(CapPerms::RW_DELEGATE, &w, &DeriveSpec { caveats: cav(&[(caveat::NODE, 3)]), ..DeriveSpec::SAME }).unwrap();
    assert_eq!(w2.caveats.len(), 4);
    assert_eq!(&w2.caveats.as_slice()[..3], w.caveats.as_slice());
}

#[test]
fn eight_caveats_are_admitted() {
    let derive = |src: &Warrant, count: usize| {
        let added = cav(&[(caveat::EXPIRY, u64::MAX); 5][..count]);
        crate::cap::derive_warrant(1, CapPerms::RW_DELEGATE, src, &DeriveSpec { caveats: added, ..DeriveSpec::SAME })
            .map(|(_, w)| w)
    };
    let four = derive(&Warrant::ROOT, 4).unwrap();
    let eight = derive(&four, 4).unwrap();
    assert_eq!(eight.caveats.len(), 8);
    assert_eq!(derive(&eight, 1), Err(CapError::NoSpace));
    assert_eq!(derive(&Warrant::ROOT, 5), Err(CapError::NoSpace));
    let six = derive(&four, 2).unwrap();
    assert_eq!(derive(&six, 4), Err(CapError::NoSpace));
}

#[test]
fn eight_kinds_preserve_count() {
    let _g = wguard();
    let list = core::array::from_fn::<_, 8, _>(|i| (caveat::NET, 100 + i as u64));
    let w = with_caveats(&list);
    let (t, h) = table_with(w);
    assert_eq!(t.warrant_of(h).unwrap().caveats.as_slice(), w.caveats.as_slice());
}

#[test]
fn eighth_caveat_controls_use() {
    let _g = wguard();
    let mut list = [(caveat::QUOTA, 1); 8];
    list[7] = (caveat::OP_MASK, 1 << 2);
    let (t, h) = table_with(with_caveats(&list));
    assert_eq!(use_op(&t, h, 1), Err(CapError::MissingPerms));
    assert_eq!(use_op(&t, h, 2), Ok(7), "the refusal spent no quota");

    list.swap(0, 7);
    let (t, h) = table_with(with_caveats(&list));
    assert_eq!(use_op(&t, h, 2), Ok(7));
    assert_eq!(t.warrant_of(h).unwrap().caveats.as_slice()[7], Caveat::new(caveat::QUOTA, 0));
}

/// A kind the kernel does not know is refused where a list is built and where
/// a derive appends; kind 0 (no caveat) is not a caveat. **Canary.** Make
/// `caveat::known` accept every kind: all three assertions go red.
#[test]
fn an_unknown_caveat_kind_is_refused() {
    let _g = wguard();
    for kind in [0u8, 14, 0x40, 0xff] {
        assert_eq!(Caveats::NONE.with(Caveat::new(kind, 1)), Err(CapError::MissingPerms), "kind {kind}");
    }
    assert!(!caveat::known(0) && !caveat::known(14));
    for kind in [caveat::EXPIRY, caveat::QUOTA, caveat::NODE, caveat::OP_MASK, caveat::RECEIPT, caveat::DECLASSIFY, caveat::CONFIRM, caveat::METHOD_MASK] {
        assert!(Caveats::NONE.with(Caveat::new(kind, 1)).is_ok(), "reserved or evaluated kind {kind}");
    }
    // The derive cannot be handed an unknown one either: the list a spec carries
    // is built only by `with`/`append`, so the refusal is at the request.
    let bad = Caveats::NONE.append(&cav(&[(caveat::QUOTA, 1)])).and_then(|c| c.with(Caveat::new(99, 0)));
    assert_eq!(bad, Err(CapError::MissingPerms));
}

/// An op mask refuses an op outside it, and a resolve that names no op at all.
/// **Canary.** In `gate`, treat `OP_MASK` as passing: the refusal assertions go
/// red; test `arg & 1 << class` instead of `arg >> class & 1`: the class 1
/// assertion goes red (precedence); let `Probe::Use(None)` pass: the plain
/// `get` assertion goes red.
#[test]
fn an_op_mask_refuses_an_op() {
    let _g = wguard();
    let (t, h) = table_with(with_caveats(&[(caveat::OP_MASK, 0b0110)]));
    assert_eq!(use_op(&t, h, 1), Ok(7), "class 1 is in the mask");
    assert_eq!(use_op(&t, h, 2), Ok(7), "class 2 is in the mask");
    assert_eq!(use_op(&t, h, 0), Err(CapError::MissingPerms), "class 0 is not");
    assert_eq!(use_op(&t, h, 3), Err(CapError::MissingPerms), "class 3 is not");
    assert_eq!(use_op(&t, h, 15), Err(CapError::MissingPerms), "class 15 is not");
    assert_eq!(use_plain(&t, h), Err(CapError::MissingPerms), "a resolve that names no op cannot discharge the mask");
    // Presence is not a use.
    assert!(t.holds_kind_with(ty::PORT, CapPerms::READ));
    // A capability without caveats takes every global class.
    let (p, ph) = table_with(Warrant::ROOT);
    assert_eq!(use_op(&p, ph, 9), Ok(7));
    assert_eq!(use_plain(&p, ph), Ok(7));
    // Every caveat must hold: two masks intersect.
    let (m, mh) = table_with(with_caveats(&[(caveat::OP_MASK, 0b0110), (caveat::OP_MASK, 0b0100)]));
    assert_eq!(use_op(&m, mh, 1), Err(CapError::MissingPerms));
    assert_eq!(use_op(&m, mh, 2), Ok(7));
}

/// Removing any of the default refusals opens a Device class without its mask.
/// **Canary** `escape-class-open-canary`: class 15 opens without a mask again.
#[test]
fn maskless_cap_misses_kind_class() {
    use azos_abi::cap::registry::op_class::device;
    use azos_abi::invoke::op;
    let _g = wguard();
    let t = Box::new(crate::cap::CapTable::empty());
    crate::cap::set_clock(clock);
    let grant = |w| t.grant_warranted(ty::MMIO, CapPerms::READ, 7, CapExt::NONE, w).unwrap();
    let resolve = |h, class| t.get_op(Cap::<Mmio>::from_raw(h), CapPerms::READ, op(CapKind::Device, class, 1));
    let plain = grant(Warrant::ROOT);
    for class in 10..=15 {
        assert_eq!(resolve(plain, class), Err(CapError::MissingPerms), "class {class}");
    }
    assert!(!t.use_kind_resource_uncontained(ty::MMIO, 7, CapPerms::READ, Some(op(CapKind::Device, device::RESET, 1))));
    assert_eq!(resolve(plain, 9), Ok(7));
    let deadline = grant(Warrant { expiry_ns: u64::MAX, ..Warrant::ROOT });
    assert_eq!(resolve(deadline, device::RESET), Err(CapError::MissingPerms));
    assert_eq!(resolve(deadline, device::ESCAPE), Err(CapError::MissingPerms));
    let quota = grant(with_caveats(&[(caveat::QUOTA, 1)]));
    assert_eq!(resolve(quota, device::RESET), Err(CapError::MissingPerms));
    assert_eq!(resolve(quota, device::ESCAPE), Err(CapError::MissingPerms));
    assert_eq!(resolve(quota, 1), Ok(7), "the refused use took no quota");
    assert_eq!(resolve(quota, 1), Err(CapError::Revoked));
    let masked = grant(with_caveats(&[(caveat::OP_MASK, (1 << device::RESET) | (1 << 3))]));
    assert_eq!(resolve(masked, device::RESET), Ok(7));
    assert_eq!(resolve(masked, device::PM), Err(CapError::MissingPerms));
    assert_eq!(resolve(masked, device::ESCAPE), Err(CapError::MissingPerms));
    let escape = grant(with_caveats(&[(caveat::OP_MASK, 1 << device::ESCAPE)]));
    assert_eq!(resolve(escape, device::ESCAPE), Ok(7), "a mask that names 15 opens it");
    assert!(t.use_kind_resource_uncontained(ty::MMIO, 7, CapPerms::READ, Some(op(CapKind::Device, device::RESET, 1))));
}

#[test]
fn other_kinds_class_is_refused() {
    use azos_abi::cap::registry::op_class::{device, queue};
    use azos_abi::invoke::op;
    let _g = wguard();
    let t = Box::new(crate::cap::CapTable::empty());
    let w = with_caveats(&[(caveat::OP_MASK, u64::MAX)]);
    let cap = t.grant_warranted(ty::MMIO, CapPerms::READ, 7, CapExt::NONE, w).unwrap();
    let resolve = |kind, class| t.get_op(Cap::<Mmio>::from_raw(cap), CapPerms::READ, op(kind, class, 1));
    assert_eq!(resolve(CapKind::Device, device::RESET), Ok(7));
    assert_eq!(resolve(CapKind::Device, device::ESCAPE), Ok(7));
    assert_eq!(resolve(CapKind::Queue, queue::PROMISC), Err(CapError::MissingPerms));
    assert!(!t.use_kind_resource_uncontained(ty::MMIO, 7, CapPerms::READ, Some(op(CapKind::Queue, queue::PROMISC, 1))));
    let cap = t.grant_warranted(ty::NIC_QUEUE, CapPerms::READ, 8, CapExt::NONE, w).unwrap();
    assert_eq!(t.get_op(Cap::<NicQueue>::from_raw(cap), CapPerms::READ, op(CapKind::Queue, device::PCI_CFG, 1)), Err(CapError::MissingPerms));
    let (p, ph) = table_with(Warrant::ROOT);
    assert_eq!(use_op(&p, ph, device::ESCAPE), Err(CapError::MissingPerms), "Port has no escape assignment");
}

#[test]
fn transfer_adds_no_kind_authority() {
    use azos_abi::cap::registry::op_class::device;
    let _g = wguard();
    let (a, b) = (wtask(44), wtask(45));
    let h = cap_store::grant::<Mmio>(a.tid, CapPerms::RW_DELEGATE, 7).unwrap().raw();
    for class in [device::RESET, device::ESCAPE] {
        let mask = cav(&[(caveat::OP_MASK, 1 << class)]);
        for dup in [true, false] {
            let x = CapXfer { caveats: mask, ..CapXfer::new(h, dup) };
            assert_eq!(dup_x(&a, &b, x), Err(CapError::MissingPerms), "class {class}");
        }
    }
    let read = cav(&[(caveat::OP_MASK, 1)]);
    assert!(dup_x(&a, &b, CapXfer { caveats: read, ..CapXfer::new(h, true) }).is_ok());
}

/// A copy in the holder's own table is minted of a Domain, a region, a socket and an open file, and of no other kind. A revoke
/// of the source takes it. A file is copied through a descriptor of its own.
#[test]
fn copies_go_by_kind() {
    use crate::cap::targets::{Domain, File, Shm, Socket};
    let _g = wguard();
    let a = wtask(46);
    let ports = cap_store::grant::<Port>(a.tid, CapPerms::RW_DELEGATE, 3).unwrap().raw();
    let shm = cap_store::grant::<Shm>(a.tid, CapPerms::RW_DELEGATE, 3).unwrap().raw();
    let copy = |h| cap_store::derive_copy(a.tid, h, CapPerms::READ, 0, &Caveats::NONE, None);
    assert_eq!(copy(ports), Err(CapError::WrongKind));
    let rights = |h| cap_store::read_table(a.tid, |t| t.peek_raw(h).map(|(_, p, r)| (p, r))).unwrap();
    assert_eq!(rights(copy(shm).unwrap()), Some((CapPerms::READ, 3)));
    let wide = cap_store::derive_copy(a.tid, shm, CapPerms::ALL, 0, &Caveats::NONE, None);
    assert_eq!(wide, Err(CapError::MissingPerms), "wider than its source");
    let sock = cap_store::grant::<Socket>(a.tid, CapPerms::RW_DELEGATE, 4).unwrap().raw();
    assert_eq!(rights(copy(sock).unwrap()), Some((CapPerms::READ, 4)));
    let kept = cap_store::grant::<Socket>(a.tid, CapPerms::RW, 5).unwrap().raw();
    assert_eq!(copy(kept), Err(CapError::MissingPerms), "no DUP");
    let file = cap_store::grant::<File>(a.tid, CapPerms::RW_DELEGATE, 6).unwrap().raw();
    assert_eq!(copy(file), Err(CapError::WrongKind), "on the source's own descriptor");
    let own = cap_store::derive_copy(a.tid, file, CapPerms::READ, 0, &Caveats::NONE, Some(7)).unwrap();
    assert_eq!(rights(own), Some((CapPerms::READ, 7)));
    let dom = cap_store::grant::<Domain>(a.tid, CapPerms::RW_DELEGATE, 3).unwrap().raw();
    let c = copy(dom).unwrap();
    let held = || cap_store::read_table(a.tid, |t| t.peek_raw(c).is_some() && !t.is_void(c)).unwrap();
    assert!(held());
    cap_store::revoke_derived(a.tid, dom).unwrap();
    assert!(!held(), "revoked with its source");
}

/// What a holder has twice does not move away under its other handle: a region is lent by a DUP entry.
#[test]
fn copied_region_does_not_move() {
    use crate::cap::targets::{Shm, Socket};
    let _g = wguard();
    let (a, b) = (wtask(46), wtask(47));
    let moved = |h, dup| cap_store::move_caps(a.tid, b.tid, &[CapXfer::new(h, dup)], true, &mut [azos_abi::cap::CAP_NULL; 1]);
    for h in [
        cap_store::grant::<Shm>(a.tid, CapPerms::RW_DELEGATE, 3).unwrap().raw(),
        cap_store::grant::<Socket>(a.tid, CapPerms::RW_DELEGATE, 4).unwrap().raw(),
    ] {
        let c = cap_store::derive_copy(a.tid, h, CapPerms::READ.union(CapPerms::DELEGATE), 0, &Caveats::NONE, None).unwrap();
        assert_eq!((moved(h, false), moved(c, false)), (Err(CapError::MissingPerms), Err(CapError::MissingPerms)));
        if h.kind() == ty::SHM.raw() {
            assert_eq!(moved(c, true), Ok(1), "lent");
        }
        cap_store::with_table(a.tid, |t| t.delete_raw(c));
        assert_eq!(moved(h, false), Ok(1), "the last handle");
    }
}

/// The serve class of an endpoint comes with a grant: a derive of a holder that
/// has it keeps it or drops it, and one of a holder without it cannot ask for it.
#[test]
fn derive_keeps_or_drops_serve() {
    use azos_abi::cap::registry::op_class::endpoint::SERVE;
    use azos_abi::invoke::op;
    let _g = wguard();
    host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    let t = Box::new(crate::cap::CapTable::empty());
    crate::cap::set_clock(clock);
    let grant = |w| t.grant_warranted(ty::ENDPOINT, CapPerms::RW_DELEGATE, 3, CapExt::NONE, w).unwrap();
    let mint = |src, mask: u64| t.mint_badged_caveated(1, src, 5, CapPerms::RW, 0, &cav(&[(caveat::OP_MASK, mask)]));
    let serves = |h| t.get_op(Cap::<Endpoint>::from_raw(h), CapPerms::READ, op(CapKind::Endpoint, SERVE, 1)).is_ok();
    let plain = grant(Warrant::ROOT);
    assert!(!serves(plain));
    assert!(serves(mint(plain, 1 << SERVE).unwrap()), "the endpoint owner issues serve authority");
    let limited = grant(with_caveats(&[(caveat::OP_MASK, 1)]));
    assert!(!serves(mint(limited, 1 << SERVE).unwrap()), "the inherited mask still denies serve");
    let write_only = t.grant_warranted(ty::ENDPOINT, CapPerms::WRITE.union(CapPerms::DUP), 3, CapExt::NONE, Warrant::ROOT).unwrap();
    assert_eq!(t.mint_badged_caveated(1, write_only, 5, CapPerms::WRITE, 0, &cav(&[(caveat::OP_MASK, 1 << SERVE)])), Err(CapError::MissingPerms));
    let server = grant(with_caveats(&[(caveat::OP_MASK, 1 << SERVE | 1)]));
    assert!(serves(server));
    assert!(serves(mint(server, 1 << SERVE).unwrap()), "kept");
    assert!(!serves(mint(server, 1).unwrap()), "dropped");
}

#[test]
fn method_mask_known_but_refused() {
    let _g = wguard();
    let t = Box::new(crate::cap::CapTable::empty());
    let w = with_caveats(&[(caveat::METHOD_MASK, u64::MAX)]);
    let h = t.grant_warranted(ty::ENDPOINT, CapPerms::READ, 7, CapExt::NONE, w).unwrap();
    assert!(!caveat::evaluated(caveat::METHOD_MASK));
    assert_eq!(t.get_hosted_uncontained(Cap::<Endpoint>::from_raw(h), CapPerms::READ), Err(CapError::MissingPerms));
    assert_eq!(t.get_op(Cap::<Endpoint>::from_raw(h), CapPerms::READ, azos_abi::invoke::op(CapKind::Endpoint, 0, 1)), Err(CapError::MissingPerms));
}

/// An expiry caveat is a deadline: a use at or after it is `Revoked`, the
/// capability is no longer held, a derived copy is bound by it, and the
/// earlier of two is the one that counts. **Canary.** In `gate`, compare
/// `now > arg`: the at-the-deadline assertion goes red; skip the `EXPIRY` arm:
/// the whole test goes red.
#[test]
fn an_expiry_caveat_ends_the_capability() {
    let _g = wguard();
    let (t, h) = table_with(with_caveats(&[(caveat::EXPIRY, 1000), (caveat::EXPIRY, 500)]));
    NOW.store(499, Ordering::SeqCst);
    assert_eq!(use_plain(&t, h), Ok(7), "before either deadline");
    assert!(t.holds_kind_with(ty::PORT, CapPerms::READ));
    NOW.store(500, Ordering::SeqCst);
    assert_eq!(use_plain(&t, h), Err(CapError::Revoked), "the earlier caveat holds at 500");
    assert!(!t.holds_kind_with(ty::PORT, CapPerms::READ), "an expired capability is not held");
    assert!(t.is_void(h));
    // The word answers nothing from a cache: the gate flag is up.
    let w = t.slot_word(h);
    assert_eq!(crate::cap::CapTable::word_grants(w, h, ty::PORT, CapPerms::READ), None);
    // A caveat added by a derive binds the copy and not the source.
    let (s, sh) = table_with(Warrant::ROOT);
    let src = s.warrant_of(sh).unwrap();
    let (_, w) = narrow_warrant(CapPerms::RW_DELEGATE, &src, &DeriveSpec { caveats: cav(&[(caveat::EXPIRY, 800)]), ..DeriveSpec::SAME }).unwrap();
    let c = s.grant_warranted(ty::PORT, CapPerms::RW_DELEGATE, 8, CapExt::NONE, w).unwrap();
    NOW.store(900, Ordering::SeqCst);
    assert_eq!(use_plain(&s, sh), Ok(7), "the source has no deadline");
    assert_eq!(use_plain(&s, c), Err(CapError::Revoked), "the copy does");
}

/// A quota caveat counts uses: each use that passes takes one, a refused use
/// takes none, presence takes none, and at 0 the capability is `Revoked`.
/// **Canary.** Drop the charge loop in `gate`: the third use succeeds; charge
/// in `Probe::Held`: the presence assertion goes red; charge before the other
/// caveats are checked: the refused-op assertion goes red.
#[test]
fn a_quota_caveat_counts_uses() {
    let _g = wguard();
    let (t, h) = table_with(with_caveats(&[(caveat::QUOTA, 3), (caveat::OP_MASK, 0b10)]));
    for _ in 0..4 {
        assert!(t.holds_kind_with(ty::PORT, CapPerms::READ), "presence takes no count");
    }
    assert_eq!(use_op(&t, h, 0), Err(CapError::MissingPerms), "a refused use takes no count");
    assert_eq!(t.warrant_of(h).unwrap().caveats.as_slice()[0].arg, 3);
    assert_eq!(use_op(&t, h, 1), Ok(7));
    assert_eq!(use_op(&t, h, 1), Ok(7));
    assert_eq!(t.warrant_of(h).unwrap().caveats.as_slice()[0].arg, 1, "two uses taken");
    assert_eq!(use_op(&t, h, 1), Ok(7));
    assert_eq!(use_op(&t, h, 1), Err(CapError::Revoked), "spent");
    assert!(!t.holds_kind_with(ty::PORT, CapPerms::READ), "a spent capability is not held");
    // A copy starts with what is left and counts on its own.
    let (s, sh) = table_with(with_caveats(&[(caveat::QUOTA, 5)]));
    assert_eq!(use_plain(&s, sh), Ok(7));
    let src = s.warrant_of(sh).unwrap();
    let (_, w) = narrow_warrant(CapPerms::RW_DELEGATE, &src, &DeriveSpec::SAME).unwrap();
    assert_eq!(w.caveats.as_slice()[0].arg, 4);
}

/// The kind the resolve does not evaluate (node) is carried and derived
/// faithfully but discharges nothing: a use is refused until its evaluator
/// exists, presence is unaffected. (Declassify is evaluated since B4:
/// `b4.rs`.) **Canary.** Let the
/// catch-all arm of `gate` pass: the refusals go red.
#[test]
fn a_reserved_kind_is_carried_but_never_discharged() {
    let _g = wguard();
    for kind in [caveat::NODE, caveat::CONFIRM, caveat::RANGE, caveat::CEILING, caveat::PLAN, caveat::NET] {
        assert!(caveat::known(kind));
        assert!(!caveat::evaluated(kind));
        let (t, h) = table_with(with_caveats(&[(kind, 42)]));
        assert_eq!(t.warrant_of(h).unwrap().caveats.as_slice(), &[Caveat::new(kind, 42)], "carried");
        assert_eq!(use_plain(&t, h), Err(CapError::MissingPerms), "kind {kind}");
        assert_eq!(use_op(&t, h, 0), Err(CapError::MissingPerms), "kind {kind} with an op");
        assert!(t.holds_kind_with(ty::PORT, CapPerms::READ), "kind {kind}: held, not usable");
    }
}

/// A derive and a move copy the caveats whole and a transfer may append, across
/// tables; a receiver with no free caveat block refuses before the sender
/// loses anything. **Canary.** In `xfer_plan` pass `Caveats::NONE` to the
/// spec AND build the warrant without `src.caveats` (drop the `append` seed):
/// the dup assertion goes red; drop the `free_caveat_blocks` test of
/// `move_locked`: the full-pool move leaves the sender without its capability.
#[test]
fn derive_and_move_keep_the_caveats() {
    let _g = wguard();
    let (a, b, c) = (wtask(44), wtask(45), wtask(46));
    let r = root_with(&a, CapPerms::RW_DELEGATE, 5, with_caveats(&[(caveat::QUOTA, 5)]));
    assert_eq!(cap_store::get(a.tid, ch(r), CapPerms::READ), Ok(5));
    let d = dup_x(&a, &b, CapXfer { caveats: cav(&[(caveat::EXPIRY, 5000)]), ..CapXfer::new(r, true) }).unwrap();
    assert_eq!(
        warrant(&b, d).caveats.as_slice(),
        &[Caveat::new(caveat::QUOTA, 4), Caveat::new(caveat::EXPIRY, 5000)],
        "what the source had left, taken from it, then the request",
    );
    NOW.store(5000, Ordering::SeqCst);
    assert_eq!(cap_store::get(b.tid, ch(d), CapPerms::READ), Err(CapError::Revoked), "the copy's deadline");
    assert_eq!(cap_store::get(a.tid, ch(r), CapPerms::READ), Err(CapError::Revoked), "the copy took the source's count");
    // A move keeps the list and the count.
    NOW.store(0, Ordering::SeqCst);
    let r2 = root_with(&a, CapPerms::RW_DELEGATE, 5, with_caveats(&[(caveat::QUOTA, 3)]));
    assert_eq!(cap_store::get(a.tid, ch(r2), CapPerms::READ), Ok(5));
    let moved = cap_store::move_cap(a.tid, c.tid, r2, None).unwrap();
    assert_eq!(warrant(&c, moved).caveats.as_slice(), &[Caveat::new(caveat::QUOTA, 2)]);
    assert!(cap_store::get(a.tid, ch(r2), CapPerms::READ).is_err(), "a move leaves the sender without it");
    // A receiver with every block taken: refused, the sender keeps its own.
    let full = wtask(47);
    let n = cap_store::with_table(full.tid, |t| t.free_caveat_blocks()).unwrap();
    for i in 0..n {
        root_with(&full, CapPerms::RW_DELEGATE, 100 + i as u32, with_caveats(&[(caveat::QUOTA, 1)]));
    }
    assert_eq!(cap_store::with_table(full.tid, |t| t.free_caveat_blocks()).unwrap(), 0);
    let held = root_with(&a, CapPerms::RW_DELEGATE, 6, with_caveats(&[(caveat::QUOTA, 9)]));
    assert_eq!(dup(&a, &full, held), Err(CapError::NoSpace));
    assert_eq!(cap_store::move_cap(a.tid, full.tid, held, None), Err(CapError::NoSpace));
    assert_eq!(cap_store::get(a.tid, ch(held), CapPerms::READ), Ok(6), "still the sender's");
    // A capability without caveats still fits.
    let plain = root(&a, CapPerms::RW_DELEGATE, 7);
    assert!(dup(&a, &full, plain).is_ok());
    // And the grant itself is refused, not stored without its caveats.
    let refused = cap_store::with_table(full.tid, |t| {
        t.grant_warranted(ty::PORT, CapPerms::RW_DELEGATE, 9, CapExt::NONE, with_caveats(&[(caveat::QUOTA, 1)]))
    })
    .unwrap();
    assert!(refused.is_none());
}

/// A freed slot leaves no caveat behind: the next occupant of the slot, and
/// of the block, starts clean, and a stale handle names nothing.
/// **Canary.** Drop the `wipe` from `release_warrant`: the block count goes
/// red; stop zeroing `meta` there: the reused slot reads the old caveats.
#[test]
fn a_freed_slots_caveats_do_not_come_back() {
    let _g = wguard();
    let (t, h) = table_with(with_caveats(&[(caveat::OP_MASK, 0b10), (caveat::QUOTA, 2)]));
    for _ in 0..t.free_slots() {
        t.grant::<Port>(CapPerms::READ, 0).unwrap();
    }
    let total = t.free_caveat_blocks() + 1;
    t.revoke_raw(h);
    assert_eq!(t.free_caveat_blocks(), total, "the block is free again");
    assert!(t.warrant_of(h).is_none(), "the stale handle names nothing");
    let again = t.grant_warranted(ty::PORT, CapPerms::RW_DELEGATE, 7, CapExt::NONE, Warrant::ROOT).unwrap();
    assert_eq!(again.slot(), h.slot(), "the same slot");
    assert!(t.warrant_of(again).unwrap().caveats.is_empty());
    assert_eq!(use_op(&t, again, 0), Ok(7), "nothing of the old mask");
    assert_eq!(t.free_caveat_blocks(), total);
    // A wipe of the table frees the pool as well.
    assert!(t.revoke_raw(again));
    let _ = t.grant_warranted(ty::PORT, CapPerms::RW_DELEGATE, 8, CapExt::NONE, with_caveats(&[(caveat::QUOTA, 1)])).unwrap();
    assert_eq!(t.free_caveat_blocks(), total - 1);
    t.clear_all();
    assert_eq!(t.free_caveat_blocks(), total);
}

/// A fork copy (`install_at`) carries the caveats of the capability it copies,
/// as it carries its deadline: a child cannot shed an op mask by forking.
/// **Canary.** Install with `Warrant::ROOT` regardless: the copy answers any op.
#[test]
fn an_installed_copy_keeps_the_caveats() {
    let _g = wguard();
    let (t, h) = table_with(with_caveats(&[(caveat::OP_MASK, 0b10)]));
    let w = t.warrant_of(h).unwrap();
    let child = crate::cap::CapTable::empty();
    let at = CapHandle::pack_checked(ty::PORT, 1, 3).expect("handle fields fit");
    assert!(child.install_at(at, CapPerms::RW_DELEGATE, 7, &w));
    assert_eq!(child.warrant_of(at).unwrap().caveats, w.caveats);
    assert_eq!(use_op(&child, at, 0), Err(CapError::MissingPerms));
    assert_eq!(use_op(&child, at, 1), Ok(7));
    // A full pool refuses the copy rather than install it unrestricted.
    let n = child.free_caveat_blocks();
    for i in 0..n {
        let hh = CapHandle::pack_checked(ty::PORT, 1, (10 + i as u16) as u32).expect("handle fields fit");
        assert!(child.install_at(hh, CapPerms::RW_DELEGATE, 1, &w));
    }
    assert!(!child.install_at(CapHandle::pack_checked(ty::PORT, 1, 4).expect("handle fields fit"), CapPerms::RW_DELEGATE, 7, &w));
}

// ── A call to an endpoint the kernel hosts: the mask is over IDL ops ─────────

fn hosted_resolve(t: &crate::cap::CapTable, h: CapHandle) -> Result<u32, CapError> {
    t.get_hosted_uncontained(Cap::<Port>::from_raw(h), CapPerms::NONE)
}

/// A call to a hosted interface has no op when its capability resolves, so the
/// resolve passes an `OP_MASK` and reports the mask; the mask is the
/// intersection of the capability's `OP_MASK` caveats, all ones for none. The
/// opless resolve of the same capability still refuses it, and a use that
/// names its op (a class) is unchanged.
///
/// **Canary.** Make `Probe::Hosted` refuse an `OP_MASK` (the `Use(None)` arm):
/// the first assertion is red. Return the first caveat's mask instead of the
/// intersection: the second is.
#[test]
fn a_hosted_call_passes_an_op_mask_and_reports_it() {
    let _g = wguard();
    let (t, h) = table_with(with_caveats(&[(caveat::OP_MASK, 0b0110), (caveat::OP_MASK, 0b1100)]));
    assert_eq!(hosted_resolve(&t, h), Ok(7), "the mask is held to the op after the resolve");
    assert_eq!(t.hosted_op_mask(h), 0b0100, "two masks give the ops both list");
    assert_eq!(use_plain(&t, h), Err(CapError::MissingPerms), "an opless use still fails closed");
    assert_eq!(use_op(&t, h, 2), Ok(7), "a use that names its op class is unchanged");
    let (u, uh) = table_with(Warrant::ROOT);
    assert_eq!(hosted_resolve(&u, uh), Ok(7));
    assert_eq!(u.hosted_op_mask(uh), u64::MAX, "no caveat, every op");
    assert_eq!(u.hosted_op_mask(CapHandle::pack_checked(ty::PORT, 9, 200).expect("handle fields fit")), 0, "not a live handle: no op");
}

/// Passing the mask passes nothing else: a hosted call is a use, so a deadline
/// ends it, a quota is left to the op (`charge_hosted`, where `khost::admit`
/// knows it) and a caveat the resolve
/// cannot evaluate (`NODE`) refuses it, exactly as for a use that names an op.
///
/// **Canary.** Let `Probe::Hosted` skip the rest of the walk (return at the
/// `OP_MASK` arm): the deadline, quota and reserved-kind assertions are red.
#[test]
fn a_hosted_call_still_meets_every_other_caveat() {
    let _g = wguard();
    let (t, h) = table_with(with_caveats(&[(caveat::OP_MASK, 0b10), (caveat::QUOTA, 2)]));
    for _ in 0..3 {
        assert_eq!(hosted_resolve(&t, h), Ok(7), "the resolve charges nothing: the op is not known yet");
    }
    assert_eq!(t.charge_hosted(h, || false, || false), Ok(()));
    assert_eq!(t.charge_hosted(h, || false, || false), Ok(()));
    assert_eq!(t.charge_hosted(h, || false, || false), Err(CapError::Revoked), "the third call is past the quota");
    let (e, eh) = table_with(with_caveats(&[(caveat::OP_MASK, 0b10), (caveat::EXPIRY, 0)]));
    assert_eq!(hosted_resolve(&e, eh), Err(CapError::Revoked), "a lapsed deadline");
    let (n, nh) = table_with(with_caveats(&[(caveat::OP_MASK, 0b10), (caveat::NODE, 1)]));
    assert_eq!(hosted_resolve(&n, nh), Err(CapError::MissingPerms), "a caveat nobody evaluates");
}

/// **Canary.** With the caveat walk skipped, the refusals above stop refusing:
/// an op outside the mask passes, a spent quota still resolves and a reserved
/// kind is discharged. A test that passes with the walk skipped checks nothing.
#[test]
fn skipping_the_caveat_walk_is_caught() {
    let _g = wguard();
    let (t, h) = table_with(with_caveats(&[(caveat::OP_MASK, 0b10)]));
    let (q, qh) = table_with(with_caveats(&[(caveat::QUOTA, 1)]));
    let (r, rh) = table_with(with_caveats(&[(caveat::RECEIPT, 1)]));
    assert_eq!(use_op(&t, h, 0), Err(CapError::MissingPerms));
    assert_eq!(use_plain(&q, qh), Ok(7));
    assert_eq!(use_plain(&q, qh), Err(CapError::Revoked));
    assert_eq!(use_plain(&r, rh), Err(CapError::MissingPerms));
    {
        let _armed = Armed::new();
        assert_eq!(use_op(&t, h, 0), Ok(7), "the op outside the mask passes");
        assert_eq!(use_plain(&q, qh), Ok(7), "the spent quota resolves");
        assert_eq!(use_plain(&r, rh), Ok(7), "the reserved kind is discharged");
    }
    assert_eq!(use_op(&t, h, 0), Err(CapError::MissingPerms), "disarmed");
}
