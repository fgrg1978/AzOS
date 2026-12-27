// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host-side tests for the `azos_abi` crate.
//!
//! The kernel-side crate is `no_std` and bound to RISC-V; running the
//! `#[cfg(test)]` suites inside it requires this excluded crate.
//!
//! A handle's type may state fewer rights than its slot has. What needs more does not build.
//!
//! ```
//! use azos_abi::cap::{rights::{Has, Read, ReadWrite, Write}, targets::File, Cap, CapRef};
//! # #[no_mangle] extern "Rust" fn azos_cap_close(_: azos_abi::cap::HandleWord) {}
//! fn read(_: CapRef<'_, File, impl Has<Read>>) {}
//! fn write(_: CapRef<'_, File, impl Has<Write>>) {}
//! fn uses(full: Cap<File>) {
//!     read(full.as_ref());
//!     write(full.as_ref());
//!     let both: Cap<File, ReadWrite> = full.limit();
//!     write(both.as_ref());
//!     let one: Cap<File, Read> = both.limit();
//!     read(one.as_ref());
//! }
//! ```
//!
//! A write through a handle that states `Read`.
//!
//! ```compile_fail,E0277
//! use azos_abi::cap::{rights::{Has, Read, Write}, targets::File, Cap, CapRef};
//! fn write(_: CapRef<'_, File, impl Has<Write>>) {}
//! fn uses(one: Cap<File, Read>) {
//!     write(one.as_ref());
//! }
//! ```
//!
//! Rights stated away do not come back.
//!
//! ```compile_fail,E0308
//! use azos_abi::cap::{rights::{Read, ReadWrite}, targets::File, Cap};
//! fn uses(one: Cap<File, Read>) -> Cap<File, ReadWrite> {
//!     one.limit()
//! }
//! ```
//!
//! A handle is copied by asking the kernel, never by `clone`.
//!
//! ```compile_fail,E0599
//! use azos_abi::cap::{targets::File, Cap};
//! fn uses(full: Cap<File>) -> Cap<File> {
//!     full.clone()
//! }
//! ```

#[cfg(test)]
mod cap_wire;
#[cfg(test)] mod dir_rights;
#[cfg(test)]
mod cursor;
#[cfg(test)]
mod fixed_block;
#[cfg(test)]
#[path = "../../../../crates/core/abi/src/fixed.rs"]
mod fixed;
#[cfg(test)]
mod fixed_tests;
#[cfg(test)]
mod registry;
#[cfg(test)]
mod reserved;
mod l2_reservations;
#[cfg(test)]
mod permit;
#[cfg(test)]
mod rv32_pairs;
#[cfg(test)]
mod unused_args;
#[cfg(test)]
mod vdso_slots;

#[cfg(test)]
mod cap_tests {
    use azos_abi::cap::{CapHandle, CapKind, CapPerms, CAP_NULL, ty, CapType};

    /// How many slots the handle's slot field can address — **derived from
    /// the public `SLOT_BITS`, not restated.**
    ///
    /// This was a hardcoded `256`, documented as a deliberate fifth copy of
    /// that number (alongside Kconfig, `crates/core/ipc`, `abi`'s own private
    /// mirror and `crates/core/topology`'s parser). `SLOT_BITS`
    /// went 8 → 9 to close a real defect — the fleet profile declared 512
    /// caps per task against a field that addressed 256, so slot 256 packed
    /// to the same handle as slot 0 — and this copy did not follow, which is
    /// exactly how a restated constant fails: the test kept asserting the
    /// old boundary and went red for the right change.
    ///
    /// Derived, it tracks the field automatically. What the tests below
    /// actually care about is the FIELD's width, which is what this now is.
    const ADDRESSABLE_SLOTS: u32 = 1 << CapHandle::SLOT_BITS;

    /// All 9 `CapKind` variants, in discriminant order.
    ///
    /// The length is written out rather than inferred so that adding a
    /// variant without adding it here is a compile error. An inferred
    /// `[CapKind; _]` would silently keep covering only the old set, which
    /// is the failure this array exists to prevent.
    const ALL_KINDS: [CapKind; 11] = [
        CapKind::Null,
        CapKind::Endpoint,
        CapKind::MemObj,
        CapKind::Queue,
        CapKind::Port,
        CapKind::Domain,
        CapKind::Node,
        CapKind::Device,
        CapKind::Log,
        CapKind::Thread,
        CapKind::Net,
    ];

    /// Every named type (kind and class) the kernel's tables hold.
    const ALL_TYPES: [CapType; 18] = [
        ty::ENDPOINT,
        ty::PORT,
        ty::SHM,
        ty::IORING,
        ty::TASK,
        ty::DOMAIN,
        ty::FILE,
        ty::LAUNCH,
        ty::SOCKET, ty::SWAP,
        ty::IRQ,
        ty::MMIO,
        ty::TRACE,
        ty::THREAD,
        ty::NET,
        ty::NET_LISTENER,
        ty::NET_STREAM,
        ty::NET_DATAGRAM,
    ];

    #[test]
    fn null_is_zero() {
        assert!(CAP_NULL.is_null());
        assert_eq!(CAP_NULL.to_word(), 0);
    }

    #[test]
    fn pack_unpack_round_trip() {
        let h = CapHandle::pack_checked(ty::PORT, 0x42, 0xAB).expect("handle fields fit");
        assert_eq!(h.kind(), ty::PORT.raw());
        assert_eq!(h.generation(), 0x42);
        assert_eq!(h.slot(), 0xAB);
    }

    /// Every named type round-trips through pack/unpack, crossed with the
    /// generation extremes.
    #[test]
    fn round_trip_every_type_and_gen_extreme() {
        for &ty in &ALL_TYPES {
            {
                for &gen in &[0u32, u32::from(CapHandle::MAX_GENERATION)] {
                    for &slot in &[0u32, ADDRESSABLE_SLOTS - 1] {
                        let h = CapHandle::pack_checked(ty, gen, slot).expect("handle fields fit");
                        assert_eq!(
                            h.kind(),
                            ty.raw(),
                            "type mismatch for {ty:?}/gen={gen}/slot={slot}"
                        );
                        assert_eq!(
                            h.generation(),
                            gen,
                            "generation mismatch for {ty:?}/gen={gen}/slot={slot}"
                        );
                        assert_eq!(
                            h.slot(),
                            slot,
                            "slot mismatch for {ty:?}/gen={gen}/slot={slot}"
                        );
                    }
                }
            }
        }
    }

    /// A type is a kind in the low four bits and a class in the high two; the
    /// handle's six-bit field holds all 64 values, 63 the largest. 63 must
    /// round-trip through the raw field and name no type. The 26-bit shift
    /// below is the documented wire position of the field (bits 62..57); it
    /// is not accessible as a public constant, so this test reconstructs it
    /// directly against the documented format rather than through `pack()`.
    #[test]
    fn max_representable_type_round_trips_but_names_nothing() {
        const KIND_SHIFT: u32 = 57;
        const MAX_KIND: u64 = 0x3F; // 6 bits: 63

        let h = CapHandle::from_wire(MAX_KIND << KIND_SHIFT).unwrap_or(azos_abi::cap::CAP_NULL);
        assert_eq!(h.kind(), 63, "the field must be able to hold 63");
        assert_eq!(CapType::from_raw(h.kind()), None, "63 is kind 15, class 3: no such kind");
    }

    /// Negative case: a slot index one past what the field can address must
    /// NOT round-trip — it silently truncates instead of being rejected,
    /// which is exactly the sharp edge callers must not hit. The fleet
    /// profile sat on the wrong side of this edge while `SLOT_BITS` was 8.
    /// A generation is the whole of the slot word's field: the handle cannot
    /// name one the slot could not store, nor the reverse.
    #[test]
    fn the_generation_field_is_the_slot_words() {
        assert_eq!(CapHandle::MAX_GENERATION, u16::MAX);
        let h = CapHandle::pack_checked(ty::SHM, (CapHandle::MAX_GENERATION) as u32, 1).expect("handle fields fit");
        assert_eq!(h.generation(), u32::from(CapHandle::MAX_GENERATION));
        assert_eq!(h.slot(), 1);
        assert_eq!(h.kind(), ty::SHM.raw());
        let w = azos_abi::cap::slot_word::encode(ty::SHM, CapPerms::RW, CapHandle::MAX_GENERATION, 9);
        assert_eq!(u32::from(azos_abi::cap::slot_word::generation(w)), h.generation());
    }

    #[test]
    fn slot_one_past_maximum_does_not_round_trip() {
        assert!(CapHandle::pack_checked(ty::PORT, 0, ADDRESSABLE_SLOTS).is_none());
    }

    #[test]
    fn perms_contains_logic() {
        assert!(CapPerms::ALL.contains(CapPerms::READ));
        assert!(CapPerms::ALL.contains(CapPerms::DUP));
        assert!(!CapPerms::READ.contains(CapPerms::WRITE));
        assert!(CapPerms::RW.contains(CapPerms::READ));
        assert!(CapPerms::RW.contains(CapPerms::WRITE));
        assert!(!CapPerms::RW.contains(CapPerms::DUP));
    }

    #[test]
    fn kind_from_raw_recognises_all() {
        for (raw, kind) in (0u8..=9).chain([11]).zip(ALL_KINDS) {
            assert_eq!(CapKind::from_raw(raw), Some(kind), "kind {raw}");
            assert_eq!(kind.denial_code(), raw, "a denial is recorded under the discriminant");
        }
        // The first tag past the last variant, and the byte's own maximum,
        // must both stay unpopulated. `from_raw` has no catch-all arm, so
        // this is the assertion that a future variant added to the enum
        // without an arm here is caught rather than aliasing.
        assert_eq!(CapKind::from_raw(10), None);
        assert_eq!(azos_abi::cap::reserved_kind::ACCEL, 12);
        for r in [azos_abi::cap::reserved_kind::ACCEL, azos_abi::cap::reserved_kind::ESCAPE] {
            assert!(r > 9 && r < 16, "reserved tags sit after Thread (9)");
            assert_eq!(CapKind::from_raw(r), None, "a reserved tag is not a kind yet: fail closed");
        }
        assert_eq!(CapKind::from_raw(15), None);
        assert_eq!(CapKind::from_raw(16), None, "the class bits are not part of a kind");
        assert_eq!(CapKind::from_raw(255), None);
    }

    /// A reserved tag is its own number and no variant's.
    /// **Canary.** `accel-kind-live-canary` decodes `ACCEL` as a kind.
    #[test]
    fn reserved_kind_tags_are_distinct() {
        use azos_abi::cap::reserved_kind::{ACCEL, ESCAPE, NODE};
        assert_eq!([ACCEL, NODE, ESCAPE], [12, 13, 15]);
        for r in [ACCEL, NODE, ESCAPE] {
            assert_eq!(CapKind::from_raw(r), None);
        }
    }

    /// The decoder of a six-bit type: a named kind with any class below
    /// `CapType::CLASSES` is a type, except Null, which has class 0 only; a
    /// kind that does not exist, or bits past the field, are not.
    #[test]
    fn type_from_raw_recognises_exactly_the_kind_class_pairs() {
        assert_eq!(CapType::from_raw(0), Some(CapType::NULL));
        for raw in [16u8, 32, 48] {
            assert_eq!(CapType::from_raw(raw), None, "Null with class {} is no type", raw >> 4);
        }
        for raw in 0u8..=255 {
            let want = raw < 64 && CapKind::from_raw(raw & 0x0F).is_some() && (raw == 0 || raw & 0x0F != 0);
            assert_eq!(CapType::from_raw(raw).is_some(), want, "raw {raw}");
        }
        // The named types sit where the micro kernel needs them: below 32 for
        // every type it hands out, so a handle never reads as a negative rv32
        // result.
        for t in [ty::ENDPOINT, ty::MMIO, ty::SHM, ty::LAUNCH, ty::THREAD] {
            assert!(t.raw() < 32, "{t:?}");
        }
    }

    /// Every named type survives the byte round trip, and no two share a raw
    /// value.
    #[test]
    fn every_type_decodes_back_to_itself() {
        for &t in &ALL_TYPES {
            assert_eq!(CapType::from_raw(t.raw()), Some(t), "{t:?} (raw {}) does not decode", t.raw());
            assert_eq!(CapType::new(t.kind(), t.class()), t);
        }
        let mut raws: Vec<u8> = ALL_TYPES.iter().map(|t| t.raw()).collect();
        raws.sort_unstable();
        raws.dedup();
        assert_eq!(raws.len(), ALL_TYPES.len(), "two types share a raw value");
    }

    #[test]
    fn perms_union_intersection() {
        let r = CapPerms::READ;
        let w = CapPerms::WRITE;
        let rw = r.union(w);
        assert!(rw.contains(CapPerms::READ));
        assert!(rw.contains(CapPerms::WRITE));
        assert_eq!(rw.intersection(CapPerms::READ).bits(), CapPerms::READ.bits());
    }
}

#[cfg(test)]
mod error_tests {
    use azos_abi::error::Status;

    #[test]
    fn round_trip_all_known_errnos() {
        let cases = [
            Status::Refused,
            Status::NotFound,
            Status::Io,
            Status::BadHandle,
            Status::Again,
            Status::NoMemory,
            Status::Denied,
            Status::Fault,
            Status::Busy,
            Status::Exists,
            Status::NoDevice,
            Status::Invalid,
            Status::Unsupported,
            Status::NameTooLong,
            Status::NotEmpty,
            Status::Canceled,
            Status::NotOwner,
            Status::CapKind,
            Status::CapPerms,
            Status::CapStale,
            Status::Topology,
            Status::Safety,
            Status::Auth,
            Status::Replay,
            Status::Signature,
            Status::Rollback,
            Status::Quota,
            Status::AbiVersion,
            Status::PeerDied,
            Status::Revoked,
            Status::NoSenders,
            Status::MsgForm,
            Status::Deadline,
            Status::RtProxy,
            Status::Eof,
            Status::Purged,
            Status::Admission,
            Status::TimedOut,
            Status::Interrupted,
            Status::BrokenPipe,
            Status::MessageTooLong,
        ];
        for e in cases {
            let ret = e.to_syscall_ret();
            assert!(ret < 0, "{:?} maps to non-negative", e);
            assert_eq!(
                Status::from_syscall_ret(ret),
                Some(e),
                "round-trip failure for {:?}",
                e
            );
        }
    }

    #[test]
    fn non_negative_is_not_error() {
        assert_eq!(Status::from_syscall_ret(0), None);
        assert_eq!(Status::from_syscall_ret(42), None);
        assert_eq!(Status::from_syscall_ret(i64::MAX), None);
    }

    #[test]
    fn unknown_negative_returns_none() {
        // -999 is not in our errno table.
        assert_eq!(Status::from_syscall_ret(-999), None);
    }

    #[test]
    fn the_numbers_are_the_native_abis() {
        // The wire numbers, every one written out:
        // two statuses swapped in the list stay dense and pass every other
        // check, and only this table sees it. A new status is appended here.
        const GOLDEN: [(&str, i64); 62] = [
            ("Refused", 1),
            ("Invalid", 2),
            ("Fault", 3),
            ("Unsupported", 4),
            ("NoMemory", 5),
            ("Again", 6),
            ("Busy", 7),
            ("Interrupted", 8),
            ("TimedOut", 9),
            ("Canceled", 10),
            ("Deadline", 11),
            ("Deadlock", 12),
            ("Quota", 13),
            ("AbiVersion", 14),
            ("BadHandle", 15),
            ("CapKind", 16),
            ("CapPerms", 17),
            ("CapStale", 18),
            ("Revoked", 19),
            ("TableFull", 20),
            ("Denied", 21),
            ("NotOwner", 22),
            ("NotFound", 23),
            ("Exists", 24),
            ("NotDir", 25),
            ("IsDir", 26),
            ("NotEmpty", 27),
            ("NameTooLong", 28),
            ("NoSpace", 29),
            ("ReadOnly", 30),
            ("Io", 31),
            ("NoDevice", 32),
            ("BrokenPipe", 33),
            ("Eof", 34),
            ("Purged", 35),
            ("NoTask", 36),
            ("NotChild", 37),
            ("PeerDied", 38),
            ("NoSenders", 39),
            ("Over", 40),
            ("MsgForm", 41),
            ("RtProxy", 42),
            ("Admission", 43),
            ("Topology", 44),
            ("Safety", 45),
            ("Auth", 46),
            ("Replay", 47),
            ("Signature", 48),
            ("Rollback", 49),
            ("MessageTooLong", 50),
            ("Medium", 51),
            ("DataCheck", 52),
            ("IsaFeature", 53),
            ("Contained", 54),
            ("CrossDevice", 55),
            ("FileTooLarge", 56),
            ("LinkLoop", 57),
            ("PeerReset", 58),
            ("Unreachable", 59),
            ("TooDeep", 60),
            ("NotRecoverable", 61), ("PeerLost", 62),
        ];
        assert_eq!(azos_abi::error::STATUS_VERSION, azos_abi::version::Version::new(1, 9));
        assert_eq!(Status::ALL.len(), GOLDEN.len(), "a status was added or removed: append it to GOLDEN");
        for (s, (name, code)) in Status::ALL.into_iter().zip(GOLDEN) {
            assert_eq!((format!("{s:?}").as_str(), s as i64), (name, code));
        }
        assert_eq!((Status::LAST, Status::RESERVED_MAX), (62, 4095));
    }

    #[test]
    fn status_message_too_long_50() {
        for (status, number) in [
            (Status::MessageTooLong, 50),
            (Status::Medium, 51),
            (Status::DataCheck, 52),
            (Status::IsaFeature, 53),
            (Status::Contained, 54),
            (Status::CrossDevice, 55),
            (Status::FileTooLarge, 56),
            (Status::LinkLoop, 57),
            (Status::PeerReset, 58),
            (Status::Unreachable, 59), (Status::TooDeep, 60),
            (Status::NotRecoverable, 61), (Status::PeerLost, 62),
        ] {
            assert_eq!(status as u32, number);
            assert_eq!(Status::from_code(number as u64), Some(status));
        }
    }
}

/// `SYS_INVOKE`'s wire format (`azos_abi::invoke`).
#[cfg(test)]
mod invoke_abi {
    use azos_abi::cap::ty;
    use azos_abi::invoke::*;

    /// `tools/build/syscall_defs.py` hands the hand-assembled test programs the raw
    /// type of the console (`CONSOLE_TYPE`); the micro kernel returns handles
    /// as positive results on rv32, so every type stays below 32.
    #[test]
    fn the_console_type_is_the_number_the_assembler_is_given() {
        assert_eq!(ty::CONSOLE.raw(), 24);
        assert!(ty::CONSOLE.raw() < 32);
    }

    /// An op word is the op and the register-form flag, nothing else.
    #[test]
    fn the_op_word_keeps_the_op_below_the_flag() {
        assert_eq!(INVOKE_OP_MASK & INVOKE_REGS, 0);
        assert_eq!(INVOKE_FLAGS_KNOWN & INVOKE_OP_MASK, 0);
        assert_eq!(op_of(INVOKE_REGS | LOG_CONSOLE_WRITE as u64), LOG_CONSOLE_WRITE);
    }

    /// Every op of `invoke.rs` is `op(Kind, CLASS, n)`, named after its kind,
    /// and no two ops are the same number: an op names exactly one thing.
    ///
    /// **Canary.** Give two ops the same index: red.
    #[test]
    fn ops_are_named_after_their_kind_and_never_repeat() {
        const SRC: &str = include_str!("../../../../crates/core/abi/src/invoke.rs");
        let mut seen = std::collections::BTreeMap::new();
        for line in SRC.lines() {
            let Some(rest) = line.strip_prefix("pub const ") else { continue };
            let Some((name, tail)) = rest.split_once(": u16 = op(CapKind::") else { continue };
            let kind = tail.split(',').next().unwrap().to_uppercase();
            assert!(name.starts_with(&format!("{kind}_")), "`{name}` is not named after its kind {kind}");
            let class = tail.split(',').nth(1).unwrap().trim();
            assert!(class.starts_with("CLASS_"), "`{name}`: class `{class}`");
            let n: u8 = tail.split(',').nth(2).unwrap().trim().trim_end_matches(");").parse().unwrap();
            if let Some(prev) = seen.insert((kind.clone(), class.to_string(), n), name.to_string()) {
                panic!("`{name}` and `{prev}` are the same op");
            }
        }
        assert!(!seen.is_empty());
    }

    /// A retired op number is never given to another op: no `op(..)` line of
    /// `invoke.rs` outside `RETIRED_OPS` names one.
    ///
    /// **Canary.** Give a live Domain op the index 39 in class `DRIVER`: red.
    #[test]
    fn retired_op_numbers_are_not_reused() {
        const SRC: &str = include_str!("../../../../crates/core/abi/src/invoke.rs");
        let class_of = |n: u8| {
            SRC.lines()
                .filter_map(|l| l.strip_prefix("pub const CLASS_"))
                .find_map(|l| {
                    let (name, v) = l.split_once(": u8 = ")?;
                    (v.trim_end_matches(';').parse::<u8>().ok()? == n).then(|| format!("CLASS_{name}"))
                })
                .unwrap()
        };
        let live: Vec<_> = SRC.lines().filter(|l| l.starts_with("pub const ") && l.contains(": u16 = op(")).collect();
        for &o in &RETIRED_OPS {
            let kind = azos_abi::cap::CapKind::from_raw(op_kind(o)).unwrap();
            let needle = format!("op(CapKind::{kind:?}, {}, {});", class_of(op_class(o)), o & 0xFF);
            assert!(!live.iter().any(|l| l.contains(&needle)), "retired op {o:#06x} ({needle}) is live again");
        }
        let types = include_str!("../../../../crates/core/abi/src/cap.rs");
        for t in ty::RETIRED {
            let kind = t.kind();
            let needle = format!("CapType = CapType::new(CapKind::{kind:?}, {});", t.class());
            assert!(!types.contains(&needle), "retired type {needle} is live again");
        }
    }

    /// The debug class holds six distinct ops, and no live op names the class.
    ///
    /// **Canary.** Give `DOMAIN_UPTIME` the class `CLASS_DEBUG` in `invoke.rs`: red.
    #[test]
    fn debug_ops_are_distinct() {
        use azos_abi::invoke::reserved_op::{is_debug, CLASS_DEBUG, DEBUG_OPS};
        const SRC: &str = include_str!("../../../../crates/core/abi/src/invoke.rs");
        for (i, a) in DEBUG_OPS.iter().enumerate() {
            assert!(is_debug(*a));
            assert!(!DEBUG_OPS[..i].contains(a), "{a:#06x} twice");
        }
        assert!(!SRC.lines().any(|l| l.starts_with("pub const ") && l.contains("CLASS_DEBUG")), "a live op names the debug class");
        assert_eq!(CLASS_DEBUG, 10);
    }

    /// An op carries its kind and class, and both survive the round trip.
    #[test]
    fn an_op_carries_its_kind_and_class() {
        use azos_abi::cap::CapKind;
        let o = op(CapKind::Node, CLASS_ADMIN, 9);
        assert_eq!((op_kind(o), op_class(o), (o & 0xFF) as u8), (CapKind::Node as u8, CLASS_ADMIN, 9));
        assert!(CapKind::Log as usize <= OP_KINDS);
        assert_eq!(LOG_CONSOLE_WRITE, 0x8101);
    }

    /// The self handle is never a slot's: generation 0 is no table's.
    #[test]
    fn the_self_handle_has_no_slot_and_no_generation() {
        assert_eq!(DOMAIN_SELF.generation(), 0);
        assert!(is_domain_self(DOMAIN_SELF.to_word()));
        assert!(!is_domain_self(0));
    }

    /// `tools/build/syscall_defs.py` gives the hand-assembled programs the self
    /// handle as a literal: type 21 (`Domain`, class 1) in the 6 bits under the top one,
    /// no generation, no slot.
    #[test]
    fn the_self_handle_is_the_number_the_assembler_is_given() {
        assert_eq!(DOMAIN_SELF.to_wire(), 21u64 << 57);
    }
}

/// The syscall table, read from the sources: `syscall_nr.rs` for the names and
/// `dispatch.rs` for the arms. Nothing is restated here, so a number cannot
/// drift from the table the kernel answers with.
#[cfg(test)]
mod syscall_table {
    use azos_abi::syscall_nr::{CAP_TYPED_SYSCALLS, SYS_NR_RESERVED_UPPER};
    use std::collections::BTreeMap;

    const DISPATCH: &str = include_str!("../../../../crates/core/syscall/src/dispatch.rs");
    const SYSCALL_NR: &str = include_str!("../../../../crates/core/abi/src/syscall_nr.rs");

    /// Every `pub const SYS_*: u64 = <decimal>;` in `syscall_nr.rs`. A
    /// `pub const SYS_` line of any other shape fails, so a name cannot escape
    /// the scan by being written differently.
    fn names() -> BTreeMap<&'static str, u64> {
        let mut out = BTreeMap::new();
        for line in SYSCALL_NR.lines() {
            assert!(
                !line.trim_start().starts_with("const SYS_"),
                "a non-public syscall constant: {line}"
            );
            if !line.starts_with("pub const SYS_") {
                continue;
            }
            let rest = &line["pub const ".len()..];
            let (name, value) = rest
                .split_once(": u64 = ")
                .unwrap_or_else(|| panic!("a `pub const SYS_` of another shape: {line}"));
            let value: u64 = value
                .strip_suffix(';')
                .and_then(|v| v.parse().ok())
                .unwrap_or_else(|| panic!("not a decimal literal: {line}"));
            assert!(out.insert(name, value).is_none(), "{name} is defined twice");
        }
        assert!(out.len() > 20, "precondition: the scan read the table ({} names)", out.len());
        out
    }

    /// One alternative of a dispatch arm pattern: the inclusive range of
    /// numbers it matches, and its text.
    struct Alt {
        lo: u64,
        hi: u64,
        text: String,
    }

    /// Every alternative of every arm pattern in `dispatch.rs` made only of
    /// `SYS_*` names, decimal literals, `|` and `..=`. A pattern is the text
    /// before `=>` on a line (comments dropped), joined with the lines before
    /// it while they end in `|`. A pattern with any other token is skipped: an
    /// inner `match` on other names is not a syscall arm, and one on decimal
    /// literals is kept, which can give a false alarm but never a miss. A
    /// `SYS_*` name the table does not define fails.
    fn arms(names: &BTreeMap<&'static str, u64>) -> Vec<Alt> {
        let value = |t: &str| -> Option<u64> {
            if t.starts_with("SYS_") {
                Some(*names.get(t).unwrap_or_else(|| {
                    panic!("an arm names `{t}`, which syscall_nr.rs does not define as a decimal")
                }))
            } else {
                t.parse().ok()
            }
        };
        let mut out = Vec::new();
        let mut pending = String::new();
        for line in DISPATCH.lines() {
            let code = line.split("//").next().unwrap_or("").trim();
            if code.is_empty() {
                continue;
            }
            let joined = if pending.is_empty() { code.to_string() } else { format!("{pending} {code}") };
            pending.clear();
            match joined.split_once("=>") {
                Some((pat, _)) => {
                    let pat = pat.trim();
                    if pat.is_empty()
                        || !pat.chars().all(|c| c.is_ascii_alphanumeric() || " _|.=".contains(c))
                    {
                        continue;
                    }
                    for alt in pat.split('|').map(str::trim) {
                        let (lo, hi) = match alt.split_once("..=") {
                            Some((a, b)) => (a.trim(), b.trim()),
                            None => (alt, alt),
                        };
                        if let (Some(lo), Some(hi)) = (value(lo), value(hi)) {
                            out.push(Alt { lo, hi, text: alt.to_string() });
                        }
                    }
                }
                None if joined.ends_with('|') => pending = joined,
                None => {}
            }
        }
        out
    }

    /// Every dispatch arm names a number below `SYS_NR_RESERVED_UPPER`.
    /// Dispatch is a table of that many entries
    /// (`crates/core/syscall/src/syscall_table.rs`), built by evaluating the
    /// arms for each index: an arm for a number at or past the bound would
    /// compile and never be reached.
    ///
    /// **Canary.** Add an arm for `SYS_NR_RESERVED_UPPER` (or raise a range
    /// past it): red.
    #[test]
    fn every_dispatch_arm_is_inside_the_table() {
        let names = names();
        let arms = arms(&names);
        assert!(arms.len() >= names.len() / 2, "precondition: {} arm alternatives", arms.len());
        let highest = names.iter().filter(|(n, _)| **n != "SYS_NR_RESERVED_UPPER").map(|(_, v)| *v).max().unwrap();
        assert!(
            arms.iter().any(|a| a.hi == highest),
            "precondition: the scan sees the arm of the highest number"
        );
        for a in &arms {
            assert!(
                a.hi < SYS_NR_RESERVED_UPPER,
                "the dispatch arm `{}` ({}..={}) is past the table ({} entries)",
                a.text, a.lo, a.hi, SYS_NR_RESERVED_UPPER
            );
        }
    }

    /// No two names share a number, and every number the capability-typed set
    /// lists is assigned.
    ///
    /// **Canary.** Give two names one number: red (the second `insert` of
    /// `names`' value is not checked there, this test is).
    #[test]
    fn numbers_are_unique_and_the_typed_set_is_assigned() {
        let names = names();
        let mut seen = BTreeMap::new();
        for (n, v) in &names {
            if *n == "SYS_NR_RESERVED_UPPER" {
                continue;
            }
            if let Some(prev) = seen.insert(*v, *n) {
                panic!("`{n}` and `{prev}` share number {v}");
            }
        }
        for nr in CAP_TYPED_SYSCALLS {
            assert!(seen.contains_key(nr), "CAP_TYPED_SYSCALLS lists the unassigned number {nr}");
        }
    }

    /// The table is dense from 1 and `SYS_NR_RESERVED_UPPER` is its length plus
    /// one: thirty calls, no hole, nothing past the bound. A call added
    /// takes the next number and moves the bound; one removed renumbers.
    ///
    /// **Canary.** Leave a gap (give a call number 40): red.
    #[test]
    fn the_table_is_dense_from_one_and_has_thirty_calls() {
        let names = names();
        let mut nrs: Vec<u64> = names
            .iter()
            .filter(|(n, _)| **n != "SYS_NR_RESERVED_UPPER")
            .map(|(_, v)| *v)
            .collect();
        nrs.sort_unstable();
        assert_eq!(nrs.len(), 30, "the native table is 30 calls");
        for (i, nr) in nrs.iter().enumerate() {
            assert_eq!(*nr, i as u64 + 1, "the table has a hole at {}", i + 1);
        }
        assert_eq!(SYS_NR_RESERVED_UPPER, nrs.len() as u64 + 1);
    }
}

/// Absolute sleep: the nanosecond ↔ counter conversions shared by the kernel's
/// sleep and libsys's clock.
///
/// **Canaries.** Round `ns_to_ticks_ceil` down instead of up: `rounds_up_*`
/// red. Drop its sub-second term: `sub_second_*` red. Multiply before
/// dividing in either function: `no_overflow_at_u64_max` red (a panic in a
/// debug build, a wrong value in release).
#[cfg(test)]
mod time_tests {
    use azos_abi::time::{ns_to_ticks_ceil, ticks_to_ns, NS_PER_SEC};

    /// The three boards' timebases: QEMU virt, JH7110, K1.
    const FREQS: [u64; 3] = [10_000_000, 4_000_000, 24_000_000];

    #[test]
    fn whole_seconds_are_exact() {
        for f in FREQS {
            assert_eq!(ns_to_ticks_ceil(0, f), 0);
            assert_eq!(ns_to_ticks_ceil(NS_PER_SEC, f), f);
            assert_eq!(ns_to_ticks_ceil(7 * NS_PER_SEC, f), 7 * f);
            assert_eq!(ticks_to_ns(7 * f, f), 7 * NS_PER_SEC);
        }
    }

    #[test]
    fn rounds_up_one_nanosecond_past_a_tick() {
        // 10 MHz: a tick is 100 ns. 100 ns is tick 1; 101 ns must be tick 2.
        assert_eq!(ns_to_ticks_ceil(100, 10_000_000), 1);
        assert_eq!(ns_to_ticks_ceil(101, 10_000_000), 2);
        // 4 MHz: a tick is 250 ns.
        assert_eq!(ns_to_ticks_ceil(250, 4_000_000), 1);
        assert_eq!(ns_to_ticks_ceil(251, 4_000_000), 2);
        // 24 MHz: a tick is 41.67 ns; 1 ns is already tick 1.
        assert_eq!(ns_to_ticks_ceil(1, 24_000_000), 1);
    }

    #[test]
    fn rounds_up_never_early() {
        for f in FREQS {
            for ns in [1u64, 99, 999, 12_345_678, NS_PER_SEC - 1, NS_PER_SEC + 1, 3 * NS_PER_SEC + 7] {
                let t = ns_to_ticks_ceil(ns, f);
                assert!(ticks_to_ns(t, f) >= ns, "f={f} ns={ns}: tick {t} is at {} ns", ticks_to_ns(t, f));
                assert!(t == 0 || ticks_to_ns(t - 1, f) < ns, "f={f} ns={ns}: tick {t} is not the first");
            }
        }
    }

    #[test]
    fn sub_second_part_counts() {
        // 1.5 s at 10 MHz is 15 000 000 ticks; the half second must not vanish.
        assert_eq!(ns_to_ticks_ceil(NS_PER_SEC + NS_PER_SEC / 2, 10_000_000), 15_000_000);
        assert_eq!(ticks_to_ns(15_000_000, 10_000_000), NS_PER_SEC + NS_PER_SEC / 2);
        // 10 ms at 24 MHz is exactly 240 000 ticks.
        assert_eq!(ns_to_ticks_ceil(10_000_000, 24_000_000), 240_000);
    }

    #[test]
    fn no_overflow_at_u64_max() {
        for f in FREQS {
            // Representable: ~1.8e10 s of ticks at 24 MHz is ~4.4e17.
            let t = ns_to_ticks_ceil(u64::MAX, f);
            assert_eq!(t, (u64::MAX / NS_PER_SEC) * f + ((u64::MAX % NS_PER_SEC) * f).div_ceil(NS_PER_SEC));
            // Not representable in nanoseconds: saturates, never wraps to a small value.
            assert_eq!(ticks_to_ns(u64::MAX, f), u64::MAX);
        }
    }

    #[test]
    fn zero_frequency_reads_zero() {
        assert_eq!(ticks_to_ns(12_345, 0), 0);
    }
}

#[cfg(test)]
mod clock;

#[cfg(test)]
mod abi_version_tests {
    use azos_abi::version::{Version, ABI_V1};
    use azos_abi::{ABI, ABI_NOTE_TYPE, ABI_NOTE_TYPE_PRE_V1, ABI_VERSION};

    /// Every surface froze at 1.0; the note and the vDSO carry it as one word,
    /// and the note's type tells an image built before the freeze apart.
    #[test]
    fn the_abi_is_v1() {
        assert_eq!((ABI_V1, ABI), (Version::new(1, 0), Version::new(1, 8)));
        assert_eq!(ABI_VERSION, 0x8_0001);
        assert_eq!((ABI_NOTE_TYPE, ABI_NOTE_TYPE_PRE_V1), (2, 1));
        assert_eq!(azos_abi::error::STATUS_VERSION, Version::new(1, 9));
        assert_eq!((azos_abi::vdso::VDSO_LAYOUT, azos_abi::vdso::VDSO_TASK), (Version::new(1, 4), Version::new(1, 6)));
    }

    #[test]
    fn vdso_rng_offsets_unchanged() {
        use azos_abi::vdso::*;
        let clock = core::mem::size_of::<azos_abi::time::ClockWords>();
        let clock2 = core::mem::size_of::<azos_abi::time::ClockRateWords>();
        assert_eq!((VDSO_RNG_GEN_OFFSET, VDSO_RNG_FLAGS_OFFSET, VDSO_RNG_READY), (120, 128, 1));
        assert_eq!((VDSO_CLOCK_WORDS_OFFSET, clock), (88, 32), "a published word never moves");
        assert_eq!(VDSO_RNG_GEN_OFFSET, VDSO_CLOCK_WORDS_OFFSET + clock);
        assert_eq!((VDSO_CLOCK2_OFFSET, clock2, VDSO_CLOCK2_SIZE, VDSO_NCPU_OFFSET), (136, 48, 48, 184));
    }

    #[test]
    fn page_word_follows_rng_flags() {
        use azos_abi::vdso::*;
        assert_eq!((VDSO_PAGE_SIZE_OFFSET, VDSO_CLOCK2_OFFSET), (132, 136));
        assert_eq!(VDSO_PAGE_SIZE_OFFSET, VDSO_RNG_FLAGS_OFFSET + 4);
        assert_eq!(VDSO_LAYOUT_VERSION, 0x0004_0001);
    }

    #[test]
    fn page_word_range_is_checked() {
        use azos_abi::vdso::page_word_ok;
        for (w, ok) in [
            (4096, true), (8192, true), (16384, true), (65536, true),
            (0, false), (2048, false), (3000, false), (24576, false), (131072, false),
        ] {
            assert_eq!(page_word_ok(w), ok, "word {w}");
        }
    }

    /// The vDSO word sits after the layout version, 4-aligned, inside the
    /// page's published fields (`mm` asserts the struct against it).
    #[test]
    fn the_vdso_publishes_the_abi_version_after_the_layout_version() {
        use azos_abi::vdso::{VDSO_ABI_VERSION_OFFSET, VDSO_LAYOUT_VERSION_OFFSET};
        assert_eq!(VDSO_ABI_VERSION_OFFSET, VDSO_LAYOUT_VERSION_OFFSET + 4);
        assert_eq!(VDSO_ABI_VERSION_OFFSET % 4, 0);
    }

    /// The note libsys embeds: name `AZOS` and its NUL, type 2 (1 was the
    /// type before the freeze).
    #[test]
    fn the_abi_note_names_azos() {
        assert_eq!(azos_abi::ABI_NOTE_NAME, b"AZOS\0");
        assert_eq!(azos_abi::ABI_NOTE_TYPE, 2);
    }
}

/// `crates/core/abi/src/vdso.rs` — the vDSO placement fix. Real host-side tests: `crates/core/abi` itself builds under the
/// workspace's `no_std` RV64 target, so a `#[cfg(test)]` block there never
/// runs (see that file's own note).
#[cfg(test)]
mod vdso_tests {
    use azos_abi::vdso::{syscall_entry, vdso_is_below_ram, vdso_shares_a_2mib_slot_with, VDSO_CODE_VA};
    use azos_abi::vdso::{VDSO_SYSCALL_ENTRIES, VDSO_SYSCALL_STRIDE, VDSO_USER_BASE};

    /// The predicate for a process whose vDSO is at the fixed base.
    fn is_syscall_entry_trap(pc: u64, nr: u64, t: u64) -> bool {
        azos_abi::vdso::is_syscall_entry_trap(VDSO_USER_BASE as u64, pc, nr, t)
    }

    /// Each ISA's trap PC past its entry (`sepc` at the `ecall`, `ELR_EL1`
    /// past `svc #0`, `RCX` past `syscall`).
    const ISAS: [(&str, u64); 3] = [("riscv64", 0), ("aarch64", 4), ("x86_64", 2)];

    /// Each ISA's trap from `nr`'s own entry passes, for every number with one.
    #[test]
    fn vdso_entry_own_trap_passes() {
        for (isa, t) in ISAS {
            for nr in 0..VDSO_SYSCALL_ENTRIES as u64 {
                assert!(is_syscall_entry_trap(syscall_entry(nr) as u64 + t, nr, t), "{isa} nr {nr}");
            }
        }
    }

    /// Another number's entry, a byte off, the entry's own start where the
    /// ISA reports the PC past the trap, a number with no entry, and code
    /// outside the page: all refused, on every ISA.
    #[test]
    fn vdso_entry_wrong_site_refused() {
        let n = VDSO_SYSCALL_ENTRIES as u64;
        for (isa, t) in ISAS {
            let e = |nr: u64| syscall_entry(nr) as u64 + t;
            assert!(!is_syscall_entry_trap(e(4), 3, t), "{isa}: another number's entry");
            assert!(!is_syscall_entry_trap(e(3) + 1, 3, t), "{isa}: a byte past");
            assert!(!is_syscall_entry_trap(e(3) - 1, 3, t), "{isa}: a byte before");
            assert!(!is_syscall_entry_trap(e(0) + n * VDSO_SYSCALL_STRIDE as u64, n, t), "{isa}: no entry for {n}");
            assert!(!is_syscall_entry_trap((VDSO_CODE_VA + 0x800) as u64 + t, 256, t), "{isa}: past the entries");
            assert!(!is_syscall_entry_trap(0x1000 + t, 3, t), "{isa}: program text");
            assert!(!is_syscall_entry_trap(u64::MAX, u64::MAX, t), "{isa}: wrap");
        }
        assert!(!is_syscall_entry_trap(syscall_entry(3) as u64 + 4, 3, 0), "aarch64's PC read as riscv64's");
    }

    /// The code page shares the data page's 2 MiB slot, so the per-board
    /// asserts on the vDSO cover it, and sits before the foreign window.
    #[test]
    fn vdso_code_page_placement() {
        assert_eq!(VDSO_CODE_VA >> 21, VDSO_USER_BASE >> 21);
        assert!(vdso_shares_a_2mib_slot_with(VDSO_CODE_VA, 0x1000));
        assert!(VDSO_CODE_VA + 0x1_0000 <= azos_abi::foreign::RUNTIME_BASE);
        assert_eq!(VDSO_CODE_VA % 0x1_0000, 0, "aligned for every granule");
    }

    #[test]
    fn vdso_shares_a_2mib_slot_with_is_reflexive_and_windowed() {
        assert!(vdso_shares_a_2mib_slot_with(VDSO_USER_BASE, 1));
        assert!(vdso_shares_a_2mib_slot_with(VDSO_USER_BASE + 0x1000, 1));
        assert!(vdso_shares_a_2mib_slot_with(VDSO_USER_BASE + 0x1F_F000, 0x1000));
        assert!(!vdso_shares_a_2mib_slot_with(VDSO_USER_BASE + 0x20_0000, 1));
        assert!(!vdso_shares_a_2mib_slot_with(VDSO_USER_BASE - 0x1000, 0x1000));
    }

    /// A device whose mapped size crosses a 2 MiB boundary (this project's
    /// PLIC, mapped 4 MiB) must collide by its LAST byte, not just its base
    /// — a base-only check would miss a real collision one slot away.
    #[test]
    fn a_multi_slot_device_collides_by_its_last_byte_not_just_its_base() {
        let slot = VDSO_USER_BASE >> 21;
        let device_base = (slot - 1) << 21;
        assert!(vdso_shares_a_2mib_slot_with(device_base, 0x40_0000));
        assert!(!vdso_shares_a_2mib_slot_with(device_base, 0x1000));
    }

    /// **A range the check cannot place shares:** a zero size or a range that
    /// wraps past `usize::MAX` (a device-tree size) answers "shares" wherever
    /// it starts, and a range that ends exactly at the top does not wrap.
    #[test]
    fn empty_or_wrapping_range_shares() {
        use azos_abi::vdso::ranges_share_a_2mib_slot as shares;
        let far = 0x8000_0000usize;
        assert!(vdso_shares_a_2mib_slot_with(far, 0));
        assert!(vdso_shares_a_2mib_slot_with(0, 0));
        assert!(vdso_shares_a_2mib_slot_with(far, usize::MAX));
        assert!(vdso_shares_a_2mib_slot_with(usize::MAX - 0xff, 0x1000));
        assert!(shares(far, 0, far + 0x1000, 0x1000));
        assert!(shares(far, 0x1000, far + 0x1000, 0));
        assert!(!shares(usize::MAX - 0xfff, 0x1000, far, 0x1000));
        assert!(!vdso_shares_a_2mib_slot_with(usize::MAX - 0xfff, 0x1000));
    }

    /// Pins the placement decision itself: `VDSO_USER_BASE` is below RAM on
    /// every board whose RAM is identity-mapped starting at a real
    /// `RAM_BASE` (QEMU riscv64 at `0x8000_0000`; VF2 and aarch64 QEMU
    /// `virt` at `0x4000_0000`, the exact collision the old
    /// `0x5000_0000` address hit on both). K1's `RAM_BASE == 0` is a
    /// documented, pre-existing exclusion (see the module doc) — this test
    /// pins that it STAYS excluded rather than silently starting to pass.
    #[test]
    fn vdso_is_below_ram_matches_every_supported_boards_ram_base() {
        assert!(vdso_is_below_ram(0x8000_0000)); // QEMU riscv64
        assert!(vdso_is_below_ram(0x4000_0000)); // VF2 / aarch64 QEMU virt
        assert!(!vdso_is_below_ram(0)); // K1 — documented exclusion, not fixed here
    }

    /// The vDSO base itself must be page-aligned (`vmm::map` rejects an
    /// unaligned vaddr) and, less obviously, must materialize on RV64 as a
    /// single `lui` — the RISC-V ELF-bytes constraint this address was
    /// chosen under (see `crates/core/abi/src/vdso.rs`'s module doc: only the
    /// low 12 bits being zero AND the value fitting `lui`'s 20-bit
    /// immediate keeps the codegen shape a one-instruction load).
    /// `< 0x8000_0000` keeps it clear of QEMU riscv64's RAM VPN\[2\] slot
    /// too.
    #[test]
    fn vdso_user_base_is_page_aligned_and_low() {
        assert_eq!(VDSO_USER_BASE & 0xFFF, 0);
        assert!(VDSO_USER_BASE < 0x8000_0000);
    }

    // Canary for `vdso_is_below_ram_matches_every_supported_boards_ram_base`
    // above: hand-set `VDSO_USER_BASE` in `crates/core/abi/src/vdso.rs` back to
    // `0x5000_0000` and this test starts failing (VF2/aarch64 RAM_BASE
    // arms), because `vdso_is_below_ram` reads the real constant, not a
    // copy. Verified empirically for this task — not left as a standing
    // test, since a real canary must revert with the code it guards, and
    // the stronger, always-live proof already runs on every build:
    // `crates/drivers/base/src/platform.rs`'s per-board `const` asserts, which
    // fail to COMPILE (not just test) under the old address on VF2 and
    // aarch64 — see this task's report for that build output.
}

// The sensor sample's stamp rules and the per-task vDSO page's
// layout version 2. Wire layout, so every offset is pinned here.
#[cfg(test)]
mod sensor_sample_tests {
    use azos_abi::sensor_sample::*;
    use azos_abi::vdso::*;

    /// The constant has the width of the field it is set in (`azos_devif::Sample::flags`).
    #[test]
    fn the_sample_flags_are_pinned() {
        let flag: u32 = SENSOR_SAMPLE_FLAG_SYNTHETIC;
        assert_eq!(flag, 1);
    }

    /// A reader refuses a distrust bit it does not handle, named or not, and ignores one that only says more. Canary
    /// `sensor-unknown-flag-trusted`: only the named bits count.
    #[test]
    fn unknown_distrust_is_refused() {
        assert!(sample_is_sound(0, 0) && sample_is_sound(1 << 16, 0));
        assert!(!sample_is_sound(SENSOR_SAMPLE_FLAG_SYNTHETIC, 0));
        assert!(!sample_is_sound(1 << 15, SENSOR_SAMPLE_FLAG_OVERRANGE), "a bit nobody has named");
        assert!(sample_is_sound(SENSOR_SAMPLE_FLAG_OVERRANGE, SENSOR_SAMPLE_FLAG_OVERRANGE));
    }

    /// One number, one quantity, and 0 stays "none". Canary `sensor-quantity-dup`: two quantities share a number.
    #[test]
    fn sensor_quantities_are_distinct() {
        use quantity::*;
        let all = [
            ACCELERATION, ANGULAR_RATE, DISTANCE, ANGLE, COUNT, VOLTAGE, CURRENT, CHARGE, RATIO, TEMPERATURE, COORDINATE,
            FLAGS, OPAQUE,
        ];
        for (i, q) in all.iter().enumerate() {
            assert_eq!(*q as usize, i + 1, "quantity {i} is out of the appended order");
        }
    }

    /// The staleness rule: unknown (0) and future stamps are never fresh, and
    /// a sample exactly `max_age` old has expired.
    #[test]
    fn freshness_is_strict_and_unknown_is_never_fresh() {
        assert!(!sample_is_fresh_ns(0, 10, u64::MAX));
        assert!(!sample_is_fresh_ns(11, 10, 100), "a stamp from the future");
        assert!(sample_is_fresh_ns(10, 10, 1));
        assert!(sample_is_fresh_ns(10, 109, 100));
        assert!(!sample_is_fresh_ns(10, 110, 100));
    }

    /// The per-task page keeps `acq_ns` in the slot after the payload.
    #[test]
    fn acq_ns_sits_in_the_slot() {
        assert_eq!(VDSO_TASK_VERSION, 0x0006_0001);
        assert_eq!(VTP_VERSION, 4);
        assert_eq!(VTP_SENSOR_ACQ_NS, 48);
        assert!(VTP_SENSOR_ACQ_NS >= VTP_SENSOR_DATA + VTP_SENSOR_DATA_MAX);
        assert!(VTP_SENSOR_ACQ_NS + 8 <= VTP_SENSOR_STRIDE);
        assert_eq!((VTP_SENSOR_STRIDE, VTP_SENSOR_DATA, VTP_SENSOR_DATA_MAX), (64, 16, 32));
    }

    /// The last refusal's receipt follows the sensor slots, aligned, inside
    /// the page.
    #[test]
    fn last_decision_follows_the_sensors() {
        use azos_abi::vdso::{VTP_LAST_DECISION, VTP_SENSORS, VTP_SENSOR_SLOTS};
        assert_eq!(VTP_LAST_DECISION, 704);
        assert_eq!(VTP_LAST_DECISION, VTP_SENSORS + VTP_SENSOR_SLOTS * VTP_SENSOR_STRIDE);
        assert!(VTP_LAST_DECISION % 8 == 0 && VTP_LAST_DECISION + 8 <= 4096);
    }
}

/// The user shell's request and startup blocks. The kernel
/// lays a startup block out with `layout_startup` and libsys decodes it with
/// `StartupBlock::from_bytes`; these pin the two against each other and the
/// request's shape check against its limits.
#[cfg(test)]
mod ushell_blocks {
    use azos_abi::cap::{CapPerms, DirRights};
    use azos_abi::ushell::*;
    use core::mem::size_of;

    const MOVES_MAX: usize = 32;
    const ARGS_MAX: usize = 256 * 1024;
    const VDSO: u64 = azos_abi::vdso::VDSO_USER_BASE as u64;
    const BASE: u64 = 0x7fff_f000;

    fn roles() -> [RoleEntry; 3] {
        [RoleEntry::new(Role::Console, 0),
         RoleEntry { shape: SHAPE_RECORDS, ..RoleEntry::new(Role::Log, 0xABCD) },
         RoleEntry::new(Role::Grant(3), 0x77)]
    }

    fn req(moves: &[Move], argv: &[u8], pers: &[u8]) -> SpawnReq {
        SpawnReq {
            version: azos_abi::version::Header::new(SPAWN_REQ_MAJOR, SPAWN_REQ_MINOR,
                SPAWN_REQ_SIZE + moves.len() * size_of::<Move>() + argv.len() + pers.len()),
            nmoves: moves.len() as u32, argc: count_cstrs(argv).unwrap() as u32,
            argv_bytes: argv.len() as u32, pers_bytes: pers.len() as u32,
            ..SpawnReq::default()
        }
    }

    fn shape(r: &SpawnReq, moves: &[Move], argv: &[u8], pers: &[u8]) -> Result<(), SpawnReqError> {
        r.check_shape(moves, argv, pers, MOVES_MAX, ARGS_MAX)
    }

    #[test]
    fn a_laid_out_block_decodes_to_what_was_written() {
        let mut out = [0u8; 512];
        let pers = b"\xff\x00\x01";
        let n = layout_startup(&mut out, BASE, b"args\0x y\0", 2, pers, 0, &roles(), VDSO, MOVES_MAX).unwrap();
        let b = StartupBlock::from_bytes(&out).unwrap();
        let off = |p: u64| (p - BASE) as usize;
        let decoded: Vec<_> = out[off(b.roles)..off(b.argv)].chunks_exact(size_of::<RoleEntry>()).map(|r| RoleEntry::from_bytes(r).unwrap()).collect();
        assert_eq!(decoded, roles());
        assert!(b.validate(BASE, &decoded, MOVES_MAX));
        assert_eq!((b.argc, b.nroles, b.pers_bytes), (2, 3, 3));
        assert_eq!(&out[off(b.argv)..off(b.argv) + b.argv_bytes as usize], b"args\0x y\0");
        assert_eq!(&out[off(b.pers)..off(b.pers) + b.pers_bytes as usize], pers);
        assert_eq!(n, off(b.pers) + pers.len());
        assert_eq!(n, b.version.size as usize);
        assert_eq!(b.roles % 8, 0);
    }

    #[test]
    fn layout_refuses_mismatched_counts_and_bad_strings() {
        let mut out = [0u8; 512];
        assert!(layout_startup(&mut out, BASE, b"a\0b\0", 1, b"", 0, &roles(), VDSO, MOVES_MAX).is_none());
        assert!(layout_startup(&mut out, BASE, b"a", 1, b"", 0, &roles(), VDSO, MOVES_MAX).is_none());
        assert!(layout_startup(&mut out, BASE + 8, b"a\0", 1, b"", 0, &roles(), VDSO, MOVES_MAX).is_none());
        assert!(layout_startup(&mut out[..64], BASE, b"a\0", 1, b"", 0, &roles(), VDSO, MOVES_MAX).is_none());
        assert!(layout_startup(&mut out, u64::MAX - 15, b"a\0", 1, b"", 0, &roles(), VDSO, MOVES_MAX).is_none());
        assert!(startup_size(usize::MAX, 0, 0).is_none());
        assert!(startup_size(0, usize::MAX, 1).is_none());
    }

    #[test]
    fn an_empty_blob_has_a_null_pointer() {
        let mut out = [0u8; 256];
        assert_eq!(layout_startup(&mut out, BASE, b"", 0, b"", 0, &[], VDSO, MOVES_MAX), Some(STARTUP_BLOCK_SIZE));
        let b = StartupBlock::from_bytes(&out).unwrap();
        assert_eq!((b.argv, b.pers, b.roles), (0, 0, 0));
        assert!(b.validate(BASE, &[], MOVES_MAX));
    }

    #[test]
    fn startup_names_vdso_base() {
        let mut out = [0u8; 256];
        for vdso in [VDSO, VDSO + 0x4000] {
            layout_startup(&mut out, BASE, b"", 0, b"", 0, &[], vdso, MOVES_MAX).unwrap();
            assert_eq!(StartupBlock::from_bytes(&out).unwrap().vdso_base, vdso);
        }
        assert!(layout_startup(&mut out, BASE, b"", 0, b"", 0, &[], 0, MOVES_MAX).is_none());
    }

    #[test]
    fn a_block_with_a_wrong_magic_or_role_does_not_validate() {
        let mut out = [0u8; 256];
        layout_startup(&mut out, BASE, b"", 0, b"", 0, &roles(), VDSO, MOVES_MAX).unwrap();
        let b = StartupBlock::from_bytes(&out).unwrap();
        assert!(!StartupBlock { magic: b.magic ^ 1, ..b }.validate(BASE, &roles(), MOVES_MAX));
        assert!(!StartupBlock { roles: b.roles + 16, ..b }.validate(BASE, &roles(), MOVES_MAX));
        assert!(!StartupBlock { nroles: 2, ..b }.validate(BASE, &roles(), MOVES_MAX));
        assert!(!b.validate(BASE, &roles(), 2));
        let good = roles()[2];
        for bad in [RoleEntry { role: 9, ..good }, RoleEntry::new(Role::Grant(ROLE_GRANTS), 5),
            RoleEntry { shape: 2, ..good }, RoleEntry { flags: 2, ..good }, RoleEntry { pad: [1, 0, 0, 0], ..good },
            RoleEntry::new(Role::Console, 5), RoleEntry::new(Role::In, 0), roles()[1], RoleEntry::default(),
            RoleEntry::new(Role::In, 1 << 63)] {
            let mut r = roles();
            r[2] = bad;
            assert!(!b.validate(BASE, &r, MOVES_MAX), "{bad:?}");
        }
        assert_eq!(STARTUP_MAGIC.to_le_bytes(), *b"KSB3");
        assert_eq!((STARTUP_MAJOR, STARTUP_MINOR, STARTUP_VERSION.size as usize), (3, 0, STARTUP_BLOCK_SIZE));
    }

    /// A block of the next minor: a longer prefix, a fourth tail and `flags`,
    /// with the role entries of `roles` as they are.
    fn newer(flags: u32, roles: &[RoleEntry]) -> Vec<u8> {
        const PREFIX: usize = STARTUP_BLOCK_SIZE + 16;
        let (argv, pers, fourth) = (b"prog\0x\0", b"pers", [0xee; 24]);
        let argv_at = PREFIX + roles.len() * size_of::<RoleEntry>();
        let pers_at = argv_at + argv.len();
        let size = pers_at + pers.len() + fourth.len();
        let words = [azos_abi::version::Header::new(STARTUP_MAJOR, STARTUP_MINOR + 1, size).to_word(),
            u64::from(STARTUP_MAGIC) | u64::from(flags) << 32, 2 | (roles.len() as u64) << 32,
            BASE + argv_at as u64, argv.len() as u64 | (pers.len() as u64) << 32,
            BASE + pers_at as u64, BASE + PREFIX as u64, VDSO, BASE + (pers_at + pers.len()) as u64, 24];
        let mut b: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        b.extend(roles.iter().flat_map(|r| r.to_bytes()));
        b.extend_from_slice(argv);
        b.extend_from_slice(pers);
        b.extend_from_slice(&fourth);
        assert_eq!(b.len(), size);
        b
    }

    fn read(region: &[u8]) -> Option<(StartupBlock, Vec<RoleEntry>)> {
        let mut roles = [RoleEntry::EMPTY; STARTUP_ROLES];
        let b = StartupBlock::read(region, BASE, &mut roles)?;
        Some((b, roles[..b.nroles as usize].to_vec()))
    }

    /// Mutant: `startup-unknown-refused`.
    #[test]
    fn startup_newer_block_read() {
        let later = RoleEntry { role: 0x7000, ..roles()[2] };
        let shape = RoleEntry { role: ROLE_IN, shape: 9, ..roles()[2] };
        let pad = RoleEntry { role: ROLE_OUT, pad: [0, 0, 0, 1], ..roles()[2] };
        let given = [later, roles()[0], shape, roles()[1], pad, roles()[2]];
        let region = newer(1 << 9 | SPAWN_F_CONSOLE_IN, &given);
        assert_eq!(StartupBlock::region_len(&region[..STARTUP_BLOCK_SIZE], BASE), Some(region.len()));
        let (b, kept) = read(&region).unwrap();
        assert_eq!(kept, roles());
        assert_eq!((b.argc, b.flags & STARTUP_F_KNOWN), (2, SPAWN_F_CONSOLE_IN));
        assert_eq!(StartupBlock::tail(&region, BASE, b.argv, b.argv_bytes as usize), Some(&b"prog\0x\0"[..]));
        assert_eq!(StartupBlock::tail(&region, BASE, b.pers, b.pers_bytes as usize), Some(&b"pers"[..]));
    }

    /// Mutants: `startup-required-role-skipped`, `startup-required-flag-skipped`.
    #[test]
    fn unknown_required_part_refuses_block() {
        let later = RoleEntry { role: 0x7000, flags: ROLE_F_REQUIRED, ..roles()[2] };
        assert!(read(&newer(0, &[later])).is_none());
        assert!(read(&newer(0, &[RoleEntry { role: ROLE_IN, shape: 9, ..later }])).is_none());
        assert!(read(&newer(0, &[RoleEntry { flags: ROLE_F_REQUIRED | 2, ..roles()[2] }])).is_none());
        assert!(read(&newer(0, &[RoleEntry { flags: ROLE_F_REQUIRED, ..roles()[2] }])).is_some());
        for bit in 0..32 {
            assert_eq!(read(&newer(1 << bit, &[])).is_some(), bit < 16, "flag bit {bit}");
        }
    }

    #[test]
    fn reader_refuses_malformed_block() {
        let good = newer(0, &roles());
        assert!(read(&good).is_some());
        assert!(read(&good[..good.len() - 1]).is_none(), "shorter than declared");
        assert!(StartupBlock::region_len(&good, BASE + 8).is_none());
        assert!(StartupBlock::region_len(&good, 0).is_none());
        for (at, word) in [(24, BASE), (24, BASE + good.len() as u64 - 1), (24, BASE - 16), (40, u64::MAX),
            (48, BASE + good.len() as u64 - 40), (56, 0), (16, 3 | 3 << 32), (16, 2 | u64::from(u32::MAX) << 32)] {
            let mut bad = good.clone();
            bad[at..at + 8].copy_from_slice(&word.to_le_bytes());
            assert!(read(&bad).is_none(), "word {word:#x} at {at}");
        }
        for entry in [roles()[1], RoleEntry::new(Role::Console, 5), RoleEntry::new(Role::In, 0), RoleEntry::new(Role::In, 1 << 63)] {
            let mut r = roles();
            r[2] = entry;
            assert!(read(&newer(0, &r)).is_none(), "{entry:?}");
        }
    }

    #[test]
    fn every_known_role_fits_reader() {
        let all: Vec<_> = (0..=u16::MAX).filter_map(Role::from_word)
            .map(|r| RoleEntry::new(r, if r == Role::Console { 0 } else { 7 })).collect();
        assert_eq!(all.len(), STARTUP_ROLES);
        assert_eq!(read(&newer(0, &all)).unwrap().1, all);
    }

    /// Canary: `role-index-as-fd-canary` reads the slot indexed by the role word.
    #[test]
    fn a_role_is_found_by_its_word_wherever_it_sits() {
        let r = [RoleEntry::new(Role::Out, 0x20), RoleEntry::new(Role::In, 0x10), RoleEntry::new(Role::Grant(0), 0x30)];
        assert_eq!(role_entry(&r, Role::In), Some(r[1]));
        assert_eq!(role_entry(&r, Role::Out), Some(r[0]));
        assert_eq!(role_entry(&r, Role::Grant(0)), Some(r[2]));
        assert_eq!(role_entry(&r, Role::Log), None);
        assert_eq!(role_entry(&r, Role::Console), None);
    }

    #[test]
    fn a_role_is_set_over_its_own_slot_or_in_an_empty_one() {
        let mut r = [RoleEntry::default(); 2];
        assert!(role_set(&mut r, RoleEntry::new(Role::Out, 1)));
        assert!(role_set(&mut r, RoleEntry::new(Role::In, 2)));
        assert!(role_set(&mut r, RoleEntry::new(Role::Out, 3)));
        assert_eq!((r[0].handle, r[1].handle), (3, 2));
        assert!(!role_set(&mut r, RoleEntry::new(Role::Log, 9)));
    }

    /// The role words and their round trip.
    #[test]
    fn the_role_words() {
        let all = [Role::In, Role::Out, Role::Log, Role::Console, Role::Dir, Role::Grant(0), Role::Grant(31)];
        for r in all {
            assert_eq!(Role::from_word(r.word()), Some(r));
        }
        assert_eq!((ROLE_IN, ROLE_OUT, ROLE_LOG, ROLE_CONSOLE, ROLE_DIR, ROLE_GRANT, ROLE_GRANTS), (1, 2, 3, 4, 5, 0x10, 32));
        assert_eq!(Role::Grant(3).word(), 0x13);
        for bad in [ROLE_NONE, 6, 0xf, 0x30, u16::MAX] {
            assert_eq!(Role::from_word(bad), None, "{bad:#x}");
        }
        assert!(Role::In.reads() && !Role::Out.reads() && !Role::Log.reads() && !Role::Grant(0).reads() && !Role::Dir.reads());
        assert_eq!((Shape::Bytes.word(), Shape::Records.word()), (SHAPE_BYTES, SHAPE_RECORDS));
        assert_eq!(Shape::from_word(2), None);
        assert_eq!(Shape::default(), Shape::Bytes);
    }

    /// Canary: `role-dir-unknown-canary` refuses the directory role word.
    #[test]
    fn dir_role_carries_one_directory() {
        let good = Move::handle(Role::Dir, 9).with_dir_rights(DirRights::WORK);
        assert!([good, good.with_dir_rights(DirRights::LEND)].iter().all(|m| shape(&req(&[*m], b"", b""), &[*m], b"", b"").is_ok()));
        for bad in [good.with_dir_rights(DirRights::NONE), good.with_perms(CapPerms::DUP), Move { perms: 1 << 14, ..good }, Move { role: Role::Grant(0).word(), ..good }, Move::endpoint(Role::Dir, 9, false), Move::handle(Role::Dir, 0)] {
            assert!(shape(&req(&[bad], b"", b""), &[bad], b"", b"").is_err());
        }
        let r = [RoleEntry::new(Role::Dir, 0x55)];
        let mut out = [0u8; 256];
        layout_startup(&mut out, BASE, b"", 0, b"", 0, &r, VDSO, MOVES_MAX).unwrap();
        let b = StartupBlock::from_bytes(&out).unwrap();
        assert!(b.validate(BASE, &r, MOVES_MAX));
        assert_eq!(role_entry(&r, Role::Dir), Some(r[0]));
    }

    #[test]
    fn the_request_shape_check() {
        let r = req(&[], b"", b"");
        assert!(shape(&r, &[], b"", b"").is_ok());
        for bad in [SpawnReq { reserved: [0, 1, 0], ..r }, SpawnReq { reserved32: 1, ..r },
            SpawnReq { domain_cap: 1, ..r }, SpawnReq { flags: 2, ..r }, SpawnReq { flags: 64, ..r },
            SpawnReq { flags: SPAWN_F_DOMAIN_LEND, ..r }] {
            assert!(shape(&bad, &[], b"", b"").is_err());
        }
        assert!(shape(&SpawnReq { flags: SPAWN_F_KNOWN, ..r }, &[], b"", b"").is_ok());
        let good = Move::handle(Role::In, 5);
        for bad in [Move::default(), Move { role: 9, ..good }, Move { shape: 2, ..good },
            Move { handle: 0, ..good }, Move { handle: 1 << 63, ..good },
            Move { handle: 5, ..Move::console() }, Move { perms: 1, ..Move::console() }] {
            assert!(shape(&req(&[bad], b"", b""), &[bad], b"", b"").is_err(), "{bad:?}");
        }
        let duplicate = [good, good];
        assert!(shape(&req(&duplicate, b"", b""), &duplicate, b"", b"").is_err());
        let alias = [Move::handle(Role::Out, 7), Move::handle(Role::Log, 7), Move::console()];
        assert!(shape(&req(&alias, b"", b""), &alias, b"", b"").is_ok());
    }

    fn file() -> u64 {
        azos_abi::cap::CapHandle::pack_checked(azos_abi::cap::ty::FILE, 3, 1).unwrap().to_wire()
    }

    /// Canary `role-offset-unchecked-canary`: a pipe, a directory and an offset past the largest one are taken.
    #[test]
    fn only_files_start_elsewhere() {
        let shm = azos_abi::cap::CapHandle::pack_checked(azos_abi::cap::ty::SHM, 3, 1).unwrap().to_wire();
        let lend = |m: Move| shape(&req(&[m], b"", b""), &[m], b"", b"");
        for (role, at) in [(Role::In, 1), (Role::Out, LEND_AT_MAX), (Role::Grant(2), 4096)] {
            let e = RoleEntry { at, ..RoleEntry::new(role, file()) };
            assert_eq!(lend(Move::handle(role, file()).starting_at(at)), Ok(()));
            assert_eq!(read(&newer(0, &[e])).unwrap().1, [e]);
        }
        let dir = Move::handle(Role::Dir, file()).with_dir_rights(DirRights::READ);
        assert_eq!(lend(dir), Ok(()));
        for bad in [Move::handle(Role::In, shm).starting_at(1), Move::handle(Role::In, file()).starting_at(LEND_AT_MAX + 1),
            dir.starting_at(1), Move::endpoint(Role::In, 5, false).starting_at(1), Move::console().starting_at(1)] {
            assert!(lend(bad).is_err(), "{bad:?}");
            let e = RoleEntry { at: bad.at, ..RoleEntry::new(bad.role().unwrap(), bad.handle) };
            assert!(read(&newer(0, &[e])).is_none(), "{e:?}");
        }
    }

    #[test]
    fn contiguous_request_round_trip() {
        let moves = [Move { expiry_ns: 0x0102_0304_0506_0708, ..Move::handle(Role::In, file()) }.starting_at(0x1122_3344_5566_7788)];
        let argv = b"one\0two\0";
        let pers = b"\xff\x00";
        let r = req(&moves, argv, pers);
        let mut wire = r.to_bytes().to_vec();
        wire.extend_from_slice(&moves[0].to_bytes());
        wire.extend_from_slice(argv);
        wire.extend_from_slice(pers);
        assert_eq!(SpawnReq::read_len(r.version, MOVES_MAX, ARGS_MAX), Some(wire.len()));
        assert_eq!(SpawnReq::read_len(r.version, 0, 0), None);
        let decoded = SpawnReq::from_bytes(&wire).unwrap();
        assert_eq!(decoded, r);
        let at = SPAWN_REQ_SIZE;
        let decoded_moves = [Move::from_bytes(&wire[at..at + 32]).unwrap()];
        assert_eq!(decoded_moves, moves);
        assert_eq!(shape(&decoded, &decoded_moves, &wire[at + 32..at + 40], &wire[at + 40..]), Ok(()));
        assert!(SpawnReq::from_bytes(&wire[..at - 1]).is_none());
        assert!(Move::from_bytes(&wire[at..at + 31]).is_none());
    }

    /// **The page limit travels at offset 64 of minor 2, and only there.** It round-trips, a limit past 32 bits is refused,
    /// and a request of minor 1 reads the first bytes of its move list as a move, never as a limit.
    /// Mutants `spawn-limit-not-encoded`, `spawn-limit-wide-taken`.
    #[test]
    fn the_page_limit_is_a_field_of_minor_2() {
        let r = SpawnReq { page_limit: 0x40, ..req(&[], b"", b"") };
        let wire = r.to_bytes();
        assert_eq!(u64::from_le_bytes(wire[64..72].try_into().unwrap()), 0x40);
        assert_eq!(SpawnReq::from_bytes(&wire).unwrap().page_limit, 0x40);
        assert!(shape(&r, &[], b"", b"").is_ok());
        assert!(shape(&SpawnReq { page_limit: u64::from(u32::MAX), ..r }, &[], b"", b"").is_ok());
        assert!(shape(&SpawnReq { page_limit: u64::from(u32::MAX) + 1, ..r }, &[], b"", b"").is_err());

        let m = Move::handle(Role::In, file());
        let old = azos_abi::version::Header::new(SPAWN_REQ_MAJOR, SPAWN_REQ_MINOR_DIR_CLASSES, 64 + size_of::<Move>());
        let mut wire = SpawnReq { version: old, nmoves: 1, ..SpawnReq::default() }.to_bytes()[..64].to_vec();
        wire.extend_from_slice(&m.to_bytes());
        let decoded = SpawnReq::from_bytes(&wire).unwrap();
        assert_eq!((decoded.page_limit, decoded.fixed_len()), (0, 64));
        assert_eq!(shape(&decoded, &[m], b"", b""), Ok(()));
    }

    #[test]
    fn short_request_is_refused() {
        let mut r = req(&[], b"a\0", b"abc");
        r.version.size -= 1;
        assert!(shape(&r, &[], b"a\0", b"abc").is_err());
        r.version.size += 2;
        assert!(shape(&r, &[], b"a\0", b"abc").is_err());
        let r = req(&[], b"a\0", b"abc");
        assert!(shape(&r, &[], b"a\0", b"ab").is_err());
        assert!(shape(&r, &[], b"ab", b"abc").is_err());
        assert!(shape(&SpawnReq { argc: 2, ..r }, &[], b"a\0", b"abc").is_err());
        assert!(r.check_header(MOVES_MAX, 4).is_err());
    }

    #[test]
    fn old_layout_is_refused() {
        let r = req(&[], b"", b"");
        let old = SpawnReq { version: azos_abi::version::Header::new(1, 0, 192), ..r };
        assert!(shape(&old, &[], b"", b"").is_err());
        // Even a version-one header whose size happens to match the new shape fails.
        assert!(shape(&SpawnReq { version: azos_abi::version::Header::new(1, 0, 64), ..r }, &[], b"", b"").is_err());
    }

    #[test]
    fn large_argv_and_count_overflow() {
        let argv = b"abc\0".repeat(300);
        let r = req(&[], &argv, b"");
        assert!(shape(&r, &[], &argv, b"").is_ok());
        let overflow = SpawnReq { argc: u32::MAX / 8 + 1, argv_bytes: u32::MAX / 8 + 1,
            version: azos_abi::version::Header::new(SPAWN_REQ_MAJOR, 0, 64 + (u32::MAX / 8 + 1) as usize), ..r };
        assert!(overflow.check_header(MOVES_MAX, usize::MAX).is_err());
        let mut large = vec![b'x'; 100 * 1024];
        *large.last_mut().unwrap() = 0;
        let pers = vec![0xff; 100 * 1024];
        assert!(shape(&req(&[], &large, &pers), &[], &large, &pers).is_ok());
    }

    #[test]
    fn excess_moves_are_refused() {
        let moves: Vec<_> = (0..32).map(|n| Move::handle(Role::Grant(n), n as u64 + 1)).collect();
        let r = req(&moves, b"", b"");
        assert!(shape(&r, &moves, b"", b"").is_ok());
        assert!(r.check_shape(&moves, b"", b"", 8, ARGS_MAX).is_err());
        assert!(r.check_shape(&moves, b"", b"", 31, ARGS_MAX).is_err());
        let each = size_of::<Move>() as u32;
        let nmoves = u32::MAX / each + 1;
        let wrapped_size = (SPAWN_REQ_SIZE as u32).wrapping_add(nmoves.wrapping_mul(each));
        let overflow = SpawnReq { nmoves, version: azos_abi::version::Header::new(SPAWN_REQ_MAJOR, 0, wrapped_size as usize), ..r };
        assert!(overflow.check_header(usize::MAX, ARGS_MAX).is_err());
        assert!(shape(&r, &moves[..31], b"", b"").is_err());
        let r: Vec<_> = moves.iter().map(|m| RoleEntry::new(m.role().unwrap(), m.handle)).collect();
        let mut out = [0u8; 1024];
        assert!(layout_startup(&mut out, BASE, b"", 0, b"", 0, &r, VDSO, 32).is_some());
        assert!(layout_startup(&mut out, BASE, b"", 0, b"", 0, &r, VDSO, 8).is_none());
    }

    #[test]
    fn set_move_pad_is_refused() {
        let good = Move::handle(Role::In, 1).with_perms(CapPerms::READ);
        for bad in [Move { pad: 1, ..good }, Move { perms: 0x40, ..good }, Move { perms: 0x100, ..good }] {
            assert!(shape(&req(&[bad], b"", b""), &[bad], b"", b"").is_err());
        }
    }

    #[test]
    fn zero_move_rights_are_refused() {
        let same = Move::handle(Role::In, 1);
        let explicit = same.with_perms(CapPerms::READ);
        assert!(same.same_rights() && !explicit.same_rights());
        for good in [same, explicit, Move { perms: CapPerms::READ.bits() as u16, ..same }, Move::console()] {
            assert!(shape(&req(&[good], b"", b""), &[good], b"", b"").is_ok());
        }
        for bad in [Move { perms: 0, ..same }, Move { perms: 0, ..explicit }] {
            assert!(shape(&req(&[bad], b"", b""), &[bad], b"", b"").is_err());
        }
    }

    #[test]
    fn the_entry_kind_and_flags() {
        let good = Move::endpoint(Role::In, 5, true);
        assert!(good.is_endpoint() && good.offered());
        assert!(shape(&req(&[good], b"", b""), &[good], b"", b"").is_ok());
        for bad in [good.with_perms(CapPerms::RW), Move::endpoint(Role::Console, 0, false),
            Move { kind: MOVE_KIND_HANDLE, ..good }, Move { kind: 2, ..good }, Move { mflags: 4, ..good }] {
            assert!(shape(&req(&[bad], b"", b""), &[bad], b"", b"").is_err());
        }
        assert!(!Move::handle(Role::Grant(1), 5).is_endpoint());
    }

    #[test]
    fn native_seed_slot_layout() {
        use core::mem::{align_of, offset_of, size_of};
        assert_eq!(START_SEED_BYTES, 16);
        assert_eq!(size_of::<StartSeedSlot>(), 16);
        assert_eq!(align_of::<StartSeedSlot>(), 16);
        assert_eq!(offset_of!(StartSeedSlot, bytes), 0);
        assert_eq!(START_SEED_STRONG, 1);
    }

    /// The two blocks' layouts, as the kernel's `Pod` copy and the child's
    /// decode read them.
    #[test]
    fn the_layouts_of_the_blocks() {
        use core::mem::{offset_of, size_of};
        assert_eq!((size_of::<Move>(), offset_of!(Move, at)), (32, 24));
        assert_eq!((offset_of!(Move, handle), offset_of!(Move, role), offset_of!(Move, shape), offset_of!(Move, kind)), (0, 8, 10, 11));
        assert_eq!((offset_of!(Move, perms), offset_of!(Move, mflags), offset_of!(Move, pad), offset_of!(Move, expiry_ns)), (12, 14, 15, 16));
        assert_eq!(size_of::<SpawnReq>(), SPAWN_REQ_SIZE);
        assert_eq!((SPAWN_REQ_SIZE, SPAWN_REQ_DOMAIN_CAP_OFFSET, offset_of!(SpawnReq, nmoves), offset_of!(SpawnReq, reserved)), (72, 16, 12, 40));
        assert_eq!(offset_of!(SpawnReq, page_limit), 64);
        assert_eq!((size_of::<RoleEntry>(), offset_of!(RoleEntry, at)), (24, 16));
        assert_eq!((offset_of!(RoleEntry, handle), offset_of!(RoleEntry, role), offset_of!(RoleEntry, shape), offset_of!(RoleEntry, flags), offset_of!(RoleEntry, pad)), (0, 8, 10, 11, 12));
        assert_eq!(size_of::<StartupBlock>(), STARTUP_BLOCK_SIZE);
        assert_eq!((STARTUP_BLOCK_SIZE, offset_of!(StartupBlock, flags), offset_of!(StartupBlock, roles), offset_of!(StartupBlock, vdso_base)), (64, 12, 48, 56));
    }

    #[test]
    fn counted_strings() {
        assert_eq!(count_cstrs(b""), Some(0));
        assert_eq!(count_cstrs(b"\0"), Some(1));
        assert_eq!(count_cstrs(b"a\0bc\0"), Some(2));
        assert_eq!(count_cstrs(b"a\0b"), None);
    }

    /// The console program's argument block (`console_mode::console_start`
    /// hands the Kconfig `CONSOLE_ARGS` to `SYS_SPAWN_EX`): the words in
    /// order with argv[0] first, the image's name alone when there are none,
    /// and a block `layout_startup` accepts.
    ///
    /// **Canary.** Drop the empty-args fallback: the second assertion fails
    /// (a Linux program with `argc = 0`).
    #[test]
    fn the_console_argument_block() {
        let mut b = [0; 2048];
        let (len, argc) = console_argv(b"/fat/HELLO.ELF", b"sh -i", &mut b).unwrap();
        assert_eq!((&b[..len], argc), (&b"sh\0-i\0"[..], 2));
        let (len, argc) = console_argv(b"/fat/HELLO.ELF", b"", &mut b).unwrap();
        assert_eq!((&b[..len], argc), (&b"HELLO.ELF\0"[..], 1));
        let (len, argc) = console_argv(b"/fat/SH.ELF", b"  a   b ", &mut b).unwrap();
        assert_eq!((&b[..len], argc), (&b"a\0b\0"[..], 2));
        let long = [b'x'; 1500];
        assert_eq!(console_argv(b"/fat/SH.ELF", &long, &mut b), Some((1501, 1)));
        assert!(console_argv(b"/fat/SH.ELF", &long, &mut b[..1500]).is_none());
    }

    /// **The stop's reason word:** the native table is 1..=7, a tag rides in
    /// bits 16..24, and a word outside the table or above the tag is refused.
    #[test]
    fn the_stop_reason_word() {
        let all = [
            StopReason::OPERATOR, StopReason::SUPERVISOR, StopReason::SHUTDOWN, StopReason::PARENT_ENDED,
            StopReason::DEADLINE, StopReason::RESOURCE, StopReason::TEST,
        ];
        for (i, r) in all.iter().enumerate() {
            assert_eq!((r.code(), r.tag()), (i as u16 + 1, 0));
            assert_eq!(StopReason::from_word(u64::from(r.word())), Some(*r));
        }
        assert_eq!(StopReason::LAST, 7);
        let tagged = StopReason::OPERATOR.with_tag(15);
        assert_eq!((tagged.word(), tagged.code(), tagged.tag()), (0x000f_0001, 1, 15));
        assert_eq!(StopReason::from_word(0x000f_0001), Some(tagged));
        for bad in [0, 8, 0xffff, 1 << 24 | 1, u64::MAX] {
            assert_eq!(StopReason::from_word(bad), None, "{bad:#x}");
        }
    }

    /// `SYS_STOP`'s fifth word is reserved for a grace deadline: zero is the
    /// only word a stop takes today, so the deadline can be added without a new
    /// version. Canary `stop-a4-ignored-canary`: the word is ignored and the
    /// non-zero rows pass.
    #[test]
    fn stop_reserves_its_fifth_word() {
        assert!(stop_args_ok(KILL_REQUEST, 0, 0));
        assert!(stop_args_ok(KILL_FORCE, KILL_SUBTREE, 0));
        for a4 in [1, 1_000_000, u64::MAX] {
            assert!(!stop_args_ok(KILL_REQUEST, 0, a4), "a4 = {a4}");
            assert!(!stop_args_ok(KILL_FORCE, KILL_SUBTREE, a4), "a4 = {a4}");
        }
        assert!(!stop_args_ok(0, 0, 0), "an unknown how");
        assert!(stop_args_ok(KILL_REQUEST, azos_abi::ushell::STOP_WITHDRAW, 0) && !stop_args_ok(KILL_REQUEST, 4, 0), "an unknown flag");
    }

    #[test]
    fn flag_and_limit_values() {
        assert_eq!((MOVE_KIND_HANDLE, MOVE_KIND_ENDPOINT, MOVE_F_OFFER), (0, 1, 1));
        assert_eq!((SPAWN_REQ_MAJOR, SPAWN_REQ_MINOR, SPAWN_REQ_SIZE), (3, 2, 72));
        assert_eq!((KILL_REQUEST, KILL_FORCE, KILL_SUBTREE), (1, 2, 1));
        assert_eq!(KILL_MAX_ANCESTRY, 8);
        assert_eq!((SPAWN_F_DIE_WITH_PARENT, SPAWN_F_USER), (1, 8));
        assert_eq!(SPAWN_F_KNOWN & 2, 0, "bit 2 is retired");
        assert_eq!((SPAWN_F_DOMAIN_CAP, SPAWN_F_DOMAIN_LEND), (16, 32));
    }
}

/// The kernel tracer's ABI names (`azos_abi::trace`).
#[cfg(test)]
mod trace_abi_tests {
    use azos_abi::trace::*;

    /// Every event id names its own class, and every class has a name.
    #[test]
    fn event_ids_carry_their_class_and_classes_their_names() {
        let evs = [
            (TRACE_EV_SCHED_SWITCH, TRACE_CLASS_SCHED), (TRACE_EV_SCHED_WAKEUP, TRACE_CLASS_SCHED),
            (TRACE_EV_IRQ_ENTRY, TRACE_CLASS_IRQ), (TRACE_EV_IRQ_EXIT, TRACE_CLASS_IRQ),
            (TRACE_EV_SYS_ENTER, TRACE_CLASS_SYSCALL), (TRACE_EV_SYS_EXIT, TRACE_CLASS_SYSCALL),
            (TRACE_EV_SYS_DENY, TRACE_CLASS_SYSCALL), (TRACE_EV_IPC_CALL, TRACE_CLASS_IPC),
            (TRACE_EV_IPC_REPLY, TRACE_CLASS_IPC), (TRACE_EV_PAGE_FAULT, TRACE_CLASS_FAULT),
            (TRACE_EV_PROC_SPAWN, TRACE_CLASS_PROC), (TRACE_EV_PROC_EXIT, TRACE_CLASS_PROC),
            (TRACE_EV_PROC_SIGNAL, TRACE_CLASS_PROC), (TRACE_EV_LAT_IRQSOFF, TRACE_CLASS_LAT),
            (TRACE_EV_LAT_PREEMPTOFF, TRACE_CLASS_LAT), (TRACE_EV_PROF_SAMPLE, TRACE_CLASS_PROF),
            (TRACE_EV_PROF_FRAMES, TRACE_CLASS_PROF),
        ];
        for (e, c) in evs {
            assert_eq!(trace_event_class(e), c, "{}", trace_event_name(e));
            assert_ne!(trace_event_name(e), "unknown");
        }
        for c in 0..TRACE_CLASSES {
            assert_ne!(trace_class_name(c), "?");
        }
        assert_eq!(TRACE_MASK_ALL, 0xff);
    }

}

/// The message descriptor of ABI v2 of the call is frozen.
#[cfg(test)]
mod ipc_msg_tests {
    use azos_abi::cap::CapPerms;
    use azos_abi::ipc_msg::*;

    /// Label bit 4 is the remote taint and bit 5 is still reserved.
    /// **Canary.** `label-remote-unknown-canary` leaves it out of `LABEL_KNOWN`.
    #[test]
    fn the_remote_label_is_known() {
        let d = |label| MsgDesc { version: MSG_VERSION, label, ..MsgDesc::default() };
        assert_eq!(LABEL_REMOTE, 1 << 4);
        assert!(d(1 << 4).well_formed());
        assert!(!d(1 << 5).well_formed());
        assert_eq!(LABEL_KNOWN, 0b1_1111);
        assert_eq!(LABEL_KNOWN & !(LABEL_SYSTEM | LABEL_SERVICE | LABEL_USER | LABEL_AGENT), LABEL_REMOTE);
        assert_eq!(principal_bit(4), 0);
        assert_eq!(inherited_principal(LABEL_REMOTE), None);
    }

    #[test]
    fn label_wide_ranges_disjoint() {
        assert_eq!(LABEL_WIDE_INTEGRITY_MASK & LABEL_WIDE_SECRECY_MASK, 0);
        assert_eq!(LABEL_WIDE_INTEGRITY_MASK, u32::MAX as u64);
        assert_eq!(LABEL_WIDE_SECRECY_MASK, u64::MAX << 32);
    }

    /// No unnamed narrow bit or unserved wide bit can cross the ABI.
    #[test]
    fn unnamed_label_bit_is_refused() {
        let d = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
        assert!(d.well_formed());
        for bit in 5..32 {
            assert!(!MsgDesc { label: 1 << bit, ..d }.well_formed(), "label bit {bit}");
        }
        for bit in 0..64 {
            assert!(!MsgDesc { label_wide: 1 << bit, ..d }.well_formed(), "wide label bit {bit}");
        }
    }

    /// **"Same rights" is a mode bit.** With the bit the rights field must be 0; without it 0, a bit
    /// outside `CapPerms::ALL` (so `0xFFFF` too) and any other mode bit are refused, never read as
    /// "same". Mutation: `wanted_rights` reads `rights == 0xFFFF`, or drops the `same` guard on a
    /// nonzero value, or lets a zero rights field through without the bit.
    #[test]
    fn only_mode_bit_means_same() {
        let with = |mode, rights| CapDesc { handle: 1, mode, _pad: 0, rights, _pad2: 0, expiry_ns: 0 };
        let outside = 1u16 << 6;
        assert_eq!(CapPerms::ALL.bits() as u16 & outside, 0);
        for mode in [CAP_MODE_MOVE, CAP_MODE_DUP] {
            let same = mode | CAP_MODE_SAME_RIGHTS;
            let dup = mode == CAP_MODE_DUP;
            assert_eq!(with(same, 0).decode().map(|e| (e.dup, e.rights)), Ok((dup, None)));
            for r in [1, CapPerms::ALL.bits() as u16, outside, u16::MAX] {
                assert_eq!(with(same, r).decode(), Err(CapDescError::Invalid), "bit and rights {r:#x}");
            }
            assert_eq!(with(mode, 0).decode(), Err(CapDescError::Invalid), "zero without the bit");
            assert_eq!(with(mode, u16::MAX).decode(), Err(CapDescError::Invalid), "0xFFFF is not same");
            assert_eq!(with(mode, outside).decode(), Err(CapDescError::Invalid));
            assert_eq!(with(mode, CapPerms::ALL.bits() as u16 | outside).decode(), Err(CapDescError::Invalid));
            assert_eq!(with(mode, CapPerms::READ.bits() as u16).decode().map(|e| e.rights), Ok(Some(CapPerms::READ)));
            assert_eq!(with(mode, CapPerms::ALL.bits() as u16).decode().map(|e| e.rights), Ok(Some(CapPerms::ALL)));
            for bit in [8u8, 16, 32, 64, 128] {
                assert_eq!(with(mode | bit, 1).decode(), Err(CapDescError::Invalid), "mode bit {bit}");
                assert_eq!(with(same | bit, 0).decode(), Err(CapDescError::Invalid), "mode bit {bit} with same");
            }
        }
        assert_eq!(with(CAP_MODE_SAME_RIGHTS, 0).decode(), Err(CapDescError::Invalid), "the bit alone is no mode");
        assert_eq!(CapDesc::default().wanted_rights(), None);
    }

    /// **A handle word with a bit past a handle's width names no handle**
    /// (stale, never cut down to the low half), and an entry whose set pad or
    /// mode is wrong is `Invalid`. Mutation: `decode` takes `handle as u32`.
    #[test]
    fn wide_handle_is_stale() {
        use azos_abi::ipc_msg::CapDescError;
        let e = |handle| CapDesc { handle, mode: CAP_MODE_MOVE | CAP_MODE_SAME_RIGHTS, _pad: 0, rights: 0, _pad2: 0, expiry_ns: 0 };
        assert_eq!(e(5).decode().map(|c| c.handle.to_word()), Ok(5));
        assert_eq!(e(1 << 63 | 5).decode(), Err(CapDescError::Stale));
        assert_eq!(e(u64::MAX).decode(), Err(CapDescError::Stale));
        assert_eq!(e(5).handle_word(), Some(5));
        assert_eq!(e(1 << 40 | 5).handle_word(), Some(1 << 40 | 5));
        assert_eq!(e(1 << 63 | 5).handle_word(), None);
    }

    /// **A set pad is refused**, in the entry and in the descriptor's check;
    /// an entry past `n_caps` is not looked at. Mutation: `well_formed`
    /// without `cap_pads_zero`, or `decode` without `pads_zero`.
    #[test]
    fn set_cap_pad_is_refused() {
        use azos_abi::ipc_msg::CapDescError;
        let e = CapDesc { handle: 5, mode: CAP_MODE_MOVE | CAP_MODE_SAME_RIGHTS, _pad: 0, rights: 0, _pad2: 0, expiry_ns: 0 };
        assert_eq!(e.decode().map(|c| c.dup), Ok(false));
        for bad in [CapDesc { _pad: 1, ..e }, CapDesc { _pad2: 1, ..e }] {
            assert_eq!(bad.decode(), Err(CapDescError::Invalid));
            let mut d = MsgDesc { version: MSG_VERSION, n_caps: 1, ..MsgDesc::default() };
            d.caps[0] = bad;
            assert!(!d.well_formed(), "a used entry with a pad set");
            d.n_caps = 0;
            assert!(d.well_formed(), "an unused entry is not looked at");
        }
        assert_eq!(CapDesc { mode: 3, ..e }.decode(), Err(CapDescError::Invalid));
    }

    /// **The kernel reads what the header declares and judges that header.**
    /// A descriptor declaring less is read that far; one declaring more is
    /// read as far as the kernel's own struct; a header that changed between
    /// the two reads is replaced by the first one. Canaries
    /// `msg-read-whole-canary` and `msg-header-reread-canary`.
    #[test]
    fn header_swap_changes_nothing() {
        use azos_abi::version::Header;
        let own = core::mem::size_of::<MsgDesc>();
        assert_eq!(MsgDesc::read_len(Header::new(MSG_MAJOR, MSG_MINOR, 8)), 8);
        assert_eq!(MsgDesc::read_len(Header::new(MSG_MAJOR, MSG_MINOR, 0)), 0);
        assert_eq!(MsgDesc::read_len(MSG_VERSION), own);
        assert_eq!(MsgDesc::read_len(Header::new(MSG_MAJOR, MSG_MINOR + 1, own + 64)), own, "a newer minor's tail is not read");
        let unknown = |size| MsgDesc::unknown_len(Header::new(MSG_MAJOR, MSG_MINOR + 1, size));
        assert_eq!((unknown(8), unknown(own), unknown(own + 64)), (Some(0), Some(0), Some(64)));
        assert_eq!((unknown(MSG_MAX_SIZE), unknown(MSG_MAX_SIZE + 1)), (Some(MSG_MAX_SIZE - own), None));
        let swapped = MsgDesc { version: Header::new(MSG_MAJOR, MSG_MINOR + 7, 4096), ..MsgDesc::default() };
        let first = Header::new(MSG_MAJOR, MSG_MINOR, 8);
        assert_eq!(MsgDesc::with_header(swapped, first).version, first);
    }

    #[test]
    fn the_descriptor_layout_is_frozen() {
        assert_eq!(core::mem::size_of::<MsgDesc>(), 328);
        assert_eq!(core::mem::size_of::<CapDesc>(), 24);
        assert_eq!(core::mem::offset_of!(CapDesc, handle), 0);
        assert_eq!(core::mem::offset_of!(CapDesc, mode), 8);
        assert_eq!(core::mem::offset_of!(CapDesc, rights), 10);
        assert_eq!(core::mem::offset_of!(CapDesc, _pad2), 12);
        assert_eq!(core::mem::offset_of!(CapDesc, expiry_ns), 16);
        assert_eq!(core::mem::offset_of!(MsgDesc, n_words), 8);
        assert_eq!(core::mem::offset_of!(MsgDesc, flags), 12);
        assert_eq!(core::mem::offset_of!(MsgDesc, badge), 16);
        assert_eq!(core::mem::offset_of!(MsgDesc, deadline), 24);
        assert_eq!(core::mem::offset_of!(MsgDesc, clock_id), 32);
        assert_eq!(core::mem::offset_of!(MsgDesc, label), 36);
        assert_eq!(core::mem::offset_of!(MsgDesc, origin), 40);
        assert_eq!(core::mem::offset_of!(MsgDesc, label_wide), 48);
        assert_eq!(core::mem::offset_of!(MsgDesc, endpoint), 56);
        assert_eq!(core::mem::offset_of!(MsgDesc, words), 64);
        assert_eq!((core::mem::offset_of!(MsgDesc, caps), core::mem::offset_of!(MsgDesc, request)), (128, 320));
        assert_eq!((MSG_MAJOR, MSG_MINOR, MSG_MIN_MINOR, MSG_VERSION.size as usize), (1, 4, 3, 328));
        assert_eq!((endpoint_word(5, 9), endpoint_word(u32::MAX, 0)), (9 << 32 | 5, 0xffff_ffff));
        assert_eq!((MSG_WORDS_MAX, MSG_CAPS_MAX), (8, 8));
        assert_eq!((CAP_MODE_MOVE, CAP_MODE_DUP, CAP_MODE_SAME_RIGHTS, MSG_KEEP, MSG_BADGED), (1, 2, 4, 1, 1 << 31));
        assert_eq!((MSG_MORE, MSG_LATE), (1 << 30, 1 << 29));
        assert_eq!((MSG_KEEP | MSG_FOR | MSG_BADGED | MSG_MORE | MSG_LATE).count_ones(), 5, "five distinct bits");
    }

    /// **An effect is held to the sooner of its op's deadline and what is left of
    /// the call's**, and a call with nothing left is held to 1 ns, never to "none"
    /// (0 reads as undeclared at the gate). Canary `chain-deadline-canary`: the
    /// call's deadline is ignored.
    #[test]
    fn an_effect_is_held_to_the_sooner_of_its_op_and_the_calls_deadline() {
        use azos_abi::ipc_msg::effect_deadline_ns as e;
        assert_eq!(e(2_000, None), 2_000, "no call deadline: the op's");
        assert_eq!(e(0, None), 0, "neither: none");
        assert_eq!(e(2_000, Some(600)), 600, "the call's is sooner");
        assert_eq!(e(2_000, Some(50_000)), 2_000, "the op's is sooner");
        assert_eq!(e(0, Some(600)), 600, "an op with none declared takes the call's");
        assert_eq!(e(2_000, Some(0)), 1, "a call with nothing left is 1 ns, not none");
        assert_eq!(e(0, Some(0)), 1);
    }

    #[test]
    fn a_descriptor_checks_its_header() {
        let mut d = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
        assert!(d.well_formed());
        d.n_caps = 9;
        assert!(!d.well_formed(), "past the ceiling");
        d.n_caps = 0;
        d.reply_caps = MSG_CAPS_MAX as u8;
        assert!(d.well_formed(), "a caller may take every entry");
        d.reply_caps += 1;
        assert!(!d.well_formed(), "past the ceiling in the reply");
        d.reply_caps = 0;
        d._pad = 1;
        assert!(!d.well_formed(), "the pad");
        assert!(!MsgDesc::default().well_formed(), "a zero header");
    }

    #[test]
    fn a_zeroed_descriptor_has_no_deadline_and_names_mono() {
        let d = MsgDesc::default();
        assert_eq!((d.deadline, d.clock_id), (0, azos_abi::time::ClockId::MONO.raw()));
    }
}

/// Clock ids: a kind in the high byte, an index in the low 24 bits, MONO = 0.
#[cfg(test)]
mod clock_id_tests {
    use azos_abi::time::ClockId;

    #[test]
    fn mono_is_zero_so_a_zeroed_field_names_it() {
        assert_eq!(ClockId::MONO.raw(), 0);
        assert_eq!(ClockId::default(), ClockId::MONO);
        assert!(ClockId::MONO.is_mono());
    }

    #[test]
    fn kind_and_index_round_trip_and_do_not_alias() {
        for (id, kind, idx) in [
            (ClockId::REAL, ClockId::KIND_REAL, 0),
            (ClockId::TSC_RAW, ClockId::KIND_TSC_RAW, 0),
            (ClockId::tsn_domain(3), ClockId::KIND_TSN_DOMAIN, 3),
            (ClockId::vcpu(0xFF_FFFF), ClockId::KIND_VCPU, 0xFF_FFFF),
        ] {
            assert_eq!((id.kind(), id.index()), (kind, idx));
            assert!(!id.is_mono());
        }
        assert_ne!(ClockId::vcpu(3), ClockId::tsn_domain(3));
        assert_ne!(ClockId::tsn_domain(3), ClockId::tsn_domain(4));
        assert_eq!(ClockId::tsn_domain(3).raw(), 4 << 24 | 3);
        // An index past 24 bits is truncated, never spilled into the kind.
        assert_eq!(ClockId::tsn_domain(0x0100_0005).kind(), ClockId::KIND_TSN_DOMAIN);
        assert_eq!(ClockId::tsn_domain(0x0100_0005).index(), 5);
        // MONO with a nonzero index is not MONO.
        assert!(!ClockId::new(ClockId::KIND_MONO, 1).is_mono());
    }

    /// The retired kind keeps its number and no live kind takes it.
    #[test]
    fn retired_clock_kind_stays_free() {
        use azos_abi::time::{clock_now_with, ClockError, ClockOffsets};
        let live = [ClockId::MONO, ClockId::REAL, ClockId::TSC_RAW, ClockId::tsn_domain(0), ClockId::vcpu(0), ClockId::TAI, ClockId::BOOT];
        assert_eq!(ClockId::KIND_RETIRED, 3);
        assert!(live.iter().all(|c| c.kind() != ClockId::KIND_RETIRED));
        let id = ClockId::new(ClockId::KIND_RETIRED, 0);
        assert_eq!(clock_now_with(id, || 1, || ClockOffsets::ZERO), Err(ClockError::Unsupported));
    }
}

/// The foreign-ABI family (`azos_abi::foreign`): the frame is the same size
/// on every ISA, and the kernel's placement of it keeps the ABI's red zone
/// and alignment.
#[cfg(test)]
mod foreign_frame {
    use azos_abi::foreign::*;

    #[test]
    fn the_frame_is_272_bytes_on_every_isa() {
        assert_eq!(FOREIGN_FRAME_SIZE, 272);
        assert_eq!(core::mem::align_of::<ForeignFrame>(), 8);
    }

    #[test]
    fn the_frame_goes_below_the_stack_pointer_and_the_red_zone_aligned() {
        for sp in [0x7fff_ff00u64, 0x7fff_ffff, 0x1000_0010, 0x1234_5678] {
            let base = frame_base(sp).unwrap();
            assert_eq!(base % FOREIGN_FRAME_ALIGN, 0);
            assert!(base + FOREIGN_FRAME_SIZE as u64 + FOREIGN_RED_ZONE <= sp, "{sp:#x}");
            // Never more than one alignment unit lower than it must be.
            assert!(sp - (base + FOREIGN_FRAME_SIZE as u64 + FOREIGN_RED_ZONE) < FOREIGN_FRAME_ALIGN);
        }
        // A stack pointer too close to zero has no room for it.
        assert_eq!(frame_base(100), None);
    }

    #[test]
    fn the_register_indices_name_registers_inside_the_frame() {
        let f = ForeignFrame::ZERO;
        for i in [REG_NUMBER, REG_RESULT, REG_FIRST_ARG, REG_SP] {
            assert!(i < f.gpr.len());
        }
        // The user-writable flag bits never include a privilege bit.
        #[cfg(target_arch = "aarch64")]
        assert_eq!(FLAGS_USER_MASK & 0x0fff_ffff, 0);
        #[cfg(target_arch = "x86_64")]
        assert_eq!(FLAGS_USER_MASK & (1 << 9 | 1 << 8 | 0x3000), 0, "IF, TF, IOPL");
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        assert_eq!(FLAGS_USER_MASK, 0);
    }
}

/// The wire structs and the slot word are the same bytes on a 32-bit and a
/// 64-bit target (the micro kernel is `riscv32imac`, the host is 64-bit): no
/// size below depends on `size_of::<usize>()`. Each expected size is summed
/// from field widths written out here, so a `usize` or a pointer added to a
/// struct moves the real size on one width only and fails this sum on the
/// host, where the 32-bit build's own `const` assertions (`ipc_msg.rs`)
/// cannot run.
#[cfg(test)]
mod word_width_tests {
    use azos_abi::cap::{slot_word, ty, CapHandle, CapPerms, CapType};
    use azos_abi::ipc_msg::{CapDesc, MsgDesc, MSG_CAPS_MAX, MSG_WORDS_MAX};
    use core::mem::{align_of, size_of};

    #[test]
    fn msg_desc_is_summed_from_fixed_width_fields() {
        // header 8 + n_words 1 + n_caps 1 + reserved 2 + flags 4 + badge 8 +
        // deadline 8 + clock_id 4 + label 4 + origin 8 + label_wide 8 +
        // endpoint 8, then the words, the cap entries and request 8.
        let sum = 8 + 1 + 1 + 2 + 4 + 8 + 8 + 4 + 4 + 8 + 8 + 8 + 8 * MSG_WORDS_MAX + size_of::<CapDesc>() * MSG_CAPS_MAX + 8;
        assert_eq!(size_of::<MsgDesc>(), sum);
        assert_eq!(size_of::<MsgDesc>(), 328);
        // 8 on every target that has a 64-bit integer with 8-byte alignment:
        // the u64 words sit at multiples of 8 in the message, so a 32-bit
        // reader that aligns them to 4 still finds the same offsets.
        assert_eq!(align_of::<MsgDesc>(), 8);
    }

    #[test]
    fn cap_desc_is_24_bytes() {
        // handle 8 + mode 1 + _pad 1 + rights 2 + _pad2 4 + expiry_ns 8.
        assert_eq!(size_of::<CapDesc>(), 8 + 1 + 1 + 2 + 4 + 8);
    }

    #[test]
    fn preserves_handle_layout() {
        assert_eq!(size_of::<CapHandle>(), size_of::<usize>());
        assert_eq!(CapHandle::from_wire((u32::MAX) as u64).unwrap_or(azos_abi::cap::CAP_NULL).to_wire(), u64::from(u32::MAX));
    }

    #[test]
    fn the_slot_word_round_trips_every_field() {
        let w = slot_word::encode(ty::ENDPOINT, CapPerms::RW_DELEGATE, 0xBEEF, 0xDEAD_BEE1);
        assert_eq!(slot_word::ty(w), ty::ENDPOINT);
        assert!(slot_word::ty_is(w, ty::ENDPOINT));
        // A class rides in the same byte: a file is not a socket.
        let f = slot_word::encode(ty::FILE, CapPerms::READ, 1, 5);
        assert!(slot_word::ty_is(f, ty::FILE) && !slot_word::ty_is(f, ty::SOCKET));
        assert!(slot_word::occupied(w));
        assert_eq!(slot_word::perms(w), CapPerms::RW_DELEGATE);
        assert_eq!(slot_word::generation(w), 0xBEEF);
        assert_eq!(slot_word::resource(w), 0xDEAD_BEE1);
        assert!(!slot_word::expires(w));
        assert!(slot_word::expires(w | slot_word::EXPIRES));
        // The layout the module documents, bit for bit.
        assert_eq!(w & 0xff, ty::ENDPOINT.raw() as u64);
        assert_eq!((w >> 8) & 0xff, CapPerms::RW_DELEGATE.bits() as u64);
        assert_eq!((w >> 16) & 0xffff, 0xBEEF);
        assert_eq!(w >> 32, 0xDEAD_BEE1);
    }

    #[test]
    fn a_cleared_slot_keeps_only_its_generation() {
        let w = slot_word::encode(CapType::NULL, CapPerms::NONE, 0, 0);
        assert_eq!(w, 0, "an empty slot is the zero word (.bss tables)");
        assert!(!slot_word::occupied(w));
        let held = slot_word::encode(ty::ENDPOINT, CapPerms::ALL, 7, 99) | slot_word::EXPIRES;
        let freed = slot_word::cleared(held);
        assert!(!slot_word::occupied(freed));
        assert_eq!(slot_word::generation(freed), 7);
        assert_eq!(slot_word::resource(freed), 0);
        assert!(!slot_word::expires(freed));
    }

    #[test]
    fn a_type_the_abi_does_not_name_reads_as_null() {
        assert_eq!(slot_word::ty(0xFF), CapType::NULL);
    }
}

/// The ring-3 typed handle (`azos_abi::cap::Cap`): one word, moved and not
/// copied, closed exactly once by its drop, never by `into_raw`.
#[cfg(test)]
mod typed_handle {
    use azos_abi::cap::targets::{Dir, File, Socket};
    use azos_abi::cap::{ty, Cap, CapHandle, CapRef, CapTarget, HandleWord};
    use core::marker::PhantomData;
    use core::mem::{align_of, size_of};
    use std::cell::RefCell;

    thread_local! {
        static CLOSED: RefCell<Vec<HandleWord>> = const { RefCell::new(Vec::new()) };
    }

    // What `libsys` defines on the target: here it records the word.
    #[no_mangle]
    extern "Rust" fn azos_cap_close(raw: HandleWord) {
        CLOSED.with(|c| c.borrow_mut().push(raw));
    }

    fn closed() -> Vec<HandleWord> {
        CLOSED.with(|c| core::mem::take(&mut *c.borrow_mut()))
    }

    fn word<T: CapTarget>(slot: u32) -> HandleWord {
        CapHandle::pack_checked(T::TYPE, 1, (slot) as u32).expect("handle fields fit").to_word()
    }

    // An inherent const shadows the trait's only when its bound holds.
    struct Probe<X: ?Sized>(PhantomData<X>);
    trait NotCopy {
        const IS_COPY: bool = false;
    }
    impl<X: ?Sized> NotCopy for Probe<X> {}
    impl<X: Copy> Probe<X> {
        const IS_COPY: bool = true;
    }

    #[test]
    fn a_handle_is_one_word_and_none_is_the_null_handle() {
        assert_eq!(size_of::<Cap<File>>(), size_of::<HandleWord>());
        assert_eq!(align_of::<Cap<File>>(), align_of::<HandleWord>());
        assert_eq!(size_of::<Option<Cap<File>>>(), size_of::<HandleWord>());
        assert_eq!(size_of::<CapRef<'_, File>>(), size_of::<HandleWord>());
        assert_eq!(size_of::<Option<CapRef<'_, File>>>(), size_of::<HandleWord>());
        assert!(Cap::<File>::from_raw(0).is_none());
    }

    #[test]
    fn a_cap_is_not_copy_and_its_view_is() {
        assert!(!Probe::<String>::IS_COPY && Probe::<u32>::IS_COPY, "the probe tells the two apart");
        assert!(!Probe::<Cap<File>>::IS_COPY, "a Cap<T> that copies closes one slot twice");
        assert!(Probe::<CapRef<'static, File>>::IS_COPY);
    }

    #[test]
    fn from_raw_checks_the_type_tag() {
        let w = word::<File>(5);
        let f = Cap::<File>::from_raw(w).expect("a file word");
        assert_eq!(f.raw(), w);
        assert!(Cap::<Socket>::from_raw(w).is_none());
        assert_eq!(f.into_raw(), w);
        assert_eq!(Dir::TYPE, ty::FILE);
        assert_eq!(Cap::<Dir>::from_raw(w).map(Cap::into_raw), Some(w));
        assert!(closed().is_empty());
    }

    #[test]
    fn a_drop_closes_once_and_into_raw_never() {
        let w = word::<File>(9);
        {
            let f = unsafe { Cap::<File>::from_raw_unchecked(w) };
            assert_eq!(f.as_ref().raw(), w);
        }
        assert_eq!(closed(), vec![w]);
        let kept = Cap::<File>::from_raw(w).unwrap().into_raw();
        assert_eq!(kept, w);
        assert!(closed().is_empty());
        {
            let _held = Some(Cap::<Socket>::from_raw(word::<Socket>(3)).unwrap());
        }
        assert_eq!(closed(), vec![word::<Socket>(3)]);
    }

    /// A view of a bare word checks its tag as a `Cap` does, and closes nothing.
    #[test]
    fn a_view_of_a_bare_word_checks_its_tag_and_closes_nothing() {
        let w = word::<Socket>(4);
        assert_eq!(CapRef::<Socket>::from_raw(w).map(CapRef::raw), Some(w));
        assert!(CapRef::<File>::from_raw(w).is_none());
        assert!(CapRef::<Socket>::from_raw(0).is_none());
        assert_eq!(unsafe { CapRef::<Socket>::from_raw_unchecked(w) }.raw(), w);
        assert!(closed().is_empty());
    }
}

/// The call families' typed errors (`azos_abi::call_error`): each `Status`
/// word decodes to the variant this table names for it, in every family, and
/// to `Other` carrying its number where the family does not name it; every
/// `Status` is named by some family.
#[cfg(test)]
mod errors {
    use azos_abi::call_error::*;
    use azos_abi::cap::{targets::File, Cap, CapError};
    use azos_abi::error::Status;
    use core::mem::size_of;
    use core::num::NonZeroU16;
    use std::collections::BTreeSet;

    fn code(e: Status) -> u16 {
        -e.to_syscall_ret() as u16
    }

    // One family's expected table: the frame every family shares, then its
    // own names. Checks every Status against it and returns the statuses named.
    macro_rules! family {
        ($f:ident { $($e:ident => $v:ident,)* }) => {{
            let table: &[(Status, $f)] = &[
                (Status::CapStale, $f::Cap(CapError::Stale)),
                (Status::CapKind, $f::Cap(CapError::WrongKind)),
                (Status::CapPerms, $f::Cap(CapError::MissingPerms)),
                (Status::TableFull, $f::Cap(CapError::NoSpace)),
                (Status::Contained, $f::Cap(CapError::Contained)),
                (Status::TooDeep, $f::Cap(CapError::TooDeep)),
                (Status::Invalid, $f::Invalid),
                (Status::Fault, $f::Fault),
                (Status::NoMemory, $f::NoMemory),
                (Status::Unsupported, $f::Unsupported),
                $((Status::$e, $f::$v),)*
            ];
            for &e in Status::ALL.iter() {
                let got = $f::from_word(e.to_syscall_ret() as isize);
                let want = table.iter().find(|(n, _)| *n == e).map(|&(_, v)| v)
                    .unwrap_or($f::Other(NonZeroU16::new(code(e)).unwrap()));
                assert_eq!(got, want, "{}::from_word({:?})", stringify!($f), e);
                assert_eq!(got.code(), code(e), "{}: {:?} does not round-trip", stringify!($f), e);
                assert_eq!(got.word() as i64, e.to_syscall_ret(), "{}: {:?}'s word is not the wire's", stringify!($f), e);
            }
            table.iter().map(|&(e, _)| e).collect::<Vec<_>>()
        }};
    }

    fn every_family() -> BTreeSet<u16> {
        let mut named = BTreeSet::new();
        let mut add = |v: Vec<Status>| named.extend(v.into_iter().map(code));
        add(family!(TableError {
            Refused => Refused, NotFound => NotFound, Deadline => Expired, Denied => Denied, BadHandle => Closed,
        }));
        add(family!(DomainError { Refused => Refused, NotFound => NoProfile, Denied => Denied, }));
        add(family!(ThreadError { Refused => Refused, Again => Again, }));
        add(family!(SpawnError { Refused => Refused, Denied => NoGrant, Busy => Busy, Quota => OverBudget, AbiVersion => Abi, IsaFeature => Isa, })); add(family!(SwapError { Refused => Refused, NotFound => NotFound, Busy => Busy, Again => Again, }));
        add(family!(StopError { Refused => Refused, NoTask => NoTask, Denied => Denied, }));
        add(family!(WaitError { TimedOut => Pending, NotChild => NotHeld, Interrupted => Interrupted, Denied => Denied, }));
        add(family!(SleepError { Refused => Refused, Denied => Denied, }));
        add(family!(SchedError { Refused => Refused, Busy => Busy, Denied => Denied, }));
        add(family!(MemError {
            Refused => Refused, Denied => Denied, Busy => Busy, Purged => Purged, Exists => Exists,
            BadHandle => Closed, Quota => Quota,
        }));
        add(family!(FsError {
            Refused => Refused, NotFound => NotFound, Exists => Exists, NotDir => NotDir, IsDir => IsDir,
            Denied => Denied, ReadOnly => ReadOnly, NoSpace => NoSpace, NameTooLong => NameTooLong,
            NotEmpty => NotEmpty, Busy => Busy, Io => Io, Medium => Medium, DataCheck => Damaged,
            CrossDevice => CrossDevice, FileTooLarge => FileTooLarge, LinkLoop => LinkLoop,
        }));
        add(family!(IoError {
            Refused => Refused, Eof => Eof, Interrupted => Interrupted, Again => Again, Io => Io,
            NoSpace => NoSpace, ReadOnly => ReadOnly, BrokenPipe => BrokenPipe, Canceled => Canceled, BadHandle => BadHandle,
            Medium => Medium, DataCheck => Damaged, FileTooLarge => FileTooLarge,
        }));
        add(family!(NetError {
            Refused => Refused, Eof => Eof, Again => WouldBlock, TimedOut => Timeout, Busy => Busy,
            NotOwner => NotOwner, Denied => Denied, Auth => Auth, Replay => Replay, Quota => Quota,
            PeerReset => Reset, Unreachable => Unreachable, PeerLost => Lost,
        }));
        add(family!(IpcError {
            Refused => Refused, PeerDied => PeerDied, Revoked => Revoked, NoSenders => NoSenders,
            MsgForm => Form, Deadline => Deadline, Admission => Admission, RtProxy => RtProxy,
            TimedOut => Timeout, Canceled => Canceled, Busy => Busy, Again => Again,
            AbiVersion => Abi, Purged => Purged, Over => Over, NotOwner => NotHolder, Denied => Denied,
            Deadlock => Deadlock, MessageTooLong => TooLong, Quota => Quota,
        }));
        add(family!(RingError {
            Refused => Refused, Busy => Full, Denied => Denied, Io => Io, BadHandle => Closed,
            AbiVersion => Abi,
        }));
        add(family!(PortError {
            Refused => NotServer, Busy => Busy, NotFound => NoSource, BadHandle => Closed,
            NoDevice => NoDevice, Denied => Denied,
        }));
        add(family!(DeviceError {
            Refused => Refused, NoDevice => NoDevice, Busy => Taken, NotFound => NotFound, NotOwner => NotOwner,
            Denied => Denied, Io => Io, Safety => Safety, Topology => Topology,
        }));
        add(family!(ModuleError { Refused => Refused, Exists => Exists, Signature => Signature, Rollback => Rollback, }));
        // A native lock (`PiLock`) answers the `Status` itself.
        add(vec![Status::NotRecoverable]);
        named
    }

    #[test]
    fn every_status_decodes_to_its_documented_variant() {
        every_family();
    }

    #[test]
    fn unreserved_statuses_have_a_family() {
        let named = every_family();
        let missing: Vec<Status> = Status::ALL.iter().copied().filter(|&e| !named.contains(&code(e))).collect();
        assert!(missing.is_empty(), "no call answers {missing:?}");
    }

    #[test]
    fn status_all_is_every_number_the_table_decodes() {
        let all: BTreeSet<u16> = Status::ALL.iter().map(|&e| code(e)).collect();
        assert_eq!(all.len(), Status::ALL.len(), "Status::ALL repeats a code");
        let decoded: BTreeSet<u16> =
            (1..=u16::MAX).filter(|&n| Status::from_syscall_ret(-(n as i64)).is_some()).collect();
        assert_eq!(all, decoded);
    }

    #[test]
    fn a_word_that_is_not_a_status_decodes_to_other() {
        for w in [0, 1, 7, isize::MAX, -(Status::RESERVED_MAX as isize) - 1, isize::MIN] {
            assert_eq!(FsError::from_word(w), FsError::Other(NOT_A_STATUS), "word {w}");
        }
        assert_eq!(IpcError::from_word(-300), IpcError::Other(NonZeroU16::new(300).unwrap()));
        assert_eq!(IpcError::from_word(-300).code(), 300);
    }

    #[test]
    fn layout_an_error_is_one_word_and_a_handle_result_two() {
        macro_rules! sizes {
            ($($f:ident),*) => {$(
                assert_eq!(size_of::<$f>(), 4, stringify!($f));
                assert_eq!(size_of::<Result<(), $f>>(), 4, stringify!($f));
                assert!(size_of::<Result<Cap<File>, $f>>() <= 2 * size_of::<usize>(), stringify!($f));
                assert!(size_of::<Result<u32, $f>>() <= 8, stringify!($f));
            )*};
        }
        sizes!(TableError, DomainError, ThreadError, SpawnError, SwapError, StopError, WaitError, SleepError, SchedError, MemError, FsError,
               IoError, NetError, IpcError, RingError, PortError, DeviceError, ModuleError);
    }
}

/// The exit note (`azos_abi::exit_note`): one 32-bit word for how a task ended.
#[cfg(test)]
mod exit_note {
    use azos_abi::exit_note::{
        code, fault_class, BreachKind, ExitNote, FaultClass, FaultKind, LimitKind,
        FAULT_KIND_ARITHMETIC, FAULT_KIND_HARDWARE_ERROR, FAULT_KIND_LANDING_PAD,
        FAULT_KIND_POINTER_AUTH, FAULT_KIND_SHADOW_STACK, FAULT_KIND_TAG_CHECK,
    };
    use azos_abi::ushell::StopReason;

    /// **Every note round trips through its word, and the kinds sit where the
    /// ABI says:** kind in bits 28..32, forced in 27, detail in 16..27, code
    /// in 0..16. `Exited(0)` is 0, and an exit code is 16 bits.
    #[test]
    fn every_note_round_trips_and_sits_where_the_abi_says() {
        let all = [
            ExitNote::Exited(0),
            ExitNote::Exited(5),
            ExitNote::Exited(0xffff),
            ExitNote::Stopped { forced: true, reason: StopReason::SUPERVISOR },
            ExitNote::Stopped { forced: false, reason: StopReason::OPERATOR.with_tag(15) },
            ExitNote::Faulted(FaultKind::Access),
            ExitNote::Faulted(FaultKind::Instruction),
            ExitNote::Faulted(FaultKind::Debug),
            ExitNote::Faulted(FaultKind::Alignment),
            ExitNote::Faulted(FaultKind::Kernel),
            ExitNote::Faulted(FaultKind::Arithmetic),
            ExitNote::Faulted(FaultKind::LandingPad),
            ExitNote::Faulted(FaultKind::ShadowStack),
            ExitNote::Faulted(FaultKind::PointerAuth),
            ExitNote::Faulted(FaultKind::TagCheck),
            ExitNote::Faulted(FaultKind::HardwareError),
            ExitNote::Breach { kind: BreachKind::Syscall, what: 582 },
            ExitNote::Breach { kind: BreachKind::Iface, what: 7 },
            ExitNote::Breach { kind: BreachKind::Op, what: 0x2a05 },
            ExitNote::Limit(LimitKind::Pages),
        ];
        for n in all {
            assert_eq!(ExitNote::from_word(n.word()), n, "{n:?}");
            assert_eq!(ExitNote::from_code(n.code()), n, "{n:?}");
        }
        assert_eq!(ExitNote::Exited(0).word(), 0);
        assert!(ExitNote::Exited(0).is_success() && !ExitNote::Exited(1).is_success());
        assert_eq!(ExitNote::exited(0x1_0005), ExitNote::Exited(5), "SYS_EXIT keeps 16 bits");
        assert_eq!(ExitNote::Stopped { forced: true, reason: StopReason::TEST }.word(), 1 << 28 | 1 << 27 | 7);
        assert_eq!(ExitNote::Stopped { forced: false, reason: StopReason::OPERATOR.with_tag(2) }.word(), 1 << 28 | 2 << 16 | 1);
        assert_eq!(ExitNote::Breach { kind: BreachKind::Op, what: 9 }.word(), 3 << 28 | 3 << 16 | 9);
        assert_eq!(ExitNote::Limit(LimitKind::Pages).word(), 4 << 28 | 1 << 16);
        assert_eq!(code::LIMIT_PAGES, ExitNote::Limit(LimitKind::Pages).code());
    }

    /// **A fault never reads as an exit:** the fault codes the trap paths end
    /// a task with decode as `Faulted`, with their kind, and as no success.
    ///
    /// **Canary.** `faulted-reads-as-exited-canary` encodes a fault as an
    /// exit: red.
    #[test]
    fn a_fault_never_reads_as_an_exit() {
        for (c, k) in [
            (code::FAULT_ACCESS, FaultKind::Access),
            (code::FAULT_INSTRUCTION, FaultKind::Instruction),
            (code::FAULT_DEBUG, FaultKind::Debug),
            (code::FAULT_ALIGNMENT, FaultKind::Alignment),
            (code::FAULT_KERNEL, FaultKind::Kernel),
        ] {
            assert_eq!(ExitNote::from_code(c), ExitNote::Faulted(k), "{k:?}");
            assert_eq!(c as u32 >> 28, 2, "{k:?}: kind Faulted");
        }
    }

    #[test]
    fn fault_kind_keeps_its_number() {
        for (kind, detail) in [
            (FaultKind::Access, 1),
            (FaultKind::Instruction, 2),
            (FaultKind::Debug, 3),
            (FaultKind::Alignment, 4),
            (FaultKind::Kernel, 5),
            (FaultKind::Arithmetic, 6),
            (FaultKind::LandingPad, 64),
            (FaultKind::ShadowStack, 65),
            (FaultKind::PointerAuth, 66),
            (FaultKind::TagCheck, 67),
            (FaultKind::HardwareError, 128),
        ] {
            assert_eq!(kind as u8, detail);
            assert_eq!(ExitNote::Faulted(kind).word(), 2 << 28 | (detail as u32) << 16);
        }
    }

    #[test]
    fn fault_class_reads_unnamed_range() {
        assert_eq!(FAULT_KIND_ARITHMETIC, 6);
        assert_eq!(FAULT_KIND_LANDING_PAD, 64);
        assert_eq!(FAULT_KIND_SHADOW_STACK, 65);
        assert_eq!(FAULT_KIND_POINTER_AUTH, 66);
        assert_eq!(FAULT_KIND_TAG_CHECK, 67);
        assert_eq!(FAULT_KIND_HARDWARE_ERROR, 128);
        for (detail, class) in [
            (0, FaultClass::Reserved),
            (1, FaultClass::Program),
            (6, FaultClass::Program),
            (63, FaultClass::Program),
            (64, FaultClass::Integrity),
            (127, FaultClass::Integrity),
            (128, FaultClass::Hardware),
            (191, FaultClass::Hardware),
            (192, FaultClass::Reserved),
            (200, FaultClass::Reserved),
            (255, FaultClass::Reserved),
        ] {
            assert_eq!(fault_class(detail), class, "detail {detail}");
        }
    }

    #[test]
    fn unnamed_fault_kind_decodes_other() {
        for detail in [0u32, 7, 63, 68, 127, 129, 192, 200, 255, 256] {
            let w = 2 << 28 | detail << 16;
            assert_eq!(ExitNote::from_word(w), ExitNote::Other(w));
            assert_eq!(ExitNote::from_word(w).word(), w);
        }
    }

    /// **A word this ABI does not name is kept whole,** not read as something
    /// else nor lost: an unknown kind, fault, breach, limit or stop reason
    /// decodes as `Other` with the word, and encodes back to it.
    ///
    /// **Canary.** `exit-note-unknown-none-canary` reads such a word as an
    /// exit: red.
    #[test]
    fn a_word_this_abi_does_not_name_is_kept_whole() {
        for w in [1 << 16, 0x7000_0000, 2 << 28 | 1 << 27 | 1 << 16, 2 << 28 | 9 << 16, 1 << 28, 1 << 28 | 8, 3 << 28 | 4 << 16, 4 << 28 | 2 << 16, 0xffff_ffff] {
            assert_eq!(ExitNote::from_word(w), ExitNote::Other(w), "{w:#x}");
            assert_eq!(ExitNote::from_word(w).word(), w, "{w:#x}");
            assert!(!ExitNote::from_word(w).is_success(), "{w:#x}");
        }
    }
}

/// A typed answer as the word it was made of, and a family's error as a `Status` (`call_error::word_of`, `From`).
#[cfg(test)]
mod answer_words {
    use azos_abi::call_error::{word_of, IoError, TableError};
    use azos_abi::error::Status;

    /// **Canary.** Answer `Refused` for every error in `From`: the second assertion goes red.
    #[test]
    fn every_status_keeps_its_word() {
        for s in Status::ALL {
            let w = s.to_syscall_ret() as isize;
            assert_eq!(Status::from(TableError::from_word(w)), s);
            assert_eq!(Status::from(IoError::from_word(w)), s);
            assert_eq!(word_of(Err::<(), _>(TableError::from_word(w))), w);
            assert_eq!(word_of(Err::<usize, _>(s)), w);
        }
        assert_eq!(word_of(Err::<(), _>(TableError::from_word(-4000))), Status::Io.to_syscall_ret() as isize, "a number the ABI does not name is Io, never a status of another meaning");
    }

    #[test]
    fn value_is_its_word() {
        assert_eq!(word_of(Ok::<_, IoError>(())), 0);
        assert_eq!(word_of(Ok::<_, IoError>(4096usize)), 4096);
        assert_eq!(word_of(Ok::<_, IoError>(7u32)), 7);
    }
}

/// The failure test the typed wrappers decode by (`call_error::is_error_word`).
#[cfg(test)]
mod error_word {
    use azos_abi::call_error::is_error_word;
    use azos_abi::error::Status;

    /// **A failure is a negative errno and nothing else:** a handle or an
    /// address whose top bit is set on a 32-bit ISA (a handle of type 32 or
    /// more, an upper-half address) is the call's value, not an error.
    #[test]
    fn only_a_negative_errno_is_a_failure() {
        for w in [-1isize, -2, -202, -(Status::RESERVED_MAX as isize)] {
            assert!(is_error_word(w), "{w}");
        }
        let handle_top_bit = 0x8000_0041u32 as i32 as isize;
        for w in [0isize, 1, 0x7fff_ffff, -(Status::RESERVED_MAX as isize) - 1, -65535, -65536, handle_top_bit, isize::MIN] {
            assert!(!is_error_word(w), "{w:#x}");
        }
    }
}

#[cfg(test)]
mod flag_words {
    //! The native flag words (`azos_abi::fs::OpenFlags`, `azos_abi::mem::{Prot,
    //! MapFlags}`): every combination of the named bits is a word that
    //! decodes to itself, and a word with any other bit does not decode.
    use azos_abi::cap::CapPerms;
    use azos_abi::fs::OpenFlags;
    use azos_abi::mem::{MapFlags, Prot};

    /// Every subset of `all`, then `all` with each bit above it added.
    fn words(all: u64) -> (Vec<u64>, Vec<u64>) {
        let named: Vec<u64> = (0..=all).filter(|w| w & !all == 0).collect();
        let foreign = (0..64).map(|i| 1u64 << i).filter(|b| b & all == 0).map(|b| all | b).collect();
        (named, foreign)
    }

    #[test]
    fn open_flags_round_trip_and_refuse_a_foreign_bit() {
        let (named, foreign) = words(OpenFlags::ALL.bits());
        assert_eq!(named.len(), 128, "seven named bits");
        for w in named {
            let f = OpenFlags::from_bits(w).expect("a named word");
            assert_eq!(f.bits(), w);
            let perms = match (w & 1 != 0, w & 2 != 0) {
                (true, true) => Some(CapPerms::RW),
                (true, false) => Some(CapPerms::READ),
                (false, true) => Some(CapPerms::WRITE),
                (false, false) => None,
            };
            assert_eq!(f.perms(), perms, "{w:#x}");
            assert_eq!(f.changes_tree(), w & (2 | 4 | 8) != 0, "{w:#x}: write, create or truncate");
        }
        for w in foreign {
            assert_eq!(OpenFlags::from_bits(w), None, "{w:#x}");
        }
        // The bits are their own, not Linux's (`O_APPEND` 0o2000).
        assert_eq!(OpenFlags::from_bits(0o2000), None);
    }

    #[test]
    fn prot_and_map_flags_round_trip_and_refuse_a_foreign_bit() {
        let (named, foreign) = words(Prot::READ_WRITE.bits());
        for w in named {
            assert_eq!(Prot::from_bits(w).map(Prot::bits), Some(w));
        }
        for w in foreign {
            assert_eq!(Prot::from_bits(w), None, "{w:#x}: no execute bit, nothing else");
        }
        let (named, foreign) = words(MapFlags::ALL.bits());
        for w in named {
            let f = MapFlags::from_bits(w).expect("a named word");
            assert_eq!(f.bits(), w);
            assert_eq!(f.within(MapFlags::ANON), w & !MapFlags::ANON.bits() == 0);
            assert_eq!(f.within(MapFlags::FILE), w & !MapFlags::FILE.bits() == 0);
        }
        for w in foreign {
            assert_eq!(MapFlags::from_bits(w), None, "{w:#x}");
        }
        assert_eq!(MapFlags::ANON.bits() & MapFlags::FILE.bits(), 0, "the two calls take disjoint bits");
        assert_eq!(MapFlags::ANON.union(MapFlags::FILE), MapFlags::ALL);
    }
}

#[cfg(test)]
mod stat_record {
    //! The native stat record (`azos_abi::fs::Stat`, `NODE_STATAT`'s): it
    //! encodes at the offsets `STAT_BYTES` documents and decodes to itself; a
    //! kind the ABI does not name decodes as `Other`, a right it does not name
    //! is dropped.
    use azos_abi::cap::CapPerms;
    use azos_abi::fs::{NodeKind, Stat};
    use azos_abi::syscall_nr::*;

    #[test]
    fn a_stat_record_round_trips_at_its_offsets() {
        for kind in [NodeKind::File, NodeKind::Dir, NodeKind::Stream] {
            for rights in [CapPerms::NONE, CapPerms::READ, CapPerms::WRITE, CapPerms::RW] {
                let s = Stat { size: 0x1_0000_0001, kind, rights, atime: 7, mtime: 8, ctime: 9 };
                let b = s.to_bytes();
                assert_eq!(Stat::from_bytes(&b), s);
                let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
                let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
                assert_eq!(u64_at(STAT_OFF_SIZE), 0x1_0000_0001);
                assert_eq!(u32_at(STAT_OFF_KIND), kind.word());
                assert_eq!(u32_at(STAT_OFF_RIGHTS), u32::from(rights.bits()));
                assert_eq!((u64_at(STAT_OFF_ATIME), u64_at(STAT_OFF_MTIME), u64_at(STAT_OFF_CTIME)), (7, 8, 9));
                assert!(b[40..].iter().all(|&x| x == 0), "reserved bytes are zero");
                assert_eq!(s.is_dir(), kind == NodeKind::Dir);
                assert_eq!(s.writable(), rights.contains(CapPerms::WRITE));
            }
        }
    }

    /// **A record with a kind or a right this ABI does not name still reads:**
    /// the kind as `Other` with its word (and back), the right dropped and the
    /// rights it names kept, the rest of the record as written.
    ///
    /// **Canary.** `stat-unknown-fails-canary` reads such a record as a
    /// read-only file: red.
    #[test]
    fn a_stat_record_keeps_an_unnamed_kind_and_drops_an_unnamed_right() {
        let good = Stat { size: 5, kind: NodeKind::File, rights: CapPerms::RW, atime: 1, mtime: 2, ctime: 3 };
        for kind in [0u32, 4, u32::MAX] {
            let mut b = good.to_bytes();
            b[STAT_OFF_KIND..STAT_OFF_KIND + 4].copy_from_slice(&kind.to_le_bytes());
            let s = Stat::from_bytes(&b);
            assert_eq!(s, Stat { kind: NodeKind::Other(kind), ..good }, "kind {kind}");
            assert_eq!(s.to_bytes(), b, "kind {kind} encodes back");
        }
        let mut b = good.to_bytes();
        let rw_and_delegate = u32::from(CapPerms::RW.bits() | CapPerms::DELEGATE.bits());
        b[STAT_OFF_RIGHTS..STAT_OFF_RIGHTS + 4].copy_from_slice(&rw_and_delegate.to_le_bytes());
        assert_eq!(Stat::from_bytes(&b), good, "a right a stat does not report is dropped");
    }
}

/// The native socket words (`azos_abi::net`): a kind is a transport and
/// flags, an address one 20-byte shape for both families.
#[cfg(test)]
mod net_words {
    use azos_abi::error::Status;
    use azos_abi::net::*;

    /// Every kind that names a socket reads back as itself; a reserved bit, an
    /// unknown transport or a raw socket over IPv6 is `Invalid`. Canary
    /// `kind-reserved-bits-canary`: a reserved bit is taken.
    #[test]
    fn kind_words_name_a_transport_and_flags() {
        for (k, t, v6) in [
            (SocketKind::TCP4, Transport::Tcp, false),
            (SocketKind::TCP6, Transport::Tcp, true),
            (SocketKind::UDP4, Transport::Udp, false),
            (SocketKind::UDP6, Transport::Udp, true),
            (SocketKind::RAW, Transport::Raw, false),
        ] {
            assert_eq!(SocketKind::from_word(k.word()), Ok(k));
            assert_eq!((k.transport(), k.v6(), k.reuse_port()), (t, v6, false));
            assert_eq!(k.family(), if v6 { FAMILY_V6 } else { FAMILY_V4 });
        }
        assert_eq!((SocketKind::TCP4.word(), SocketKind::UDP4.word(), SocketKind::RAW.word()), (1, 2, 3));
        assert_eq!(SocketKind::TCP6.word(), 0x101);
        let shared = SocketKind::from_word(SocketKind::TCP4.word() | SocketKind::REUSE_PORT as u64).unwrap();
        assert!(shared.reuse_port());
        for w in [0, 4, 0xFF, 1 << 10, 1 | 1 << 10, 2 | 1 << 31, 1 << 31, 1 << 32, u64::MAX, SocketKind::RAW.word() | SocketKind::V6 as u64] {
            assert_eq!(SocketKind::from_word(w), Err(Status::Invalid), "{w:#x}");
        }
    }

    /// The bytes of an address: the family, a zero byte, the port in network
    /// order, the scope id, sixteen address bytes. Canaries
    /// `sockaddr-v4-tail-canary` (an IPv4 address with bytes past its four is
    /// taken) and `sockaddr-v4-scope-canary` (an IPv4 address with a scope id
    /// is taken).
    #[test]
    fn an_address_is_one_shape_for_both_families() {
        let a = SockAddr::v4([10, 0, 2, 15], 0x1F90);
        let b = a.to_bytes();
        assert_eq!(b.len(), SOCKADDR_LEN);
        assert_eq!(&b[..12], &[4, 0, 0x1F, 0x90, 0, 0, 0, 0, 10, 0, 2, 15]);
        assert!(b[12..].iter().all(|&x| x == 0));
        assert_eq!(SockAddr::from_bytes(&b), Ok(a));
        assert_eq!((a.port(), a.ipv4()), (0x1F90, Some([10, 0, 2, 15])));
        let ip6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let c = SockAddr::v6(ip6, 443);
        assert_eq!(SockAddr::from_bytes(&c.to_bytes()), Ok(c));
        assert_eq!((c.ipv4(), c.family, c.scope()), (None, FAMILY_V6, 0));
        let link = SockAddr::v6_scoped([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 22, 0x0102_0304);
        let lb = link.to_bytes();
        assert_eq!(&lb[4..8], &[4, 3, 2, 1], "the scope id, little-endian");
        assert_eq!(SockAddr::from_bytes(&lb), Ok(link));
        assert_eq!(link.scope(), 0x0102_0304);

        let mut bad = b;
        bad[0] = 2;
        assert_eq!(SockAddr::from_bytes(&bad), Err(Status::Invalid), "a Linux family word");
        let mut bad = b;
        bad[1] = 1;
        assert_eq!(SockAddr::from_bytes(&bad), Err(Status::Invalid), "the pad byte");
        let mut bad = b;
        bad[23] = 1;
        assert_eq!(SockAddr::from_bytes(&bad), Err(Status::Invalid), "an IPv4 address with a tail");
        let mut bad = b;
        bad[4] = 1;
        assert_eq!(SockAddr::from_bytes(&bad), Err(Status::Invalid), "an IPv4 address with a scope");
    }

    /// A ring connect's window: the peer and the deadline.
    #[test]
    fn a_connect_request_is_the_peer_and_its_deadline() {
        let r = ConnectReq::new(SockAddr::v4([127, 0, 0, 1], 7), 0x0102_0304_0506_0708);
        let b = r.to_bytes();
        assert_eq!(b.len(), CONNECT_REQ_LEN);
        assert_eq!(&b[SOCKADDR_LEN..], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(ConnectReq::from_bytes(&b), Ok(r));
        assert_eq!(r.deadline(), 0x0102_0304_0506_0708);
        let mut bad = b;
        bad[1] = 1;
        assert_eq!(ConnectReq::from_bytes(&bad), Err(Status::Invalid), "a bad peer");
    }
}

/// The version header of `SpawnReq`, `StartupBlock`, `MsgDesc` and the io_ring
/// page (`azos_abi::version`): one check, the same four answers on each reader.
#[cfg(test)]
mod version_header {
    use azos_abi::ipc_msg::{MsgDesc, MSG_MAJOR, MSG_MINOR, MSG_MIN_MINOR, MSG_MIN_SIZE, MSG_VERSION};
    use azos_abi::ushell::*;
    use azos_abi::version::{check, Header, VersionError};

    fn req(version: Header) -> SpawnReq {
        SpawnReq { version, ..SpawnReq::default() }
    }

    fn desc(version: Header) -> MsgDesc {
        MsgDesc { version, ..MsgDesc::default() }
    }

    /// A startup block written with `version`, `extra` bytes of a newer minor
    /// after it, read back the way libsys reads it.
    fn startup(version: Header, extra: usize) -> bool {
        let mut out = vec![0u8; 512 + extra];
        layout_startup(&mut out, 0x1000, b"", 0, b"", 0, &[], azos_abi::vdso::VDSO_USER_BASE as u64, 32).unwrap();
        out[..8].copy_from_slice(&version.to_word().to_le_bytes());
        let region = &out[..STARTUP_BLOCK_SIZE + extra];
        StartupBlock::region_len(region, 0x1000).is_some() && StartupBlock::read(region, 0x1000, &mut []).is_some()
    }

    #[test]
    fn the_header_is_one_word() {
        let h = Header::new(0x1234, 0x5678, 0x9abc_def0);
        assert_eq!(h.to_word(), 0x9abc_def0_5678_1234);
        assert_eq!(Header::from_word(h.to_word()), h);
        assert_eq!(core::mem::offset_of!(Header, size), 4);
    }

    /// **Another major is refused**, by the check and by every reader.
    ///
    /// **Canary.** `version-major-ignored-canary`: the major is not compared.
    #[test]
    fn another_major_is_refused() {
        assert_eq!(check(Header::new(3, 0, 64), 2, 0, 64), Err(VersionError::Major));
        assert_eq!(check(Header::new(1, 0, 64), 2, 0, 64), Err(VersionError::Major));
        assert!(!desc(Header::new(MSG_MAJOR + 1, MSG_MINOR, MSG_MIN_SIZE)).well_formed());
        assert!(req(Header::new(SPAWN_REQ_MAJOR - 1, 0, SPAWN_REQ_SIZE)).check_header(32, 256 * 1024).is_err());
        assert!(!startup(Header::new(STARTUP_MAJOR + 1, 0, STARTUP_BLOCK_SIZE), 0));
    }

    /// **A minor older than the reader's oldest is refused.** Every surface
    /// takes minor 0 today, so the check itself carries the case.
    ///
    /// **Canary.** `version-minor-unchecked-canary`: the minor is not compared.
    #[test]
    fn an_older_minor_is_refused() {
        assert_eq!(check(Header::new(2, 0, 64), 2, 1, 64), Err(VersionError::Minor));
        assert_eq!(check(Header::new(2, 2, 64), 2, 3, 64), Err(VersionError::Minor));
        assert_eq!(check(Header::new(2, 3, 64), 2, 3, 64), Ok(()));
        assert!(!desc(Header::new(MSG_MAJOR, MSG_MIN_MINOR - 1, MSG_MIN_SIZE)).well_formed(), "an earlier layout");
    }

    /// **A struct shorter than the reader's oldest minor is refused.**
    ///
    /// **Canary.** `version-size-unchecked-canary`: the size is not compared.
    #[test]
    fn a_short_struct_is_refused() {
        assert_eq!(check(Header::new(2, 0, 63), 2, 0, 64), Err(VersionError::Short));
        assert_eq!(check(Header::new(2, 0, 0), 2, 0, 64), Err(VersionError::Short));
        assert!(!desc(Header::new(MSG_MAJOR, MSG_MINOR, MSG_MIN_SIZE - 1)).well_formed());
        assert!(req(Header::new(SPAWN_REQ_MAJOR, 0, SPAWN_REQ_MIN_SIZE - 8)).check_header(32, 256 * 1024).is_err());
        assert!(req(Header::new(SPAWN_REQ_MAJOR, SPAWN_REQ_MINOR, SPAWN_REQ_MIN_SIZE)).check_header(32, 256 * 1024).is_err(), "minor 2 without its limit word");
        assert!(!startup(Header::new(STARTUP_MAJOR, 0, STARTUP_BLOCK_SIZE - 4), 0));
        assert!(StartupBlock::from_bytes(&[0u8; STARTUP_BLOCK_SIZE - 1]).is_none(), "fewer bytes than its fields");
    }

    /// **A newer minor with a larger struct is read**: the reader takes the
    /// fields it knows and leaves the tail.
    ///
    /// **Canary.** `version-exact-canary`: only the reader's own minor and size pass.
    #[test]
    fn a_newer_minor_is_read() {
        assert_eq!(check(Header::new(2, 7, 96), 2, 0, 64), Ok(()));
        assert!(desc(Header::new(MSG_MAJOR, MSG_MINOR + 1, MSG_MIN_SIZE + 8)).well_formed());
        assert!(req(Header::new(SPAWN_REQ_MAJOR, SPAWN_REQ_MINOR + 1, SPAWN_REQ_SIZE + 16)).check_header(32, 256 * 1024).is_err());
        assert!(req(Header::new(SPAWN_REQ_MAJOR, SPAWN_REQ_MINOR + 1, SPAWN_REQ_SIZE)).check_header(32, 256 * 1024).is_ok());
        assert!(startup(Header::new(STARTUP_MAJOR, STARTUP_MINOR + 1, STARTUP_BLOCK_SIZE + 8), 8));
        assert!(!startup(Header::new(STARTUP_MAJOR, STARTUP_MINOR + 1, STARTUP_BLOCK_SIZE + 8), 0), "a region shorter than its size");
        assert!(desc(MSG_VERSION).well_formed() && req(SPAWN_REQ_VERSION).check_header(32, 256 * 1024).is_ok());
        assert!(startup(STARTUP_VERSION, 0));
    }

    /// **The kernel writes no more of a descriptor than its writer declared**,
    /// and never more than its own struct.
    ///
    /// **Canary.** `msg-write-back-whole-canary`: the whole struct is written.
    #[test]
    fn write_back_stops_at_size() {
        use azos_abi::ipc_msg::MsgDesc;
        let own = core::mem::size_of::<MsgDesc>();
        assert_eq!(MsgDesc::write_back_len(Header::new(MSG_MAJOR, 0, 100)), 100);
        assert_eq!(MsgDesc::write_back_len(Header::new(MSG_MAJOR, 1, own + 64)), own);
        assert_eq!(MsgDesc::write_back_len(MSG_VERSION), own);
    }

    #[test]
    fn a_version_is_one_word() {
        use azos_abi::version::{Version, ABI_V1};
        assert_eq!(Version::new(0x1234, 0x5678).to_word(), 0x5678_1234);
        assert_eq!(Version::from_word(0x5678_1234), Version::new(0x1234, 0x5678));
        assert_eq!(ABI_V1, Version::new(1, 0));
        assert_eq!(format!("{}", Version::new(1, 3)), "1.3");
    }

    /// **A provider serves an older or equal minor of its major, never a newer
    /// one nor another major** (`Version::serves`: the kernel and a program).
    ///
    /// **Canary.** `version-newer-served-canary`: a newer minor is served.
    #[test]
    fn a_newer_consumer_is_refused() {
        use azos_abi::version::Version;
        let kernel = Version::new(1, 2);
        assert_eq!(kernel.serves(Version::new(1, 3)), Err(VersionError::Newer));
        assert_eq!(kernel.serves(Version::new(2, 0)), Err(VersionError::Major));
        assert_eq!(kernel.serves(Version::new(1, 0)), Ok(()));
        assert_eq!(kernel.serves(kernel), Ok(()));
    }
}

/// The room reserved for the innovation lines: values the ABI names and no
/// kernel serves yet. Each test names the canary that turns it red alone.
#[cfg(test)]
mod reservations {
    use azos_abi::budget::{self, ResourceKind};
    use azos_abi::cap::{reserved_class, reserved_kind, CapKind, CapType};
    use azos_abi::io_ring::{RingTail, IO_RING_MIN_SIZE, IO_RING_MINOR, RING_LAYOUT_SIZE, TAIL};
    use azos_abi::ipc_msg::{MsgDesc, MSG_VERSION};
    use azos_abi::mobility;
    use core::sync::atomic::Ordering::Relaxed;

    /// Kinds 13..=15 decode to nothing (14 is free, 15 the escape); class 3 of `Domain` and class 2 of
    /// `MemObj` are reserved and the classes in use are not.
    ///
    /// **Canary.** `reserved-domain-class-live-canary`: neither class is reserved.
    #[test]
    fn reserved_kinds_and_the_spare_domain_class_are_refused() {
        assert_eq!([reserved_kind::NODE, reserved_kind::ESCAPE], [13, 15]);
        for k in 13..=15 {
            assert_eq!(CapKind::from_raw(k), None, "kind {k}");
            for class in 0..CapType::CLASSES {
                assert_eq!(CapType::from_raw(k | class << 4), None, "kind {k} class {class}");
            }
        }
        let spare = CapType::new(CapKind::Domain, reserved_class::DOMAIN_SPARE);
        assert!(spare.is_reserved());
        assert_eq!(CapType::from_raw(spare.raw()), Some(spare), "it decodes, and the tables refuse to hold it");
        let sealed = CapType::new(CapKind::MemObj, reserved_class::SEALED);
        assert_eq!((sealed.raw(), sealed.is_reserved()), (34, true));
        assert_eq!(CapType::from_raw(sealed.raw()), Some(sealed), "it decodes, and the tables refuse to hold it");
        for raw in 0u8..64 {
            if raw != spare.raw() && raw != sealed.raw() {
                assert!(CapType::from_raw(raw).is_none_or(|t| !t.is_reserved()), "raw {raw}");
            }
        }
    }

    /// The slot flag is served, and the opcodes it is for are the ones whose
    /// entry names a capability: every one that reads a handle word, and the
    /// two that read a partition's badge.
    #[test]
    fn slot_flag_is_for_capabilities() {
        use azos_abi::io_ring as r;
        assert_eq!((r::OP_DOMAIN_WAIT, r::SQE_F_SLOT), (25, 1 << 2));
        assert_eq!(r::SQE_F_KNOWN, r::SQE_F_LINK | r::SQE_F_FIXED | r::SQE_F_SLOT);
        for op in r::OP_NOP..=r::OP_DOMAIN_WAIT {
            let fields = r::sqe_fields(op, false);
            let handle = fields & r::SQE_HANDLE == r::SQE_HANDLE && fields != r::SQE_FIELDS_ALL && op != r::OP_TIMER;
            let badge = matches!(op, r::OP_BLOCK_READ | r::OP_BLOCK_WRITE);
            assert_eq!(r::names_cap(op), handle || badge, "opcode {op}");
        }
        assert!(!r::names_cap(r::OP_BUF_PROVIDE));
    }

    /// The handover message flag takes a bit no other message flag has, the
    /// schema id sits in the first inline word, and a task may not send the
    /// flag.
    ///
    /// **Canary.** `msg-handover-known-canary`: the flag is one a task sends.
    #[test]
    fn handover_flag_is_not_sendable() {
        use azos_abi::ipc_msg::{HANDOVER_SCHEMA_WORD, MSG_BADGED, MSG_FOR, MSG_HANDOVER, MSG_KEEP, MSG_LATE, MSG_MORE, MSG_SEND_FLAGS};
        assert_eq!((MSG_HANDOVER, HANDOVER_SCHEMA_WORD), (1 << 1, 0));
        assert_eq!(MSG_HANDOVER & (MSG_KEEP | MSG_FOR | MSG_BADGED | MSG_MORE | MSG_LATE), 0);
        assert_eq!(MSG_SEND_FLAGS, MSG_KEEP | MSG_FOR, "a send names no handover");
    }

    /// The retain attribute takes the bit after the three served ones and
    /// stays inside the attribute field; no creation word may carry it.
    ///
    /// **Canary.** `memobj-retain-known-canary`: the attribute is known.
    #[test]
    fn retain_attribute_is_not_known() {
        use azos_abi::syscall_nr::{
            SHM_ATTR_KNOWN, SHM_ATTR_NO_KERNEL_MAP, SHM_ATTR_RETAIN, SHM_ATTR_SWAPPABLE, SHM_ATTR_VOLATILE, SHM_CREATE_ATTR_SHIFT,
        };
        assert_eq!(SHM_ATTR_RETAIN, 1 << 4);
        assert!(SHM_ATTR_RETAIN < 0x100, "inside the eight bits of 23:16");
        assert_eq!(SHM_CREATE_ATTR_SHIFT, 16);
        assert_eq!(SHM_ATTR_KNOWN, SHM_ATTR_SWAPPABLE | SHM_ATTR_NO_KERNEL_MAP | SHM_ATTR_VOLATILE);
        assert_eq!(SHM_ATTR_KNOWN & SHM_ATTR_RETAIN, 0);
    }

    /// The handover op has its number and its three requests; each request
    /// takes the one argument it names, any other value or word is refused.
    ///
    /// **Canary.** `handover-unused-word-canary`: a word past `w1` decodes.
    #[test]
    fn handover_words_decode_strictly() {
        use azos_abi::invoke::{op, HandoverReq as R, CLASS_ADMIN, DOMAIN_HANDOVER, HANDOVER_COMMIT, HANDOVER_QUIESCE, HANDOVER_ROLLBACK};
        use azos_abi::ipc_msg::MSG_WORDS_MAX;
        assert_eq!(DOMAIN_HANDOVER, op(CapKind::Domain, CLASS_ADMIN, 55));
        assert_eq!([HANDOVER_QUIESCE, HANDOVER_COMMIT, HANDOVER_ROLLBACK], [1, 2, 3]);
        let words = |a: u64, b: u64| {
            let mut w = [0u64; MSG_WORDS_MAX];
            (w[0], w[1]) = (a, b);
            w
        };
        assert_eq!(R::decode(&words(1, 7)), Some(R::Quiesce { deadline_ns: 7 }));
        assert_eq!(R::decode(&words(2, 9)), Some(R::Commit { schema_id: 9 }));
        assert_eq!(R::decode(&words(3, 0)), Some(R::Rollback));
        for (a, b) in [(0, 0), (0, 1), (1, 0), (2, 0), (3, 1), (4, 1), (u64::MAX, 1)] {
            assert_eq!(R::decode(&words(a, b)), None, "request {a} argument {b}");
        }
        for word in 2..MSG_WORDS_MAX {
            let mut w = words(3, 0);
            w[word] = 1;
            assert_eq!(R::decode(&w), None, "word {word}");
        }
    }

    /// The restrict op's words: a mask, one flag and, with it, the list's
    /// address and length; any other bit or word is refused.
    ///
    /// **Canary.** `ring-restrict-unused-bit-canary`: an unused bit decodes.
    #[test]
    fn restrict_words_refuse_unused_bits() {
        use azos_abi::invoke::{op, RingRestrict, CLASS_CTL, QUEUE_RING_RESTRICT, RING_RESTRICT_F_SLOTS};
        use azos_abi::ipc_msg::MSG_WORDS_MAX;
        assert_eq!(QUEUE_RING_RESTRICT, op(CapKind::Queue, CLASS_CTL, 6));
        let mut w = [0u64; MSG_WORDS_MAX];
        assert_eq!(RingRestrict::decode(&w), Some(RingRestrict { allowed: 0, slots: false, list: 0, count: 0 }), "zero allows nothing");
        w[0] = u64::MAX;
        w[1] = RING_RESTRICT_F_SLOTS;
        (w[2], w[3]) = (0x1000, 3);
        assert_eq!(RingRestrict::decode(&w), Some(RingRestrict { allowed: u64::MAX, slots: true, list: 0x1000, count: 3 }));
        for flags in [0, RING_RESTRICT_F_SLOTS] {
            for word in 1..MSG_WORDS_MAX {
                for bit in [0, 1, 63] {
                    let mut w = [0u64; MSG_WORDS_MAX];
                    w[1] = flags;
                    w[word] |= 1 << bit;
                    let ok = word == 1 && bit == 0 || flags != 0 && matches!(word, 2 | 3);
                    assert_eq!(RingRestrict::decode(&w).is_some(), ok, "flags {flags} word {word} bit {bit}");
                }
            }
        }
    }

    /// Only the pinned class is served, in the creation word and everywhere
    /// else the class is read.
    ///
    /// **Canary.** `mobility-class-served-canary`: every class is served.
    #[test]
    fn only_the_pinned_mobility_class_is_served() {
        assert!(mobility::served(mobility::PINNED));
        for class in [1, 2, 0xF, 0x10, u64::MAX] {
            assert!(!mobility::served(class), "class {class}");
        }
        assert_eq!(mobility::mo_create_class(1), 0);
        assert_eq!(mobility::mo_create_class(1 | 1 << mobility::MO_CREATE_SHIFT), 1);
        assert_eq!(mobility::mo_create_class(u64::MAX), 0xF);
        assert_eq!(mobility::MO_CREATE_MASK & 0x0FFF_FFFF, 0, "the field is above the access, kind, attribute and clone bits");
    }

    /// Memory and kernel memory are budget kinds; the other numbers are
    /// reserved and decode to nothing.
    ///
    /// **Canary.** `budget-kind-reserved-live-canary`: a reserved number is a kind.
    #[test]
    fn reserved_budget_kinds_are_refused() {
        assert_eq!(ResourceKind::from_raw(1), Some(ResourceKind::Memory));
        assert_eq!(ResourceKind::from_raw(2), Some(ResourceKind::Kmem));
        assert_eq!(ResourceKind::Memory as u8, azos_abi::exit_note::LimitKind::Pages as u8, "one number for the page budget");
        let reserved =
            [budget::CPU, budget::ENERGY, budget::ACCEL_TIME, budget::RECOMPUTABLE_MEMORY, budget::COUNTED_EFFECTS];
        assert_eq!(reserved, [3, 4, 5, 6, 7]);
        for r in [0].into_iter().chain(reserved).chain(budget::NEXT_FREE..=255) {
            assert_eq!(ResourceKind::from_raw(r), None, "kind {r}");
        }
    }

    /// A descriptor's minor-1 tail is zero or the descriptor is malformed.
    ///
    /// **Canary.** `msg-tail-ignored-canary`: a set tail is well formed.
    #[test]
    fn a_descriptor_tail_must_be_zero() {
        let d = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
        assert!(d.well_formed() && d.tail_zero());
        assert!(!MsgDesc { origin: 1, ..d }.well_formed());
        assert!(!MsgDesc { label_wide: 1 << 63, ..d }.well_formed());
        assert!(!MsgDesc { origin: u64::MAX, label_wide: u64::MAX, ..d }.well_formed());
    }

    /// The ring page's tail follows the geometry, grows the page to 3696
    /// bytes, and is zero or refused; the oldest layout a reader takes is
    /// unchanged.
    ///
    /// **Canary.** `ring-tail-ignored-canary`: a set tail reads as zero.
    #[test]
    fn the_ring_tail_is_reserved_and_the_old_layout_is_unchanged() {
        assert_eq!((TAIL, RING_LAYOUT_SIZE, IO_RING_MIN_SIZE, IO_RING_MINOR), (3672, 3952, 3952, 9));
        let t = RingTail {
            batch_seq: Default::default(),
            principal_tag: Default::default(),
            replay: Default::default(),
            reserved: Default::default(),
        };
        assert!(t.is_zero());
        t.batch_seq.store(1, Relaxed);
        assert!(!t.is_zero(), "batch_seq");
        t.batch_seq.store(0, Relaxed);
        t.principal_tag.store(1, Relaxed);
        assert!(!t.is_zero(), "principal_tag");
        t.principal_tag.store(0, Relaxed);
        t.replay.store(1, Relaxed);
        assert!(!t.is_zero(), "replay");
        t.replay.store(0, Relaxed);
        t.reserved.store(1, Relaxed);
        assert!(!t.is_zero(), "reserved");
    }
}

#[cfg(test)]
mod native_names {
    use std::fs;
    use std::path::Path;

    fn sources(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                sources(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }

    fn code_words(line: &str) -> Vec<String> {
        let code = line.split("//").next().unwrap_or("");
        let mut word = String::new();
        let mut words = Vec::new();
        let mut in_str = false;
        for c in code.chars().chain(" ".chars()) {
            if c == '"' {
                in_str = !in_str;
            } else if !in_str && (c.is_alphanumeric() || c == '_') {
                word.push(c);
            } else if !word.is_empty() {
                words.push(core::mem::take(&mut word));
            }
        }
        words
    }

    /// The native ABI names no Linux or POSIX item; the personality's own crate holds them.
    /// Only the personality id the native ABI names every personality by stays (`PersonalityId::LINUX`).
    #[test]
    fn abi_names_no_linux_item() {
        let mut files = Vec::new();
        sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../crates/core/abi/src"), &mut files);
        assert!(files.len() > 20, "the scan found no sources");
        let mut hits = Vec::new();
        for f in files {
            let text = fs::read_to_string(&f).unwrap();
            for (n, line) in text.lines().enumerate() {
                for w in code_words(line) {
                    let l = w.to_ascii_lowercase();
                    let leak = l.contains("linux") || l.contains("posix") || l.starts_with("lx_") || l.ends_with("_lx");
                    if leak && !(f.ends_with("personality.rs") && w == "LINUX") {
                        hits.push(format!("{}:{}: {w}", f.file_name().unwrap().to_string_lossy(), n + 1));
                    }
                }
            }
        }
        assert!(hits.is_empty(), "Linux-shaped names in the native ABI: {hits:?}");
    }
}

#[cfg(test)]
mod block_sector {
    use azos_abi::io_ring::{sqe_fields, SqEntry, OP_BLOCK_READ, OP_BLOCK_WRITE, OP_CANCEL, OP_FILE_READ, SQE_ADDR, SQE_P0, SQE_P1, SQE_P3};

    /// **Canary.** A sector read from `addr` and `reg` alone cuts every read past 2 TiB.
    #[test]
    fn block_sector_spans_64_bits() {
        let e = SqEntry { addr: 0x2222, reg: 0x1111, param3: 0xCAFE_0007, ..SqEntry::default() };
        assert_eq!(e.block_sector(), 0xCAFE_0007_1111_2222);
        assert_eq!(SqEntry::default().block_sector(), 0);
        for op in [OP_BLOCK_READ, OP_BLOCK_WRITE] {
            assert_ne!(sqe_fields(op, false) & SQE_P3, 0, "{op}");
        }
        let f = SqEntry { param0: 0x1111_2222, param3: 0x3333_4444, ..SqEntry::default() };
        assert_eq!((f.handle(), SqEntry::handle_halves(f.handle())), (0x3333_4444_1111_2222, (f.param0, f.param3)));
        assert_ne!(sqe_fields(OP_FILE_READ, false) & SQE_P3, 0, "a file read names its handle whole");
        assert_ne!(sqe_fields(OP_FILE_READ, false) & SQE_ADDR, 0, "a file read names its place word");
        assert_eq!(sqe_fields(OP_CANCEL, false), SQE_P0 | SQE_P1, "a cancel reads its 64-bit tag and nothing else");
    }
}
