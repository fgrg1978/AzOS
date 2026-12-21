// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host-side tests for the `azos_abi` crate.
//!
//! The kernel-side crate is `no_std` and bound to RISC-V; running the
//! `#[cfg(test)]` suites inside it requires this excluded crate.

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
    const ALL_KINDS: [CapKind; 10] = [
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
    ];

    /// Every named type (kind and class) the kernel's tables hold.
    const ALL_TYPES: [CapType; 13] = [
        ty::ENDPOINT,
        ty::PORT,
        ty::SHM,
        ty::IORING,
        ty::TASK,
        ty::DOMAIN,
        ty::FILE,
        ty::LAUNCH,
        ty::SOCKET,
        ty::IRQ,
        ty::MMIO,
        ty::TRACE,
        ty::THREAD,
    ];

    #[test]
    fn null_is_zero() {
        assert!(CAP_NULL.is_null());
        assert_eq!(CAP_NULL.as_raw(), 0);
    }

    #[test]
    fn pack_unpack_round_trip() {
        let h = CapHandle::pack(ty::PORT, 0x42, 0xAB);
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
                for &gen in &[0u16, CapHandle::MAX_GENERATION] {
                    for &slot in &[0u16, (ADDRESSABLE_SLOTS - 1) as u16] {
                        let h = CapHandle::pack(ty, gen, slot);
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
    /// below is the documented wire position of the field (bits 31..26); it
    /// is not accessible as a public constant, so this test reconstructs it
    /// directly against the documented format rather than through `pack()`.
    #[test]
    fn max_representable_type_round_trips_but_names_nothing() {
        const KIND_SHIFT: u32 = 26;
        const MAX_KIND: u32 = 0x3F; // 6 bits: 63

        let h = CapHandle::from_raw(MAX_KIND << KIND_SHIFT);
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
        let h = CapHandle::pack(ty::SHM, CapHandle::MAX_GENERATION, 1);
        assert_eq!(h.generation(), CapHandle::MAX_GENERATION);
        assert_eq!(h.slot(), 1);
        assert_eq!(h.kind(), ty::SHM.raw());
        let w = azos_abi::cap::slot_word::encode(ty::SHM, CapPerms::RW, CapHandle::MAX_GENERATION, 9);
        assert_eq!(azos_abi::cap::slot_word::generation(w), h.generation());
    }

    #[test]
    fn slot_one_past_maximum_does_not_round_trip() {
        let one_past_max = ADDRESSABLE_SLOTS as u16;
        let h = CapHandle::pack(ty::PORT, 0, one_past_max);
        assert_ne!(
            h.slot(),
            one_past_max,
            "slot={one_past_max} is one past the {ADDRESSABLE_SLOTS}-slot field and must not survive packing"
        );
        assert_eq!(h.slot(), 0, "it wraps to 0 — the handle collision the field width prevents");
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
        for (raw, kind) in ALL_KINDS.iter().enumerate() {
            assert_eq!(CapKind::from_raw(raw as u8), Some(*kind), "kind {raw}");
            assert_eq!(kind.denial_code(), raw as u8, "a denial is recorded under the discriminant");
        }
        // The first tag past the last variant, and the byte's own maximum,
        // must both stay unpopulated. `from_raw` has no catch-all arm, so
        // this is the assertion that a future variant added to the enum
        // without an arm here is caught rather than aliasing.
        assert_eq!(CapKind::from_raw(10), None);
        assert_eq!(azos_abi::cap::reserved_kind::ACCEL, 12);
        for r in [azos_abi::cap::reserved_kind::VM, azos_abi::cap::reserved_kind::VCPU, azos_abi::cap::reserved_kind::ACCEL] {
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
        use azos_abi::cap::reserved_kind::{ACCEL, VCPU, VM};
        assert_eq!([VM, VCPU, ACCEL], [10, 11, 12]);
        for r in [VM, VCPU, ACCEL] {
            assert_eq!(CapKind::from_raw(r), None);
        }
    }

    /// The decoder of a six-bit type: a named kind with any class below
    /// `CapType::CLASSES` is a type; a kind that does not exist, or bits past
    /// the field, are not.
    #[test]
    fn type_from_raw_recognises_exactly_the_kind_class_pairs() {
        assert_eq!(CapType::from_raw(0), Some(CapType::NULL));
        for raw in 0u8..=255 {
            let want = raw < 64 && CapKind::from_raw(raw & 0x0F).is_some();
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
    fn nonzero_view() {
        let h = CapHandle::pack(ty::SHM, 1, 7);
        assert!(h.as_nonzero().is_some());
        assert!(CAP_NULL.as_nonzero().is_none());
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
        // The frozen wire numbers, every one written out (STATUS_VERSION 1.0):
        // two statuses swapped in the list stay dense and pass every other
        // check, and only this table sees it. A new status is appended here.
        const GOLDEN: [(&str, i64); 49] = [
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
        ];
        assert_eq!(azos_abi::error::STATUS_VERSION, azos_abi::version::Version::new(1, 0));
        assert_eq!(Status::ALL.len(), GOLDEN.len(), "a status was added or removed: append it to GOLDEN");
        for (s, (name, code)) in Status::ALL.into_iter().zip(GOLDEN) {
            assert_eq!((format!("{s:?}").as_str(), s as i64), (name, code));
        }
        assert_eq!((Status::LAST, Status::RESERVED_MAX), (49, 4095));
    }
}

#[cfg(test)]
mod types_tests {
    use core::mem::size_of;
    use azos_abi::types::{MotorOutput, RobotInfo, SafetyProfile, SensorState};

    /// These sizes are part of the ABI freeze. Changing them is a
    /// breaking change requiring a major version bump and a design review.
    #[test]
    fn sensor_state_size_is_stable() {
        assert_eq!(size_of::<SensorState>(), 48);
    }

    #[test]
    fn motor_output_size_is_stable() {
        assert_eq!(size_of::<MotorOutput>(), 12);
    }

    #[test]
    fn robot_info_size_is_stable() {
        assert_eq!(size_of::<RobotInfo>(), 8);
    }

    #[test]
    fn safety_profile_size_is_stable() {
        assert_eq!(size_of::<SafetyProfile>(), 24);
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
        assert!(is_domain_self(DOMAIN_SELF.as_raw()));
        assert!(!is_domain_self(0));
    }

    /// `tools/build/syscall_defs.py` gives the hand-assembled programs the self
    /// handle as a literal: type 21 (`Domain`, class 1) in the top 6 bits,
    /// no generation, no slot.
    #[test]
    fn the_self_handle_is_the_number_the_assembler_is_given() {
        assert_eq!(DOMAIN_SELF.as_raw(), 21u32 << 26);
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
mod abi_version_tests {
    use azos_abi::version::{Version, ABI_V1};
    use azos_abi::{ABI, ABI_NOTE_TYPE, ABI_NOTE_TYPE_PRE_V1, ABI_VERSION};

    /// Every surface froze at 1.0; the note and the vDSO carry it as one word,
    /// and the note's type tells an image built before the freeze apart.
    #[test]
    fn the_abi_is_v1() {
        assert_eq!((ABI_V1, ABI), (Version::new(1, 0), Version::new(1, 0)));
        assert_eq!(ABI_VERSION, 1);
        assert_eq!((ABI_NOTE_TYPE, ABI_NOTE_TYPE_PRE_V1), (2, 1));
        assert_eq!(azos_abi::error::STATUS_VERSION, ABI_V1);
        assert_eq!((azos_abi::vdso::VDSO_LAYOUT, azos_abi::vdso::VDSO_TASK), (Version::new(1, 1), ABI_V1));
    }

    #[test]
    fn vdso_rng_layout() {
        use azos_abi::vdso::*;
        assert_eq!(VDSO_RNG_GEN_OFFSET, VDSO_CLOCK_WORDS_OFFSET + core::mem::size_of::<azos_abi::time::ClockWords>());
        assert_eq!(VDSO_RNG_FLAGS_OFFSET, VDSO_RNG_GEN_OFFSET + core::mem::size_of::<u64>());
        assert_eq!((VDSO_RNG_READY, VDSO_DATA_END), (1, 136));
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
    use azos_abi::vdso::{
        vdso_is_below_ram, vdso_shares_a_2mib_slot_with, VDSO_USER_BASE,
    };

    use azos_abi::vdso::{
        is_syscall_entry_trap, syscall_entry, VDSO_CODE_VA, VDSO_SIGTRAMP_OFFSET, VDSO_SYSCALL_ENTRIES,
        VDSO_SYSCALL_STRIDE,
    };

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
            assert!(!is_syscall_entry_trap((VDSO_CODE_VA + VDSO_SIGTRAMP_OFFSET) as u64 + t, 256, t), "{isa}: the trampoline");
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

    #[test]
    fn the_sample_flags_are_pinned() {
        assert_eq!(SENSOR_SAMPLE_FLAG_SYNTHETIC, 1);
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
        assert_eq!(VDSO_TASK_VERSION, 1);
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
    use azos_abi::cap::CapPerms;
    use azos_abi::ushell::*;

    fn roles() -> [RoleEntry; STARTUP_ROLES] {
        let mut r = [RoleEntry::default(); STARTUP_ROLES];
        r[0] = RoleEntry::new(Role::Console, 0);
        r[1] = RoleEntry { shape: SHAPE_RECORDS, ..RoleEntry::new(Role::Log, 0xABCD) };
        r[2] = RoleEntry::new(Role::Grant(3), 0x77);
        r
    }

    #[test]
    fn a_laid_out_block_decodes_to_what_was_written() {
        let mut out = [0u8; 512];
        let base = 0x7fff_f000u64;
        let n = layout_startup(&mut out, base, b"args\0x y\0", 2, b"FOO=bar\0", 1, b"/fat", 0, &roles())
            .expect("fits");
        let b = StartupBlock::from_bytes(&out).unwrap();
        assert!(b.validate());
        assert_eq!((b.argc, b.envc, b.cwd_bytes), (2, 1, 4));
        let off = |p: u64| (p - base) as usize;
        assert_eq!(&out[off(b.argv)..off(b.argv) + b.argv_bytes as usize], b"args\0x y\0");
        assert_eq!(&out[off(b.env)..off(b.env) + b.env_bytes as usize], b"FOO=bar\0");
        assert_eq!(&out[off(b.cwd)..off(b.cwd) + 5], b"/fat\0");
        assert_eq!(b.roles, roles());
        assert!(n <= out.len() && off(b.cwd) + 5 == n);
        assert_eq!(b.argv % 8, 0);
        assert_eq!(b.env % 8, 0);
    }

    #[test]
    fn layout_refuses_mismatched_counts_and_bad_strings() {
        let mut out = [0u8; 512];
        assert!(layout_startup(&mut out, 0x1000, b"a\0b\0", 1, b"", 0, b"", 0, &roles()).is_none());
        assert!(layout_startup(&mut out, 0x1000, b"a", 1, b"", 0, b"", 0, &roles()).is_none(),
                "a blob must end with a NUL");
        assert!(layout_startup(&mut out, 0x1008, b"a\0", 1, b"", 0, b"", 0, &roles()).is_none(),
                "misaligned base");
        assert!(layout_startup(&mut out[..64], 0x1000, b"a\0", 1, b"", 0, b"", 0, &roles()).is_none(),
                "does not fit");
        assert!(layout_startup(&mut out, 0x1000, b"", 0, b"", 0, b"", 0, &roles()).is_some(),
                "no arguments at all is a valid block");
    }

    #[test]
    fn an_empty_blob_has_a_null_pointer() {
        let mut out = [0u8; 256];
        layout_startup(&mut out, 0x2000, b"", 0, b"", 0, b"", 0, &roles()).unwrap();
        let b = StartupBlock::from_bytes(&out).unwrap();
        assert_eq!((b.argv, b.env, b.cwd), (0, 0, 0));
    }

    /// A block validates only as this ABI writes it: the magic, a known role
    /// with a known shape in every taken slot, no padding, a handle exactly
    /// where the role carries one, and no role twice.
    #[test]
    fn a_block_with_a_wrong_magic_or_role_does_not_validate() {
        let mut out = [0u8; 256];
        layout_startup(&mut out, 0x2000, b"", 0, b"", 0, b"", 0, &roles()).unwrap();
        let fresh = || StartupBlock::from_bytes(&out).unwrap();
        let mut b = fresh();
        b.magic ^= 1;
        assert!(!b.validate());
        let bad = |f: &dyn Fn(&mut StartupBlock)| {
            let mut b = fresh();
            f(&mut b);
            !b.validate()
        };
        assert!(bad(&|b| b.roles[3].role = 9), "an unknown role");
        assert!(bad(&|b| b.roles[3] = RoleEntry::new(Role::Grant(ROLE_GRANTS), 5)), "a grant past the table");
        assert!(bad(&|b| b.roles[1].shape = 2), "an unknown shape");
        assert!(bad(&|b| b.roles[1].pad = 1), "padding");
        assert!(bad(&|b| b.roles[0].handle = 5), "the console carries no handle");
        assert!(bad(&|b| b.roles[1].handle = 0), "a lent role carries one");
        assert!(bad(&|b| b.roles[3] = RoleEntry::new(Role::Log, 0x11)), "a role twice");
        assert!(bad(&|b| b.roles[3].handle = 1), "an empty slot is all zero");
        assert!(!bad(&|b| b.roles[3] = RoleEntry::new(Role::In, 0x11)));
        assert_eq!(STARTUP_MAGIC.to_le_bytes(), *b"KSB2");
        assert_eq!((STARTUP_MAJOR, STARTUP_MINOR, STARTUP_VERSION.size as usize), (1, 0, STARTUP_BLOCK_SIZE));
        assert!(bad(&|b| b.reserved = 1), "the reserved word");
    }

    /// **A role is found by its word, wherever the slot sits.** The kernel
    /// lays the roles out in lend-list order and promises nothing about it;
    /// a child that read slot `n` as role `n` would take the shell's `Out`
    /// for its `In` whenever the list named them the other way round.
    ///
    /// **Canary.** `role-index-as-fd-canary`: `role_entry` reads the slot the
    /// role's word indexes; `Out` at slot 0 is then not found as `Out`.
    #[test]
    fn a_role_is_found_by_its_word_wherever_it_sits() {
        let mut r = [RoleEntry::default(); STARTUP_ROLES];
        r[0] = RoleEntry::new(Role::Out, 0x20);
        r[1] = RoleEntry::new(Role::In, 0x10);
        r[7] = RoleEntry::new(Role::Grant(0), 0x30);
        assert_eq!(role_entry(&r, Role::In).map(|e| e.handle), Some(0x10));
        assert_eq!(role_entry(&r, Role::Out).map(|e| e.handle), Some(0x20));
        assert_eq!(role_entry(&r, Role::Grant(0)).map(|e| e.handle), Some(0x30));
        assert_eq!(role_entry(&r, Role::Log), None);
        assert_eq!(role_entry(&r, Role::Console), None);
        let mut out = [0u8; 256];
        layout_startup(&mut out, 0x2000, b"", 0, b"", 0, b"", 0, &r).unwrap();
        let b = StartupBlock::from_bytes(&out).unwrap();
        assert!(b.validate());
        assert_eq!(b.role(Role::In), Some(r[1]));
    }

    /// `role_set` replaces the slot of a role already there, else takes the
    /// first empty one, and says when none is left.
    #[test]
    fn a_role_is_set_over_its_own_slot_or_in_an_empty_one() {
        let mut r = [RoleEntry::default(); STARTUP_ROLES];
        assert!(role_set(&mut r, RoleEntry::new(Role::Out, 1)));
        assert!(role_set(&mut r, RoleEntry::new(Role::In, 2)));
        assert!(role_set(&mut r, RoleEntry::new(Role::Out, 3)), "over its own slot");
        assert_eq!((r[0].handle, r[1].handle, r[2].role), (3, 2, ROLE_NONE));
        for n in 0..6 {
            assert!(role_set(&mut r, RoleEntry::new(Role::Grant(n), 10 + n as u32)));
        }
        assert!(!role_set(&mut r, RoleEntry::new(Role::Log, 9)), "no slot left");
        assert!(role_set(&mut r, RoleEntry::new(Role::In, 4)), "a held role still sets");
    }

    /// The role words, their round trip, and the Linux personality's numbering
    /// (the one place a role is a number).
    #[test]
    fn the_role_words_and_the_linux_numbering() {
        let all = [Role::In, Role::Out, Role::Log, Role::Console, Role::Dir, Role::Grant(0), Role::Grant(7)];
        for r in all {
            assert_eq!(Role::from_word(r.word()), Some(r));
        }
        assert_eq!((ROLE_IN, ROLE_OUT, ROLE_LOG, ROLE_CONSOLE, ROLE_DIR, ROLE_GRANT, ROLE_GRANTS), (1, 2, 3, 4, 5, 0x10, 8));
        assert_eq!(Role::Grant(3).word(), 0x13);
        for bad in [ROLE_NONE, 6, 0xf, 0x18, u16::MAX] {
            assert_eq!(Role::from_word(bad), None, "{bad:#x}");
        }
        assert_eq!(Role::In.linux_fd(), Some(0));
        assert_eq!(Role::Out.linux_fd(), Some(1));
        assert_eq!(Role::Log.linux_fd(), Some(2));
        assert_eq!(Role::Console.linux_fd(), None);
        assert_eq!(Role::Dir.linux_fd(), None, "a directory is no descriptor");
        assert_eq!(Role::Grant(4).linux_fd(), Some(7));
        for fd in 0..11 {
            assert_eq!(Role::from_linux_fd(fd).and_then(Role::linux_fd), Some(fd).filter(|&f| f < 11));
        }
        assert_eq!(Role::from_linux_fd(11), None);
        assert!(Role::In.reads() && !Role::Out.reads() && !Role::Log.reads() && !Role::Grant(0).reads() && !Role::Dir.reads());
        assert_eq!((Shape::Bytes.word(), Shape::Records.word()), (SHAPE_BYTES, SHAPE_RECORDS));
        assert_eq!(Shape::from_word(2), None);
        assert_eq!(Shape::default(), Shape::Bytes);
    }

    /// **A directory is lent as `Role::Dir`, one, with rights of `READ | WRITE`
    /// at most, and it reaches the child's block under that word.** A `Dir`
    /// entry that names an endpoint, or asks for `DUP` or `TRANSFER`, is
    /// malformed; the block a child reads carries the entry and finds it by its
    /// word.
    ///
    /// **Canary.** `role-dir-unknown-canary`: the word is not one this ABI
    /// names, so the entry is refused and the block does not validate.
    #[test]
    fn dir_role_carries_one_directory() {
        let mut r = req();
        r.nmoves = 1;
        r.moves[0] = Move { perms: CapPerms::RW.bits() as u32, ..Move::handle(Role::Dir, 9) };
        assert_eq!(r.check_shape(), Ok(()));
        for bad in [
            Move { perms: CapPerms::TRANSFER.bits() as u32, ..Move::handle(Role::Dir, 9) },
            Move { perms: CapPerms::DUP.bits() as u32, ..Move::handle(Role::Dir, 9) },
            Move::endpoint(Role::Dir, 9, false),
            Move::handle(Role::Dir, 0),
        ] {
            r.moves[0] = bad;
            assert!(r.check_shape().is_err(), "{bad:?}");
        }
        r.nmoves = 2;
        r.moves[0] = Move::handle(Role::Dir, 9);
        r.moves[1] = Move::handle(Role::Dir, 10);
        assert!(r.check_shape().is_err(), "a role twice");

        let mut roles = [RoleEntry::default(); STARTUP_ROLES];
        roles[2] = RoleEntry::new(Role::Dir, 0x55);
        let mut out = [0u8; 256];
        let n = layout_startup(&mut out, 0x1000, b"", 0, b"", 0, b"", 0, &roles).unwrap();
        let b = StartupBlock::from_bytes(&out[..n]).unwrap();
        assert!(b.validate());
        assert_eq!(b.role(Role::Dir), Some(roles[2]));
        assert_eq!(b.role(Role::Grant(0)), None);
        assert_eq!(b.role(Role::Console), None);
    }

    fn req() -> SpawnReq {
        SpawnReq { version: SPAWN_REQ_VERSION, ..SpawnReq::default() }
    }

    #[test]
    fn the_request_shape_check() {
        assert_eq!(req().check_shape(), Ok(()));
        let bad = |f: &dyn Fn(&mut SpawnReq)| {
            let mut r = req();
            f(&mut r);
            r.check_shape().is_err()
        };
        assert!(bad(&|r| r.version = azos_abi::version::Header::new(4, 0, SPAWN_REQ_SIZE)), "major 4 had no header");
        assert!(bad(&|r| r.reserved = 1), "the reserved word");
        assert!(bad(&|r| r.domain_cap = 1), "the out word is zero on the way in");
        assert!(bad(&|r| r.flags = 2), "the retired flag bit is refused");
        assert!(!bad(&|r| r.flags = SPAWN_F_CONSOLE_IN), "wave 13: the console lend is a known flag");
        assert!(!bad(&|r| r.flags = SPAWN_F_USER), "console login: the user session is a known flag");
        assert!(!bad(&|r| r.flags = SPAWN_F_DOMAIN_CAP), "the child's Domain handle is a known flag");
        assert!(bad(&|r| r.flags = 32));
        assert!(bad(&|r| r.argc = 17));
        assert!(bad(&|r| { r.argv_ptr = 8; r.argv_bytes = 1025; }));
        assert!(bad(&|r| r.argv_bytes = 4), "bytes without a pointer");
        assert!(bad(&|r| r.nmoves = 9));
        assert!(bad(&|r| { r.nmoves = 1; r.moves[0] = Move::handle(Role::In, 5); r.moves[0].role = 9; }), "an unknown role");
        assert!(bad(&|r| r.nmoves = 1), "a zero entry lends nothing: no role");
        assert!(bad(&|r| { r.nmoves = 2; r.moves[0] = Move::handle(Role::In, 5); r.moves[1] = Move::handle(Role::In, 6); }), "In named twice");
        assert!(bad(&|r| { r.nmoves = 1; r.moves[0] = Move::handle(Role::In, 5); r.moves[0].perms = 0x40; }), "a seventh right is not one");
        assert!(!bad(&|r| { r.nmoves = 1; r.moves[0] = Move::handle(Role::In, 5); r.moves[0].perms = 0x3f; }), "the six rights are");
        assert!(bad(&|r| { r.nmoves = 1; r.moves[0] = Move::handle(Role::In, 5); r.moves[0].shape = 2; }), "an unknown shape");
        assert!(!bad(&|r| { r.nmoves = 1; r.moves[0] = Move::handle(Role::In, 5); r.moves[0].shape = SHAPE_RECORDS; }));
        assert!(bad(&|r| { r.nmoves = 1; r.moves[0] = Move::handle(Role::In, 5); r.moves[0].pad = 1; }), "padding");
        assert!(bad(&|r| { r.nmoves = 1; r.moves[0] = Move::handle(Role::In, 0); }), "a lent role carries a handle");
        assert!(bad(&|r| { r.nmoves = 1; r.moves[0] = Move::handle(Role::Console, 5); }), "the console carries none");
        assert!(bad(&|r| { r.nmoves = 1; r.moves[0] = Move::console(); r.moves[0].perms = 1; }), "nor rights");
        assert!(!bad(&|r| { r.nmoves = 1; r.moves[0] = Move::console(); }));
        assert!(!bad(&|r| r.flags = SPAWN_F_DIE_WITH_PARENT));
        assert!(!bad(&|r| {
            r.nmoves = 3;
            r.moves[0] = Move::handle(Role::Out, 7);
            r.moves[1] = Move::handle(Role::Log, 7);
            r.moves[2] = Move::console();
        }), "`2>&1`: one handle, two roles");
    }

    /// Version 4's entry kind: a handle (0), an endpoint call capability,
    /// required or offered; nothing else, no flag on a handle entry, and an
    /// endpoint entry that lends the console or asks for more than the call
    /// right is malformed.
    ///
    /// **Canary.** Let `check_shape` accept any `kind` (drop `kind_known`):
    /// the unknown kind and the flagged handle pass.
    #[test]
    fn the_entry_kind_of_version_4() {
        let one = |kind: u32, role: Role, handle: u32, perms: u32| {
            let mut r = req();
            r.nmoves = 1;
            r.moves[0] = Move { role: role.word(), shape: 0, pad: 0, handle, perms, kind };
            r.check_shape().is_ok()
        };
        assert!(one(MOVE_KIND_HANDLE, Role::In, 5, 0));
        assert!(one(MOVE_KIND_ENDPOINT, Role::In, 5, 0));
        assert!(one(MOVE_KIND_ENDPOINT | MOVE_F_OFFER, Role::In, 5, 0));
        assert!(one(MOVE_KIND_ENDPOINT, Role::In, 5, CapPerms::WRITE.bits() as u32), "the call right alone");
        assert!(!one(MOVE_KIND_ENDPOINT, Role::In, 5, CapPerms::RW.bits() as u32), "an endpoint entry gives no READ");
        assert!(!one(MOVE_KIND_ENDPOINT, Role::Console, 0, 0), "the console is no endpoint");
        assert!(!one(MOVE_KIND_HANDLE | MOVE_F_OFFER, Role::In, 5, 0), "a handle is never offered");
        assert!(!one(2, Role::In, 5, 0), "no third kind");
        assert!(!one(MOVE_KIND_ENDPOINT | 1 << 9, Role::In, 5, 0), "no other flag");
        let m = Move::endpoint(Role::In, 5, true);
        assert!(m.is_endpoint() && m.offered());
        assert_eq!(m.role(), Some(Role::In));
        assert!(!Move::handle(Role::Grant(1), 5).is_endpoint());
        assert_eq!(Move::console(), Move { role: ROLE_CONSOLE, shape: 0, pad: 0, handle: 0, perms: 0, kind: MOVE_KIND_HANDLE });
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
        assert_eq!(size_of::<Move>(), 16);
        assert_eq!((offset_of!(Move, role), offset_of!(Move, shape), offset_of!(Move, pad)), (0, 2, 3));
        assert_eq!((offset_of!(Move, handle), offset_of!(Move, perms), offset_of!(Move, kind)), (4, 8, 12));
        assert_eq!(size_of::<SpawnReq>(), SPAWN_REQ_SIZE);
        assert_eq!((SPAWN_REQ_SIZE, SPAWN_REQ_DOMAIN_CAP_OFFSET, offset_of!(SpawnReq, moves)), (192, 56, 64));
        assert_eq!(size_of::<RoleEntry>(), 8);
        assert_eq!((offset_of!(RoleEntry, role), offset_of!(RoleEntry, shape), offset_of!(RoleEntry, pad), offset_of!(RoleEntry, handle)), (0, 2, 3, 4));
        assert_eq!(size_of::<StartupBlock>(), STARTUP_BLOCK_SIZE);
        assert_eq!((STARTUP_BLOCK_SIZE, offset_of!(StartupBlock, flags), offset_of!(StartupBlock, roles)), (128, 12, 64));
        assert_eq!(STARTUP_ROLES, SPAWN_MAX_MOVES);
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
        let (b, len, argc) = console_argv(b"/fat/BUSYBOX.ELF", b"sh -i");
        assert_eq!((&b[..len], argc), (&b"sh\0-i\0"[..], 2));
        let (b, len, argc) = console_argv(b"/fat/BUSYBOX.ELF", b"");
        assert_eq!((&b[..len], argc), (&b"BUSYBOX.ELF\0"[..], 1), "no words: the image's name");
        let (b, len, argc) = console_argv(b"/fat/SH.ELF", b"  a   b ");
        assert_eq!((&b[..len], argc), (&b"a\0b\0"[..], 2), "runs of spaces are one separator");
        assert_eq!(count_cstrs(&b[..len]), Some(argc));
        // A word that does not fit is dropped whole, the ones before it kept.
        let long = [b'x'; SPAWN_ARGV_MAX];
        let mut args = b"ok ".to_vec();
        args.extend_from_slice(&long);
        let (b, len, argc) = console_argv(b"/fat/SH.ELF", &args);
        assert_eq!((&b[..len], argc), (&b"ok\0"[..], 1));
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
        assert!(!stop_args_ok(KILL_REQUEST, 2, 0), "an unknown flag");
    }

    #[test]
    fn flag_and_limit_values() {
        assert_eq!((MOVE_KIND_HANDLE, MOVE_KIND_ENDPOINT, MOVE_F_OFFER), (0, 1, 0x100));
        assert_eq!((SPAWN_REQ_MAJOR, SPAWN_REQ_MINOR, SPAWN_REQ_SIZE), (1, 0, 192));
        assert_eq!((KILL_REQUEST, KILL_FORCE, KILL_SUBTREE), (1, 2, 1));
        assert_eq!(KILL_MAX_ANCESTRY, 8);
        assert_eq!((SPAWN_F_DIE_WITH_PARENT, SPAWN_F_USER), (1, 8));
        assert_eq!(SPAWN_F_KNOWN & 2, 0, "bit 2 is retired");
        assert_eq!(SPAWN_F_DOMAIN_CAP, 16);
        assert_eq!((SPAWN_ARGV_MAX, SPAWN_ENV_MAX, SPAWN_ARGC_MAX, SPAWN_ENVC_MAX, SPAWN_CWD_MAX, SPAWN_MAX_MOVES),
                   (1024, 1024, 16, 16, 64, 8));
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
    }

    #[test]
    fn the_descriptor_layout_is_frozen() {
        assert_eq!(core::mem::size_of::<MsgDesc>(), 248);
        assert_eq!(core::mem::size_of::<CapDesc>(), 16);
        assert_eq!(core::mem::offset_of!(CapDesc, expiry_ns), 8);
        assert_eq!(core::mem::offset_of!(MsgDesc, n_words), 8);
        assert_eq!(core::mem::offset_of!(MsgDesc, flags), 12);
        assert_eq!(core::mem::offset_of!(MsgDesc, badge), 16);
        assert_eq!(core::mem::offset_of!(MsgDesc, words), 24);
        assert_eq!(core::mem::offset_of!(MsgDesc, caps), 88);
        assert_eq!(core::mem::offset_of!(MsgDesc, deadline), 216);
        assert_eq!(core::mem::offset_of!(MsgDesc, clock_id), 224);
        assert_eq!(core::mem::offset_of!(MsgDesc, label), 228);
        assert_eq!(core::mem::offset_of!(MsgDesc, origin), 232);
        assert_eq!(core::mem::offset_of!(MsgDesc, label_wide), 240);
        assert_eq!((MSG_MAJOR, MSG_MINOR, MSG_VERSION.size as usize), (1, 1, 248));
        assert_eq!((MSG_WORDS_MAX, MSG_CAPS_MAX), (8, 8));
        assert_eq!((CAP_MODE_MOVE, CAP_MODE_DUP, MSG_KEEP, MSG_BADGED), (1, 2, 1, 1 << 31));
        assert_eq!((MSG_MORE, MSG_LATE), (1 << 30, 1 << 29));
        assert_eq!((MSG_KEEP | MSG_BADGED | MSG_MORE | MSG_LATE).count_ones(), 4, "four distinct bits");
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
        d.reserved = 1;
        assert!(!d.well_formed(), "the reserved half-word");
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
            (ClockId::ptp(3), ClockId::KIND_PTP, 3),
            (ClockId::tsn_domain(3), ClockId::KIND_TSN_DOMAIN, 3),
            (ClockId::vcpu(0xFF_FFFF), ClockId::KIND_VCPU, 0xFF_FFFF),
        ] {
            assert_eq!((id.kind(), id.index()), (kind, idx));
            assert!(!id.is_mono());
        }
        assert_ne!(ClockId::ptp(3), ClockId::tsn_domain(3));
        assert_ne!(ClockId::ptp(3), ClockId::ptp(4));
        assert_eq!(ClockId::ptp(3).raw(), 3 << 24 | 3);
        // An index past 24 bits is truncated, never spilled into the kind.
        assert_eq!(ClockId::ptp(0x0100_0005).kind(), ClockId::KIND_PTP);
        assert_eq!(ClockId::ptp(0x0100_0005).index(), 5);
        // MONO with a nonzero index is not MONO.
        assert!(!ClockId::new(ClockId::KIND_MONO, 1).is_mono());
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
        // header 8 + n_words 1 + n_caps 1 + reserved 2 + flags 4 + badge 8,
        // the words, the cap entries, deadline 8 + clock_id 4 + label 4, then
        // the minor-1 tail: origin 8 + label_wide 8.
        let sum = 8 + 1 + 1 + 2 + 4 + 8 + 8 * MSG_WORDS_MAX + size_of::<CapDesc>() * MSG_CAPS_MAX + 8 + 4 + 4 + 8 + 8;
        assert_eq!(size_of::<MsgDesc>(), sum);
        assert_eq!(size_of::<MsgDesc>(), 248);
        // 8 on every target that has a 64-bit integer with 8-byte alignment:
        // the u64 words sit at multiples of 8 in the message, so a 32-bit
        // reader that aligns them to 4 still finds the same offsets.
        assert_eq!(align_of::<MsgDesc>(), 8);
    }

    #[test]
    fn cap_desc_is_sixteen_bytes() {
        // handle 4 + mode 1 + _pad 1 + rights 2 + expiry_ns 8.
        assert_eq!(size_of::<CapDesc>(), 4 + 1 + 1 + 2 + 8);
    }

    #[test]
    fn a_handle_is_one_32_bit_word() {
        assert_eq!(size_of::<CapHandle>(), 4);
        assert_eq!(CapHandle::from_raw(u32::MAX).as_raw(), u32::MAX);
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
    use azos_abi::cap::{ty, Cap, CapHandle, CapRef, CapTarget};
    use core::marker::PhantomData;
    use core::mem::{align_of, size_of};
    use std::cell::RefCell;

    thread_local! {
        static CLOSED: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
    }

    // What `libsys` defines on the target: here it records the word.
    #[no_mangle]
    extern "Rust" fn azos_cap_close(raw: u32) {
        CLOSED.with(|c| c.borrow_mut().push(raw));
    }

    fn closed() -> Vec<u32> {
        CLOSED.with(|c| core::mem::take(&mut *c.borrow_mut()))
    }

    fn word<T: CapTarget>(slot: u16) -> u32 {
        CapHandle::pack(T::TYPE, 1, slot).as_raw()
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
        assert_eq!(size_of::<Cap<File>>(), 4);
        assert_eq!(align_of::<Cap<File>>(), align_of::<u32>());
        assert_eq!(size_of::<Option<Cap<File>>>(), 4);
        assert_eq!(size_of::<CapRef<'_, File>>(), 4);
        assert_eq!(size_of::<Option<CapRef<'_, File>>>(), 4);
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
        add(family!(SpawnError { Refused => Refused, Denied => NoGrant, Busy => Busy, AbiVersion => Abi, }));
        add(family!(StopError { Refused => Refused, NoTask => NoTask, Again => Contained, Denied => Denied, }));
        add(family!(WaitError { TimedOut => Pending, NotChild => NotHeld, Interrupted => Interrupted, Denied => Denied, }));
        add(family!(SleepError { Refused => Refused, Denied => Denied, }));
        add(family!(SchedError { Refused => Refused, Busy => Busy, Denied => Denied, Again => Contained, }));
        add(family!(MemError {
            Refused => Refused, Denied => Denied, Busy => Busy, Purged => Purged, Exists => Exists,
            BadHandle => Closed, Again => Contained,
        }));
        add(family!(FsError {
            Refused => Refused, NotFound => NotFound, Exists => Exists, NotDir => NotDir, IsDir => IsDir,
            Denied => Denied, ReadOnly => ReadOnly, NoSpace => NoSpace, NameTooLong => NameTooLong,
            NotEmpty => NotEmpty, Busy => Busy, Io => Io,
        }));
        add(family!(IoError {
            Refused => Refused, Eof => Eof, Interrupted => Interrupted, Again => Again, Io => Io,
            NoSpace => NoSpace, ReadOnly => ReadOnly, BrokenPipe => BrokenPipe, Canceled => Canceled, BadHandle => BadHandle,
        }));
        add(family!(NetError {
            Refused => Refused, Eof => Eof, Again => WouldBlock, TimedOut => Timeout, Busy => Busy,
            NotOwner => NotOwner, Denied => Denied, Auth => Auth, Replay => Replay, Quota => Quota,
        }));
        add(family!(IpcError {
            Refused => Refused, PeerDied => PeerDied, Revoked => Revoked, NoSenders => NoSenders,
            MsgForm => Form, Deadline => Deadline, Admission => Admission, RtProxy => RtProxy,
            TimedOut => Timeout, Canceled => Canceled, Busy => Busy, Again => Again,
            AbiVersion => Abi, Purged => Purged, Over => Over, NotOwner => NotHolder, Denied => Denied,
            Deadlock => Deadlock,
        }));
        add(family!(RingError {
            Refused => Refused, Busy => Full, Again => Contained, Denied => Denied, Io => Io, BadHandle => Closed,
            AbiVersion => Abi,
        }));
        add(family!(PortError {
            Refused => NotServer, Busy => Busy, Again => Contained, NotFound => NoSource, BadHandle => Closed,
            NoDevice => NoDevice, Denied => Denied,
        }));
        add(family!(DeviceError {
            Refused => Refused, NoDevice => NoDevice, Busy => Taken, NotFound => NotFound, NotOwner => NotOwner,
            Denied => Denied, Io => Io, Safety => Safety, Topology => Topology,
        }));
        add(family!(ModuleError { Refused => Refused, Exists => Exists, Signature => Signature, Rollback => Rollback, }));
        named
    }

    #[test]
    fn every_status_decodes_to_its_documented_variant() {
        every_family();
    }

    #[test]
    fn every_status_is_named_by_a_family() {
        let named = every_family();
        let missing: Vec<Status> = Status::ALL.iter().copied().filter(|&e| !named.contains(&code(e))).collect();
        assert!(missing.is_empty(), "named by no family: {missing:?}");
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
        for w in [0, 1, 7, isize::MAX, -(u16::MAX as isize) - 1, isize::MIN] {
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
                assert!(size_of::<Result<Cap<File>, $f>>() <= 8, stringify!($f));
                assert!(size_of::<Result<u32, $f>>() <= 8, stringify!($f));
            )*};
        }
        sizes!(TableError, DomainError, ThreadError, SpawnError, StopError, WaitError, SleepError, SchedError, MemError, FsError,
               IoError, NetError, IpcError, RingError, PortError, DeviceError, ModuleError);
    }
}

/// The exit note (`azos_abi::exit_note`): one 32-bit word for how a task ended.
#[cfg(test)]
mod exit_note {
    use azos_abi::exit_note::{code, BreachKind, ExitNote, FaultKind, LimitKind};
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
            ExitNote::Faulted(FaultKind::Segv),
            ExitNote::Faulted(FaultKind::Ill),
            ExitNote::Faulted(FaultKind::Trap),
            ExitNote::Faulted(FaultKind::Align),
            ExitNote::Faulted(FaultKind::Kernel),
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
            (code::FAULT_SEGV, FaultKind::Segv),
            (code::FAULT_ILL, FaultKind::Ill),
            (code::FAULT_TRAP, FaultKind::Trap),
            (code::FAULT_ALIGN, FaultKind::Align),
            (code::FAULT_KERNEL, FaultKind::Kernel),
        ] {
            assert_eq!(ExitNote::from_code(c), ExitNote::Faulted(k), "{k:?}");
            assert_eq!(c as u32 >> 28, 2, "{k:?}: kind Faulted");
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

/// The failure test the typed wrappers decode by (`call_error::is_error_word`).
#[cfg(test)]
mod error_word {
    use azos_abi::call_error::is_error_word;

    /// **A failure is a negative errno and nothing else:** a handle or an
    /// address whose top bit is set on a 32-bit ISA (a handle of type 32 or
    /// more, an upper-half address) is the call's value, not an error.
    #[test]
    fn only_a_negative_errno_is_a_failure() {
        for w in [-1isize, -2, -202, -65535] {
            assert!(is_error_word(w), "{w}");
        }
        let handle_top_bit = 0x8000_0041u32 as i32 as isize;
        for w in [0isize, 1, 0x7fff_ffff, -65536, handle_top_bit, isize::MIN] {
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
        assert_eq!(named.len(), 32, "five named bits");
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
        // The bits are their own, not Linux's (`O_CREAT` 0o100, `O_APPEND` 0o2000).
        assert_eq!(OpenFlags::from_bits(0o100), None);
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
    use azos_abi::ipc_msg::{MsgDesc, MSG_MAJOR, MSG_MINOR, MSG_MIN_SIZE, MSG_VERSION};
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
        layout_startup(&mut out, 0x1000, b"", 0, b"", 0, b"", 0, &[RoleEntry::default(); STARTUP_ROLES]).unwrap();
        out[..8].copy_from_slice(&version.to_word().to_le_bytes());
        StartupBlock::from_bytes(&out[..STARTUP_BLOCK_SIZE + extra]).is_some_and(|b| b.validate())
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
        assert!(req(Header::new(SPAWN_REQ_MAJOR - 1, 0, SPAWN_REQ_SIZE)).check_shape().is_err());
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
        assert!(!desc(Header::new(MSG_MAJOR, MSG_MINOR - 1, MSG_MIN_SIZE)).well_formed(), "minor 0 is shorter than the kernel reads");
    }

    /// **A struct shorter than the reader's oldest minor is refused.**
    ///
    /// **Canary.** `version-size-unchecked-canary`: the size is not compared.
    #[test]
    fn a_short_struct_is_refused() {
        assert_eq!(check(Header::new(2, 0, 63), 2, 0, 64), Err(VersionError::Short));
        assert_eq!(check(Header::new(2, 0, 0), 2, 0, 64), Err(VersionError::Short));
        assert!(!desc(Header::new(MSG_MAJOR, MSG_MINOR, MSG_MIN_SIZE - 1)).well_formed());
        assert!(req(Header::new(SPAWN_REQ_MAJOR, 0, SPAWN_REQ_SIZE - 8)).check_shape().is_err());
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
        assert!(req(Header::new(SPAWN_REQ_MAJOR, SPAWN_REQ_MINOR + 1, SPAWN_REQ_SIZE + 16)).check_shape().is_ok());
        assert!(startup(Header::new(STARTUP_MAJOR, STARTUP_MINOR + 1, STARTUP_BLOCK_SIZE + 8), 8));
        assert!(desc(MSG_VERSION).well_formed() && req(SPAWN_REQ_VERSION).check_shape().is_ok());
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

    /// Kinds 13..=15 are named and decode to nothing; class 3 of `Domain` is
    /// reserved and the classes in use are not.
    ///
    /// **Canary.** `reserved-domain-class-live-canary`: class 3 is not reserved.
    #[test]
    fn reserved_kinds_and_the_spare_domain_class_are_refused() {
        assert_eq!([reserved_kind::NODE, reserved_kind::INPUT_SYNTH, reserved_kind::SEALED], [13, 14, 15]);
        for k in 13..=15 {
            assert_eq!(CapKind::from_raw(k), None, "kind {k}");
            for class in 0..CapType::CLASSES {
                assert_eq!(CapType::from_raw(k | class << 4), None, "kind {k} class {class}");
            }
        }
        let spare = CapType::new(CapKind::Domain, reserved_class::DOMAIN_SPARE);
        assert!(spare.is_reserved());
        assert_eq!(CapType::from_raw(spare.raw()), Some(spare), "it decodes, and the tables refuse to hold it");
        for raw in 0u8..64 {
            if raw != spare.raw() {
                assert!(CapType::from_raw(raw).is_none_or(|t| !t.is_reserved()), "raw {raw}");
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
        assert_eq!((TAIL, RING_LAYOUT_SIZE, IO_RING_MIN_SIZE, IO_RING_MINOR), (3672, 3696, 3672, 1));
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
