// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The cases that lived in the crate's own test modules, which the gate never built.

mod builder_cases {
    use azos_topology::builder::*;

    #[test]
    fn default_minimal_admits_full_budget() {
        let topo = default_minimal();
        assert!(topo.admission_check().is_ok());
        assert_eq!(topo.classes().iter().map(|c| c.cpu_budget_min_pct as u32).sum::<u32>(), 100);
    }

    #[test]
    fn default_minimal_is_static() {
        fn assert_static<T: 'static>(_: &T) {}
        let topo = default_minimal();
        assert_static(&topo);
    }

    /// The `autorun` row holds the drivetrain, both motors read-write, exactly
    /// when the build declares one; a generic deployment holds no motor grant
    /// (`crate::AUTORUN_DRIVETRAIN`).
    #[test]
    fn autorun_holds_both_drivetrain_motors() {
        use azos_abi::cap::{CapKind, CapPerms};
        let topo = default_minimal();
        let task = topo.find_task(&azos_topology::MaybeStr::from_bytes(b"autorun")).expect("the autorun row");
        let motors: Vec<_> = topo.caps_of(task).iter()
            .filter(|c| c.kind == CapKind::Endpoint && c.target.as_str().starts_with("motor."))
            .map(|c| (c.target.as_str(), c.perms))
            .collect();
        let want = if crate::AUTORUN_DRIVETRAIN { vec![("motor.0", CapPerms::RW), ("motor.1", CapPerms::RW)] } else { vec![] };
        assert_eq!(motors, want);
    }
}

mod types_cases {
    use azos_topology::*;
    use azos_abi::cap::{CapKind, CapPerms};

    #[test]
    fn empty_topology_is_consistent() {
        let t = Topology::empty();
        assert_eq!(t.classes_len(), 0);
        assert_eq!(t.tasks_len(), 0);
        assert_eq!(t.caps_pool_len(), 0);
        assert!(t.admission_check().is_ok());
    }

    #[test]
    fn duplicate_class_rejected() {
        let mut t = Topology::empty();
        let c = ClassSpec {
            name: MaybeStr::from_bytes(b"safety"),
            cpu_budget_min_pct: 20,
            cpu_budget_max_pct: 100,
            policy: PolicyKind::Fifo,
            priority_range: (0, 7),
            preemption: Preemption::Always,
            time_slice_ms: 0,
            admission_control: false,
            envelope: Envelope::Full,
            principal: PrincipalKind::System,
        };
        t.push_class(c).unwrap();
        assert_eq!(t.push_class(c), Err(AdmissionError::DuplicateClass));
    }

    /// A full class table is refused as full, not as a duplicate name.
    ///
    /// **Canary.** Return `DuplicateClass` again for a full table in `push_class`.
    #[test]
    fn full_class_table_is_refused() {
        let names: Vec<String> = (0..=MAX_CLASSES).map(|i| format!("c{i}")).collect();
        let class = |n: &'static str| ClassSpec {
            name: MaybeStr::from_bytes(n.as_bytes()),
            cpu_budget_min_pct: 0,
            cpu_budget_max_pct: 100,
            policy: PolicyKind::Fifo,
            priority_range: (0, 7),
            preemption: Preemption::Always,
            time_slice_ms: 0,
            admission_control: false,
            envelope: Envelope::Full,
            principal: PrincipalKind::System,
        };
        let names: Vec<&'static str> = names.into_iter().map(|n| &*Box::leak(n.into_boxed_str())).collect();
        let mut t = Box::new(Topology::empty());
        for n in &names[..MAX_CLASSES] {
            t.push_class(class(n)).unwrap();
        }
        assert_eq!(t.push_class(class(names[MAX_CLASSES])), Err(AdmissionError::TooManyClasses));
    }

    #[test]
    fn budget_overflow_caught() {
        const CLASS_NAMES: [&[u8]; 3] = [b"c0", b"c1", b"c2"];
        let mut t = Topology::empty();
        for name in CLASS_NAMES {
            t.push_class(ClassSpec {
                name: MaybeStr::from_bytes(name),
                cpu_budget_min_pct: 50,
                cpu_budget_max_pct: 100,
                policy: PolicyKind::Fifo,
                priority_range: (0, 7),
                preemption: Preemption::Always,
                time_slice_ms: 0,
                admission_control: false,
                envelope: Envelope::Full,
                principal: PrincipalKind::System,
            })
            .unwrap();
        }
        assert_eq!(
            t.admission_check(),
            Err(AdmissionError::BudgetOverflow)
        );
    }

    #[test]
    fn task_must_reference_known_class() {
        let mut t = Topology::empty();
        t.push_task(
            MaybeStr::from_bytes(b"motor_loop"),
            MaybeStr::from_bytes(b"hard_rt"),
            5,
            &[CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::RW,
                target: MaybeStr::from_bytes(b"motor.0"),
                transfer: false,
                actuator: false, ops: 0,
            }],
        )
        .unwrap();
        assert_eq!(
            t.admission_check(),
            Err(AdmissionError::UnknownClass)
        );
    }

    #[test]
    fn caps_of_returns_correct_slice() {
        let mut t = Topology::empty();
        t.push_task(
            MaybeStr::from_bytes(b"a"),
            MaybeStr::from_bytes(b"any"),
            0,
            &[
                CapSpec {
                    kind: CapKind::Port,
                    perms: CapPerms::READ,
                    target: MaybeStr::from_bytes(b"/x"),
                    transfer: false,
                    actuator: false, ops: 0,
                },
                CapSpec {
                    kind: CapKind::Port,
                    perms: CapPerms::WRITE,
                    target: MaybeStr::from_bytes(b"/y"),
                    transfer: false,
                    actuator: false, ops: 0,
                },
            ],
        )
        .unwrap();
        let task = &t.tasks()[0];
        let caps = t.caps_of(task);
        assert_eq!(caps.len(), 2);
        assert_eq!(caps[0].target, MaybeStr::from_bytes(b"/x"));
        assert_eq!(caps[1].target, MaybeStr::from_bytes(b"/y"));
    }

    #[test]
    fn null_cap_kind_rejected() {
        let mut t = Topology::empty();
        let r = t.push_task(
            MaybeStr::from_bytes(b"a"),
            MaybeStr::from_bytes(b"any"),
            0,
            &[CapSpec {
                kind: CapKind::Null,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(b"/x"),
                transfer: false,
                actuator: false, ops: 0,
            }],
        );
        assert_eq!(r, Err(AdmissionError::UnknownCapKind));
    }

    #[test]
    fn policy_parse_round_trip() {
        assert_eq!(PolicyKind::from_str("edf"), Some(PolicyKind::Edf));
        assert_eq!(PolicyKind::from_str("fair"), Some(PolicyKind::Fair));
        for gone in ["rr", "cfs", "sporadic", "nope"] {
            assert_eq!(PolicyKind::from_str(gone), None, "{gone}");
        }
    }
}

mod parser_cases {
    use azos_topology::*;
    use azos_abi::cap::{CapKind, CapPerms};

    #[test]
    fn unterminated_caps_array_is_refused() {
        let mut topo = Topology::empty();
        let caps = b"[task.a]\ncaps = [\n";
        assert_eq!(parse_caps(caps, &mut topo), Err(ParseError::UnterminatedArray));
    }

    #[test]
    fn unterminated_caps_at_eof_refused() {
        let mut topo = Topology::empty();
        let caps = b"[task.a]\ncaps = [ { kind = \"endpoint\", target = \"gpio.0\", perm = \"rw\" },";
        assert_eq!(parse_caps(caps, &mut topo), Err(ParseError::UnterminatedArray));
    }

    #[test]
    fn multiline_caps_array_parses() {
        let mut topo = Topology::empty();
        let caps = b"[task.a]\ncaps = [\n  { kind = \"endpoint\", target = \"gpio.0\", perm = \"rw\" },\n\n  # trailing comment\n]\n";
        assert!(parse_caps(caps, &mut topo).is_ok());
        assert_eq!(topo.tasks_len(), 1);
    }

    #[cfg(feature = "profile-actuation")]
    #[test]
    fn motor_endpoint_parses_when_actuated() {
        let mut topo = Topology::empty();
        let caps = b"[task.autorun]\ncaps = [ { kind = \"endpoint\", target = \"motor.0\", perm = \"rw\" } ]\n";
        assert!(parse_caps(caps, &mut topo).is_ok());
        assert_eq!(topo.caps_of(&topo.tasks()[0])[0].kind, CapKind::Endpoint);
        assert_eq!(topo.caps_of(&topo.tasks()[0])[0].target.as_str(), "motor.0");
    }

    #[cfg(not(feature = "profile-actuation"))]
    #[test]
    fn motor_endpoint_refused_unactuated() {
        let mut topo = Topology::empty();
        let caps = b"[task.autorun]\ncaps = [ { kind = \"endpoint\", target = \"motor.0\", perm = \"rw\" } ]\n";
        assert_eq!(parse_caps(caps, &mut topo), Err(ParseError::UnknownEnumValue));
    }

    #[test]
    fn irq_cap_declaration_parses() {
        let mut topo = Topology::empty();
        let caps = b"[task.gpio_drv]\ncaps = [ { kind = \"device\", target = \"irq.5\", perm = \"r\" } ]\n";
        assert!(parse_caps(caps, &mut topo).is_ok());
        assert_eq!(topo.tasks_len(), 1);
        let task = &topo.tasks()[0];
        let cap_list = topo.caps_of(task);
        assert_eq!(cap_list.len(), 1);
        assert_eq!(cap_list[0].kind, CapKind::Device);
        assert_eq!(cap_list[0].perms, CapPerms::READ);
        assert_eq!(cap_list[0].target, MaybeStr::from_bytes(b"irq.5"));
    }

    #[test]
    fn cap_transfer_defaults_to_false() {
        let mut topo = Topology::empty();
        let caps = b"[task.autorun]\ncaps = [ { kind = \"endpoint\", target = \"endpoint.x\", perm = \"rw\" } ]\n";
        assert!(parse_caps(caps, &mut topo).is_ok());
        assert!(!topo.caps_of(&topo.tasks()[0])[0].transfer);
    }

    #[test]
    fn cap_transfer_true_is_read() {
        let mut topo = Topology::empty();
        let caps = b"[task.autorun]\ncaps = [ { kind = \"endpoint\", target = \"endpoint.x\", perm = \"rw\", transfer = true } ]\n";
        assert!(parse_caps(caps, &mut topo).is_ok());
        assert!(topo.caps_of(&topo.tasks()[0])[0].transfer);
    }

    #[test]
    fn cap_transfer_non_bool_refused() {
        let mut topo = Topology::empty();
        let caps = b"[task.autorun]\ncaps = [ { kind = \"endpoint\", target = \"endpoint.x\", perm = \"rw\", transfer = \"yes\" } ]\n";
        assert_eq!(parse_caps(caps, &mut topo), Err(ParseError::TypeMismatch));
    }

    const OP_TOML: &[u8] = concat!(
        "[operator]\npubkey = \"",
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        "\"\n"
    )
    .as_bytes();
    const OP_BYTES: [u8; 32] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    ];

    #[test]
    fn operator_section_decodes_pubkey() {
        let mut topo = Topology::empty();
        assert!(parse_caps(OP_TOML, &mut topo).is_ok());
        assert_eq!(topo.operator_pubkey(), OP_BYTES);
        assert!(topo.has_operator_pubkey());
    }

    #[test]
    fn no_operator_section_zero_key() {
        let topo = Topology::empty();
        assert_eq!(topo.operator_pubkey(), [0u8; 32]);
        assert!(!topo.has_operator_pubkey());
    }

    #[test]
    fn operator_pubkey_wrong_length_refused() {
        let mut topo = Topology::empty();
        let caps = b"[operator]\npubkey = \"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2\"\n";
        assert_eq!(caps.len(), b"[operator]\npubkey = \"".len() + 63 + b"\"\n".len());
        assert_eq!(parse_caps(caps, &mut topo), Err(ParseError::BadValue));
    }

    #[test]
    fn operator_pubkey_non_hex_refused() {
        let mut topo = Topology::empty();
        let caps = b"[operator]\npubkey = \"zz02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\"\n";
        assert_eq!(parse_caps(caps, &mut topo), Err(ParseError::BadValue));
    }

    #[test]
    fn operator_unknown_field_refused() {
        let mut topo = Topology::empty();
        let caps = b"[operator]\nbogus = \"x\"\n";
        assert_eq!(parse_caps(caps, &mut topo), Err(ParseError::UnknownField));
    }

    #[test]
    fn sched_toml_refuses_operator_section() {
        let mut topo = Topology::empty();
        const TOML: &[u8] = concat!(
            "[operator]\npubkey = \"",
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "\"\n[sched]\npartition_window_us = 5000\n"
        )
        .as_bytes();
        assert_eq!(parse_sched(TOML, &mut topo), Err(ParseError::UnknownSection));
        assert_eq!(topo.operator_pubkey(), [0u8; 32]);
    }
}

mod verify_cases {
    use azos_topology::*;
    use azos_crypto::sig::{SigAlg, KEY_LEN, SIG_LEN};

    fn sidecar(sig: &[u8]) -> [u8; azos_crypto::sig::DSIG_FILE_MAX] {
        let mut f = [0u8; azos_crypto::sig::DSIG_FILE_MAX];
        f[..4].copy_from_slice(&azos_crypto::sig::DSIG_MAGIC);
        f[4..6].copy_from_slice(&SigAlg::CONFIGURED.id().to_le_bytes());
        f[6..8].copy_from_slice(&(sig.len() as u16).to_le_bytes());
        f[8..8 + sig.len()].copy_from_slice(sig);
        f
    }

    #[test]
    fn bad_sidecar_rejected() {
        let toml = b"[task.a]\ncaps = []\n";
        let key = [0u8; KEY_LEN];
        let too_short = [0u8; 32];
        assert_eq!(verify_signature(toml, &too_short, &key), Err(VerifyError::BadSidecar));
    }

    #[test]
    fn bad_key_len_rejected() {
        let toml = b"x";
        let f = sidecar(&[0u8; SIG_LEN]);
        let bad_key = [0u8; 16];
        assert_eq!(verify_signature(toml, &f, &bad_key), Err(VerifyError::BadKeyLen));
    }

    #[test]
    fn zero_signature_does_not_validate() {
        let toml = b"[task.a]\ncaps = []\n";
        let f = sidecar(&[0u8; SIG_LEN]);
        let key = [0u8; KEY_LEN];
        assert_eq!(verify_signature(toml, &f, &key), Err(VerifyError::InvalidSignature));
    }
}
