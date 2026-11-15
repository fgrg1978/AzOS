// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The AZES v1 frame parser of the e-stop ingress (`estop_ingress.rs`), built
//! only from the frame layout of rfcs/design-estop-without-tcp.md section 3:
//! the frames here are written byte by byte, not by the module's own code.
//! Canaries: each `estop-ingress-*-canary` feature puts one check back and
//! turns the test named in tools/gate/ci_check.sh red.

#[cfg(feature = "estop-ingress")]
mod with_option {
    use crate::estop_ingress::*;
    use azos_crypto::hkdf::hmac_sha256;

    const KEY: [u8; 32] = [0x5a; 32];
    const DEVICE: [u8; 16] = *b"azos-robot-00001";
    const OTHER_DEVICE: [u8; 16] = *b"azos-robot-00002";
    const BOOT: u32 = 0xB007_0001;
    const BUDGET: u32 = 8;
    const VIEW: View = View { arming: 7, nonce_floor: 10 };

    fn tag16(key: &[u8; 32], device: &[u8; 16], body: &[u8]) -> [u8; 16] {
        let full = hmac_sha256(key, &[b"AZOS-ESTOP-v1", device, body]);
        let mut t = [0u8; 16];
        t.copy_from_slice(&full[..16]);
        t
    }

    fn dev_tag(device: &[u8; 16]) -> [u8; 4] {
        let d = azos_crypto::sha256::sha256(device);
        [d[0], d[1], d[2], d[3]]
    }

    fn header(kind: u8, device: &[u8; 16], boot: u32, seq: u64, len: usize) -> Vec<u8> {
        let mut f = vec![0u8; len];
        f[..2].copy_from_slice(b"AE");
        f[2] = 1;
        f[3] = kind;
        f[4..8].copy_from_slice(&dev_tag(device));
        f[8..12].copy_from_slice(&boot.to_be_bytes());
        f[12..20].copy_from_slice(&seq.to_be_bytes());
        f
    }

    /// Recompute the tag over everything before it, under `key` for `device`.
    fn seal_with(mut f: Vec<u8>, key: &[u8; 32], device: &[u8; 16]) -> Vec<u8> {
        let n = f.len() - 16;
        let t = tag16(key, device, &f[..n]);
        f[n..].copy_from_slice(&t);
        f
    }

    fn seal(f: Vec<u8>) -> Vec<u8> {
        seal_with(f, &KEY, &DEVICE)
    }

    fn stop(seq: u64, reason: u8) -> Vec<u8> {
        let mut f = header(1, &DEVICE, BOOT, seq, 48);
        f[20..24].copy_from_slice(&7u32.to_be_bytes());
        f[24] = reason;
        seal(f)
    }

    fn heartbeat(seq: u64, challenge: u32) -> Vec<u8> {
        let mut f = header(2, &DEVICE, BOOT, seq, 48);
        f[20..24].copy_from_slice(&challenge.to_be_bytes());
        seal(f)
    }

    /// RELEASE: the arming (8 bytes) at 20, the nonce at 28, the held source
    /// released past at 36 (0 none), three reserved bytes, the signature at
    /// 40..104, the tag over the 104 bytes before it.
    fn release_signed_past(seq: u64, arming: u64, past: u8, nonce: u64, sig: &[u8; 64]) -> Vec<u8> {
        let mut f = header(3, &DEVICE, BOOT, seq, 120);
        f[20..28].copy_from_slice(&arming.to_be_bytes());
        f[28..36].copy_from_slice(&nonce.to_be_bytes());
        f[36] = past;
        f[40..104].copy_from_slice(sig);
        seal(f)
    }

    fn release_signed(seq: u64, arming: u64, nonce: u64, sig: &[u8; 64]) -> Vec<u8> {
        release_signed_past(seq, arming, 0, nonce, sig)
    }

    fn release(seq: u64, arming: u64, nonce: u64) -> Vec<u8> {
        let mut sig = [0u8; 64];
        for (i, b) in sig.iter_mut().enumerate() {
            *b = 0xA0 ^ i as u8;
        }
        release_signed(seq, arming, nonce, &sig)
    }

    fn fresh() -> Ingress {
        let mut i = Ingress::new(KEY, DEVICE, BOOT, BUDGET).unwrap();
        i.rotate_challenge(0x1111);
        i.rotate_challenge(0x2222);
        i
    }

    fn is_drop(a: Action) -> bool {
        matches!(a, Action::Drop(_))
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn a_valid_stop_frame_stops_and_carries_its_reason() {
        let mut i = fresh();
        assert_eq!(i.step(&stop(1, 0x42), &VIEW), Action::Stop { reason: 0x42 });
        assert_eq!(i.seq_floor(), 1);
        assert_eq!(i.macs_spent(), 1);
    }

    #[test]
    fn a_heartbeat_answering_the_current_or_the_previous_challenge_is_taken() {
        let mut i = fresh();
        assert_eq!(i.step(&heartbeat(1, 0x2222), &VIEW), Action::Heartbeat);
        assert_eq!(i.step(&heartbeat(2, 0x1111), &VIEW), Action::Heartbeat);
    }

    #[test]
    fn a_bad_tag_is_refused_and_a_stop_under_another_key_is_refused() {
        let mut i = fresh();
        let mut f = stop(1, 0);
        f[47] ^= 0x80;
        assert_eq!(i.step(&f, &VIEW), Action::Drop(Why::BadTag));
        let other_key = seal_with(header(1, &DEVICE, BOOT, 2, 48), &[0x5b; 32], &DEVICE);
        assert_eq!(i.step(&other_key, &VIEW), Action::Drop(Why::BadTag));
        assert_eq!(i.seq_floor(), 0);
    }

    #[test]
    fn a_frame_for_another_device_is_refused_before_a_tag_is_computed() {
        let mut i = fresh();
        let theirs = seal_with(header(1, &OTHER_DEVICE, BOOT, 1, 48), &KEY, &OTHER_DEVICE);
        assert_eq!(i.step(&theirs, &VIEW), Action::Drop(Why::Device));
        assert_eq!(i.macs_spent(), 0);
        // Our filter bytes, but a tag made for the other device id: the id is inside the tag.
        let mixed = seal_with(header(1, &DEVICE, BOOT, 1, 48), &KEY, &OTHER_DEVICE);
        assert_eq!(i.step(&mixed, &VIEW), Action::Drop(Why::BadTag));
    }

    #[test]
    fn a_frame_of_another_boot_is_refused_even_under_a_valid_tag() {
        let mut i = fresh();
        let old_boot = seal(header(1, &DEVICE, BOOT ^ 1, 1, 48));
        assert_eq!(i.step(&old_boot, &VIEW), Action::Drop(Why::Boot));
        assert_eq!(i.macs_spent(), 0);
    }

    #[test]
    fn a_replayed_or_older_counter_is_refused() {
        let mut i = fresh();
        assert_eq!(i.step(&stop(5, 0), &VIEW), Action::Stop { reason: 0 });
        assert_eq!(i.step(&stop(5, 0), &VIEW), Action::Drop(Why::Replay));
        assert_eq!(i.step(&stop(4, 0), &VIEW), Action::Drop(Why::Replay));
        assert_eq!(i.step(&heartbeat(5, 0x2222), &VIEW), Action::Drop(Why::Replay));
        assert_eq!(i.step(&stop(6, 0), &VIEW), Action::Stop { reason: 0 });
    }

    #[test]
    fn a_frame_that_failed_its_tag_never_moves_the_counter_floor() {
        let mut i = fresh();
        let mut far = stop(u64::MAX - 1, 0);
        far[47] ^= 1;
        assert_eq!(i.step(&far, &VIEW), Action::Drop(Why::BadTag));
        assert_eq!(i.seq_floor(), 0);
        assert_eq!(i.step(&stop(1, 0), &VIEW), Action::Stop { reason: 0 });
    }

    #[test]
    fn a_truncated_or_extended_frame_is_refused_at_every_length() {
        for frame in [stop(1, 0), heartbeat(1, 0x2222), release(1, 7, 11)] {
            for n in 0..frame.len() {
                assert!(is_drop(fresh().step(&frame[..n], &VIEW)), "prefix of {n} bytes");
            }
            let mut longer = frame.clone();
            longer.push(0);
            assert_eq!(fresh().step(&longer, &VIEW), Action::Drop(Why::Length));
            longer.extend_from_slice(&[0u8; 200]);
            assert_eq!(fresh().step(&longer, &VIEW), Action::Drop(Why::Length));
        }
    }

    #[test]
    fn every_single_bit_flip_of_a_valid_frame_is_refused() {
        let mut flips = 0;
        for frame in [stop(1, 0x42), heartbeat(1, 0x2222), release(1, 7, 11)] {
            assert!(!is_drop(fresh().step(&frame, &VIEW)), "the unflipped frame must pass");
            for bit in 0..frame.len() * 8 {
                let mut f = frame.clone();
                f[bit / 8] ^= 1 << (bit % 8);
                let mut i = fresh();
                let a = i.step(&f, &VIEW);
                assert!(is_drop(a), "bit {bit} of a {}-byte frame was taken: {a:?}", frame.len());
                assert_eq!(i.seq_floor(), 0, "bit {bit} moved the floor");
                flips += 1;
            }
        }
        assert_eq!(flips, (48 + 48 + 120) * 8);
    }

    #[test]
    fn a_reserved_field_set_under_a_valid_tag_is_refused() {
        for at in 25..32 {
            let mut f = header(1, &DEVICE, BOOT, 1, 48);
            f[at] = 1;
            assert_eq!(fresh().step(&seal(f), &VIEW), Action::Drop(Why::Reserved), "rsv byte {at}");
        }
        let mut h = header(2, &DEVICE, BOOT, 1, 48);
        h[20..24].copy_from_slice(&0x2222u32.to_be_bytes());
        h[24] = 1;
        assert_eq!(fresh().step(&seal(h), &VIEW), Action::Drop(Why::Reserved));
    }

    #[test]
    fn a_frame_with_another_magic_version_or_kind_is_refused_under_a_valid_tag() {
        for (at, v, why) in [(0, b'X', Why::Magic), (2, 2, Why::Version), (3, 9, Why::Kind), (3, 0, Why::Kind)] {
            let mut f = header(1, &DEVICE, BOOT, 1, 48);
            f[at] = v;
            assert_eq!(fresh().step(&seal(f), &VIEW), Action::Drop(why));
        }
    }

    #[test]
    fn a_heartbeat_with_a_stale_challenge_is_refused_even_under_a_valid_tag() {
        let mut i = fresh();
        assert_eq!(i.step(&heartbeat(1, 0x0BAD), &VIEW), Action::Drop(Why::StaleChallenge));
        i.rotate_challenge(0x3333);
        assert_eq!(i.step(&heartbeat(2, 0x1111), &VIEW), Action::Drop(Why::StaleChallenge));
        let mut none = Ingress::new(KEY, DEVICE, BOOT, BUDGET).unwrap();
        assert_eq!(none.step(&heartbeat(1, 0), &VIEW), Action::Drop(Why::StaleChallenge));
    }

    #[test]
    fn a_release_frame_with_a_stale_arming_gives_no_candidate() {
        let mut i = fresh();
        assert_eq!(i.step(&release(1, 6, 11), &VIEW), Action::Drop(Why::StaleArming));
        assert_eq!(i.step(&release(2, 8, 11), &VIEW), Action::Drop(Why::StaleArming));
    }

    #[test]
    fn a_release_frame_at_or_below_the_nonce_floor_gives_no_candidate() {
        let mut i = fresh();
        assert_eq!(i.step(&release(1, 7, 10), &VIEW), Action::Drop(Why::NonceAtFloor));
        assert_eq!(i.step(&release(2, 7, 0), &VIEW), Action::Drop(Why::NonceAtFloor));
    }

    #[test]
    fn a_valid_release_frame_is_a_candidate_once_and_its_replay_is_refused() {
        let mut i = fresh();
        let a = i.step(&release(1, 7, 11), &VIEW);
        match a {
            Action::ReleaseCandidate(r) => {
                assert_eq!((r.arming, r.nonce), (7, 11));
                assert_eq!(r.sig[0], 0xA0);
                assert_eq!(r.sig[63], 0xA0 ^ 63);
            }
            other => panic!("expected a candidate, got {other:?}"),
        }
        assert_eq!(i.step(&release(1, 7, 11), &VIEW), Action::Drop(Why::Replay));
    }

    #[test]
    fn no_frame_without_a_valid_tag_ever_gives_a_candidate_a_stop_or_a_heartbeat() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let mut i = fresh();
        for n in 0..20_000u64 {
            i.begin_pass();
            let kind = 1 + (rng.next() % 3) as u8;
            let mut f = header(kind, &DEVICE, BOOT, 100 + n, if kind == 3 { 120 } else { 48 });
            for b in f[20..].iter_mut() {
                *b = rng.next() as u8;
            }
            if kind != 3 {
                f[25..32].fill(0);
                if kind == 2 {
                    f[24] = 0;
                    f[20..24].copy_from_slice(&0x2222u32.to_be_bytes());
                }
            } else {
                f[20..28].copy_from_slice(&7u64.to_be_bytes());
                f[28..36].copy_from_slice(&(1000 + n).to_be_bytes());
                f[36..40].fill(0);
            }
            let a = i.step(&f, &VIEW);
            assert!(is_drop(a), "random tag accepted: {a:?}");
        }
        assert_eq!(i.seq_floor(), 0);
    }

    #[test]
    fn the_module_holds_no_way_to_the_latch() {
        let src = include_str!("../../../../crates/core/actuation/src/estop_ingress.rs");
        for name in ["estop_release_if", "release_by_warrant", "ReleaseAuthority", "latch_and_stop", "estop_activate",
                     "verify_operator_release", "ESTOP_STATE"] {
            assert!(!src.contains(name), "estop_ingress.rs names {name}");
        }
    }

    #[test]
    fn the_parser_is_total_on_arbitrary_bytes_and_never_exceeds_the_pass_budget() {
        let mut rng = Rng(0xDEAD_BEEF_CAFE_F00D);
        let mut i = fresh();
        let mut buf = [0u8; 160];
        for round in 0..200_000u32 {
            if round % 1000 == 0 {
                i.begin_pass();
            }
            let len = (rng.next() % 161) as usize;
            for b in buf[..len].iter_mut() {
                *b = rng.next() as u8;
            }
            if len >= 4 && round % 2 == 0 {
                buf[..3].copy_from_slice(&[b'A', b'E', 1]);
                buf[3] = 1 + (rng.next() % 3) as u8;
                buf[4..8].copy_from_slice(&dev_tag(&DEVICE));
                buf[8..12].copy_from_slice(&BOOT.to_be_bytes());
            }
            let a = i.step(&buf[..len], &VIEW);
            assert!(is_drop(a));
            assert!(i.macs_spent() <= BUDGET);
        }
        for len in 0..4 {
            assert!(is_drop(fresh().step(&buf[..len], &VIEW)));
        }
    }

    #[test]
    fn a_flood_past_the_filters_costs_no_more_than_the_pass_budget() {
        let mut i = fresh();
        for n in 0..1000u64 {
            let mut f = stop(100 + n, 0);
            f[40] ^= 1;
            let a = i.step(&f, &VIEW);
            let expect = if n < BUDGET as u64 { Action::Drop(Why::BadTag) } else { Action::Drop(Why::Budget) };
            assert_eq!(a, expect, "frame {n}");
        }
        assert_eq!(i.macs_spent(), BUDGET);
        i.begin_pass();
        assert_eq!(i.macs_spent(), 0);
        assert_eq!(i.step(&stop(1, 0), &VIEW), Action::Stop { reason: 0 });
    }

    #[test]
    fn frames_that_fail_the_cheap_filters_spend_no_tag_verification() {
        let mut i = fresh();
        for n in 0..1000u64 {
            let theirs = seal_with(header(1, &OTHER_DEVICE, BOOT, n + 1, 48), &KEY, &OTHER_DEVICE);
            assert_eq!(i.step(&theirs, &VIEW), Action::Drop(Why::Device));
            assert_eq!(i.step(&stop(0, 0), &VIEW), Action::Drop(Why::Replay));
        }
        assert_eq!(i.macs_spent(), 0);
    }

    #[test]
    fn a_zero_tag_budget_is_refused_at_construction() {
        assert!(Ingress::new(KEY, DEVICE, BOOT, 0).is_none());
    }

    #[test]
    fn the_ingress_option_is_off_by_default_and_gates_the_module() {
        let lib = include_str!("../../../../crates/core/actuation/src/lib.rs");
        assert!(lib.contains("#[cfg(feature = \"estop-ingress\")]\npub mod estop_ingress;"));
        let kconfig = include_str!("../../../../config/subsys/Kconfig.estop");
        let sym = kconfig.split("config ESTOP_INGRESS\n").nth(1).and_then(|b| b.split("\nconfig ").next()).expect("symbol");
        assert!(sym.contains("depends on USE_ROBOT\n"));
        assert!(sym.contains("default n"));
        assert!(!sym.contains("default y"));
        let kernel = include_str!("../../../../kernel/Cargo.toml");
        assert!(kernel.contains("estop-ingress = [\"use-robot\", \"azos_actuation/estop-ingress\""));
    }

    #[test]
    fn every_ingress_symbol_belongs_to_the_robot_domain_and_is_off_unless_chosen() {
        let kconfig = include_str!("../../../../config/subsys/Kconfig.estop");
        let (head, rest) = kconfig.split_once("\nif ESTOP_INGRESS\n").expect("the option's block");
        assert!(rest.trim_end().ends_with("endif"), "every other symbol sits inside `if ESTOP_INGRESS`");
        assert_eq!(head.matches("\nconfig ").count(), 2, "only ESTOP_INGRESS and ESTOP_LEGACY_UART stand outside the block");
        let legacy = head.split("config ESTOP_LEGACY_UART\n").nth(1).expect("ESTOP_LEGACY_UART");
        let legacy_defaults: Vec<&str> = legacy.lines().map(str::trim).filter(|l| l.starts_with("default ")).collect();
        assert_eq!(legacy_defaults, ["default y if !ESTOP_INGRESS", "default n"], "the keyless line frame is off with the ingress");
        assert!(legacy.contains("depends on USE_ROBOT\n"));
        let enforce = include_str!("../../../../crates/domains/robot/safety-core/src/enforce.rs");
        assert!(enforce.contains("#[cfg(feature = \"estop-legacy-uart\")]\n    bridge_estop();"));
        assert!(enforce.contains("#[cfg(feature = \"estop-legacy-uart\")]\nfn bridge_estop()"));
        let ingress = include_str!("../../../../crates/domains/robot/safety-core/src/estop_in.rs");
        assert!(ingress.contains("#[cfg(feature = \"estop-legacy-uart\")]\n        crate::enforce::legacy_estop_bytes("));
        for block in rest.split("\nconfig ").skip(1) {
            let name = block.split_whitespace().next().unwrap();
            if name == "ESTOP_INGRESS_RELEASE" {
                let d: Vec<&str> = block.lines().map(str::trim).filter(|l| l.starts_with("default ")).collect();
                assert_eq!(d, ["default y if ESTOP_INGRESS"], "the release over AZES is on wherever the ingress is");
                continue;
            }
            assert!(!block.contains("default y"), "{name} is on by default");
            if block.lines().nth(1).is_some_and(|l| l.contains("cargo-feature")) {
                assert!(block.contains("depends on USE_ROBOT"), "{name} does not name the robot domain");
            }
        }
        let choice = rest.split("\nchoice\n").nth(1).and_then(|c| c.split("\nendchoice").next()).expect("the dead-man choice");
        let defaults: Vec<&str> = choice.lines().map(str::trim).filter(|l| l.starts_with("default ")).collect();
        assert_eq!(defaults, [
            "default ESTOP_DEADMAN_LATCH if ESTOP_INGRESS_ETH || ESTOP_INGRESS_UDP || ESTOP_INGRESS_UART",
            "default ESTOP_DEADMAN_OFF",
        ], "with a transport the dead-man latches unless chosen otherwise");
    }

    #[test]
    fn the_status_frame_names_boot_challenge_and_arming_under_the_stop_key() {
        let mut i = fresh();
        let arming = (1u64 << 40) + 7;
        let f = i.status(arming, status::LATCHED | status::DEADMAN_ARMED, (0b10, 0b10));
        assert_eq!(f.len(), 56);
        assert_eq!(&f[..4], &[b'A', b'E', 1, 0x81]);
        assert_eq!(&f[4..8], &dev_tag(&DEVICE));
        assert_eq!(&f[8..12], &BOOT.to_be_bytes());
        assert_eq!(&f[12..20], &1u64.to_be_bytes());
        assert_eq!(&f[20..24], &0x2222u32.to_be_bytes());
        assert_eq!(f[24], 3);
        assert_eq!((f[25], f[26]), (0b10, 0b10), "the held sources asserted and no longer evaluated");
        assert!(f[27..32].iter().all(|&b| b == 0));
        assert_eq!(&f[32..40], &arming.to_be_bytes(), "the arming at its full 64 bits");
        assert_eq!(&f[40..], &tag16(&KEY, &DEVICE, &f[..40]));
        let g = i.status(7, 0, (0, 0));
        assert_eq!(&g[12..20], &2u64.to_be_bytes(), "every STATUS carries a new counter");
        assert_eq!(i.step(&f, &VIEW), Action::Drop(Why::Kind), "a reflected STATUS is no frame of the operator's");
        assert_eq!(i.macs_spent(), 0);
    }

    #[test]
    fn a_heartbeat_formed_from_the_status_frame_is_taken() {
        let mut i = fresh();
        let st = i.status(0, 0, (0, 0));
        let mut challenge = [0u8; 4];
        challenge.copy_from_slice(&st[20..24]);
        assert_eq!(i.step(&heartbeat(1, u32::from_be_bytes(challenge)), &VIEW), Action::Heartbeat);
        assert_eq!(i.boot(), BOOT);
        assert_eq!(i.challenge(), Some(0x2222));
    }

    #[test]
    fn the_line_yields_whole_frames_across_reads_after_junk_and_a_false_magic() {
        let mut a = Assembler::new();
        let s1 = stop(1, 9);
        let mut stream = b"xxAEjunk\x00A".to_vec();
        stream.extend_from_slice(&s1);
        let (first, second) = stream.split_at(20);
        assert_eq!(a.push(first), first.len());
        let mut i = fresh();
        let mut got = Vec::new();
        for chunk in [&[][..], second] {
            a.push(chunk);
            while let Some(f) = a.frame() {
                let f = f.to_vec();
                let act = i.step(&f, &VIEW);
                let verified = !matches!(act, Action::Drop(_));
                if verified {
                    got.push(act);
                }
                a.settle(f.len(), verified);
            }
        }
        assert_eq!(got, vec![Action::Stop { reason: 9 }]);
        assert!(a.is_empty());
    }

    #[test]
    fn a_frame_after_a_forged_one_that_holds_its_start_is_still_found() {
        // A forged STOP whose tail carries the start of the real frame: dropping the
        // forged frame whole would swallow the real one.
        let real = stop(5, 1);
        let mut forged = header(1, &DEVICE, BOOT, 4, 48);
        forged[30..48].copy_from_slice(&real[..18]);
        let mut a = Assembler::new();
        a.push(&forged);
        a.push(&real[18..]);
        let mut i = fresh();
        let mut stops = 0;
        for _ in 0..LINE_BYTES {
            let Some(f) = a.frame() else { break };
            let f = f.to_vec();
            let act = i.step(&f, &VIEW);
            stops += matches!(act, Action::Stop { .. }) as u32;
            a.settle(f.len(), !matches!(act, Action::Drop(_)));
        }
        assert_eq!(stops, 1);
    }

    #[test]
    fn a_full_line_buffer_takes_no_more_and_never_offers_a_partial_frame() {
        let mut a = Assembler::new();
        assert_eq!(a.push(&[0x41; LINE_BYTES + 10]), LINE_BYTES);
        assert_eq!(a.room().len(), 0);
        assert!(a.frame().is_none());
        let mut b = Assembler::new();
        let r = release(1, 7, 11);
        b.push(&r[..100]);
        assert!(b.frame().is_none());
        b.push(&r[100..]);
        assert_eq!(b.frame().map(|f| f.len()), Some(RELEASE_LEN));
    }

    #[test]
    fn the_deadman_arms_on_a_heartbeat_and_fires_once_on_silence() {
        let mut d = Deadman::new(500);
        assert!(!d.armed());
        assert!(!d.expired(10_000), "no heartbeat yet: a bench boot is not stopped");
        d.feed(1_000);
        assert!(d.armed());
        assert!(!d.expired(1_500));
        assert!(d.expired(1_501));
        assert!(!d.armed());
        assert!(!d.expired(5_000), "it fires once");
        d.feed(6_000);
        assert!(d.expired(6_501), "a link that came back arms it again");
    }

    #[test]
    fn a_stale_heartbeat_does_not_feed_the_deadman() {
        let mut i = fresh();
        let mut d = Deadman::new(500);
        if i.step(&heartbeat(1, 0x9999), &VIEW) == Action::Heartbeat {
            d.feed(0);
        }
        assert!(!d.armed());
    }

    #[test]
    fn the_companions_silence_and_the_operators_each_fire_on_their_own() {
        use crate::containment::LINK_UP;
        use crate::link_watch::LinkWatch;
        let link = LinkWatch::new();
        let mut d = Deadman::new(500);
        link.report(&[LINK_UP], 1);
        d.feed(1);
        let (mut contained, mut latched) = (0, 0);
        for now in (10..=3_000).step_by(10) {
            if now < 1_000 {
                d.feed(now);
            }
            contained += link.tick(now, 100).is_some() as u32;
            latched += d.expired(now) as u32;
            if now == 200 {
                assert_eq!((contained, latched), (1, 0), "the engine went quiet while the operator's heartbeats flow");
            }
        }
        assert_eq!((contained, latched), (1, 1), "each fires once, on its own silence");
        let frames = include_str!("../../../../crates/domains/robot/safety-core/src/frames.rs");
        let tick = frames.split("pub fn link_tick").nth(1).and_then(|r| r.split("\n}\n").next()).unwrap();
        assert!(!tick.contains("estop_in"), "the companion's silence check stands down for nothing");
    }

    #[test]
    fn a_second_release_verification_inside_the_gap_is_refused() {
        let mut g = ReleaseGap::new(1_000);
        assert!(g.take(5_000));
        assert!(!g.take(5_999));
        assert!(g.take(6_000));
        assert!(!g.take(6_500));
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    struct Via(u32);

    impl Source for Via {
        fn transport(&self) -> u32 {
            self.0
        }
    }

    /// Kconfig `ESTOP_INGRESS_RELEASE` off: a verified RELEASE on a latched
    /// robot is refused and recorded, the first as a marker and the next as a
    /// record of the pass's own; none goes out. Canary
    /// `estop-ingress-release-off-canary` (the release goes out).
    #[cfg(not(feature = "estop-ingress-release"))]
    #[test]
    fn a_release_over_azes_is_refused_and_recorded_when_its_option_is_off() {
        let mut i = fresh();
        let mut j = Judge::new(500, 1_000);
        let mut out = Verdicts::new();
        assert!(j.judge(&mut i, Via(2), &release(1, 7, 11), &VIEW, true, 5_000, &mut out), "its tag verified");
        assert!(out.release.is_none(), "a release went out with the option off");
        j.flush(&mut out);
        assert_eq!(out.records(), &[Record { transport: 2, why: refusal::RELEASE_OFF, ordinal: 1, detail: 11 }]);
        let mut out = Verdicts::new();
        assert!(j.judge(&mut i, Via(1), &release(2, 7, 12), &VIEW, true, 9_000, &mut out));
        assert!(out.release.is_none());
        assert_eq!(out.refused(), &[Record { transport: 1, why: refusal::RELEASE_OFF, ordinal: 2, detail: 12 }]);
        let estop_in = include_str!("../../../../crates/domains/robot/safety-core/src/estop_in.rs");
        assert!(estop_in.contains("#[cfg(feature = \"estop-ingress-release\")]\nfn release("),
                "the kernel's release path is built only with the option");
    }

    /// A release over AZES as the kernel's pass runs it: the frame judged,
    /// the one candidate of the pass verified and handed to the release rule
    /// (`estop::release_by_warrant`, as `estop_in.rs` does), with the
    /// operator's real Ed25519 warrant over the layout of `AZOS-RELEASE-v3`.
    #[cfg(feature = "estop-ingress-release")]
    mod release_over_azes {
        use super::*;
        use crate::estop::{self, Held, Release, ReleaseDenial};
        use ed25519_dalek::{Signer, SigningKey};

        fn operator() -> SigningKey {
            SigningKey::from_bytes(&[0x42; 32])
        }

        fn sign_with(key: &SigningKey, arming: u64, nonce: u64) -> [u8; 64] {
            sign_past(key, arming, 0, nonce)
        }

        /// The v3 latch warrant whose kind byte names the held source it
        /// releases past (`ReleaseTarget::LatchPastDead`), 0 for none.
        fn sign_past(key: &SigningKey, arming: u64, past: u8, nonce: u64) -> [u8; 64] {
            let mut msg = Vec::new();
            msg.extend_from_slice(estop::RELEASE_CONTEXT);
            msg.push(estop::RELEASE_PURPOSE_LATCH);
            msg.extend_from_slice(&DEVICE);
            msg.extend_from_slice(&[past, 0, 0]);
            msg.extend_from_slice(&arming.to_be_bytes());
            msg.extend_from_slice(&nonce.to_be_bytes());
            assert_eq!(msg.len(), estop::RELEASE_MSG_LEN);
            key.sign(&msg).to_bytes()
        }

        fn warrant(arming: u64, nonce: u64) -> [u8; 64] {
            sign_with(&operator(), arming, nonce)
        }

        fn provisioned() -> std::sync::MutexGuard<'static, ()> {
            let g = crate::ext_conformance::fresh();
            estop::test_reset_operator_authority();
            assert!(estop::operator_authority_init(&operator().verifying_key().to_bytes()));
            estop::release_device_init(&DEVICE);
            g
        }

        fn arming() -> u64 {
            estop::arming_of(estop::estop_state())
        }

        type Outcome = Option<Result<Release, ReleaseDenial>>;

        /// One pass over `frames`, then the pass's release, if any.
        fn pass(i: &mut Ingress, j: &mut Judge, frames: &[Vec<u8>], now: u64) -> (Verdicts<Via>, Outcome) {
            let word = estop::estop_state();
            let view = View { arming: estop::arming_of(word), nonce_floor: estop::release_nonce_floor() };
            let mut out = Verdicts::new();
            i.begin_pass();
            for f in frames {
                j.judge(i, Via(1), f, &view, word & 1 == 1, now, &mut out);
            }
            j.flush(&mut out);
            let done = out.release.map(|(_, r)| estop::release_by_warrant(r.arming, Held::of_action(r.past), r.nonce, &r.sig));
            (out, done)
        }

        fn whys(out: &Verdicts<Via>) -> Vec<u8> {
            out.records().iter().chain(out.refused()).map(|r| r.why).collect()
        }

        #[test]
        fn the_operators_warrant_for_the_current_arming_releases_the_latch_once() {
            let _g = provisioned();
            assert!(estop::estop_stop(estop::ESTOP_ACTION_REMOTE_FRAME, 0));
            let a = arming();
            let (mut i, mut j) = (fresh(), Judge::new(500, 1_000));
            let (out, done) = pass(&mut i, &mut j, &[release_signed(1, a, 5, &warrant(a, 5))], 10_000);
            assert!(out.release.is_some_and(|(_, r)| r.arming == a && r.nonce == 5));
            assert_eq!(done, Some(Ok(Release::Cleared)));
            assert!(!estop::estop_is_active());
            assert_eq!(estop::release_nonce_floor(), 5);
            assert!(estop::estop_stop(estop::ESTOP_ACTION_REMOTE_FRAME, 0), "stopped again");
            let b = arming();
            let (out, done) = pass(&mut i, &mut j, &[release_signed(2, b, 5, &warrant(b, 5))], 20_000);
            assert_eq!((done, whys(&out)), (None, vec![why_code(Why::NonceAtFloor)]), "a spent nonce is refused");
            assert!(estop::estop_is_active());
        }

        /// One release authority, whichever source stopped: a warrant the
        /// station prepared for the arming its STOP set is refused, before
        /// its signature is checked, once the GPIO kill switch stopped the
        /// robot again; the nonce floor does not move. A warrant for the new
        /// arming releases. Canary `estop-ingress-no-arming-canary` (the stale
        /// frame is verified).
        // REQ: SC-ESTOP-004
        #[test]
        fn a_release_for_an_arming_another_source_moved_on_is_refused_before_its_warrant_is_checked() {
            let _g = provisioned();
            assert!(estop::estop_stop(estop::ESTOP_ACTION_REMOTE_FRAME, 0));
            let a = arming();
            let stale = release_signed(1, a, 7, &warrant(a, 7));
            assert!(!estop::estop_stop(2, 17), "the kill switch stops the held latch again");
            let (mut i, mut j) = (fresh(), Judge::new(500, 1_000));
            let (out, done) = pass(&mut i, &mut j, &[stale], 10_000);
            assert!(out.release.is_none() && done.is_none(), "a release for arming {a} went to the verifier at {}", arming());
            assert_eq!(whys(&out), [why_code(Why::StaleArming)]);
            assert_eq!(estop::release_nonce_floor(), 0, "the warrant was checked");
            assert!(estop::estop_is_active());
            let b = arming();
            let (_, done) = pass(&mut i, &mut j, &[release_signed(2, b, 8, &warrant(b, 8))], 20_000);
            assert_eq!(done, Some(Ok(Release::Cleared)));
        }

        /// The tag is no warrant: a frame under a valid tag whose signature
        /// is another key's, or the operator's for another arming moved under
        /// a fresh tag to the current one, is denied and the latch holds.
        /// Canary `estop-release-unwarranted-canary` (the warrant is not checked).
        // REQ: SC-ESTOP-002
        #[test]
        fn a_release_whose_warrant_does_not_verify_is_denied_and_the_latch_holds() {
            let _g = provisioned();
            assert!(estop::estop_stop(estop::ESTOP_ACTION_REMOTE_FRAME, 0));
            let a = arming();
            let honest = warrant(a, 3);
            assert!(!estop::estop_stop(estop::ESTOP_ACTION_REMOTE_FRAME, 0), "a stop-key holder stops again first");
            let b = arming();
            let (mut i, mut j) = (fresh(), Judge::new(500, 1_000));
            let (_, done) = pass(&mut i, &mut j, &[release_signed(1, b, 3, &honest)], 10_000);
            assert_eq!(done, Some(Err(ReleaseDenial::BadOrReplayedProof)), "a warrant for arming {a} released {b}");
            let forged = sign_with(&SigningKey::from_bytes(&[0x99; 32]), b, 4);
            let (_, done) = pass(&mut i, &mut j, &[release_signed(2, b, 4, &forged)], 20_000);
            assert_eq!(done, Some(Err(ReleaseDenial::BadOrReplayedProof)));
            assert!(estop::estop_is_active());
            assert_eq!(arming(), b);
        }

        #[test]
        fn a_release_frame_while_a_held_source_asserts_arms_the_latch_again() {
            let _g = provisioned();
            assert_eq!(Held::RcKill.stop(true, 1500), Some(true));
            let a = arming();
            let (mut i, mut j) = (fresh(), Judge::new(500, 1_000));
            let (_, done) = pass(&mut i, &mut j, &[release_signed(1, a, 9, &warrant(a, 9))], 10_000);
            assert_eq!(done, Some(Ok(Release::Relatched(Held::RcKill))));
            assert!(estop::estop_is_active());
            assert_eq!(arming(), a + 1);
            assert_eq!(Held::RcKill.stop(false, 0), None);
        }

        /// A held source no longer evaluated keeps holding the release back,
        /// until a warrant names it: a plain warrant, and one naming it while
        /// its pass still runs, take the next arming; once its last pass is
        /// older than `ESTOP_HELD_DEAD_MS`, a warrant naming another source
        /// is held back and one naming it clears, with its own
        /// `Rule::EstopRelease` receipt. STATUS names the source asserted and
        /// dead. Canary `estop-dead-source-any-canary` (a live source is
        /// released past).
        // REQ: SC-ESTOP-008
        #[test]
        fn a_warrant_naming_a_held_source_no_longer_evaluated_releases_past_it() {
            let _g = provisioned();
            let t0 = 1u64 << 40;
            beh_test_drivers::clint::set_test_time(t0);
            assert_eq!(Held::RcLinkLoss.stop(true, 0), Some(true));
            let link = Held::RcLinkLoss.action();
            let (mut i, mut j) = (fresh(), Judge::new(500, 1_000));
            let mut nonce = 0;
            let mut send = |i: &mut Ingress, j: &mut Judge, past: u8, now: u64| {
                nonce += 1;
                let a = arming();
                let frame = release_signed_past(nonce, a, past, nonce, &sign_past(&operator(), a, past, nonce));
                pass(i, j, &[frame], now).1
            };
            assert_eq!(send(&mut i, &mut j, 0, 10_000), Some(Ok(Release::Relatched(Held::RcLinkLoss))));
            assert_eq!(send(&mut i, &mut j, link, 20_000), Some(Ok(Release::Relatched(Held::RcLinkLoss))),
                       "a source still evaluated is never released past");
            let dead_at = t0 + estop::HELD_DEAD_TICKS + 1;
            beh_test_drivers::clint::set_test_time(dead_at);
            assert_eq!(estop::held_masks(dead_at), (1 << Held::RcLinkLoss as u8, 1 << Held::RcLinkLoss as u8));
            let st = i.status(arming(), status::LATCHED, estop::held_masks(dead_at));
            assert_eq!((st[25], st[26]), (1, 1), "STATUS names the source asserted and no longer evaluated");
            assert_eq!(send(&mut i, &mut j, Held::Geofence.action(), 30_000), Some(Ok(Release::Relatched(Held::RcLinkLoss))),
                       "a warrant naming another source");
            let base = azos_decision::total();
            assert_eq!(send(&mut i, &mut j, link, 40_000), Some(Ok(Release::ClearedPastDead(Held::RcLinkLoss))));
            assert!(!estop::estop_is_active());
            let mut receipt = false;
            azos_decision::for_each(|r| {
                receipt |= r.seq > base && r.rule == azos_decision::Rule::EstopRelease as u8
                    && r.n[0] == estop::RELEASE_CAUSE_PAST_DEAD_SOURCE && r.n[1] == link as u64;
            });
            assert!(receipt, "the release past a dead source has its own receipt");
            beh_test_drivers::clint::clear_test_time();
        }

        #[test]
        fn an_arming_past_32_bits_is_carried_whole_from_status_to_the_release() {
            let _g = provisioned();
            let a = (1u64 << 40) + 3;
            estop::proof_set_state((a << 1) | 1);
            let mut i = fresh();
            let st = i.status(a, status::LATCHED, (0, 0));
            let seen = u64::from_be_bytes(st[32..40].try_into().unwrap());
            assert_eq!(seen, a);
            let mut j = Judge::new(500, 1_000);
            let (_, done) = pass(&mut i, &mut j, &[release_signed(1, a & 0xFFFF_FFFF, 1, &warrant(a & 0xFFFF_FFFF, 1))], 10_000);
            assert_eq!(done, None, "the arming's low 32 bits named the latch");
            let (_, done) = pass(&mut i, &mut j, &[release_signed(2, seen, 2, &warrant(seen, 2))], 20_000);
            assert_eq!(done, Some(Ok(Release::Cleared)));
        }

        /// One verification per pass and per gap: a second verified RELEASE
        /// in the pass is refused without one, as is one inside the gap.
        #[test]
        fn one_release_is_verified_per_pass_and_per_gap() {
            let _g = provisioned();
            assert!(estop::estop_stop(estop::ESTOP_ACTION_REMOTE_FRAME, 0));
            let a = arming();
            let (mut i, mut j) = (fresh(), Judge::new(500, 1_000));
            let bad = |seq, nonce| release_signed(seq, a, nonce, &[0x11; 64]);
            let (out, done) = pass(&mut i, &mut j, &[bad(1, 20), bad(2, 21)], 10_000);
            assert_eq!(done, Some(Err(ReleaseDenial::BadOrReplayedProof)));
            assert_eq!(whys(&out), [refusal::RELEASE_GAP]);
            let (out, done) = pass(&mut i, &mut j, &[release_signed(3, a, 22, &warrant(a, 22))], 10_500);
            assert_eq!((done, whys(&out)), (None, vec![refusal::RELEASE_GAP]), "inside the gap");
            let (_, done) = pass(&mut i, &mut j, &[release_signed(4, a, 23, &warrant(a, 23))], 11_000);
            assert_eq!(done, Some(Ok(Release::Cleared)));
        }

        /// Every refusal of a RELEASE frame whose tag verified is a record:
        /// the 1st, 10th, 100th... as the code's durable marker, every other
        /// one in the pass's own list. Canary
        /// `estop-ingress-release-metered-canary` (only the markers).
        #[test]
        fn every_refusal_of_a_verified_release_frame_is_a_record() {
            let _g = provisioned();
            assert!(estop::estop_stop(estop::ESTOP_ACTION_REMOTE_FRAME, 0));
            let a = arming();
            let (mut i, mut j) = (fresh(), Judge::new(500, 1_000));
            for n in 1..=12u64 {
                let (out, done) = pass(&mut i, &mut j, &[release(n, a + 1, 100 + n)], 10_000 * n);
                assert!(done.is_none());
                let all: Vec<(u8, u32)> = out.records().iter().chain(out.refused()).map(|r| (r.why, r.ordinal)).collect();
                assert_eq!(all, [(why_code(Why::StaleArming), n as u32)], "refusal {n} of a verified release");
            }
        }
    }

    #[test]
    fn the_refusal_codes_are_distinct_and_counted() {
        let all = [Why::Magic, Why::Version, Why::Kind, Why::Length, Why::Reserved, Why::Device, Why::Boot,
            Why::Replay, Why::Budget, Why::BadTag, Why::StaleChallenge, Why::StaleArming, Why::NonceAtFloor];
        let mut codes: Vec<u8> = all.iter().map(|&w| why_code(w)).collect();
        codes.extend([refusal::RELEASE_GAP, refusal::RELEASE_NOT_LATCHED, refusal::RELEASE_DENIED,
            refusal::RELEASE_RACED, refusal::RING_FULL, refusal::NO_KEY, refusal::RELEASE_OFF, refusal::NO_ENTROPY,
            refusal::RELEASED, refusal::RELEASE_RELATCHED]);
        let n = codes.len();
        codes.sort();
        codes.dedup();
        assert_eq!(codes.len(), n);
        assert!(codes.iter().all(|&c| (c as usize) < refusal::CODES && c != 0));
        let mut log = DropLog::new();
        assert_eq!(log.note_n(10, 1, 1, 0), 0);
        assert_eq!(log.note_n(10, 1, 4, 0), 1);
        assert_eq!(log.count(10), 5);
        assert_eq!(log.note_n(200, 1, 1, 0), u32::MAX);
    }

    #[test]
    fn every_codes_first_record_is_written_however_many_codes_one_pass_refuses() {
        let mut j = Judge::new(500, 1_000);
        for code in 1..refusal::CODES as u8 {
            j.refuse(code as u32 % 3 + 1, code, 100 + code as u64);
        }
        let mut seen = Vec::new();
        for _ in 0..4 {
            let mut out: Verdicts<Via> = Verdicts::new();
            j.flush(&mut out);
            assert!(out.nrec <= PASS_RECORDS);
            seen.extend_from_slice(out.records());
        }
        seen.sort_by_key(|r| r.why);
        let expect: Vec<Record> = (1..refusal::CODES as u8)
            .map(|code| Record { transport: code as u32 % 3 + 1, why: code, ordinal: 1, detail: 100 + code as u64 })
            .collect();
        assert_eq!(seen, expect, "the 1st of each code, once, with its transport");
    }

    #[test]
    fn a_count_that_jumps_past_markers_writes_each_of_them_in_turn() {
        let mut j = Judge::new(500, 1_000);
        let mut drops: Inbox<Via, 1> = Inbox::new();
        for _ in 0..250 {
            drops.push(Via(2), &stop(1, 0));
        }
        j.refuse_drops(2, &drops.take().drops, refusal::NO_KEY);
        let mut ordinals = Vec::new();
        for _ in 0..4 {
            let mut out: Verdicts<Via> = Verdicts::new();
            j.flush(&mut out);
            ordinals.extend(out.records().iter().map(|r| (r.transport, r.why, r.ordinal)));
        }
        assert_eq!(ordinals, [(2, refusal::NO_KEY, 1), (2, refusal::NO_KEY, 10), (2, refusal::NO_KEY, 100)]);
        assert_eq!(j.drops().count(refusal::NO_KEY), 250);
        drops.push(Via(1), &stop(1, 0));
        j.refuse_drops(1, &drops.take().drops, refusal::NO_ENTROPY);
        assert_eq!((j.drops().count(refusal::NO_KEY), j.drops().count(refusal::NO_ENTROPY)), (250, 1),
                   "a frame before the arming is counted under the cause the pass names");
    }

    /// A sender on a transport: `addr` stands for its MAC or address and port.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    struct From {
        t: u32,
        addr: u8,
    }

    impl Source for From {
        fn transport(&self) -> u32 {
            self.t
        }
    }

    const STATION: From = From { t: 1, addr: 1 };
    const ATTACKER: From = From { t: 1, addr: 66 };

    /// A STOP that passes every check before the tag and fails the tag.
    fn forged_stop(seq: u64) -> Vec<u8> {
        let mut f = stop(seq, 0);
        f[47] ^= 0x01;
        f
    }

    /// A STOP-shaped frame a sender that never saw STATUS can make: another
    /// boot id and device tag, or a counter at the floor.
    fn blind_stop(n: u64) -> Vec<u8> {
        match n % 3 {
            0 => seal(header(1, &DEVICE, BOOT ^ 0x5555, 100 + n, 48)),
            1 => seal_with(header(1, &OTHER_DEVICE, BOOT, 100 + n, 48), &KEY, &OTHER_DEVICE),
            _ => seal(header(1, &DEVICE, BOOT, 0, 48)),
        }
    }

    /// One pass over every lane, as the enforcer runs it: the verdicts and
    /// the tag checks spent.
    fn pass<const N: usize, const L: usize>(lanes: &mut Lanes<From, N, L>, i: &mut Ingress, j: &mut Judge)
        -> (Verdicts<From>, u32) {
        let mut out = Verdicts::new();
        i.begin_pass();
        for lane in 0..L {
            let t = lanes.lane(lane).take();
            j.refuse_drops(lane as u32 + 1, &t.drops, refusal::NO_KEY);
            for r in t.frames() {
                j.judge(i, r.src, r.frame(), &VIEW, false, 0, &mut out);
            }
        }
        j.flush(&mut out);
        (out, i.macs_spent())
    }

    fn armed<const N: usize, const L: usize>(i: &Ingress, peers: [Option<From>; L]) -> Lanes<From, N, L> {
        let mut lanes = Lanes::new();
        for (n, peer) in peers.into_iter().enumerate() {
            lanes.lane(n).publish(Some(i.filter()), peer);
        }
        lanes
    }

    #[test]
    fn a_stop_is_handed_out_first_and_kept_by_a_full_inbox() {
        let i = fresh();
        let mut inbox: Inbox<u8, 3> = Inbox::new();
        inbox.publish(Some(i.filter()), None);
        inbox.push(1, &heartbeat(1, 0x2222));
        inbox.push(2, &release(2, 7, 11));
        inbox.push(3, &heartbeat(3, 0x2222));
        inbox.push(4, &stop(4, 0));
        inbox.push(5, &heartbeat(5, 0x2222));
        inbox.push(6, &[0u8; RELEASE_LEN + 1]);
        let t = inbox.take();
        let got: Vec<&Received<u8>> = t.frames().collect();
        assert_eq!(got.len(), 3);
        assert_eq!((t.drops.count(refusal::RING_FULL), t.drops.count(why_code(Why::Length))), (2, 1));
        assert_eq!(got[0].src, 4, "the STOP that came on a full inbox is judged first");
        assert_eq!(got[0].frame(), &stop(4, 0)[..]);
        assert_eq!(inbox.take().frames().count(), 0);
    }

    #[test]
    fn nothing_takes_a_slot_before_the_pass_published_a_filter() {
        let mut inbox: Inbox<u8, 3> = Inbox::new();
        inbox.push(1, &stop(1, 0));
        let t = inbox.take();
        assert_eq!(t.frames().count(), 0);
        assert_eq!(t.drops.count(refusal::NO_KEY), 1);
    }

    #[test]
    fn a_frame_that_fails_the_checks_before_the_tag_takes_no_slot_and_is_counted() {
        let i = fresh();
        let mut lanes: Lanes<From, 4, 2> = armed(&i, [None, None]);
        let mut bad_magic = stop(1, 0);
        bad_magic[0] = b'X';
        lanes.push(ATTACKER, &bad_magic);
        lanes.push(ATTACKER, &blind_stop(0));
        lanes.push(ATTACKER, &blind_stop(1));
        lanes.push(ATTACKER, &blind_stop(2));
        lanes.push(From { t: 2, addr: 9 }, &[0u8; RELEASE_LEN + 1]);
        let mut extended = stop(1, 0);
        extended.push(0);
        lanes.push(ATTACKER, &extended);
        let t = lanes.lane(0).take();
        assert_eq!(t.frames().count(), 0, "no tag is ever computed for them");
        for why in [Why::Magic, Why::Boot, Why::Device, Why::Replay, Why::Length] {
            assert_eq!(t.drops.count(why_code(why)), 1, "{why:?}");
        }
        assert_eq!(lanes.lane(1).take().drops.count(why_code(Why::Length)), 1, "counted on its own transport");
    }

    #[test]
    fn a_stop_behind_a_flood_at_line_rate_latches_in_one_pass() {
        // About what one 10 ms pass can receive on a saturated link: the
        // stack hands over at most 64 frames per ms per interface.
        let mut i = fresh();
        let mut j = Judge::new(500, 1_000);
        let mut lanes: Lanes<From, 4, 2> = armed(&i, [None, None]);
        for n in 0..640 {
            lanes.push(ATTACKER, &blind_stop(n));
        }
        lanes.push(From { t: 1, addr: 2 }, &stop(1, 7));
        let (out, macs) = pass(&mut lanes, &mut i, &mut j);
        assert_eq!(out.stop, Some((From { t: 1, addr: 2 }, 7)));
        assert_eq!(macs, 1, "the flood cost no tag check");
        assert!(j.drops().count(why_code(Why::Boot)) > 200);
    }

    #[test]
    fn the_stations_stop_latches_behind_a_flood_that_passes_the_checks_before_the_tag() {
        let mut i = fresh();
        let mut j = Judge::new(500, 1_000);
        let mut lanes: Lanes<From, 4, 2> = armed(&i, [Some(STATION), None]);
        for n in 0..640 {
            lanes.push(ATTACKER, &forged_stop(1_000 + n));
        }
        lanes.push(STATION, &stop(5, 3));
        for n in 640..1280 {
            lanes.push(ATTACKER, &forged_stop(1_000 + n));
        }
        let (out, macs) = pass(&mut lanes, &mut i, &mut j);
        assert_eq!(out.stop, Some((STATION, 3)));
        assert!(macs <= Inbox::<From, 4>::FRAMES_PER_PASS as u32, "every frame taken had its tag checked, no more");
        assert_eq!(j.drops().count(why_code(Why::Budget)), 0);
    }

    #[test]
    fn a_flood_on_udp_takes_no_slot_of_ethernet() {
        let mut i = fresh();
        let mut j = Judge::new(500, 1_000);
        let mut lanes: Lanes<From, 4, 2> = armed(&i, [None, None]);
        for n in 0..640 {
            lanes.push(From { t: 2, addr: 66 }, &forged_stop(1_000 + n));
        }
        lanes.push(From { t: 1, addr: 2 }, &stop(5, 1));
        let (out, macs) = pass(&mut lanes, &mut i, &mut j);
        assert_eq!(out.stop, Some((From { t: 1, addr: 2 }, 1)));
        assert!(macs <= Lanes::<From, 4, 2>::FRAMES_PER_PASS as u32);
        assert!(out.records().iter().any(|r| r.why == refusal::RING_FULL && r.transport == 2), "the flood is UDP's");
    }

    #[test]
    fn the_verified_senders_stop_is_not_displaced_by_its_next_frame_of_another_kind() {
        let i = fresh();
        let mut lanes: Lanes<From, 2, 1> = armed(&i, [Some(STATION)]);
        lanes.push(STATION, &stop(5, 0));
        lanes.push(STATION, &heartbeat(6, 0x2222));
        lanes.push(STATION, &heartbeat(7, 0x2222));
        let t = lanes.lane(0).take();
        let got: Vec<Vec<u8>> = t.frames().map(|r| r.frame().to_vec()).collect();
        assert_eq!(got, vec![stop(5, 0), heartbeat(6, 0x2222), heartbeat(7, 0x2222)]);
    }

    /// The station's heartbeats keep coming while it releases: a RELEASE in
    /// the verified sender's slot is not displaced by its next heartbeat,
    /// which takes a shared slot; a STOP still displaces the RELEASE. Canary
    /// `estop-ingress-release-displaced-canary` (a heartbeat displaces it).
    #[test]
    fn the_verified_senders_release_is_not_displaced_by_its_next_heartbeat() {
        let i = fresh();
        let mut lanes: Lanes<From, 2, 1> = armed(&i, [Some(STATION)]);
        lanes.push(STATION, &release(5, 7, 11));
        lanes.push(STATION, &heartbeat(6, 0x2222));
        let t = lanes.lane(0).take();
        let got: Vec<Vec<u8>> = t.frames().map(|r| r.frame().to_vec()).collect();
        assert_eq!(got, vec![release(5, 7, 11), heartbeat(6, 0x2222)]);
        let mut lanes: Lanes<From, 2, 1> = armed(&i, [Some(STATION)]);
        lanes.push(STATION, &release(5, 7, 11));
        lanes.push(STATION, &stop(6, 0));
        let got: Vec<Vec<u8>> = lanes.lane(0).take().frames().map(|r| r.frame().to_vec()).collect();
        assert_eq!(got, vec![stop(6, 0)], "a STOP displaces the release in the station's slot");
    }

    #[test]
    fn only_a_stop_is_a_stop_candidate() {
        assert!(is_stop(&stop(1, 0)));
        assert!(!is_stop(&heartbeat(1, 0)));
        assert!(!is_stop(&release(1, 0, 0)));
        assert!(!is_stop(b"AE"));
    }
}

#[cfg(not(feature = "estop-ingress"))]
#[test]
fn the_ingress_is_not_built_when_its_option_is_off() {
    assert!(!cfg!(feature = "estop-ingress"));
    let lib = include_str!("../../../../crates/core/actuation/src/lib.rs");
    assert!(lib.contains("#[cfg(feature = \"estop-ingress\")]\npub mod estop_ingress;"));
}

/// The one stop rule (`estop::estop_stop`): a stop on a latch that already
/// holds arms it again and records who stopped and why, for every source.
/// Canary: `estop-restop-no-bump-canary` (a stop on a held latch does nothing).
mod restop {
    use crate::estop;
    use azos_decision::{Record, Rule, Verdict};

    fn restops(base: u64) -> Vec<Record> {
        let mut out = Vec::new();
        azos_decision::for_each(|r| {
            if r.seq > base && r.rule == Rule::EstopRestop as u8 {
                out.push(*r);
            }
        });
        out
    }

    #[test]
    fn a_stop_on_a_held_latch_arms_it_again_and_records_its_source() {
        let _g = crate::ext_conformance::fresh();
        let base = azos_decision::total();
        assert!(estop::estop_stop(estop::ESTOP_ACTION_REMOTE_FRAME, 0x133), "the first stop latches");
        let first = estop::estop_state();
        assert!(restops(base).is_empty(), "a first latch is its source's own durable record");
        assert!(!estop::estop_stop(estop::ESTOP_ACTION_DEADMAN, 500));
        let second = estop::estop_state();
        assert_eq!(second & 1, 1);
        assert_eq!(second >> 1, (first >> 1) + 1, "the second stop arms the latch again");
        let recs = restops(base);
        assert_eq!(recs.len(), 1);
        assert_eq!((recs[0].subject, recs[0].verdict, recs[0].n), (estop::ESTOP_ACTION_DEADMAN as u32, Verdict::Admit as u8,
                   [(second >> 1) as u64, 500, 0]));
        assert!(!estop::estop_release_if(estop::ReleaseAuthority::for_test_arming(first >> 1)).cleared(),
                "a release prepared before the second stop does not clear the latch");
        assert!(estop::estop_is_active());
    }

    #[cfg(feature = "estop-ingress")]
    #[test]
    fn a_release_frame_for_the_arming_before_a_second_stop_is_stale() {
        use crate::estop_ingress::*;
        let _g = crate::ext_conformance::fresh();
        let key = [0x5a; 32];
        let device = *b"azos-robot-00001";
        let mut i = Ingress::new(key, device, 1, 8).unwrap();
        assert!(estop::estop_stop(0, 0));
        let before = estop::arming_of(estop::estop_state());
        assert!(!estop::estop_stop(0, 0));
        let view = View { arming: estop::arming_of(estop::estop_state()), nonce_floor: 0 };
        let d = azos_crypto::sha256::sha256(&device);
        let mut f = vec![0u8; RELEASE_LEN];
        f[..4].copy_from_slice(&[b'A', b'E', 1, KIND_RELEASE]);
        f[4..8].copy_from_slice(&d[..4]);
        f[8..12].copy_from_slice(&1u32.to_be_bytes());
        f[12..20].copy_from_slice(&1u64.to_be_bytes());
        f[20..28].copy_from_slice(&before.to_be_bytes());
        f[28..36].copy_from_slice(&5u64.to_be_bytes());
        let t = azos_crypto::hkdf::hmac_sha256(&key, &[TAG_CONTEXT, &device, &f[..104]]);
        f[104..].copy_from_slice(&t[..16]);
        assert_eq!(i.step(&f, &view), Action::Drop(Why::StaleArming));
    }

    #[test]
    fn every_operator_stop_source_goes_through_the_one_rule() {
        let ingress = include_str!("../../../../crates/domains/robot/safety-core/src/estop_in.rs");
        let frames = include_str!("../../../../crates/domains/robot/safety-core/src/frames.rs");
        let enforce = include_str!("../../../../crates/domains/robot/safety-core/src/enforce.rs");
        let gate = include_str!("../../../../crates/core/actuation/src/gate.rs");
        let switch = include_str!("../../../../crates/drivers/kill-switch/src/lib.rs");
        for (what, src, call) in [
            ("an AZES STOP on any transport", ingress, "e::estop_stop(e::ESTOP_ACTION_REMOTE_FRAME, detail)"),
            ("the dead-man", ingress, "e::estop_stop(e::ESTOP_ACTION_DEADMAN,"),
            ("the companion's PKT_ESTOP (TCP and the UART line)", frames, "PKT_ESTOP => {\n            if azos_actuation::estop::estop_stop(0, 0)"),
            ("ring 3", gate, "crate::estop::estop_stop(action, detail)"),
            ("the GPIO kill switch", switch, "Held::KillSwitch.stop(a.switch.pressed(), a.pin)"),
        ] {
            assert!(src.contains(call), "{what} does not stop through estop_stop");
        }
        assert_eq!(enforce.matches("authority_frame(azos_behavior::companion_protocol::PKT_ESTOP").count(), 2,
                   "the UART line's legacy readers hand PKT_ESTOP to the companion's handler");
        for (what, src) in [("estop_in.rs", ingress), ("frames.rs", frames), ("kill-switch", switch)] {
            assert!(!src.contains("latch_and_stop();"), "{what} latches around the one rule");
        }
        let ring3 = gate.split("fn ring3_estop()").nth(1).and_then(|b| b.split("\n    }\n").next()).unwrap();
        assert!(!ring3.contains("latch_and_stop()") && !ring3.contains("estop_is_active()"));
    }
}

/// The stop sources whose condition is read every pass (`estop::Held`) go
/// through the one stop rule on a new assertion only. Canary
/// `estop-held-per-tick-canary` (every pass with the condition set stops again).
mod held {
    use crate::estop::{self, Held};
    use azos_decision::Rule;

    fn restops_of(base: u64, src: Held) -> usize {
        let mut n = 0;
        azos_decision::for_each(|r| {
            if r.seq > base && r.rule == Rule::EstopRestop as u8 && r.subject == src.action() as u32 {
                n += 1;
            }
        });
        n
    }

    fn arming() -> u64 {
        estop::estop_state() >> 1
    }

    #[test]
    fn a_condition_held_for_100_passes_arms_the_latch_once_per_assertion() {
        for src in Held::ALL {
            let _g = crate::ext_conformance::fresh();
            assert_eq!(src.stop(false, 0), None, "{src:?}: a clear condition stops nothing");
            assert!(estop::estop_stop(estop::ESTOP_ACTION_RING3, 1), "another source holds the latch");
            let (base, a0) = (azos_decision::total(), arming());
            for _ in 0..100 {
                let _ = src.stop(true, 7);
            }
            assert_eq!(arming(), a0 + 1, "{src:?}: 100 passes held arm the latch once");
            assert_eq!(restops_of(base, src), 1, "{src:?}: one restop record");
            let before = estop::estop_state();
            for _ in 0..3 {
                assert_eq!(src.stop(false, 0), None);
            }
            assert_eq!(arming(), a0 + 1, "{src:?}: clearing is not a stop");
            assert_eq!(src.stop(true, 7), Some(false), "{src:?}: the re-assertion arms the held latch again");
            for _ in 0..99 {
                let _ = src.stop(true, 7);
            }
            assert_eq!(arming(), a0 + 2, "{src:?}: cleared and asserted again, it arms once more");
            assert_eq!(restops_of(base, src), 2);
            assert!(!estop::estop_release_if(estop::ReleaseAuthority::for_test_arming(before >> 1)).cleared(),
                    "{src:?}: a release signed before the re-assertion is stale");
            assert!(estop::estop_is_active());
            assert_eq!(src.stop(false, 0), None);
        }
    }

    #[test]
    fn a_condition_set_on_a_released_latch_latches_it_with_its_own_record() {
        for src in Held::ALL {
            let _g = crate::ext_conformance::fresh();
            let _ = src.stop(false, 0);
            assert_eq!(src.stop(true, 3), Some(true), "{src:?}: the first assertion latches");
            estop::estop_release(estop::ReleaseAuthority::for_test());
            assert_eq!(src.stop(true, 3), Some(true), "{src:?}: a release does not answer a condition that holds");
            assert_eq!(src.stop(true, 3), None);
            assert_eq!(src.stop(false, 0), None);
        }
    }

    /// The one release rule does not answer a condition that still holds: a
    /// release of the current arming while a held source asserts arms the
    /// latch again at the next arming, in the same step, with a
    /// `Rule::EstopRestop` record naming the source; the clear stamp stays.
    /// Once the condition is clear, a warrant for the new arming releases.
    /// Canary `estop-release-past-held-canary` (the release reads no held source).
    // REQ: SC-ESTOP-008
    #[test]
    fn a_release_while_a_held_source_asserts_arms_the_latch_again() {
        for src in Held::ALL {
            let _g = crate::ext_conformance::fresh();
            assert_eq!(src.stop(true, 9), Some(true), "{src:?}: the assertion latches");
            let (a0, stamp, base) = (arming(), estop::estop_cleared_at(), azos_decision::total());
            assert_eq!(estop::estop_release_if(estop::ReleaseAuthority::for_test_arming(a0)),
                       estop::Release::Relatched(src), "{src:?}: a release answered a condition that holds");
            assert!(estop::estop_is_active());
            assert_eq!(arming(), a0 + 1, "{src:?}: the release past the source takes the next arming");
            assert_eq!(estop::estop_cleared_at(), stamp, "{src:?}: a release that did not clear stamped the clear");
            let mut recs = Vec::new();
            azos_decision::for_each(|r| {
                if r.seq > base && r.rule == Rule::EstopRestop as u8 {
                    recs.push((r.subject, r.n));
                }
            });
            assert_eq!(recs, [(src.action() as u32, [a0 + 1, estop::RESTOP_REASON_RELEASE, 0])]);
            assert_eq!(src.stop(true, 9), None, "{src:?}: its next pass does not stop again");
            assert_eq!(src.stop(false, 0), None);
            assert_eq!(estop::estop_release_if(estop::ReleaseAuthority::for_test_arming(a0)),
                       estop::Release::NotAtArming, "{src:?}: the warrant for the old arming is spent");
            assert!(estop::estop_release_if(estop::ReleaseAuthority::for_test_arming(a0 + 1)).cleared(),
                    "{src:?}: the condition clear, a warrant for the new arming releases");
        }
    }

    /// The GPIO kill switch is a held source: pressed, it latches once; a
    /// release while it is still pressed (the debounced level, read on every
    /// pass of its task) arms the latch again with a `Rule::EstopRestop`
    /// record; once it reads released, a warrant for the new arming releases.
    /// Canary `estop-kill-switch-not-held-canary` (the pressed switch does not
    /// hold the release back).
    // REQ: SC-ESTOP-008
    #[test]
    fn a_release_while_the_gpio_kill_switch_is_pressed_arms_the_latch_again() {
        let _g = crate::ext_conformance::fresh();
        assert_eq!(Held::KillSwitch.action(), estop::ESTOP_ACTION_KILL_SWITCH);
        assert_eq!(Held::KillSwitch.stop(true, 21), Some(true), "the press latches");
        assert_eq!(Held::KillSwitch.stop(true, 21), None, "held down, it does not stop again every pass");
        let a = arming();
        assert_eq!(estop::estop_release_if(estop::ReleaseAuthority::for_test_arming(a)),
                   estop::Release::Relatched(Held::KillSwitch));
        assert!(estop::estop_is_active());
        assert_eq!(Held::KillSwitch.stop(false, 21), None);
        assert!(estop::estop_release_if(estop::ReleaseAuthority::for_test_arming(a + 1)).cleared());
        let switch = include_str!("../../../../crates/drivers/kill-switch/src/lib.rs");
        assert!(switch.contains("let _ = a.switch.sample(t, level);\n"), "the switch is sampled on every pass");
        assert!(!switch.contains("Step::Press"), "the kill switch stops on its edge only");
    }

    #[test]
    fn each_source_keeps_its_own_assertion() {
        let _g = crate::ext_conformance::fresh();
        for src in Held::ALL {
            let _ = src.stop(false, 0);
        }
        assert_eq!(Held::RcKill.stop(true, 1), Some(true));
        let a0 = arming();
        assert_eq!(Held::Geofence.stop(true, 1), Some(false), "a new source's assertion on a held latch arms it");
        assert_eq!(Held::RcKill.stop(true, 1), None);
        assert_eq!(arming(), a0 + 1);
        for src in Held::ALL {
            let _ = src.stop(false, 0);
        }
    }

    #[test]
    fn every_held_source_reads_its_condition_on_every_pass() {
        let enforce = include_str!("../../../../crates/domains/robot/safety-core/src/enforce.rs");
        let flight = include_str!("../../../../crates/domains/robot/safety-core/src/flight_ctrl.rs");
        let safety = include_str!("../../../../crates/domains/robot/behavior/src/safety.rs");
        let wdt = include_str!("../../../../crates/core/actuation/src/sys_wdt.rs");
        let boot = include_str!("../../../../crates/core/actuation/src/boot_latch.rs");
        for (what, src, call) in [
            ("the RC lost link", enforce, "rc_stop(Held::RcLinkLoss, lost.is_some(),"),
            ("the RC kill switch", enforce, "rc_stop(Held::RcKill, kill.is_some(),"),
            ("the geofence", safety, "Held::Geofence.stop(outside, overshoot_m)"),
            ("the flight's Disarm verdict", flight, "failsafe_disarm(true);"),
            ("the flight's ESC check", flight, "failsafe_disarm(refused.is_some());"),
            ("a hang finding, already an edge", wdt, "estop_stop(crate::estop::ESTOP_ACTION_HANG, detail)"),
        ] {
            assert!(src.contains(call), "{what} does not go through its edge");
        }
        let rc = enforce.split("fn rc_stop(").nth(1).and_then(|b| b.split("\n}\n").next()).unwrap();
        let fence = safety.split("pub fn geofence_breach_latch(").nth(1).and_then(|b| b.split("\n}\n").next()).unwrap();
        let fs = flight.split("fn failsafe_disarm(").nth(1).and_then(|b| b.split("\n}\n").next()).unwrap();
        for (what, body) in [("rc_stop", rc), ("geofence_breach_latch", fence), ("failsafe_disarm", fs)] {
            assert!(!body.contains("latch_and_stop()") && !body.contains("estop_is_active()"),
                    "{what} latches around its edge");
        }
        let apply = boot.split("pub fn apply(").nth(1).and_then(|b| b.split("\n}\n").next()).unwrap();
        assert!(apply.contains("crate::estop::estop_activate();") && !apply.contains("estop_stop("),
                "the boot replay carries the last session's latch over; it is not a new stop");
    }
}
