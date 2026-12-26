// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::cap::CapKind;
use azos_topology::device_record::{topo_floor_decode, topo_floor_encode, FloorStep, PendingFloor, StoredFloor, FLOOR_UNKNOWN};
use azos_topology::emit::{emit_caps, emit_sched, first_difference, EMIT_FORMAT};
use azos_topology::parser::cap_kind_word;
use azos_topology::signed::{
    decide, load_signed, Candidate, DeviceContext, SignedFile, SignedFiles, SignedRefusal,
    SourceAction, SourcePolicy, UNBOUND_COUNTER, UNBOUND_DEVICE, UNBOUND_SCHED,
};
use azos_topology::{parse_binding, parse_caps, parse_sched, Binding, ParseError, Topology, VerifyError};
use ed25519_dalek::{Signer, SigningKey};

const DEV: [u8; 16] = [0xd0; 16];
const OTHER: [u8; 16] = [0x0e; 16];

pub(crate) fn builtin() -> Box<Topology<'static>> {
    let mut t = Box::new(Topology::empty());
    azos_topology::fill_default_minimal(&mut t);
    // A signed topology with the SSH server's row enrols a user.
    if azos_topology::builder::SSHD_ROW {
        t.push_login(azos_topology::MaybeStr::from_bytes(b"alice"), 1, &[[7u8; 32]]).unwrap();
    }
    t
}

/// The built-in topology as (CAPS.TOM, SCHED.TOM), bound to `device` and
/// `counter` and to its own SCHED.TOM.
pub(crate) fn emitted_bound(t: &Topology<'_>, device: Option<[u8; 16]>, counter: Option<u64>) -> (String, String) {
    let mut sched = String::new();
    emit_sched(t, &mut sched).expect("emit SCHED.TOM");
    let b = Binding {
        dtb: None,
        format: EMIT_FORMAT,
        minor: 0,
        device,
        counter,
        floor_now: false,
        sched_sha256: Some(azos_crypto::sha256::sha256(sched.as_bytes())),
    };
    let mut caps = String::new();
    emit_caps(t, &b, &mut caps).expect("emit CAPS.TOM");
    (caps, sched)
}

fn emitted(t: &Topology<'_>) -> (String, String) {
    emitted_bound(t, Some(DEV), Some(1))
}

pub(crate) fn key() -> SigningKey {
    SigningKey::from_bytes(&[0x5a; 32])
}

fn ctx(floor: u64) -> DeviceContext {
    DeviceContext::bound(Some(DEV), floor)
}

fn load(caps: &str, sched: &str, c: &DeviceContext) -> Result<Option<u64>, SignedRefusal> {
    let sig = crate::topo_rows::dsig(key().sign(caps.as_bytes()).to_bytes());
    let files = SignedFiles { caps: caps.as_bytes(), caps_sig: &sig, sched: sched.as_bytes() };
    let mut t = Box::new(Topology::empty());
    load_signed(&mut t, &files, key().verifying_key().as_bytes(), c)
}

#[test]
fn builtin_topology_round_trips_through_its_emitted_text() {
    let built = builtin();
    let (caps, sched) = emitted(&built);
    let mut parsed = Box::new(Topology::empty());
    parse_sched(sched.as_bytes(), &mut parsed).expect("SCHED.TOM parses back");
    parse_caps(caps.as_bytes(), &mut parsed).expect("CAPS.TOM parses back");
    parsed.admission_check().expect("the parsed topology is admitted");
    assert_eq!(first_difference(&built, &parsed), None);
    let b = parse_binding(caps.as_bytes()).unwrap();
    assert_eq!((b.format, b.device, b.counter), (1, Some(DEV), Some(1)));
    assert_eq!(b.sched_sha256, Some(azos_crypto::sha256::sha256(sched.as_bytes())));
}

/// The comparison itself discriminates: one changed field is found.
#[test]
fn first_difference_sees_a_changed_priority() {
    let built = builtin();
    let (caps, sched) = emitted(&built);
    let line = caps.lines().find(|l| l.starts_with("priority = ")).expect("a task priority");
    let caps = caps.replacen(line, if line == "priority = 1" { "priority = 2" } else { "priority = 1" }, 1);
    let mut parsed = Box::new(Topology::empty());
    parse_sched(sched.as_bytes(), &mut parsed).unwrap();
    parse_caps(caps.as_bytes(), &mut parsed).unwrap();
    assert_eq!(first_difference(&built, &parsed), Some("task priority"));
}

/// Every kind the emitter names is the kind the parser reads for it.
#[test]
fn every_cap_kind_word_parses_back_to_its_kind() {
    let sched = b"[class.best_effort]\ncpu_budget_min_pct = 5\npolicy = \"fair\"\n";
    let mut named = 0;
    for raw in 0u8..64 {
        let Some(kind) = CapKind::from_raw(raw) else { continue };
        let Some(word) = cap_kind_word(kind) else { continue };
        let (target, perm) = match kind { CapKind::Node => ("T.ELF", "x"), CapKind::Net => ("connect", "rw"), _ => ("t", "r") };
        let minor = azos_topology::parser::CAPS_FORMAT_MINOR;
        let text = format!("format = \"1.{minor}\"\n[task.x]\ncaps = [\n    {{ kind = \"{word}\", target = \"{target}\", perm = \"{perm}\" }},\n]\n");
        let mut t = Box::new(Topology::empty());
        parse_sched(sched, &mut t).unwrap();
        parse_caps(text.as_bytes(), &mut t).unwrap_or_else(|e| panic!("{word}: {e:?}"));
        assert_eq!(t.caps_of(&t.tasks()[0])[0].kind, kind, "{word}");
        named += 1;
    }
    assert!(named >= 7, "only {named} kinds have a word");
}

#[test]
fn signed_bound_pair_loads_and_equals_the_builtin_topology() {
    let built = builtin();
    let (caps, sched) = emitted_bound(&built, Some(DEV), Some(3));
    let sig = crate::topo_rows::dsig(key().sign(caps.as_bytes()).to_bytes());
    let files = SignedFiles { caps: caps.as_bytes(), caps_sig: &sig, sched: sched.as_bytes() };
    let mut t = Box::new(Topology::empty());
    assert_eq!(load_signed(&mut t, &files, key().verifying_key().as_bytes(), &ctx(3)), Ok(Some(3)));
    assert_eq!(first_difference(&built, &t), None);
}

// REQ-015
/// A one-digit change that still parses and is still admitted: only the
/// signature can refuse it (the gate's tampered row uses the same edit).
#[test]
fn tampered_caps_is_refused_by_its_signature() {
    let (caps, sched) = emitted(&builtin());
    let sig = crate::topo_rows::dsig(key().sign(caps.as_bytes()).to_bytes());
    let tampered = caps.replacen("priority = 17", "priority = 18", 1);
    assert_ne!(tampered, caps, "the built-in topology has a priority-17 row to tamper with");
    let mut probe = Box::new(Topology::empty());
    parse_sched(sched.as_bytes(), &mut probe).unwrap();
    parse_caps(tampered.as_bytes(), &mut probe).expect("the tampered file still parses");
    probe.admission_check().expect("and is still admitted");
    let files = SignedFiles { caps: tampered.as_bytes(), caps_sig: &sig, sched: sched.as_bytes() };
    let mut t = Box::new(Topology::empty());
    assert_eq!(
        load_signed(&mut t, &files, key().verifying_key().as_bytes(), &ctx(0)),
        Err(SignedRefusal::Signature(SignedFile::Caps, VerifyError::InvalidSignature)),
    );
}

#[test]
fn wrong_key_or_short_sidecar_is_refused() {
    let (caps, sched) = emitted(&builtin());
    let sig = crate::topo_rows::dsig(key().sign(caps.as_bytes()).to_bytes());
    let other = SigningKey::from_bytes(&[0x11; 32]);
    let files = SignedFiles { caps: caps.as_bytes(), caps_sig: &sig, sched: sched.as_bytes() };
    let mut t = Box::new(Topology::empty());
    assert_eq!(
        load_signed(&mut t, &files, other.verifying_key().as_bytes(), &ctx(0)),
        Err(SignedRefusal::Signature(SignedFile::Caps, VerifyError::InvalidSignature)),
    );
    let short = SignedFiles { caps_sig: &sig[..sig.len() - 1], ..files };
    let mut t = Box::new(Topology::empty());
    assert_eq!(
        load_signed(&mut t, &short, key().verifying_key().as_bytes(), &ctx(0)),
        Err(SignedRefusal::Signature(SignedFile::Caps, VerifyError::BadSidecar)),
    );
}

/// SCHED.TOM is authenticated by the hash in the signed CAPS.TOM: a
/// different, well-formed SCHED.TOM is refused before it is parsed.
#[test]
fn a_swapped_sched_tom_is_refused() {
    let (caps, sched) = emitted(&builtin());
    let swapped = sched.replacen("time_slice_ms = ", "time_slice_ms = 1", 1);
    assert_ne!(swapped, sched);
    assert_eq!(load(&caps, &swapped, &ctx(0)), Err(SignedRefusal::SchedHashMismatch));
    assert_eq!(load(&caps, "[class.x\n", &ctx(0)), Err(SignedRefusal::SchedHashMismatch));
}

#[test]
fn another_devices_file_is_refused() {
    let (caps, sched) = emitted_bound(&builtin(), Some(OTHER), Some(1));
    assert_eq!(load(&caps, &sched, &ctx(0)), Err(SignedRefusal::WrongDevice));
    // Checked when present even if the policy does not require it.
    let lax = DeviceContext { bind_device: false, ..ctx(0) };
    assert_eq!(load(&caps, &sched, &lax), Err(SignedRefusal::WrongDevice));
}

#[test]
fn an_older_counter_is_a_replay() {
    let (caps, sched) = emitted_bound(&builtin(), Some(DEV), Some(1));
    assert_eq!(load(&caps, &sched, &ctx(2)), Err(SignedRefusal::Replay { counter: 1, floor: 2 }));
    assert_eq!(load(&caps, &sched, &ctx(1)), Ok(Some(1)), "a counter equal to the floor loads");
}

#[test]
fn missing_binding_keys_are_refused_by_policy() {
    let built = builtin();
    let (caps, sched) = emitted_bound(&built, None, None);
    assert_eq!(
        load(&caps, &sched, &ctx(0)),
        Err(SignedRefusal::Unbound { missing: UNBOUND_DEVICE | UNBOUND_COUNTER }),
    );
    let lax = DeviceContext { bind_device: false, enforce_floor: false, ..ctx(0) };
    assert_eq!(load(&caps, &sched, &lax), Ok(None));
    // No sched_sha256: never acceptable, SCHED.TOM would be unauthenticated.
    let no_hash: String = caps.lines().filter(|l| !l.starts_with("sched_sha256")).map(|l| format!("{l}\n")).collect();
    assert_eq!(load(&no_hash, &sched, &lax), Err(SignedRefusal::Unbound { missing: UNBOUND_SCHED }));
    // A bound file on a device with no record.
    let (caps, sched) = emitted(&built);
    let unprov = DeviceContext { device_id: None, ..ctx(0) };
    assert_eq!(load(&caps, &sched, &unprov), Err(SignedRefusal::Unprovisioned));
}

/// **A file that names a device never boots on one with no record,
/// whatever the binding policy.** Under a context that does not bind (the
/// micro kernel's) the `device` key is optional but "still checked when
/// present": a device that cannot say who it is (no record, or the reserved
/// tail judged not ours) cannot satisfy it. A file with no `device` key
/// still loads.
///
/// **Canary.** `topo-lax-unprovisioned-canary` (the old asymmetry): the
/// bound file loads on the unprovisioned device.
#[test]
fn a_bound_file_is_refused_on_an_unprovisioned_device_even_when_the_policy_does_not_bind() {
    let lax_unprov = DeviceContext { device_id: None, bind_device: false, enforce_floor: false, ..ctx(0) };
    let (caps, sched) = emitted(&builtin());
    assert_eq!(load(&caps, &sched, &lax_unprov), Err(SignedRefusal::Unprovisioned));
    let (caps, sched) = emitted_bound(&builtin(), None, None);
    assert_eq!(load(&caps, &sched, &lax_unprov), Ok(None));
}

#[test]
fn binding_keys_are_once_and_well_formed() {
    let h = "0".repeat(64);
    assert_eq!(parse_binding(b"format = 1\ncounter = 2\ncounter = 3\n"), Err(ParseError::BadValue));
    assert_eq!(parse_binding(b"format = 1\ncounter = 0\n"), Err(ParseError::BadValue));
    assert_eq!(parse_binding(b"format = 1\ndevice = \"abcd\"\n"), Err(ParseError::BadValue));
    let ok = format!("format = 1\ncounter = 7\nsched_sha256 = \"{h}\"\n[task.a]\ncounter = 9\n");
    let b = parse_binding(ok.as_bytes()).unwrap();
    assert_eq!((b.counter, b.sched_sha256, b.device), (Some(7), Some([0u8; 32]), None));
    // A repeated key fails the full parse too, not only the binding read.
    let mut t = Box::new(Topology::empty());
    assert_eq!(parse_caps(b"format = 1\ncounter = 2\ncounter = 3\n", &mut t), Err(ParseError::BadValue));
}

#[test]
fn the_topology_floor_record_round_trips() {
    let mut sector = [0u8; 512];
    assert_eq!(topo_floor_decode(&sector), None, "a fresh sector is no record (floor 0)");
    let rec = topo_floor_encode(5);
    sector[..rec.len()].copy_from_slice(&rec);
    assert_eq!(topo_floor_decode(&sector), Some(5));
    sector[6] ^= 1;
    assert_eq!(topo_floor_decode(&sector), None, "a torn record is no record");
}

#[test]
fn stored_floor_tells_damage() {
    let mut sector = [0u8; 512];
    sector[100] = 7;
    assert_eq!(StoredFloor::of(Some(&sector)), StoredFloor::Unset, "the account record beside it does not count");
    sector[..17].copy_from_slice(&topo_floor_encode(5));
    assert_eq!(StoredFloor::of(Some(&sector)), StoredFloor::At(5));
    for byte in 0..17 {
        let mut torn = sector;
        torn[byte] ^= 1;
        assert_eq!(StoredFloor::of(Some(&torn)), StoredFloor::Unreadable, "byte {byte}");
    }
    assert_eq!(StoredFloor::of(Some(&sector[..16])), StoredFloor::Unreadable);
    assert_eq!(StoredFloor::of(None), StoredFloor::Unreadable, "a read that failed");
}

/// Above General an unknown floor admits no counter; in General it is 0. Canary `topo-floor-unreadable-canary`: 0 in both.
#[test]
fn unreadable_floor_refuses_every_counter() {
    for (counter, stored) in [1, 9, u64::MAX].into_iter().flat_map(|c| [(c, StoredFloor::Unreadable), (c, StoredFloor::Unset)]) {
        let (caps, sched) = emitted_bound(&builtin(), Some(DEV), Some(counter));
        assert_eq!(load(&caps, &sched, &ctx(stored.judged_by(true))), Err(SignedRefusal::FloorUnreadable), "{stored:?} counter {counter}");
        assert_eq!(load(&caps, &sched, &ctx(stored.judged_by(false))), Ok(Some(counter)));
    }
    let (caps, sched) = emitted(&builtin());
    let unprov = DeviceContext { device_id: None, ..ctx(FLOOR_UNKNOWN) };
    assert_eq!(load(&caps, &sched, &unprov), Err(SignedRefusal::Unprovisioned), "no device id is said first");
}

#[test]
fn known_floor_ignores_the_policy() {
    for refuse in [false, true] {
        assert_eq!(StoredFloor::At(0).judged_by(refuse), 0, "what provisioning writes");
        assert_eq!(StoredFloor::At(4).judged_by(refuse), 4);
    }
}

/// The stored floor as the device holds it between boots, and the two moves a boot makes on it.
struct Volume {
    floor: u64,
    pending: PendingFloor,
}

impl Volume {
    fn boot(&mut self, counter: u64) -> Result<Option<u64>, SignedRefusal> {
        let (caps, sched) = emitted_bound(&builtin(), Some(DEV), Some(counter));
        let admitted = load(&caps, &sched, &ctx(self.floor))?;
        if let Some(c) = admitted {
            match self.pending.admit(self.floor, c, true) {
                FloorStep::Raise(c) => self.floor = c,
                FloorStep::Hold(_) | FloorStep::Keep => {}
            }
        }
        Ok(admitted)
    }

    fn boot_good(&mut self) {
        if let Some(c) = self.pending.commit(self.floor) {
            self.floor = c;
        }
    }
}

/// A topology that never reaches boot-good leaves the floor where it was: the previous topology still loads on
/// the next boot, and one older than the stored floor stays refused through the whole window.
///
/// **Canary.** `topo-floor-early-canary`: the floor rises at admission.
#[test]
fn floor_holds_until_boot_good() {
    let mut v = Volume { floor: 2, pending: PendingFloor::new() };
    assert_eq!(v.boot(4), Ok(Some(4)));
    assert_eq!(v.floor, 2, "the floor rose before boot-good");
    assert_eq!(v.boot(2), Ok(Some(2)), "the previous topology no longer loads after a boot that was never confirmed");
    assert_eq!(v.boot(1), Err(SignedRefusal::Replay { counter: 1, floor: 2 }), "a topology below the stored floor was accepted");
    assert_eq!(v.floor, 2);
}

/// Boot-good raises the floor to the counter admitted, once; after it the older topology is a replay.
#[test]
fn boot_good_raises_admitted_counter() {
    let mut v = Volume { floor: 1, pending: PendingFloor::new() };
    assert_eq!(v.boot(3), Ok(Some(3)));
    v.boot_good();
    assert_eq!(v.floor, 3);
    assert_eq!(v.boot(2), Err(SignedRefusal::Replay { counter: 2, floor: 3 }));
    v.boot_good();
    assert_eq!(v.floor, 3, "a second boot-good raised it again");
}

/// The commit never lowers the floor: a floor that moved past the held counter stays where it is, and a
/// commit with nothing held (a refused boot-good never calls it) changes nothing.
///
/// **Canary.** Make `commit` return the held counter whatever the stored floor is: the first assertion fails.
#[test]
fn commit_never_lowers_floor() {
    let p = PendingFloor::new();
    assert_eq!(p.admit(1, 3, true), FloorStep::Hold(3));
    assert_eq!(p.commit(5), None);
    assert_eq!(p.commit(1), None, "a commit took a counter it had already taken");
    assert_eq!(p.admit(1, 3, true), FloorStep::Hold(3));
    assert_eq!(p.commit(1), Some(3));
}

/// The held counter keeps all 64 bits, and a second admission before boot-good replaces it.
#[test]
fn held_counter_keeps_high_word() {
    let p = PendingFloor::new();
    let wide = (7u64 << 32) | 5;
    assert_eq!(p.admit(1, wide - 1, true), FloorStep::Hold(wide - 1));
    assert_eq!(p.admit(1, wide, true), FloorStep::Hold(wide));
    assert_eq!(p.commit(u64::from(u32::MAX)), Some(wide));
    assert_eq!(p.commit(0), None);
}

/// A counter not above the floor raises nothing and holds nothing; without a boot-good path the floor rises at
/// admission, as it did before.
#[test]
fn no_confirmation_raises_at_admission() {
    let p = PendingFloor::new();
    assert_eq!(p.admit(4, 4, true), FloorStep::Keep);
    assert_eq!(p.admit(4, 2, false), FloorStep::Keep);
    assert_eq!(p.commit(4), None);
    assert_eq!(p.admit(4, 6, false), FloorStep::Raise(6));
    assert_eq!(p.commit(4), None, "an unconfirmed boot held a counter that had already been raised");
}

// REQ-015
#[test]
fn the_source_policy_table() {
    let bad = SignedRefusal::Signature(SignedFile::Caps, VerifyError::InvalidSignature);
    let fb = SourcePolicy::SignedOrBuiltin { invalid_halts: false };
    let hb = SourcePolicy::SignedOrBuiltin { invalid_halts: true };
    let rq = SourcePolicy::SignedRequired;
    let b = SourcePolicy::Builtin;
    for c in [Candidate::Absent, Candidate::Valid, Candidate::Refused(bad)] {
        assert_eq!(decide(b, c), SourceAction::Builtin);
    }
    assert_eq!(decide(fb, Candidate::Valid), SourceAction::Signed);
    assert_eq!(decide(fb, Candidate::Absent), SourceAction::FallbackMissing);
    assert_eq!(decide(fb, Candidate::Refused(bad)), SourceAction::FallbackInvalid(bad));
    assert_eq!(decide(hb, Candidate::Valid), SourceAction::Signed);
    assert_eq!(decide(hb, Candidate::Absent), SourceAction::FallbackMissing);
    assert_eq!(decide(hb, Candidate::Refused(bad)), SourceAction::HaltInvalid(bad));
    assert_eq!(decide(rq, Candidate::Valid), SourceAction::Signed);
    assert_eq!(decide(rq, Candidate::Absent), SourceAction::HaltMissing);
    assert_eq!(decide(rq, Candidate::Refused(bad)), SourceAction::HaltInvalid(bad));
}

#[test]
fn refusal_codes_name_the_step_and_the_file() {
    assert_eq!(SignedRefusal::Incomplete { present: 0b101 }.code(), 0x1000_0005);
    assert_eq!(SignedRefusal::TooLarge(SignedFile::Sched).code(), 0x2200_0000);
    assert_eq!(SignedRefusal::Signature(SignedFile::Caps, VerifyError::InvalidSignature).code(), 0x3100_0000);
    assert_eq!(SignedRefusal::HugeLeaves.code(), 0x6000_0000);
    assert_eq!(SignedRefusal::SchedHashMismatch.code(), 0x7200_0000);
    assert_eq!(SignedRefusal::WrongDevice.code(), 0x8100_0000);
    assert_eq!(SignedRefusal::Replay { counter: 1, floor: 2 }.code(), 0x9100_0001);
    assert_eq!(SignedRefusal::Replay { counter: u64::MAX, floor: 2 }.code(), 0x91FF_FFFF);
    assert_eq!(SignedRefusal::Unbound { missing: UNBOUND_DEVICE }.code(), 0xA100_0001);
    assert_eq!(SignedRefusal::Unprovisioned.code(), 0xB000_0000);
    assert_eq!(SignedRefusal::Partition { row: 2, why: 4 }.code(), 0xC100_0204);
    assert_eq!(SignedRefusal::BootVolume.code(), 0xD100_0000);
    assert_eq!(SignedRefusal::DeviceTree.code(), 0xE100_0000);
    assert_eq!(SignedRefusal::FloorUnreadable.code(), 0xF000_0000);
}

/// A makefile or Kconfig text without its comment lines and white space.
fn recipe_text(s: &str) -> String {
    s.lines().filter(|l| !l.trim_start().starts_with('#')).flat_map(str::chars).filter(|c| !c.is_whitespace()).collect()
}

fn system_volume_recipe(system: &str) -> &str {
    let start = system.find("definesystem_volume_recipe").expect("the system volume recipe");
    &system[start..start + system[start..].find("endef").unwrap()]
}

/// From Separation up a QEMU image halts without the signed set, so `make build` puts the set on its system volume,
/// bound to it and signed with TOPO_PRIV; below, QEMU keeps signed-or-built-in and the volume carries a set only for its packages
/// (tests/host/gate-tools-tests/test_package_disk.py). The boots are the rows "aarch64 topology: Separation signed set" and "... altered halts".
///
/// Mutants `qemu-separation-not-required`, `system-volume-unsigned`.
#[test]
fn separation_gets_signed_set() {
    let kconfig = recipe_text(include_str!("../../../../crates/core/topology/Kconfig.topology"));
    assert!(kconfig.contains(
        "defaultTOPOLOGY_SOURCE_SIGNED_REQUIREDif!BOARD_QEMU||SECURITY_SEPARATION_STATIC||SECURITY_CONFIDENTIALdefaultTOPOLOGY_SOURCE_SIGNED_OR_BUILTIN"
    ));
    let system = recipe_text(include_str!("../../../../mk/system.mk"));
    let recipe = system_volume_recipe(&system);
    assert!(recipe.contains("$(if$(calltopo_signed,$(SYSTEM_KCONFIG_$(SYS_ISA))),$(calltopo_bind,$(SYS_ISA),$(SYSTEM_KCONFIG_$(SYS_ISA)),"));
    assert!(recipe.contains(",$@,$(if$(system_on_qemu),$(TOPO_PRIV),"));
    assert!(system.contains("topo_required=$(shellgrep-qsx'CONFIG_TOPOLOGY_SOURCE_SIGNED_REQUIRED=y''$(1)'&&echoy)"));
}

/// The TEST key signs nothing on the system volume of a machine that is not QEMU's: the recipe asks for the machine's own key
/// before it writes a byte and signs CONFIG.INI, the model files and the set with that key, and no slot image is made.
/// `gen_config_sig.py` refuses the TEST key by its bytes and lets it sign for QEMU (tools/sign/test_sign_topology_size.py).
///
/// Mutants `system-volume-key-unasked`, `system-volume-test-set`, `system-volume-test-config`, `system-volume-test-models`,
/// `slot-image-test-key`, `topo-bind-board-unsaid`.
#[test]
fn test_key_is_qemu_only() {
    let system = recipe_text(include_str!("../../../../mk/system.mk"));
    assert!(system.contains("system_on_qemu=$(shellgrep-qsx'CONFIG_BOARD_QEMU=y''$(SYSTEM_KCONFIG_$(SYS_ISA))'&&echoy)"));
    assert!(system.contains("system_models=$(if$(system_on_qemu),$(OUT_BUILD),$(BOARD_DIR))"));
    let recipe = system_volume_recipe(&system);
    assert!(system.contains("definesystem_board_models$(if$(system_on_qemu),,$(callrequire_board_priv,DISK))"));
    let volumes = system.matches("$(system_volume_recipe)").count();
    assert_eq!(system.matches("$(system_board_models)$(system_volume_recipe)").count(), volumes, "every volume asks for the key first");
    assert_eq!(volumes, 3);
    assert!(recipe.contains("$(if$(system_on_qemu),$(TOPO_PRIV),$(BOARD_SIGN_PRIV))"), "the set");
    assert!(recipe.contains(".tmp_config.sig,$(if$(system_on_qemu),,$(BOARD_SIGN_PRIV)),$(SYSTEM_KCONFIG_$(SYS_ISA)))"), "CONFIG.INI");
    assert!(recipe.contains("$(system_models)/behavior.mbl::BEHAVIOR.MBL") && recipe.contains("$(system_models)/policy.sig::POLICY.SIG"));

    let vars = recipe_text(include_str!("../../../../mk/vars.mk"));
    let slot = vars.split("secboot_dev=").nth(1).expect("secboot_dev");
    assert!(slot[..slot.find("echoy)").unwrap()].contains("grep-qsx'CONFIG_BOARD_QEMU=y''$(1)'&&"), "the slot image");
    assert!(vars.contains(r#"$(BOARD_KEYCHECK)pair"$(BOARD_SIGN_PRIV)""$(BOARD_TOPOLOGY_KEY)"tools/keys/test_priv.bintools/keys/test_pub.bin"#));

    let images = recipe_text(include_str!("../../../../mk/images.mk"));
    assert!(images.contains("$(4)/CAPS.TOM--kconfig$(4).kconfig$(if$(BOARD_DEV),--allow-test)--priv"), "every signed volume names its board");
    assert!(images.contains("$(if$(4),--kconfig$(4))--out$(2)"));
}
