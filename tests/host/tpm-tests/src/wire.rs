// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Transcript of `kernel/src/boot/tpm.rs` over every transport: the bytes on the wire, and what the kernel does with the answers.
//! Finding the TPM, the clock and the SPI hold are kernel boot code, not these tests.

use crate::fake::*;
use crate::*;
use azos_crypto::entropy::{Pool, SEED_BYTES};
use azos_tpm::tpm::{StartupType, FLOOR_INDEX};
use azos_tpm::Error;
use std::cell::RefCell;
use std::sync::Mutex;

#[path = "../../../../crates/core/ota/src/floor.rs"]
mod floor;

const AUTH_AREA_EMPTY: &str = "00 00 00 09 40 00 00 09 00 00 01 00 00";
const SESSION_RSP_TAIL: &str = "00 00 00 00 00 00 01 00 00";
/// The first PCR of the boot measurements (Kconfig `TPM_PCR_BASE`'s default).
const PCR_BASE: u8 = 8;

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(" ")
}

fn seed_bytes() -> Vec<u8> {
    (0..SEED_BYTES as u8).map(|i| 0xC0 ^ i.wrapping_mul(7)).collect()
}

fn get_random_cmd(n: u8) -> String {
    format!("80 01 00 00 00 0C 00 00 01 7B 00 {n:02X}")
}

fn get_random_rsp(bytes: &[u8]) -> String {
    format!("80 01 00 00 00 {:02X} 00 00 00 00 00 {:02X} {}", 12 + bytes.len(), bytes.len(), hexs(bytes))
}

pub(crate) fn event_cmd(pcr: u8, digest: &[u8; 32]) -> String {
    format!("80 02 00 00 00 3D 00 00 01 3C 00 00 00 {pcr:02X} {AUTH_AREA_EMPTY} 00 20 {}", hexs(digest))
}

pub(crate) fn event_rsp(digest: &[u8; 32]) -> String {
    // SHA-1 followed by SHA-256, with the password session after parameterSize bytes.
    format!("80 02 00 00 00 4F 00 00 00 00 00 00 00 3C 00 00 00 02 00 04 {} 00 0B {} 00 00 01 00 00",
            "ab ".repeat(20), hexs(&azos_crypto::sha256::sha256(digest)))
}

fn ok_rsp() -> String {
    format!("80 02 00 00 00 13 00 00 00 00 {SESSION_RSP_TAIL}")
}

/// The three digests of the boot, as the kernel derives them.
fn stage_digests() -> [[u8; 32]; 3] {
    [
        azos_crypto::sha256::sha256(b"kernel image"),
        azos_crypto::sha256::sha256(b"CONFIG.INI as accepted"),
        azos_crypto::sha256::sha256(b"azos:topology:builtin"),
    ]
}

/// The password of the earlier floor definition, for the driver's password commands under test.
fn floor_auth() -> [u8; 32] {
    azos_crypto::sha256::sha256(b"scripted floor password")
}

/// Password session on a floor index (a 32-byte password); `body` follows the authorization area.
fn nv_cmd(cc: &str, tail_len: usize, body: &str) -> String {
    let auth = floor_auth();
    // Header 10, two handles 8, area size 4 + the area (handle 4, nonce 2, attributes 1, hmac 2 + 32), then the parameters.
    let size = 10 + 8 + 4 + (4 + 2 + 1 + 2 + 32) + tail_len;
    format!(
        "80 02 00 00 00 {size:02X} 00 00 01 {cc} 01 50 00 01 01 50 00 01 00 00 00 29 40 00 00 09 00 00 01 00 20 {} {body}",
        hexs(&auth)
    )
}

fn nv_read4() -> String {
    nv_cmd("4E", 4, "00 08 00 00")
}

/// The `NV_SetBits` that raises the floor to `n`: bit `n - 1`.
fn nv_set_bits(n: u32) -> String {
    nv_cmd("35", 8, &hexs(&(1u64 << (n - 1)).to_be_bytes()))
}

/// The `NV_Read` reply of a bit field whose highest bit is `n - 1`.
fn nv_read_rsp(n: u32) -> String {
    let v = if n == 0 { 0 } else { 1u64 << (n - 1) };
    format!("80 02 00 00 00 1D 00 00 00 00 00 00 00 0A 00 08 {} 00 00 01 00 00", hexs(&v.to_be_bytes()))
}

fn nv_define_floor() -> String {
    let auth = floor_auth();
    format!(
        "80 02 00 00 00 4D 00 00 01 2A 40 00 00 01 {AUTH_AREA_EMPTY} 00 20 {} 00 0E 01 50 00 01 00 0B 02 04 00 24 00 00 00 08",
        hexs(&auth)
    )
}

#[test]
fn nv_builders_agree_with_driver() {
    // The only hand-made bytes in the transcript, pinned to the driver's encoding so a typo cannot pass a floor test.
    let (mut t, r) = rig(Kind::Direct, 0);
    r.dev.borrow_mut().expect(&nv_read4(), &nv_read_rsp(0x2A));
    assert_eq!(t.floor_read(FLOOR_INDEX, &floor_auth()), Ok(0x2A));
    r.dev.borrow_mut().expect(&nv_set_bits(0x2B), &ok_rsp());
    t.nv_set_bits(FLOOR_INDEX, &floor_auth(), 1 << 0x2A).unwrap();
    r.dev.borrow_mut().expect(&nv_define_floor(), &ok_rsp());
    t.nv_define(&[], FLOOR_INDEX, azos_tpm::tpm::FLOOR_ATTRS, 8, &floor_auth()).unwrap();
    r.assert_clean();
}

#[test]
fn boot_session_steps_in_order() {
    let seed = seed_bytes();
    let digests = stage_digests();
    for k in ALL {
        let (mut t, r) = rig(k, 0);
        {
            let mut d = r.dev.borrow_mut();
            // An already-started TPM (firmware ran Startup): success.
            d.expect("80 01 00 00 00 0C 00 00 01 44 00 00", "80 01 00 00 00 0A 00 00 01 00");
            d.expect(&get_random_cmd(32), &get_random_rsp(&seed[..32]));
            d.expect(&get_random_cmd(16), &get_random_rsp(&seed[32..]));
            for (i, dg) in digests.iter().enumerate() {
                d.expect(&event_cmd(PCR_BASE + i as u8, dg), &event_rsp(dg));
            }
        }
        t.startup(StartupType::Clear).unwrap();
        t.limits().unwrap();
        let mut got = [0u8; SEED_BYTES];
        t.get_random(&mut got).unwrap();
        assert_eq!(&got[..], &seed[..], "the draw is the TPM's bytes, in order");
        for (i, dg) in digests.iter().enumerate() {
            t.pcr_event(PCR_BASE + i as u8, dg).unwrap();
        }
        // Every command ran, in the scripted order, and the locality is free.
        r.assert_clean();
    }
}

#[test]
fn entropy_credited_only_when_complete() {
    let seed = seed_bytes();
    // Credited: the 48 bytes are a full seed.
    let (mut t, r) = rig(Kind::Mmio, 0);
    r.dev.borrow_mut().expect(&get_random_cmd(32), &get_random_rsp(&seed[..32]));
    r.dev.borrow_mut().expect(&get_random_cmd(16), &get_random_rsp(&seed[32..]));
    let mut got = [0u8; SEED_BYTES];
    t.get_random(&mut got).unwrap();
    let mut credited = Pool::new();
    credited.mix(&got, usize::MAX);
    assert!(credited.seeded(), "48 credited TPM bytes seed the pool");
    // Mix-only: stirred in, never counted.
    let mut stirred = Pool::new();
    stirred.mix(&got, 0);
    assert!(!stirred.seeded());
    // The second command fails, so the kernel mixes nothing (only on Ok): the pool is not half-seeded.
    let (mut t, r) = rig(Kind::Mmio, 0);
    r.dev.borrow_mut().expect(&get_random_cmd(32), &get_random_rsp(&seed[..32]));
    // TPM_RC_FAILURE: not one the driver retries (TPM_RC_RETRY would be).
    r.dev.borrow_mut().expect(&get_random_cmd(16), "80 01 00 00 00 0A 00 00 01 01");
    let mut part = [0u8; SEED_BYTES];
    assert_eq!(t.get_random(&mut part), Err(Error::Tpm(0x101)));
    r.assert_clean();
    let mut p = Pool::new();
    if t.get_random(&mut part).is_ok() {
        p.mix(&part, usize::MAX);
    }
    assert!(!p.seeded());
}

#[test]
fn failed_extend_session_goes_on() {
    let digests = stage_digests();
    for k in ALL {
        let (mut t, r) = rig(k, 0);
        {
            let mut d = r.dev.borrow_mut();
            d.expect(&event_cmd(PCR_BASE, &digests[0]), &event_rsp(&digests[0]));
            // The config stage's extend is refused (locality, lockout, ...).
            d.expect(&event_cmd(PCR_BASE + 1, &digests[1]), "80 01 00 00 00 0A 00 00 09 21");
            d.expect(&event_cmd(PCR_BASE + 2, &digests[2]), &event_rsp(&digests[2]));
        }
        assert_eq!(t.pcr_event(PCR_BASE, &digests[0]), Ok(azos_crypto::sha256::sha256(&digests[0])));
        assert_eq!(t.pcr_event(PCR_BASE + 1, &digests[1]), Err(Error::Tpm(0x921)));
        assert_eq!(t.pcr_event(PCR_BASE + 2, &digests[2]), Ok(azos_crypto::sha256::sha256(&digests[2])));
        r.assert_clean();
    }
}

thread_local! {
    static RIG: RefCell<Option<(azos_tpm::tpm::Tpm<azos_tpm::tis::Tis<Dyn, FakeClock>>, Rig)>> = const { RefCell::new(None) };
}

#[test]
fn nv_installs_follow_entropy_mix() {
    let tpm = include_str!("../../../../kernel/src/boot/tpm.rs");
    let entropy = include_str!("../../../../kernel/src/boot/entropy.rs");
    let init = &tpm[tpm.find("pub(crate) fn init(").unwrap()..tpm.find("pub(crate) fn install_nv(").unwrap()];
    assert!(!init.contains("install_floor()") && !init.contains("install_seclog()"), "init reads NV before the pool is mixed");
    let install = &tpm[tpm.find("pub(crate) fn install_nv(").unwrap()..];
    assert!(install.contains("install_stop_anchor();") && install.contains("install_seclog();"));
    let mixed = entropy.find("tpm::random(").unwrap();
    let installed = entropy.find("tpm::install_nv(").unwrap();
    assert!(mixed < installed, "the NV installs run before the TPM's entropy is mixed");
}

/// The floors are read once the persisted seed had its turn, and before the volume whose records they judge.
/// **Mutant** `tpm-floors-before-seed`: red.
#[test]
fn floors_follow_the_last_seed() {
    let devices = include_str!("../../../../kernel/src/boot/devices.rs");
    let entropy = include_str!("../../../../kernel/src/boot/entropy.rs");
    let tpm = include_str!("../../../../kernel/src/boot/tpm.rs");
    let at = |what: &str| devices.find(what).unwrap_or_else(|| panic!("no {what} in the boot"));
    assert!(at("    install_entropy_seed();\n") < at("    finish_entropy_boot();\n"));
    assert!(at("    finish_entropy_boot();\n") < at("    install_floors();\n") && at("    install_floors();\n") < at("fat32_mount()"));
    let floors = entropy.split("pub(crate) fn install_floors() {").nth(1).and_then(|f| f.split("\n}\n").next()).unwrap();
    assert!(floors.find("crate::boot::tpm::install_floor();").unwrap() < floors.find("key_floor::keys_active()").unwrap());
    assert_eq!((tpm.matches("install_floor()").count(), entropy.matches("install_floor()").count()), (1, 1), "defined and called once");
}

#[test]
fn floors_need_loader_binding() {
    let tpm = include_str!("../../../../kernel/src/boot/tpm.rs");
    let floor = &tpm[tpm.find("fn install_floor(").unwrap()..tpm.find("fn chain_increment(").unwrap()];
    let gated = floor.find("if g != gate::Gate::Admit {").expect("a floor index is defined with no loader measurement bound");
    assert!(floor.find("gate::floor_gate(&binding, azos_limits::KEYSTORE_TPM_CHAIN)").unwrap() < gated);
    assert!(gated < floor.find("install_key_floors(&binding)").unwrap() && gated < floor.find("read_floor(t, FLOOR_INDEX").unwrap());
    assert!(gated < floor.find("install_floor_anchor(&binding)").unwrap());
    for password in ["nv_auth", "chain_auth", "index_auth", "Auth::Password", "Auth::Session("] {
        assert!(!tpm.contains(password), "the kernel still drives an index by a password: {password}");
    }
}

/// Every way a floor of this build can be missing goes through the policy for it, and an index that only has to be bound
/// to a new loader or kernel is not missing.
/// **Mutants** `tpm-missing-unsaid`, `tpm-floor-loss-unsaid`, `tpm-loss-policy-ignored`, `tpm-anchor-loss-unsaid`,
/// `tpm-anchor-update-refused`, `tpm-anchor-fixed-dropped`: red.
#[test]
fn lost_floors_reach_the_policy() {
    let tpm = include_str!("../../../../kernel/src/boot/tpm.rs");
    let entropy = include_str!("../../../../kernel/src/boot/entropy.rs");
    assert!(entropy.contains("crate::boot::tpm::install_nv(up);") && tpm.contains("    } else {\n        missing();\n    }"),
        "a boot with no TPM does not ask TPM_ABSENT");
    assert!(tpm.contains("if azos_limits::TPM_ABSENT_REFUSE {\n    OnLoss::RefuseUpdates") && tpm.contains("if ON_NO_TPM.without_tpm(EXPECTS_FLOOR.then_some(ON_NO_FLOOR)).apply() {"));
    assert!(tpm.contains("if azos_limits::OTA_FLOOR_UNREADABLE_REFUSE { OnLoss::RefuseUpdates }"));
    let lost = &tpm[tpm.find("fn floor_unreadable(").unwrap()..tpm.find("pub(crate) fn install_nv(").unwrap()];
    assert!(lost.contains("ON_NO_FLOOR.apply()"));
    let installs = &tpm[tpm.find("fn install_key_floors(").unwrap()..tpm.find("fn chain_increment(").unwrap()];
    let errors = installs.matches("Some(Err(e)) =>").count();
    let renew = &installs[installs.find("fn anchor_renew(").unwrap()..installs.find("fn install_floor_anchor(").unwrap()];
    assert!(renew.contains("anchor_frozen(e);") && !renew.contains("floor_unreadable("), "an update of the kernel ends updates");
    assert_eq!((errors, installs.matches("floor_unreadable(").count()), (5, 6),
        "each other error, an anchor that stops answering, and a declared chain that is not there");
    let anchor = &installs[installs.find("fn install_floor_anchor(").unwrap()..installs.find("fn install_floor(").unwrap()];
    assert!(anchor.contains("Some(Err(e)) => floor_unreadable(FLOOR_ANCHOR_INDEX, e),"));
    assert_eq!((anchor.matches("Some(Ok(").count(), anchor.matches("floor_anchor::install(&ANCHOR);").count()), (1, 1),
        "an index that reads vouches for its floors, one that cannot be deleted too");
    assert_eq!(installs.matches("Some(Err(").count(), errors, "no error is told apart and dropped");
}

#[test]
fn seclog_indexes_say_why_unused() {
    let tpm = include_str!("../../../../kernel/src/boot/tpm.rs");
    let seclog = &tpm[tpm.find("fn install_seclog(").unwrap()..];
    for why in ["Why::Unmeasured => Reason::Unmeasured", "Why::BindingChanged => Reason::BindingChanged",
        "Why::IndexUnusable => Reason::IndexUnusable", "Why::ReadFailed => Reason::ReadFailed"] {
        assert!(seclog.contains(why), "{why} is not carried over");
    }
    assert!(seclog.contains("gate::root_gate(") && seclog.find("root_gate(").unwrap() < seclog.find("binding.provision(").unwrap());
    assert!(seclog.contains("gate::seclog_why(&e, rebound)"), "the reason is not the tested mapping");
    assert!(seclog.contains("{ Guard::SeclogAdvisory } else { Guard::SeclogRefused }"));
}

#[test]
fn measured_stages_run_in_session() {
    let tpm = include_str!("../../../../kernel/src/boot/tpm.rs");
    let extend = &tpm[tpm.find("fn extend(").unwrap()..tpm.find("fn be64(").unwrap()];
    assert!(extend.contains("sealed(t, \"measure\""), "the stages are not measured through the session helper");
    assert!(!extend.contains("with_nv") && !["t.pcr_event", "t.pcr_extend", "t.pcr_image_id"].iter().any(|c| extend.contains(c)), "a stage is measured over the password transcript");
}

#[test]
fn stages_close_after_the_root() {
    let keys = include_str!("../../../../kernel/src/boot/keys.rs");
    assert!(keys.find("tpm::install_keystore_root()").unwrap() < keys.find("measure::finish()").unwrap());
    let measure = include_str!("../../../../kernel/src/boot/measure.rs");
    assert!(measure[measure.find("fn finish(").unwrap()..].contains("tpm::close_stages();"));
    let tpm = include_str!("../../../../kernel/src/boot/tpm.rs");
    let close = &tpm[tpm.find("fn close_stages(").unwrap()..tpm.find("fn hex_bytes").unwrap()];
    assert!(close.find("bound_mask() & 1 << pcr != 0").unwrap() < close.find("measure::SEPARATOR").unwrap(), "a PCR the floors need is closed");
}

#[test]
fn stage_pcr_is_read_back() {
    let tpm = include_str!("../../../../kernel/src/boot/tpm.rs");
    let extend = &tpm[tpm.find("fn extend(").unwrap()..tpm.find("struct Hex").unwrap()];
    let printed = extend.find("PCR{} read-back {}").expect("no read-back line");
    assert!(extend[..printed].contains("t.pcr_read(pcr)"), "the line prints something other than the PCR");
    assert!(extend.find("PCR{} <- {} {}").unwrap() < printed, "the read-back precedes the measurement line");
}

/// The release check sees the log only when it replayed, and its strictness is the Kconfig option.
#[test]
fn release_checks_replayed_boot_code() {
    let tpm = include_str!("../../../../kernel/src/boot/tpm.rs");
    let log = &tpm[tpm.find("fn firmware_log(").unwrap()..tpm.find("pub(crate) fn install_nv(").unwrap()];
    let replayed = log.find("Ok((None, r)) => {").unwrap();
    let stored = log.find("*FIRMWARE_LOG.lock() = Some(r);").expect("the replayed log is not kept");
    assert!(replayed < stored && stored < log.find("Ok((Some(pcr), _)) => {").unwrap(), "a log that does not replay is kept");
    assert_eq!(log.matches("FIRMWARE_LOG.").count(), 1);
    let release = &tpm[tpm.find("fn release(").unwrap()..tpm.find("fn bound_mask(").unwrap()];
    assert!(release.contains("BootCode::Logged(r.boot_code())"), "the release does not get the logged boot code");
    assert!(release.contains("let strict = azos_limits::KEYSTORE_TPM_BOOT_CODE;"));
    assert!(release.contains("&ap, source, boot_code, strict)"), "the check is not passed to Release::verify");
}

#[test]
fn entropy_credit_follows_the_tpm() {
    let tpm = include_str!("../../../../kernel/src/boot/tpm.rs");
    let entropy = include_str!("../../../../kernel/src/boot/entropy.rs");
    let credit = &tpm[tpm.find("pub(crate) fn credit(").expect("no per-TPM credit")..tpm.find("const KERNEL_SOURCES").unwrap()];
    assert!(credit.contains("t.transport().bus()"), "the credit does not ask the transport where the TPM is");
    assert!(credit.contains("CpuCredit::Credit if !bus.credits(trusted) => CpuCredit::MixOnly"), "a TPM on a board bus keeps its credit");
    assert!(credit.contains("azos_limits::TPM_BUS_TRUSTED"));
    let used = entropy.find("tpm::credit()").expect("the entropy step reads the configured credit, not the TPM's");
    assert!(entropy.find("tpm::init(dtb_ptr)").unwrap() < used, "the credit is read before a TPM is found");
    assert!(!entropy.contains("let credit = crate::boot::tpm::CREDIT"));
    let bus = &tpm[tpm.find("fn bus(&self) -> azos_tpm::Bus").expect("Iface does not forward the bus")..];
    assert!(bus[..bus.find("\n    }\n").unwrap()].contains("Iface::Crb(c) => c.bus()"));
}

#[test]
fn kernel_stage_judge_discriminates() {
    let status = std::process::Command::new("python3").args(["-B", "test_judge_kernel_stage.py"]).status().unwrap();
    assert!(status.success());
}

#[test]
fn release_signer_discriminates() {
    let status = std::process::Command::new("python3").args(["-B", "check_release_signer.py"]).status().unwrap();
    assert!(status.success());
}

#[test]
fn malformed_pin_leaves_tpm_unused() {
    let tpm = include_str!("../../../../kernel/src/boot/tpm.rs");
    let init = &tpm[tpm.find("pub(crate) fn init(").unwrap()..tpm.find("pub(crate) fn install_nv(").unwrap()];
    let parse = &init[init.find("hex_bytes::<32>(pin)").expect("the pin is never parsed")..];
    let refused = &parse[..parse.find("};").unwrap()];
    assert!(refused.contains("TPM not used") && refused.contains("return false;"), "a malformed pin does not stop the TPM");
}

#[test]
fn configured_ek_is_pinned() {
    let tpm = include_str!("../../../../kernel/src/boot/tpm.rs");
    let init = &tpm[tpm.find("pub(crate) fn init(").unwrap()..tpm.find("pub(crate) fn install_nv(").unwrap()];
    let pinned = init.find("tpm.pin_salt_ek(name)").expect("init never pins the endorsement key");
    assert!(init.find("KEYSTORE_TPM_EK_NAME").unwrap() < pinned);
    assert!(pinned < init.find("*TPM.lock() = Some(tpm)").unwrap(), "the TPM is published before it is pinned");
}

/// The password `floor_raise` of the driver against this thread's scripted TPM: what `ota::floor` asks of a backend.
fn raise_on_tpm(to: u32) -> Option<u32> {
    RIG.with(|c| {
        let mut g = c.borrow_mut();
        let (t, _) = g.as_mut()?;
        t.floor_raise(FLOOR_INDEX, &floor_auth(), to).ok()
    })
}

static BACKEND: floor::Backend = floor::Backend { raise: raise_on_tpm };
/// `floor` keeps its state in statics: one test at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn script(f: impl FnOnce(&mut Dev)) {
    RIG.with(|c| f(&mut *c.borrow().as_ref().unwrap().1.dev.borrow_mut()));
}

fn clean() {
    RIG.with(|c| c.borrow().as_ref().unwrap().1.assert_clean());
}

/// A floor nothing raises (no A/B slots, so no confirmed boot) is not one to trust: an older signed blob would pass a floor stuck at its provisioned value.
/// With the slots it is the lifted floor.
#[test]
fn slotless_backend_floor_untrusted() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for k in ALL {
        let (t, r) = rig(k, 0);
        RIG.with(|c| *c.borrow_mut() = Some((t, r)));
        floor::install(&BACKEND, 0x2A);
        assert_eq!(floor::trusted(0x10, false), None);
        assert_eq!(floor::trusted(0x10, true), Some(0x2A));
        assert_eq!(floor::trusted(0x40, true), Some(0x40));
        clean();
    }
}

#[test]
fn ota_floor_only_raised_upward() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for k in ALL {
        let (t, r) = rig(k, 0);
        RIG.with(|c| *c.borrow_mut() = Some((t, r)));
        // Installed with what the boot read: 0x2A.
        floor::install(&BACKEND, 0x2A);
        let fails0 = floor::raise_failures();
        // The read side never touches the TPM; BOOTMETA's lower or higher
        // floor is lifted to the TPM's, never lowered by it.
        assert_eq!(floor::lift(0), 0x2A);
        assert_eq!(floor::lift(0x10), 0x2A);
        assert_eq!(floor::lift(0x40), 0x40);
        // At or below the known floor nothing is sent (empty script; an unexpected command is a violation).
        floor::commit(0x2A);
        floor::commit(1);
        floor::commit(0);
        clean();
        // One above: read, then write.
        script(|d| {
            d.expect(&nv_read4(), &nv_read_rsp(0x2A));
            d.expect(&nv_set_bits(0x2B), &ok_rsp());
        });
        floor::commit(0x2B);
        clean();
        assert_eq!(floor::lift(0), 0x2B);
        // The same again: known, so silent.
        floor::commit(0x2B);
        clean();
        // Stale cache (the index is already 0x30): read first, write nothing, cache catches up. The index is never lowered.
        script(|d| d.expect(&nv_read4(), &nv_read_rsp(0x30)));
        floor::commit(0x2C);
        clean();
        assert_eq!(floor::lift(0), 0x30);
        assert_eq!(floor::raise_failures(), fails0);
    }
}

#[test]
fn ota_floor_failed_raise_retried() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (t, r) = rig(Kind::Spi(3), 0);
    RIG.with(|c| *c.borrow_mut() = Some((t, r)));
    floor::install(&BACKEND, 0x05);
    let fails0 = floor::raise_failures();
    // The TPM refuses the read (lockout): the raise fails, the known floor stays, the failure is counted.
    script(|d| d.expect(&nv_read4(), "80 01 00 00 00 0A 00 00 09 21"));
    floor::commit(0x06);
    clean();
    assert_eq!(floor::raise_failures(), fails0 + 1);
    assert_eq!(floor::lift(0), 0x05);
    // BOOTMETA's own 0x06 is what holds meanwhile (lift takes the higher).
    assert_eq!(floor::lift(0x06), 0x06);
    script(|d| {
        d.expect(&nv_read4(), &nv_read_rsp(0x05));
        d.expect(&nv_set_bits(0x06), &ok_rsp());
    });
    floor::commit(0x06);
    clean();
    assert_eq!(floor::lift(0), 0x06);
    assert_eq!(floor::raise_failures(), fails0 + 1);
}

/// A flattened device tree, built the way `dtc` lays it out.
struct Fdt {
    st: Vec<u8>,
    strings: Vec<u8>,
}

impl Fdt {
    fn new() -> Fdt {
        Fdt { st: Vec::new(), strings: Vec::new() }
    }
    fn pad(&mut self) {
        while self.st.len() % 4 != 0 {
            self.st.push(0);
        }
    }
    fn begin(&mut self, name: &str) -> &mut Self {
        self.st.extend(1u32.to_be_bytes());
        self.st.extend(name.as_bytes());
        self.st.push(0);
        self.pad();
        self
    }
    fn end(&mut self) -> &mut Self {
        self.st.extend(2u32.to_be_bytes());
        self
    }
    fn prop(&mut self, name: &str, val: &[u8]) -> &mut Self {
        let off = self.strings.len() as u32;
        self.strings.extend(name.as_bytes());
        self.strings.push(0);
        self.st.extend(3u32.to_be_bytes());
        self.st.extend((val.len() as u32).to_be_bytes());
        self.st.extend(off.to_be_bytes());
        self.st.extend(val);
        self.pad();
        self
    }
    fn cells(&mut self, name: &str, v: &[u32]) -> &mut Self {
        let b: Vec<u8> = v.iter().flat_map(|x| x.to_be_bytes()).collect();
        self.prop(name, &b)
    }
    fn finish(mut self) -> Vec<u8> {
        self.st.extend(9u32.to_be_bytes());
        let (off_struct, rsv) = (40u32 + 16, 40u32);
        let off_strings = off_struct + self.st.len() as u32;
        let total = off_strings + self.strings.len() as u32;
        let mut b = Vec::new();
        for w in [0xd00d_feed, total, off_struct, off_strings, rsv, 17, 16, 0, self.strings.len() as u32, self.st.len() as u32] {
            b.extend(w.to_be_bytes());
        }
        b.extend([0u8; 16]);
        b.extend(&self.st);
        b.extend(&self.strings);
        b
    }
}

fn tpm_node(f: &mut Fdt, name: &str, status: Option<&str>, cs: Option<u32>, hz: Option<u32>) {
    f.begin(name);
    f.prop("compatible", b"infineon,slb9670\0tcg,tpm_tis-spi\0");
    if let Some(c) = cs {
        f.cells("reg", &[c]);
    }
    if let Some(h) = hz {
        f.cells("spi-max-frequency", &[h]);
    }
    if let Some(s) = status {
        f.prop("status", format!("{s}\0").as_bytes());
    }
    f.end();
}

/// `/ { soc { spi@10060000 { <children> } } }`: the controller's window through the soc `ranges`, children by chip select.
fn tree(spi_status: Option<&str>, children: impl FnOnce(&mut Fdt)) -> Vec<u8> {
    let mut f = Fdt::new();
    f.begin("");
    f.cells("#address-cells", &[2]).cells("#size-cells", &[2]);
    f.begin("soc");
    f.cells("#address-cells", &[1]).cells("#size-cells", &[1]).prop("ranges", &[]);
    f.begin("spi@10060000");
    f.cells("reg", &[0x1006_0000, 0x1000]);
    f.cells("#address-cells", &[1]).cells("#size-cells", &[0]);
    f.prop("compatible", b"arm,pl022\0");
    if let Some(s) = spi_status {
        f.prop("status", format!("{s}\0").as_bytes());
    }
    children(&mut f);
    f.end().end().end();
    f.finish()
}

fn find(blob: &[u8]) -> Option<azos_dtb::DtSpiSlave> {
    // SAFETY: `blob` is a complete tree this test built.
    unsafe { azos_dtb::dtb_spi_slave(blob.as_ptr(), b"tcg,tpm_tis-spi") }
}

#[test]
fn dt_node_cs_and_clock() {
    let blob = tree(None, |f| tpm_node(f, "tpm@1", None, Some(1), Some(10_000_000)));
    assert_eq!(find(&blob), Some(azos_dtb::DtSpiSlave { cs: 1, max_hz: 10_000_000 }));
    // No clock in the node: 0, the caller keeps the controller's.
    let blob = tree(None, |f| tpm_node(f, "tpm@0", Some("okay"), Some(0), None));
    assert_eq!(find(&blob), Some(azos_dtb::DtSpiSlave { cs: 0, max_hz: 0 }));
    // The device list skips the node (a chip select is not a window), which is why the kernel walks for it.
    let mut listed = 0;
    // SAFETY: as above.
    unsafe { azos_dtb::dtb_devices(blob.as_ptr(), &mut |d: &azos_dtb::DtDevice<'_>| {
        assert!(!d.name.starts_with(b"tpm"), "a SPI slave must not be a bus device");
        listed += 1;
    }) };
    assert!(listed >= 1, "the controller itself is listed");
}

#[test]
fn device_tree_tpm_node_refusals() {
    // Disabled node; disabled controller; no chip select; another part.
    assert_eq!(find(&tree(None, |f| tpm_node(f, "tpm@1", Some("disabled"), Some(1), None))), None);
    assert_eq!(find(&tree(Some("disabled"), |f| tpm_node(f, "tpm@1", None, Some(1), None))), None);
    assert_eq!(find(&tree(None, |f| tpm_node(f, "tpm", None, None, None))), None);
    let other = tree(None, |f| {
        f.begin("flash@0");
        f.prop("compatible", b"jedec,spi-nor\0").cells("reg", &[0]);
        f.end();
    });
    assert_eq!(find(&other), None);
    // The first enabled match wins when an earlier one is disabled.
    let two = tree(None, |f| {
        tpm_node(f, "tpm@0", Some("disabled"), Some(0), None);
        tpm_node(f, "tpm@2", None, Some(2), Some(1_000_000));
    });
    assert_eq!(find(&two), Some(azos_dtb::DtSpiSlave { cs: 2, max_hz: 1_000_000 }));
    // A truncated or foreign blob is None, not a read past the end.
    let good = tree(None, |f| tpm_node(f, "tpm@1", None, Some(1), None));
    let mut cut = good.clone();
    let total = cut.len() as u32 - 8;
    cut[4..8].copy_from_slice(&total.to_be_bytes());
    cut.truncate(total as usize);
    assert_eq!(find(&cut), None);
    assert_eq!(find(&[0u8; 64]), None);
}

fn packet(tag: &str, code: u32, body: &str) -> String {
    let len = (10 + body.split_whitespace().count()) as u32;
    format!("{tag} {} {} {body}", hexs(&len.to_be_bytes()), hexs(&code.to_be_bytes()))
}

#[test]
fn signed_policy_authorizes_nv_command() {
    use azos_tpm::{policy, tpm::Auth};

    let (mut t, r) = rig(Kind::Direct, 0);
    let index = policy::floor_names(&policy::key_name(&[0x21; 64]), true)[0];
    let cp_hash = policy::set_bits_cp_hash(&index, 8);
    let stage = policy::stage(8, &[0x18; 32]).unwrap();
    let branches = [policy::cp_branch(&stage, &cp_hash), [0xa2; 32]];
    let approve = policy::or(&branches);
    let hash = hexs(&policy::approval_hash(&approve));
    let name = policy::key_name(&[0x21; 64]);
    let key_name = hexs(&name);
    let ticket = format!("80 22 40 00 00 01 00 20 {}", "8c ".repeat(32));
    let session = "03 00 00 04";
    let key = "80 00 00 02";
    let signature = format!("00 20 {} 00 20 {}", "37 ".repeat(32), "37 ".repeat(32));
    let verify = format!("{key} 00 20 {hash} 00 18 00 0B {signature}");
    {
        let mut d = r.dev.borrow_mut();
        let mut command = |cc, body: &str, reply: &str| {
            d.expect(&packet("80 01", cc, body), &packet("80 01", 0, reply));
        };
        command(0x167, &format!("00 00 00 58 {} 40 00 00 01", hexs(&policy::key_public(&[0x21; 64]))),
                &format!("{key} 00 22 {key_name}"));
        command(0x177, &verify, "80 22 40 00 00 07 00 00");
        command(0x177, &verify, &ticket);
        command(0x165, key, "");
        command(0x176, &format!("40 00 00 07 40 00 00 07 00 10 {} 00 00 01 00 10 00 0B", "00 ".repeat(16)),
                &format!("{session} 00 10 {}", "71 ".repeat(16)));
        command(0x17f, &format!("{session} 00 00 00 00 00 01 00 0B 03 00 01 00"), "");
        command(0x16e, &format!("{session} 00 20 {}", hexs(&cp_hash)), "");
        command(0x171, &format!("{session} 00 00 00 02 00 20 {} 00 20 {}", hexs(&branches[0]), hexs(&branches[1])), "");
        command(0x16a, &format!("{session} 00 20 {} 00 16 {} 00 22 {key_name} {ticket}",
                              hexs(&approve), hexs(b"azos/keystore-root/v1\0")), "");
        d.expect(&packet("80 02", 0x135, &format!("01 50 00 01 01 50 00 01 00 00 00 09 {session} 00 00 00 00 00 00 00 00 00 00 00 00 08")),
                 &packet("80 02", 0, "00 00 00 00 00 00 00 00 00"));
    }
    let key = t.load_external(&[0x21; 64]).unwrap();
    assert!(matches!(t.verify_signature(key, &policy::approval_hash(&approve), &[0x37; 64]), Err(Error::Malformed)));
    let ticket = t.verify_signature(key, &policy::approval_hash(&approve), &[0x37; 64]).unwrap();
    t.flush(key).unwrap();
    let s = t.policy_session().unwrap();
    assert_eq!(t.policy_pcr(s, 0), Err(Error::BadArgument));
    t.policy_pcr(s, 1 << 8).unwrap();
    t.policy_cp_hash(s, &cp_hash).unwrap();
    t.policy_or(s, &branches).unwrap();
    t.policy_authorize(s, &approve, &name, &ticket).unwrap();
    assert_eq!(t.nv_set_bits_as(FLOOR_INDEX, Auth::Session(&[1]), 8), Err(Error::BadArgument));
    t.nv_set_bits_as(FLOOR_INDEX, Auth::Policy(s), 8).unwrap();
    r.assert_clean();
}

#[test]
fn floor_command_limits_precede_lock() {
    use azos_tpm::{tpm::Auth, wire as w};
    let (mut t, r) = rig(Kind::Direct, 0);
    let session = 0x0300_0004;
    let index = azos_tpm::tpm::SECRET_INDEX;
    let ok = packet("80 02", 0, "00 00 00 00 00 00 00 00 00");
    {
        let mut d = r.dev.borrow_mut();
        let body = format!("01 50 00 01 01 50 00 01 03 00 00 04 {AUTH_AREA_EMPTY} 00 08 00 00 00 00 00 00 00 0f 00 00 00 09");
        d.expect(&packet("80 02", 0x149, &body), &ok_rsp());
        d.expect(&packet("80 01", 0x16c, "03 00 00 04 00 00 01 4f"), &packet("80 01", 0, ""));
        d.expect(&packet("80 02", 0x14f, "01 50 00 02 01 50 00 02 00 00 00 09 03 00 00 04 00 00 00 00 00"), &ok);
    }
    t.policy_nv(session, FLOOR_INDEX, &[], &15u64.to_be_bytes(), 0, w::EO_UNSIGNED_LE).unwrap();
    t.policy_command_code(session, w::CC_NV_READ_LOCK).unwrap();
    assert_eq!(t.nv_lock(w::CC_NV_READ_LOCK, index, Auth::Policy(w::RS_PW)), Err(Error::BadArgument));
    t.nv_lock(w::CC_NV_READ_LOCK, index, Auth::Policy(session)).unwrap();
    r.assert_clean();
}
