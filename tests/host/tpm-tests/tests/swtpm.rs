// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Exercise the keystore and rollback policies against libtpms via swtpm's connected socket interface.
#![cfg(unix)]

#[macro_use]
#[path = "../../host_tool.rs"]
mod host_tool;

use azos_tpm::approval::{Approval, NO_EPOCH};
use azos_tpm::policy::{self, Digest, Name};
use azos_tpm::session::Ticket;
use azos_tpm::tis::{DeviceInfo, Duration};
use azos_tpm::tpm::{
    Adopted, Auth, StartupType, Tpm, FLOOR_BYTES, FLOOR_INDEX, FLOOR_POLICY_ATTRS, NV_POLICYREAD,
    NV_POLICYWRITE, NV_READ_STCLEAR, NV_WRITE_STCLEAR, SECRET_BYTES, SECRET_INDEX,
};
use azos_tpm::{wire, Error, Transport};
use ring::{digest, rand::{SecureRandom, SystemRandom}};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use std::fs::{self, DirBuilder};
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::{fs::DirBuilderExt, net::UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration as Timeout;

const KERNEL_PCR: u8 = 8;
const IMAGE: Digest = [0xa1; 32];
const EPOCH: u32 = 5;
/// The Authenticode digest of the loader the test releases sign.
const LOADER: Digest = [0x4c; 32];
/// A firmware log whose PCR 4 holds only the signed loader.
const SIGNED_BOOT: azos_tpm::root::BootCode = azos_tpm::root::BootCode::Logged(&[LOADER]);
const RELEASE_BIT: u64 = 1 << (EPOCH - 1);
const RC_AUTH_UNAVAILABLE: Error = Error::Tpm(0x12f);
const RC_POLICY: Error = Error::Tpm(0x126);
const RC_POLICY_FAIL: Error = Error::Tpm(0x99d);
const RC_POLICY_CC: Error = Error::Tpm(0x9a4);
const RC_VALUE_P1: Error = Error::Tpm(0x1c4);

const BUS_MARKER: &[u8] = b"keystore session test payload";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault { WriteMac, ReadCiphertext, Tamper(u32), Unwritten, Drop(u32), SwapEk,
    /// Power lost after this many commands that change an index; then [`Fault::Cut`].
    CutAfter(u32),
    Cut }

struct Socket {
    fault: Option<Fault>,
    stream: UnixStream,
    saw_plain_write: bool,
    saw_plain_read: bool,
    watch: Vec<u8>,
    saw_watched: bool,
    password_pcr: u32,
}

impl Transport for Socket {
    fn probe(&mut self) -> Result<DeviceInfo, Error> {
        Ok(DeviceInfo { vid: 0x1014, did: 1, rid: 0 })
    }

    fn transmit(&mut self, cmd: &[u8], rsp: &mut [u8], _: Duration) -> Result<usize, Error> {
        let contains_marker = |bytes: &[u8]| bytes.windows(BUS_MARKER.len()).any(|w| w == BUS_MARKER);
        self.saw_plain_write |= contains_marker(cmd);
        let cc = wire::Reader::new(cmd.get(6..).ok_or(Error::BadCommand)?).u32()?;
        if matches!(cc, wire::CC_PCR_EVENT | wire::CC_PCR_EXTEND) && cmd.get(18..22) == Some(&wire::RS_PW.to_be_bytes()) {
            self.password_pcr += 1;
        }
        let changes = matches!(cc, wire::CC_NV_DEFINE_SPACE | wire::CC_NV_UNDEFINE_SPACE | wire::CC_NV_SET_BITS | wire::CC_NV_EXTEND);
        match self.fault {
            Some(Fault::Cut) => return Err(Error::Bus),
            Some(Fault::CutAfter(0)) if changes => {
                self.fault = Some(Fault::Cut);
                return Err(Error::Bus);
            }
            Some(Fault::CutAfter(n)) if changes => self.fault = Some(Fault::CutAfter(n - 1)),
            _ => {}
        }
        if self.fault == Some(Fault::Drop(cc)) {
            self.fault = None;
            return forged_success(rsp);
        }
        let mut damaged;
        let cmd = if cc == wire::CC_NV_WRITE && self.fault == Some(Fault::WriteMac) {
            self.fault = None;
            let size = wire::Reader::new(cmd.get(18..).ok_or(Error::BadCommand)?).u32()? as usize;
            damaged = cmd.to_vec();
            let auth = damaged.get_mut(22..).and_then(|b| b.get_mut(..size)).ok_or(Error::Malformed)?;
            *auth.last_mut().ok_or(Error::Malformed)? ^= 1;
            &damaged
        } else {
            cmd
        };
        self.stream.write_all(cmd).map_err(|_| Error::Bus)?;
        let header = rsp.get_mut(..10).ok_or(Error::BadResponseSize)?;
        self.stream.read_exact(header).map_err(|_| Error::Bus)?;
        let size = u32::from_be_bytes(header[2..6].try_into().unwrap()) as usize;
        let body = rsp.get_mut(10..size).ok_or(Error::BadResponseSize)?;
        self.stream.read_exact(body).map_err(|_| Error::Bus)?;
        self.saw_plain_read |= contains_marker(&rsp[..size]);
        let watched = |bytes: &[u8]| !self.watch.is_empty() && bytes.windows(self.watch.len()).any(|w| w == self.watch);
        self.saw_watched |= watched(cmd) || watched(&rsp[..size]);
        if cc == wire::CC_NV_READ_PUBLIC && self.fault == Some(Fault::Unwritten) {
            self.fault = None;
            rsp[18] &= !(azos_tpm::tpm::NV_WRITTEN >> 24) as u8;
        }
        if self.fault == Some(Fault::Tamper(cc)) {
            self.fault = None;
            rsp[size - 1] ^= 1;
        }
        if cc == wire::CC_NV_READ && self.fault == Some(Fault::ReadCiphertext) {
            self.fault = None;
            let (params, _) = wire::split_sessions(wire::parse_response(&rsp[..size], wire::ST_SESSIONS)?)?;
            if wire::Reader::new(params).tpm2b()?.is_empty() {
                return Err(Error::Malformed);
            }
            rsp[16] ^= 1;
        }
        if cc == wire::CC_CREATE_PRIMARY && self.fault == Some(Fault::SwapEk) && cmd.get(10..14) == Some(&wire::RH_ENDORSEMENT.to_be_bytes()) {
            self.fault = None;
            substitute_key(&mut rsp[..size]);
        }
        Ok(size)
    }

    fn pause_us(&mut self, us: u32) {
        std::thread::sleep(Timeout::from_micros(us.into()));
    }
}

const P256_G: &str = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

// An interposer's answer to CreatePrimary: its own key, with the name that goes with it.
fn substitute_key(rsp: &mut [u8]) {
    let be16 = |rsp: &[u8], at: usize| usize::from(u16::from_be_bytes([rsp[at], rsp[at + 1]]));
    let (public, length) = (20, be16(rsp, 18));
    let end = public + length;
    let point: Vec<u8> = (0..64).map(|i| u8::from_str_radix(&P256_G[2 * i..2 * i + 2], 16).unwrap()).collect();
    rsp[end - 66..end - 34].copy_from_slice(&point[..32]);
    rsp[end - 32..end].copy_from_slice(&point[32..]);
    let mut at = end;
    at += 2 + be16(rsp, at);
    at += 2 + be16(rsp, at);
    at += 6;
    at += 2 + be16(rsp, at);
    let name = sha(&[&rsp[public..end]]);
    rsp[at + 4..at + 36].copy_from_slice(&name);
}

fn forged_success(rsp: &mut [u8]) -> Result<usize, Error> {
    let forged = [&[0x80, 0x02, 0, 0, 0, 83, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32][..], &[0; 32], &[1, 0, 32], &[0; 32]].concat();
    rsp.get_mut(..forged.len()).ok_or(Error::BadResponseSize)?.copy_from_slice(&forged);
    Ok(forged.len())
}

fn sha(parts: &[&[u8]]) -> Digest {
    let mut ctx = digest::Context::new(&digest::SHA256);
    parts.iter().for_each(|p| ctx.update(p));
    ctx.finish().as_ref().try_into().unwrap()
}

fn seeded() -> impl FnMut(&mut [u8]) -> bool {
    let rand = SystemRandom::new();
    move |bytes| rand.fill(bytes).is_ok()
}

struct Swtpm {
    tpm: Tpm<Socket>,
    child: Child,
    dir: PathBuf,
}

impl Swtpm {
    fn start(case: &str) -> Option<Self> {
        if let Err(e) = Command::new("swtpm").arg("--version").output() {
            if e.kind() == std::io::ErrorKind::NotFound
                && std::env::var("AZOS_SWTPM_SKIP_OK").as_deref() == Ok("1")
            {
                host_lacks_tool!("swtpm", None);
            }
            panic!("swtpm is required for the policy tests: {e}");
        }
        let dir = std::env::temp_dir().join(format!("azos-swtpm-{}-{case}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let (tpm, child) = Self::launch(&dir, matches!(case, "plain" | "salted"));
        Some(Self { tpm, child, dir })
    }

    fn reboot(&mut self) {
        self.tpm.shutdown(StartupType::Clear).unwrap();
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        (self.tpm, self.child) = Self::launch(&self.dir, false);
    }

    fn launch(dir: &Path, log_bus: bool) -> (Tpm<Socket>, Child) {
        let (client, server) = UnixStream::pair().unwrap();
        client.set_read_timeout(Some(Timeout::from_secs(10))).unwrap();
        client.set_write_timeout(Some(Timeout::from_secs(10))).unwrap();
        // swtpm accepts a connected socket only above fd 2. Passing it as stdin keeps
        // close-on-exec on every other descriptor and needs no listening socket.
        let child = Command::new("sh")
            .args(["-c", r#"exec swtpm socket --tpm2 --log "$2" --tpmstate "$1" --flags not-need-init,startup-clear --fd 3 3<&0"#, "sh"])
            .arg(format!("dir={}", dir.display()))
            .arg(if log_bus {
                format!("file={},level=20", dir.join("bus.log").display())
            } else {
                "level=0".into()
            })
            .stdin(Stdio::from(OwnedFd::from(server)))
            .spawn().unwrap();
        (Tpm::new(Socket { fault: None, stream: client, saw_plain_write: false, saw_plain_read: false, watch: Vec::new(), saw_watched: false, password_pcr: 0 }), child)
    }
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct Signer(EcdsaKeyPair);

impl Signer {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_FIXED_SIGNING;
        let encoded = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        Self(EcdsaKeyPair::from_pkcs8(alg, encoded.as_ref(), &rng).unwrap())
    }

    fn public(&self) -> &[u8; 64] {
        self.0.public_key().as_ref()[1..].try_into().unwrap()
    }

    fn sign_message(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(&SystemRandom::new(), message).unwrap().as_ref().try_into().unwrap()
    }

    fn sign(&self, approved: &Digest) -> [u8; 64] {
        self.sign_message(&[&approved[..], policy::POLICY_REF].concat())
    }

    /// Both signatures of a record for `boot_code`; the policy one over `approved`.
    fn record(&self, epoch: u32, image_id: Digest, approved: &Digest, boot_code: &[Digest]) -> Approval {
        let mut a = Approval::new(epoch, image_id, boot_code).unwrap();
        a.signature = self.sign(approved);
        let (m, n) = a.boot_code_message();
        a.boot_code_signature = self.sign_message(&m[..n]);
        a
    }

    fn approval(&self, image_id: Digest) -> Approval {
        let approved = policy::approved(KERNEL_PCR, &image_id, None, &policy::key_name(self.public())).unwrap();
        self.record(NO_EPOCH, image_id, &approved, &[LOADER])
    }
}

fn verify_approval(
    t: &mut Tpm<Socket>, public: &[u8; 64], approved: &Digest, signature: &[u8; 64],
) -> Result<Ticket, Error> {
    let handle = t.load_external(public)?;
    let ticket = t.verify_signature(handle, &policy::approval_hash(approved), signature);
    t.flush(handle)?;
    ticket
}

struct Release {
    epoch: u32,
    stage: Digest,
    key: Name,
    branches: [Digest; 8],
    approved: Digest,
    ticket: Ticket,
}

impl Release {
    fn new(t: &mut Tpm<Socket>, signer: &Signer) -> Self {
        let key = policy::key_name(signer.public());
        let approved = policy::approved(KERNEL_PCR, &IMAGE, Some(EPOCH), &key).unwrap();
        let record = signer.record(EPOCH, IMAGE, &approved, &[LOADER]);
        Self::verify(t, signer.public(), &record).unwrap()
    }

    fn verify(t: &mut Tpm<Socket>, public: &[u8; 64], record: &Approval) -> Result<Self, Error> {
        let epoch = record.floor_epoch().ok_or(Error::BadApproval)?;
        let key = policy::key_name(public);
        let stage = policy::stage(KERNEL_PCR, &record.image_id)?;
        let approved = policy::approved(KERNEL_PCR, &record.image_id, Some(epoch), &key)?;
        let branches = policy::approved_branches(&stage, epoch, &key);
        let ticket = verify_approval(t, public, &approved, &record.signature)?;
        Ok(Self { epoch, stage, key, branches, approved, ticket })
    }

    fn select_write(&self, t: &mut Tpm<Socket>, session: u32, bits: u64) -> Result<(), Error> {
        let p = t.nv_read_public(FLOOR_INDEX)?;
        let name = policy::nv_name(p.index, p.attrs, &p.policy[..usize::from(p.policy_len)], p.size);
        t.policy_pcr(session, 1 << KERNEL_PCR)?;
        t.policy_cp_hash(session, &policy::set_bits_cp_hash(&name, bits))?;
        t.policy_or(session, &self.branches)
    }

    fn select_root(&self, t: &mut Tpm<Socket>, s: u32, cc: u32) -> Result<(), Error> {
        t.policy_pcr(s, 1 << KERNEL_PCR)?;
        t.policy_nv(s, FLOOR_INDEX, &[], &policy::floor_operand(self.epoch), 0, wire::EO_UNSIGNED_LE)?;
        t.policy_or(s, &policy::floor_branches(&self.stage, self.epoch, &self.key))?;
        t.policy_command_code(s, cc)?;
        t.policy_or(s, &self.branches)
    }

    fn write_session(&self, t: &mut Tpm<Socket>, bits: u64) -> u32 {
        let session = t.policy_session().unwrap();
        self.select_write(t, session, bits).unwrap();
        t.policy_authorize(session, &self.approved, &self.key, &self.ticket).unwrap();
        session
    }
}

#[test]
fn swtpm_floor_needs_approval() {
    let Some(mut sw) = Swtpm::start("approval") else { return };
    let t = &mut sw.tpm;
    let ota = Signer::new();
    let release = Release::new(t, &ota);
    let policy = policy::authorize(&release.key);
    assert_eq!(t.nv_adopt(&[], FLOOR_INDEX, FLOOR_POLICY_ATTRS, FLOOR_BYTES, &[], &policy), Ok(Adopted::Owner));
    t.pcr_image_id(KERNEL_PCR, &IMAGE).unwrap();

    let s = release.write_session(t, 0);
    t.nv_set_bits_as(FLOOR_INDEX, Auth::Policy(s), 0).unwrap();
    assert_eq!(t.floor_read(FLOOR_INDEX, &[]), Ok(0));
    let legacy_auth = azos_crypto::sha256::sha256(&[&b"azos/ota-floor/v1"[..], &FLOOR_INDEX.to_be_bytes()].concat());
    for auth in [&legacy_auth[..], &[]] {
        assert_eq!(t.nv_set_bits(FLOOR_INDEX, auth, RELEASE_BIT), Err(RC_AUTH_UNAVAILABLE));
    }

    let s = release.write_session(t, RELEASE_BIT);
    assert_eq!(t.nv_set_bits_as(FLOOR_INDEX, Auth::Policy(s), 1 << 63), Err(RC_POLICY_FAIL));
    t.flush(s).unwrap();

    let other = Signer::new();
    let other_ticket = verify_approval(t, other.public(), &release.approved, &other.sign(&release.approved)).unwrap();
    let s = t.policy_session().unwrap();
    release.select_write(t, s, RELEASE_BIT).unwrap();
    t.policy_authorize(s, &release.approved, &policy::key_name(other.public()), &other_ticket).unwrap();
    assert_eq!(t.nv_set_bits_as(FLOOR_INDEX, Auth::Policy(s), RELEASE_BIT), Err(RC_POLICY_FAIL));
    t.flush(s).unwrap();

    let s = t.policy_session().unwrap();
    release.select_root(t, s, wire::CC_NV_READ).unwrap();
    t.policy_authorize(s, &release.approved, &release.key, &release.ticket).unwrap();
    assert_eq!(t.nv_set_bits_as(FLOOR_INDEX, Auth::Policy(s), RELEASE_BIT), Err(RC_POLICY_CC));
    t.flush(s).unwrap();

    assert_eq!(t.floor_read(FLOOR_INDEX, &[]), Ok(0));
    let s = release.write_session(t, RELEASE_BIT);
    t.nv_set_bits_as(FLOOR_INDEX, Auth::Policy(s), RELEASE_BIT).unwrap();
    assert_eq!(t.floor_read(FLOOR_INDEX, &[]), Ok(EPOCH));

    t.pcr_event(KERNEL_PCR, b"changed measurement").unwrap();
    let s = t.policy_session().unwrap();
    assert_eq!(release.select_write(t, s, RELEASE_BIT), Err(RC_VALUE_P1));
    t.flush(s).unwrap();
}

#[test]
fn approval_binds_release_fields() {
    let Some(mut sw) = Swtpm::start("release-approval") else { return };
    let t = &mut sw.tpm;
    let ota = Signer::new();
    let signer = policy::key_name(ota.public());
    let approved = policy::approved(KERNEL_PCR, &IMAGE, Some(EPOCH), &signer).unwrap();
    let record = ota.record(EPOCH, IMAGE, &approved, &[LOADER]);
    let bad_signature = Error::Tpm(0x2db);
    let (mut other_image, mut other_epoch) = (record, record);
    other_image.image_id = [0xb2; 32];
    other_epoch.epoch = EPOCH + 1;
    for changed in [other_image, other_epoch] {
        assert_eq!(Release::verify(t, ota.public(), &changed).err(), Some(bad_signature));
    }
    assert_eq!(Release::verify(t, Signer::new().public(), &record).err(), Some(bad_signature));
    let mut out_of_range = record;
    out_of_range.epoch = azos_tpm::tpm::FLOOR_BITS + 1;
    assert_eq!(Release::verify(t, ota.public(), &out_of_range).err(), Some(Error::BadApproval));
    assert_eq!(Release::verify(t, ota.public(), &record).unwrap().approved, approved);
}

#[test]
fn swtpm_legacy_floor_is_refused() {
    let Some(mut sw) = Swtpm::start("legacy") else { return };
    let t = &mut sw.tpm;
    t.floor_provision(&[], FLOOR_INDEX, b"old floor").unwrap();
    let policy = policy::authorize(&policy::key_name(Signer::new().public()));
    assert_eq!(t.nv_adopt(&[], FLOOR_INDEX, FLOOR_POLICY_ATTRS, FLOOR_BYTES, &[], &policy), Err(Error::NvMismatch));
}

#[test]
fn strict_root_needs_loader_pcr() {
    use azos_tpm::root::Binding;
    let Some(mut sw) = Swtpm::start("loader-pcr") else { return };
    let t = &mut sw.tpm;
    let own = 1 << KERNEL_PCR;
    t.pcr_image_id(KERNEL_PCR, &IMAGE).unwrap();
    t.pcr_event(FIRMWARE_PCR, b"secure boot off").unwrap();
    let pcr7 = Binding::read(t, own | 1 << FIRMWARE_PCR, own).unwrap();
    assert!(pcr7.admits(false) && !pcr7.admits(true), "PCR 7 and the kernel's own PCR are not a loader measurement");
    assert!(!Binding::read(t, own | 1 << 4, own).unwrap().admits(true), "an unextended PCR 4 measures nothing");
    t.pcr_event(4, b"boot manager").unwrap();
    assert!(Binding::read(t, own | 1 << FIRMWARE_PCR | 1 << 4, own).unwrap().admits(true));
    assert!(!Binding::read(t, own | 1 << FIRMWARE_PCR, own).unwrap().admits(true), "an extended PCR 4 outside the mask is not bound");
}

const ROOT_ATTRS: u32 = NV_POLICYREAD | NV_POLICYWRITE | NV_READ_STCLEAR | NV_WRITE_STCLEAR;

#[test]
fn boot_root_needs_signature_binding() {
    use azos_tpm::root::{Binding, Release};
    use ring::rand::SecureRandom;
    let Some(mut sw) = Swtpm::start("boot-root") else { return };
    let signer = Signer::new();
    let approval = signer.approval(IMAGE);
    let load = |t: &mut Tpm<_>, image: Digest, record: &Approval| {
        let own = 1 << KERNEL_PCR;
        t.pcr_image_id(KERNEL_PCR, &image)?;
        let mask = own | (1 << FIRMWARE_PCR);
        assert!(!Binding::read(t, mask, own)?.measured);
        t.pcr_event(FIRMWARE_PCR, b"firmware")?;
        let binding = Binding::read(t, 1 << FIRMWARE_PCR, own)?;
        assert!(binding.measured);
        assert!(Release::verify(t, Signer::new().public(), KERNEL_PCR, record, azos_tpm::measurement::KernelSource::ImageId, SIGNED_BOOT, true).is_err());
        let release = Release::verify(t, signer.public(), KERNEL_PCR, record, azos_tpm::measurement::KernelSource::ImageId, SIGNED_BOOT, true)?;
        let mut out = [0; 32];
        binding.load(t, Some(&release), &mut |b| SystemRandom::new().fill(b).is_ok(), &mut out)?;
        let public = t.nv_read_public(SECRET_INDEX)?;
        assert_eq!(public.attrs, ROOT_ATTRS | (1 << 29) | (1 << 11) | (1 << 28));
        Ok::<_, Error>(out)
    };
    let root = load(&mut sw.tpm, IMAGE, &approval).unwrap();
    sw.reboot();
    assert!(matches!(load(&mut sw.tpm, [0xb2; 32], &approval), Err(Error::BadApproval)));
    sw.reboot();
    sw.tpm.transport().fault = Some(Fault::ReadCiphertext);
    assert!(matches!(load(&mut sw.tpm, IMAGE, &approval), Err(Error::Integrity)));
    sw.reboot();
    assert!(load(&mut sw.tpm, [0xb2; 32], &signer.approval([0xb2; 32])).unwrap() == root);
}

/// The stage's separator ends the release's use: with the approval in hand, verified before or after, the root stays shut.
#[test]
fn closed_stage_opens_no_root() {
    use azos_crypto::measure::SEPARATOR;
    use azos_tpm::measurement::KernelSource::ImageId;
    use azos_tpm::root::{Binding, Release};
    let Some(mut sw) = Swtpm::start("closed-stage") else { return };
    let t = &mut sw.tpm;
    let signer = Signer::new();
    let approval = signer.approval(IMAGE);
    t.pcr_image_id(KERNEL_PCR, &IMAGE).unwrap();
    t.pcr_event(FIRMWARE_PCR, b"firmware").unwrap();
    let binding = Binding::read(t, 1 << FIRMWARE_PCR, 1 << KERNEL_PCR).unwrap();
    let early = Release::verify(t, signer.public(), KERNEL_PCR, &approval, ImageId, SIGNED_BOOT, true).unwrap();
    t.with_nv(&mut seeded(), |s| s.pcr_event(KERNEL_PCR, &SEPARATOR)).unwrap();
    assert_eq!(t.pcr_read(KERNEL_PCR), Ok(azos_crypto::measure::pcr_closed(&policy::stage_value(&IMAGE))));
    let mut out = [0; 32];
    let opened = binding.load(t, Some(&early), &mut |b| SystemRandom::new().fill(b).is_ok(), &mut out);
    assert!(matches!(opened, Err(Error::Tpm(_))) && out == [0; 32], "{opened:?}");
    assert!(matches!(Release::verify(t, signer.public(), KERNEL_PCR, &approval, ImageId, SIGNED_BOOT, true), Err(Error::BadApproval)));
}

fn verify_boot_code(t: &mut Tpm<Socket>, signer: &Signer, a: &Approval, logged: azos_tpm::root::BootCode<'_>,
                    strict: bool) -> Result<(), Error> {
    azos_tpm::root::Release::verify(t, signer.public(), KERNEL_PCR, a, azos_tpm::measurement::KernelSource::ImageId,
                                    logged, strict).map(|_| ())
}

/// TPOL v2: the TPM verifies the loader list's signature; the kernel checks the list against the replayed log.
#[test]
fn boot_code_list_gates_release() {
    use azos_tpm::root::BootCode::{Logged, Unknown};
    let Some(mut sw) = Swtpm::start("boot-code") else { return };
    let t = &mut sw.tpm;
    let signer = Signer::new();
    let approval = signer.approval(IMAGE);
    t.pcr_image_id(KERNEL_PCR, &IMAGE).unwrap();
    let hostile = [0x66; 32];
    assert_eq!(verify_boot_code(t, &signer, &approval, SIGNED_BOOT, true), Ok(()));
    assert_eq!(verify_boot_code(t, &signer, &approval, Logged(&[LOADER, hostile]), true), Err(Error::BadApproval),
               "a loader that extends the signed digest after its own");
    assert_eq!(verify_boot_code(t, &signer, &approval, Logged(&[hostile]), true), Err(Error::BadApproval));
    assert_eq!(verify_boot_code(t, &signer, &approval, Unknown, true), Err(Error::BadApproval), "no log, strict");
    assert_eq!(verify_boot_code(t, &signer, &approval, Logged(&[hostile]), false), Ok(()), "not strict: reported only");
    let bad_signature = Error::Tpm(0x2db);
    let mut widened = Approval::new(NO_EPOCH, IMAGE, &[LOADER, hostile]).unwrap();
    widened.signature = approval.signature;
    widened.boot_code_signature = approval.boot_code_signature;
    assert_eq!(verify_boot_code(t, &signer, &widened, Logged(&[hostile]), true), Err(bad_signature),
               "a list widened after signing");
    let mut unsigned = approval;
    unsigned.boot_code_signature = approval.signature;
    assert_eq!(verify_boot_code(t, &signer, &unsigned, SIGNED_BOOT, false), Err(bad_signature));
}

fn command(t: &mut Tpm<Socket>, cmd: wire::Cmd, tag: u16) -> Result<Vec<u8>, Error> {
    let mut rsp = [0; 4096];
    let len = t.transport().transmit(cmd.finish()?.bytes_out(), &mut rsp, Duration::Medium)?;
    Ok(wire::parse_response(&rsp[..len], tag)?.to_vec())
}

fn root_session(t: &mut Tpm<Socket>, signer: &Signer, release: &Approval) -> Result<u32, Error> {
    let key = policy::key_name(signer.public());
    assert_eq!(release.floor_epoch(), None);
    let approved = policy::approved(KERNEL_PCR, &release.image_id, None, &key)?;
    let ticket = verify_approval(t, signer.public(), &approved, &release.signature)?;
    let s = t.policy_session()?;
    t.policy_pcr(s, 1 << KERNEL_PCR)?;
    if let Err(e) = t.policy_authorize(s, &approved, &key, &ticket) {
        t.flush(s)?;
        return Err(e);
    }
    t.policy_pcr(s, 1 << FIRMWARE_PCR)?;
    Ok(s)
}

// Exercise a policy-protected data transfer independently of the boot installer.
fn root_command(cc: u32, session: u32) -> wire::Cmd {
    let mut cmd = wire::Cmd::new(wire::ST_SESSIONS, cc);
    cmd.u32(SECRET_INDEX);
    cmd.u32(SECRET_INDEX);
    cmd.u32(9);
    cmd.policy_entry(session);
    cmd
}

fn read_fixture(t: &mut Tpm<Socket>, session: u32) -> Result<Vec<u8>, Error> {
    let mut cmd = root_command(wire::CC_NV_READ, session);
    cmd.u16(SECRET_BYTES);
    cmd.u16(0);
    let body = command(t, cmd, wire::ST_SESSIONS)?;
    let mut params = wire::Reader::new(wire::session_params(&body)?);
    let data = params.tpm2b()?.to_vec();
    assert_eq!(params.remaining(), 0);
    Ok(data)
}

fn probe_definition(t: &mut Tpm<Socket>, policy: &Digest, floor: Option<&Digest>, owner: bool) -> std::process::Output {
    let hex = |d: &Digest| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut cmd = Command::new("python3");
    cmd.args(["swtpm_other_os.py", "-", &hex(policy)]);
    if let Some(floor) = floor {
        cmd.args(["--floor-policy", &hex(floor)]);
    }
    if owner {
        cmd.arg("--owner");
    }
    cmd.stdin(Stdio::from(OwnedFd::from(t.transport().stream.try_clone().unwrap()))).output().unwrap()
}

#[test]
fn signed_releases_reopen_bound_index() {
    let Some(mut sw) = Swtpm::start("signed-root") else { return };
    let ota = Signer::new();
    let key = policy::key_name(ota.public());
    let first = ota.approval(IMAGE);
    let fixture = [0x5c; SECRET_BYTES as usize];
    let t = &mut sw.tpm;
    let reset = t.pcr_read(FIRMWARE_PCR).unwrap();
    assert_eq!(policy::root(Some(&key), 1 << FIRMWARE_PCR, &[reset]), Err(Error::BadArgument));
    t.pcr_event(FIRMWARE_PCR, b"firmware").unwrap();
    t.pcr_image_id(KERNEL_PCR, &IMAGE).unwrap();
    let measured = t.pcr_read(FIRMWARE_PCR).unwrap();
    let policy = policy::root(Some(&key), 1 << FIRMWARE_PCR, &[measured]).unwrap();
    assert_eq!(t.nv_adopt(&[], SECRET_INDEX, ROOT_ATTRS, SECRET_BYTES, &[], &policy), Ok(Adopted::Owner));

    let floor_policy = policy::authorize(&key);
    t.nv_adopt(&[], FLOOR_INDEX, FLOOR_POLICY_ATTRS, FLOOR_BYTES, &[], &floor_policy).unwrap();
    let floor = Release::new(t, &ota);
    let s = floor.write_session(t, 0);
    t.nv_set_bits_as(FLOOR_INDEX, Auth::Policy(s), 0).unwrap();

    let mut write = root_command(wire::CC_NV_WRITE, root_session(t, &ota, &first).unwrap());
    write.tpm2b(&fixture);
    write.u16(0);
    command(t, write, wire::ST_SESSIONS).unwrap();
    let s = root_session(t, &ota, &first).unwrap();
    assert_eq!(read_fixture(t, s).unwrap(), fixture);
    for cc in [wire::CC_NV_WRITE_LOCK, wire::CC_NV_READ_LOCK] {
        let s = root_session(t, &ota, &first).unwrap();
        t.nv_lock(cc, SECRET_INDEX, Auth::Policy(s)).unwrap();
    }
    let locks = (1 << 11) | (1 << 28);
    assert_eq!(t.nv_read_public(SECRET_INDEX).unwrap().attrs & locks, locks);
    let s = root_session(t, &ota, &first).unwrap();
    assert_eq!(read_fixture(t, s), Err(Error::Tpm(wire::RC_NV_LOCKED)));

    sw.reboot();
    let t = &mut sw.tpm;
    let after_reset = probe_definition(t, &policy, Some(&floor_policy), false);
    assert!(after_reset.status.success(), "{}", String::from_utf8_lossy(&after_reset.stderr));
    let wrong_floor = probe_definition(t, &policy, Some(&policy), false);
    assert_eq!(wrong_floor.status.code(), Some(1));
    let wrong = probe_definition(t, &policy::authorize(&key), None, false);
    assert_eq!(wrong.status.code(), Some(1));
    let owner = probe_definition(t, &policy, None, true);
    assert!(String::from_utf8_lossy(&owner.stderr).contains("owner authorization is unset"));

    let next = ota.approval([0xb2; 32]);
    t.pcr_image_id(KERNEL_PCR, &next.image_id).unwrap();
    t.pcr_event(FIRMWARE_PCR, b"firmware").unwrap();
    let mut untouched = [0x77; SECRET_BYTES as usize];
    assert_eq!(t.nv_read(SECRET_INDEX, &[], 0, &mut untouched), Err(RC_AUTH_UNAVAILABLE));
    assert_eq!(untouched, [0x77; SECRET_BYTES as usize]);
    let session = t.policy_session().unwrap();
    t.policy_pcr(session, 1 << FIRMWARE_PCR).unwrap();
    assert_eq!(read_fixture(t, session), Err(RC_POLICY_FAIL));
    t.flush(session).unwrap();
    assert_eq!(root_session(t, &ota, &first), Err(RC_VALUE_P1));
    let mut corrupted = next;
    corrupted.signature[63] ^= 1;
    assert_eq!(root_session(t, &ota, &corrupted), Err(Error::Tpm(0x2db)));
    let other = Signer::new();
    let s = root_session(t, &other, &other.approval(next.image_id)).unwrap();
    assert_eq!(read_fixture(t, s), Err(RC_POLICY_FAIL));
    t.flush(s).unwrap();
    let s = root_session(t, &ota, &next).unwrap();
    assert_eq!(read_fixture(t, s).unwrap(), fixture);
    t.pcr_event(FIRMWARE_PCR, b"changed firmware").unwrap();
    let s = root_session(t, &ota, &next).unwrap();
    assert_eq!(read_fixture(t, s), Err(RC_POLICY_FAIL));
}

fn policy_digest(t: &mut Tpm<Socket>, session: u32) -> Digest {
    const CC_POLICY_GET_DIGEST: u32 = 0x189;
    let mut cmd = wire::Cmd::new(wire::ST_NO_SESSIONS, CC_POLICY_GET_DIGEST);
    cmd.u32(session);
    let body = command(t, cmd, wire::ST_NO_SESSIONS).unwrap();
    let digest = wire::Reader::new(&body).tpm2b().unwrap().try_into().unwrap();
    t.flush(session).unwrap();
    digest
}

#[test]
fn computed_policy_matches_tpm_digest() {
    let Some(mut sw) = Swtpm::start("policy-digest") else { return };
    let t = &mut sw.tpm;
    let signer = Signer::new();
    let key = policy::key_name(signer.public());
    t.pcr_event(FIRMWARE_PCR, b"firmware").unwrap();
    t.pcr_image_id(KERNEL_PCR, &IMAGE).unwrap();
    let values = [t.pcr_read(FIRMWARE_PCR).unwrap()];
    let mask = 1 << FIRMWARE_PCR;
    let s = t.policy_session().unwrap();
    t.policy_pcr(s, mask).unwrap();
    assert_eq!(policy_digest(t, s), policy::root(None, mask, &values).unwrap());
    let s = root_session(t, &signer, &signer.approval(IMAGE)).unwrap();
    assert_eq!(policy_digest(t, s), policy::root(Some(&key), mask, &values).unwrap());
}

const FIRMWARE_PCR: u8 = 7;

fn pcr_value(t: &mut Tpm<Socket>, pcr: u8, alg: u16) -> Vec<u8> {
    let mut selection = policy::selection(1 << pcr).unwrap();
    selection[4..6].copy_from_slice(&alg.to_be_bytes());
    let mut cmd = wire::Cmd::new(wire::ST_NO_SESSIONS, wire::CC_PCR_READ);
    cmd.bytes(&selection);
    let mut out = [0; 128];
    let len = t.transport().transmit(cmd.finish().unwrap().bytes_out(), &mut out, Duration::Short).unwrap();
    let mut rsp = wire::Reader::new(wire::parse_response(&out[..len], wire::ST_NO_SESSIONS).unwrap());
    rsp.u32().unwrap(); // PCR update counter
    assert_eq!(rsp.bytes(selection.len()).unwrap(), selection);
    assert_eq!(rsp.u32().unwrap(), 1);
    let value = rsp.tpm2b().unwrap().to_vec();
    assert_eq!(rsp.remaining(), 0);
    value
}

#[test]
fn kernel_event_extends_banks() {
    let Some(mut sw) = Swtpm::start("banks") else { return };
    let t = &mut sw.tpm;
    let banks = t.pcr_banks().unwrap();
    t.pcr_image_id(KERNEL_PCR, &IMAGE).unwrap();
    assert!(banks.holds(wire::ALG_SHA256, KERNEL_PCR..KERNEL_PCR + 1));
    for bank in banks.banks().iter().filter(|b| b.pcrs & (1 << KERNEL_PCR) != 0) {
        let alg = match bank.alg {
            wire::ALG_SHA1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
            wire::ALG_SHA256 => &digest::SHA256,
            wire::ALG_SHA384 => &digest::SHA384,
            wire::ALG_SHA512 => &digest::SHA512,
            _ => {
                let value = pcr_value(t, KERNEL_PCR, bank.alg);
                assert!(value.iter().any(|&b| b != 0));
                continue;
            }
        };
        let mut extend = digest::Context::new(alg);
        extend.update(&[0; 64][..alg.output_len()]);
        if bank.alg == wire::ALG_SHA256 {
            extend.update(&IMAGE);
        } else {
            extend.update(digest::digest(alg, &IMAGE).as_ref());
        }
        assert_eq!(pcr_value(t, KERNEL_PCR, bank.alg), extend.finish().as_ref());
    }
    assert_eq!(t.pcr_read(KERNEL_PCR + 1).unwrap(), policy::ZERO);
}

fn floor_name(t: &mut Tpm<Socket>) -> Name {
    let mut cmd = wire::Cmd::new(wire::ST_NO_SESSIONS, wire::CC_NV_READ_PUBLIC);
    cmd.u32(FLOOR_INDEX);
    let body = command(t, cmd, wire::ST_NO_SESSIONS).unwrap();
    let mut r = wire::Reader::new(&body);
    r.tpm2b().unwrap();
    let name = r.tpm2b().unwrap().try_into().unwrap();
    assert_eq!(r.remaining(), 0);
    name
}

fn signer_fixture(label: &str) -> Vec<u8> {
    let hex = include_str!("../fixtures/release-policy.txt").lines()
        .filter_map(|line| line.split_once(' '))
        .find(|(name, _)| *name == label).unwrap().1;
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
}

/// A record of the fixture, which check_release_signer.py holds to the bytes of tools/sign/tpm_approval.py.
fn signer_record(label: &str) -> Approval {
    Approval::parse(&signer_fixture(label)).unwrap()
}

#[test]
fn signed_records_match_release_digest() {
    use azos_tpm::tpm::FLOOR_BITS;
    use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
    let public: [u8; 64] = signer_fixture("public").try_into().unwrap();
    let key = policy::key_name(&public);
    let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, [&[4][..], &public].concat());
    let one = &[LOADER][..];
    for (label, epoch, loaders) in [("none", None, one), ("two", None, &[LOADER, [0x66; 32]][..]), ("0", Some(0), one),
                                    ("5", Some(5), one), ("6", Some(6), one), ("64", Some(FLOOR_BITS), one)] {
        let record = signer_record(label);
        assert_eq!(&record.to_bytes()[..record.wire_len()], &signer_fixture(label)[..]);
        assert_eq!(record.floor_epoch(), epoch);
        assert_eq!(record.image_id, IMAGE);
        assert_eq!(record.boot_code(), loaders);
        let approved = policy::approved(KERNEL_PCR, &record.image_id, epoch, &key).unwrap();
        verifier.verify(&[&approved[..], policy::POLICY_REF].concat(), &record.signature).unwrap();
        let (list, n) = record.boot_code_message();
        verifier.verify(&list[..n], &record.boot_code_signature).unwrap();
        assert!(verifier.verify(&list[..n], &record.signature).is_err(), "one signature serves for the other");
    }
    assert_eq!(Approval::parse(&signer_fixture("v1")), Err(Error::Malformed));
}

fn verify_signer_record(t: &mut Tpm<Socket>, key: &[u8; 64], label: &str, logged: &[Digest]) -> Result<(), Error> {
    use azos_tpm::{measurement::KernelSource, root::{BootCode, Release}};
    Release::verify(t, key, KERNEL_PCR, &signer_record(label), KernelSource::ImageId, BootCode::Logged(logged), true).map(|_| ())
}

/// What the release signer writes passes the kernel's check in a TPM, for its key and the signed loaders only.
#[test]
fn signer_approval_passes_boot_check() {
    let Some(mut sw) = Swtpm::start("signer-approval") else { return };
    let t = &mut sw.tpm;
    let public: [u8; 64] = signer_fixture("public").try_into().unwrap();
    let both = [LOADER, [0x66; 32]];
    assert_eq!(verify_signer_record(t, &public, "none", &[LOADER]), Err(Error::BadApproval), "the kernel is not measured yet");
    t.pcr_image_id(KERNEL_PCR, &IMAGE).unwrap();
    assert_eq!(verify_signer_record(t, &public, "none", &[LOADER]), Ok(()));
    assert_eq!(verify_signer_record(t, &public, "two", &both), Ok(()));
    assert_eq!(verify_signer_record(t, &public, "none", &both), Err(Error::BadApproval), "a loader the list lacks");
    assert_eq!(verify_signer_record(t, &public, "5", &[LOADER]), Err(Error::BadApproval), "a record with an epoch");
    assert_eq!(verify_signer_record(t, Signer::new().public(), "none", &[LOADER]), Err(Error::Tpm(0x2db)), "another key");
}

#[test]
fn signed_root_policy_matches_floors() {
    let public: [u8; 64] = signer_fixture("public").try_into().unwrap();
    let first = signer_record("5");
    let next = signer_record("6");
    for platform in [false, true] {
        let Some(mut sw) = Swtpm::start("floor-names") else { return };
        let t = &mut sw.tpm;
        let release = Release::verify(t, &public, &first).unwrap();
        t.pcr_image_id(KERNEL_PCR, &IMAGE).unwrap();
        let policy = policy::authorize(&release.key);
        if platform {
            assert_eq!(t.nv_create_undeletable(FLOOR_INDEX, FLOOR_POLICY_ATTRS, FLOOR_BYTES, &[], &policy), Ok(Adopted::Undeletable));
        } else {
            assert_eq!(t.nv_adopt(&[], FLOOR_INDEX, FLOOR_POLICY_ATTRS, FLOOR_BYTES, &[], &policy), Ok(Adopted::Owner));
        }
        let names = |written| policy::floor_names(&release.key, written)[usize::from(platform)];
        assert_eq!(floor_name(t), names(false));
        let s = release.write_session(t, 0);
        t.nv_set_bits_as(FLOOR_INDEX, Auth::Policy(s), 0).unwrap();
        let s = release.write_session(t, RELEASE_BIT);
        t.nv_set_bits_as(FLOOR_INDEX, Auth::Policy(s), RELEASE_BIT).unwrap();
        assert_eq!(floor_name(t), names(true));
        for cc in policy::ROOT_COMMANDS {
            let s = t.policy_session().unwrap();
            release.select_root(t, s, cc).unwrap();
            t.policy_authorize(s, &release.approved, &release.key, &release.ticket).unwrap();
            assert_eq!(policy_digest(t, s), policy);
        }
        let next_bit = RELEASE_BIT << 1;
        let s = release.write_session(t, RELEASE_BIT);
        assert_eq!(t.nv_set_bits_as(FLOOR_INDEX, Auth::Policy(s), next_bit), Err(RC_POLICY_FAIL));
        t.flush(s).unwrap();
        assert_eq!(t.floor_read(FLOOR_INDEX, &[]), Ok(EPOCH));

        let successor = Release::verify(t, &public, &next).unwrap();
        let s = successor.write_session(t, next_bit);
        t.nv_set_bits_as(FLOOR_INDEX, Auth::Policy(s), next_bit).unwrap();
        assert_eq!(t.floor_read(FLOOR_INDEX, &[]), Ok(EPOCH + 1));
        let s = t.policy_session().unwrap();
        assert_eq!(release.select_root(t, s, wire::CC_NV_READ), Err(RC_POLICY));
        t.flush(s).unwrap();
        t.pcr_event(KERNEL_PCR, b"another kernel").unwrap();
        let s = t.policy_session().unwrap();
        assert_eq!(successor.select_write(t, s, next_bit), Err(RC_VALUE_P1));
        t.flush(s).unwrap();
    }
}

#[test]
fn password_session_exposes_bus_payload() {
    let Some(mut sw) = Swtpm::start("plain") else { return };
    let t = &mut sw.tpm;
    let attrs = azos_tpm::tpm::ORDINARY_ATTRS;
    t.nv_define(&[], SECRET_INDEX, attrs, SECRET_BYTES, b"").unwrap();
    t.nv_write(SECRET_INDEX, b"", 0, BUS_MARKER).unwrap();
    assert!(t.transport().saw_plain_write);
    assert!(!t.transport().saw_plain_read);

    let mut readback = vec![0; BUS_MARKER.len()];
    t.nv_read(SECRET_INDEX, b"", 0, &mut readback).unwrap();
    assert_eq!(readback, BUS_MARKER);
    assert!(t.transport().saw_plain_read);

    let result = Command::new("python3").arg("swtpm_bus.py").arg(sw.dir.join("bus.log")).output().unwrap();
    assert_eq!(result.status.code(), Some(1), "{}", String::from_utf8_lossy(&result.stderr));
    assert!(String::from_utf8_lossy(&result.stderr).contains("without salted parameter encryption"));
    let marker: String = BUS_MARKER.iter().map(|byte| format!("{byte:02x}")).collect();
    let result = Command::new("python3")
        .arg("swtpm_bus.py").arg(sw.dir.join("bus.log")).args(["--absent", &marker]).output().unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stderr).contains("test marker visible"));
}


#[test]
fn bus_verdict_requires_salted_session() {
    assert!(Command::new("python3").args(["-B", "test_swtpm_bus.py"]).status().unwrap().success());
}

#[path = "../src/model/cipher.rs"]
mod cipher;
#[path = "swtpm/nv.rs"]
mod nv;
#[path = "swtpm/ek.rs"]
mod ek;
#[path = "swtpm/pcr.rs"]
mod pcr;
#[path = "swtpm/salted.rs"]
mod salted;
