// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A caller on the modeled TPM bus, with a policy session and a separate parameter-encryption session.

use super::*;
use ring::{agreement, hmac, rand::SecureRandom};

const PRIMARY: [u8; 22] = [
    0, 0x23, 0, 0x0b, 0, 3, 4, 0x72, 0, 0, 0, 6, 0, 0x80, 0, 0x43, 0, 0x10, 0, 3, 0, 0x10,
];

fn nonce() -> Digest {
    let mut bytes = [0; 32];
    SystemRandom::new().fill(&mut bytes).unwrap();
    bytes
}

fn hash(parts: &[&[u8]]) -> Digest {
    let mut ctx = digest::Context::new(&digest::SHA256);
    for part in parts {
        ctx.update(part);
    }
    ctx.finish().as_ref().try_into().unwrap()
}

struct Session {
    handle: u32,
    key: Vec<u8>,
    tpm_nonce: Digest,
}

impl Session {
    fn open(t: &mut Tpm<Socket>) -> Self {
        let mut create = wire::Cmd::new(wire::ST_SESSIONS, wire::CC_CREATE_PRIMARY);
        create.u32(wire::RH_NULL);
        create.pw_auth(&[]);
        create.tpm2b(&[0; 4]);
        create.tpm2b(&[&PRIMARY[..], &[0; 4]].concat());
        create.tpm2b(&[]);
        create.u32(0);
        let body = command(t, create, wire::ST_SESSIONS).unwrap();
        let primary = u32::from_be_bytes(body[..4].try_into().unwrap());
        let params = wire::session_params(&body[4..]).unwrap();
        let mut public = wire::Reader::new(wire::Reader::new(params).tpm2b().unwrap());
        assert_eq!(public.bytes(PRIMARY.len()).unwrap(), PRIMARY);
        let (x, y) = (public.tpm2b().unwrap(), public.tpm2b().unwrap());
        assert_eq!((x.len(), y.len(), public.remaining()), (32, 32, 0));

        let alg = &agreement::ECDH_P256;
        let ephemeral = agreement::EphemeralPrivateKey::generate(alg, &SystemRandom::new()).unwrap();
        let point = ephemeral.compute_public_key().unwrap();
        let (ex, ey) = point.as_ref()[1..].split_at(32);
        let peer = agreement::UnparsedPublicKey::new(alg, [&[4][..], x, y].concat());
        let salt = agreement::agree_ephemeral(ephemeral, &peer, |z|
            hash(&[&1u32.to_be_bytes(), z, b"SECRET\0", ex, x])).unwrap();
        let caller = nonce();
        let mut start = wire::Cmd::new(wire::ST_NO_SESSIONS, wire::CC_START_AUTH_SESSION);
        start.u32(primary);
        start.u32(wire::RH_NULL);
        start.tpm2b(&caller);
        start.u16(68);
        start.tpm2b(ex);
        start.tpm2b(ey);
        start.u8(wire::SE_HMAC);
        start.u16(wire::ALG_AES);
        start.u16(128);
        start.u16(wire::ALG_CFB);
        start.u16(wire::ALG_SHA256);
        let body = command(t, start, wire::ST_NO_SESSIONS).unwrap();
        t.flush(primary).unwrap();
        let mut rsp = wire::Reader::new(&body);
        let handle = rsp.u32().unwrap();
        let tpm_nonce: Digest = rsp.tpm2b().unwrap().try_into().unwrap();
        assert_eq!((handle >> 24, rsp.remaining()), (2, 0));
        Self { handle, key: cipher::kdfa(&salt, "ATH", &tpm_nonce, &caller, 32), tpm_nonce }
    }

    fn crypt(&self, bytes: &mut [u8], newer: &Digest, older: &Digest, encrypt: bool) {
        let key_iv = cipher::kdfa(&self.key, "CFB", newer, older, 32).try_into().unwrap();
        cipher::cfb(&key_iv, bytes, encrypt);
    }

    fn transfer(&mut self, t: &mut Tpm<Socket>, policy: u32, write: Option<&Digest>) -> Result<Vec<u8>, Error> {
        let public = t.nv_read_public(SECRET_INDEX)?;
        let policy_bytes = public.policy.get(..usize::from(public.policy_len)).ok_or(Error::Malformed)?;
        let name = policy::nv_name(SECRET_INDEX, public.attrs, policy_bytes, public.size);
        let caller = nonce();
        let (cc, flag) = if write.is_some() {
            (wire::CC_NV_WRITE, wire::SA_DECRYPT)
        } else {
            (wire::CC_NV_READ, wire::SA_ENCRYPT)
        };
        let mut params = SECRET_BYTES.to_be_bytes().to_vec();
        if let Some(data) = write {
            let mut ciphertext = *data;
            self.crypt(&mut ciphertext, &caller, &self.tpm_nonce, true);
            params.extend_from_slice(&ciphertext);
        }
        params.extend_from_slice(&0u16.to_be_bytes());
        let attrs = wire::SA_CONTINUE | flag;
        let cp = hash(&[&cc.to_be_bytes(), &name, &name, &params]);
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.key);
        let mac = hmac::sign(&key, &[&cp[..], &caller, &self.tpm_nonce, &[attrs]].concat());
        let mut cmd = wire::Cmd::new(wire::ST_SESSIONS, cc);
        cmd.u32(SECRET_INDEX);
        cmd.u32(SECRET_INDEX);
        let size_at = cmd.pos();
        cmd.u32(0);
        cmd.policy_entry(policy);
        cmd.u32(self.handle);
        cmd.tpm2b(&caller);
        cmd.u8(attrs);
        cmd.tpm2b(mac.as_ref());
        cmd.put_u32_at(size_at, (cmd.pos() - size_at - 4) as u32);
        cmd.bytes(&params);
        let body = command(t, cmd, wire::ST_SESSIONS)?;
        let (params, area) = wire::split_sessions(&body)?;
        let mut area = wire::Reader::new(area);
        area.tpm2b()?; // nonce of the consumed policy session
        if area.u8()? != 0 || !area.tpm2b()?.is_empty() {
            return Err(Error::Malformed);
        }
        let newer: Digest = area.tpm2b()?.try_into().map_err(|_| Error::Malformed)?;
        let flags = area.u8()?;
        let mac = area.tpm2b()?;
        let rp = hash(&[&[0; 4], &cc.to_be_bytes(), params]);
        hmac::verify(&key, &[&rp[..], &newer, &caller, &[flags]].concat(), mac).map_err(|_| Error::Integrity)?;
        if area.remaining() != 0 || flags & wire::SA_CONTINUE == 0 {
            return Err(Error::Malformed);
        }
        self.tpm_nonce = newer;
        if write.is_some() && params.is_empty() {
            return Ok(Vec::new());
        }
        let mut r = wire::Reader::new(params);
        let mut data = r.tpm2b()?.to_vec();
        if write.is_some() || data.len() != usize::from(SECRET_BYTES) || r.remaining() != 0 {
            return Err(Error::Malformed);
        }
        self.crypt(&mut data, &newer, &caller, false);
        Ok(data)
    }
}

#[test]
fn signed_transfers_authenticate_ciphertext() {
    let Some(mut sw) = Swtpm::start("salted") else { return };
    let t = &mut sw.tpm;
    let ota = Signer::new();
    let release = ota.approval(IMAGE);
    let mut marker = [0; 32];
    marker[..BUS_MARKER.len()].copy_from_slice(BUS_MARKER);
    t.pcr_event(FIRMWARE_PCR, b"firmware").unwrap();
    t.pcr_image_id(KERNEL_PCR, &IMAGE).unwrap();
    let firmware = t.pcr_read(FIRMWARE_PCR).unwrap();
    let policy = policy::root(Some(&policy::key_name(ota.public())), 1 << FIRMWARE_PCR, &[firmware]).unwrap();
    t.nv_adopt(&[], SECRET_INDEX, ROOT_ATTRS, SECRET_BYTES, &[], &policy).unwrap();
    assert_eq!(t.nv_read_public(SECRET_INDEX).unwrap().attrs & (1 << 25), 0);
    let mut session = Session::open(t);
    let s = root_session(t, &ota, &release).unwrap();
    t.transport().fault = Some(Fault::WriteMac);
    assert!(matches!(session.transfer(t, s, Some(&marker)), Err(Error::Tpm(0xa8e | 0xaa2))));
    assert_eq!(session.transfer(t, s, Some(&marker)).unwrap(), []);
    let s = root_session(t, &ota, &release).unwrap();
    assert_eq!(session.transfer(t, s, None).unwrap(), marker);
    assert!(!t.transport().saw_plain_write && !t.transport().saw_plain_read);
    t.transport().fault = Some(Fault::ReadCiphertext);
    let s = root_session(t, &ota, &release).unwrap();
    assert_eq!(session.transfer(t, s, None), Err(Error::Integrity));
    t.flush(session.handle).unwrap();

    let result = Command::new("python3").arg("swtpm_bus.py").arg(sw.dir.join("bus.log")).output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
}
