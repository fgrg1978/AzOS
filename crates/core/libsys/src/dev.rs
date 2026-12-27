// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Endpoint clients for kernel-hosted interfaces and drivers. [`lookup`] finds the capability. [`Ep`] is the v2 call and [`Regs`] the register form (`words = 4`).

pub use azos_devif::*;

use crate::cap_lookup_host;
use crate::ipc;
use azos_abi::cap::{targets::Endpoint, CapRef};

/// Descriptor-form `SYS_IPC_CALL` on endpoint `.0`.
#[derive(Clone, Copy, Debug)]
pub struct Ep(pub azos_abi::cap::HandleWord);

impl Transport for Ep {
    fn call(&self, msg: &mut MsgDesc) -> azos_idl::Result {
        ipc::call_msg(endpoint(self.0)?, msg).map_err(transport)
    }
}

/// `CapRef` for an endpoint word. Any other word is `CapKind`, the refusal a call through it would meet.
fn endpoint(w: azos_abi::cap::HandleWord) -> Result<CapRef<'static, Endpoint>, IdlError> {
    CapRef::from_raw(w).ok_or(IdlError::Transport(-(azos_abi::error::Status::CapKind as isize)))
}

fn transport(e: azos_abi::call_error::IpcError) -> IdlError {
    if matches!(e, azos_abi::call_error::IpcError::Deadline) {
        return IdlError::DeadlineExpired;
    }
    IdlError::Transport(-(e.code() as isize))
}

/// Register-form `SYS_IPC_CALL` on endpoint `.0`: four words each way, no capability. Only an interface declared `words = 4`.
#[derive(Clone, Copy, Debug)]
pub struct Regs(pub azos_abi::cap::HandleWord);

impl Transport for Regs {
    fn call(&self, msg: &mut MsgDesc) -> azos_idl::Result {
        if msg.n_caps != 0 || msg.n_words > 4 {
            return Err(IdlError::Malformed);
        }
        let w = [msg.words[0], msg.words[1], msg.words[2], msg.words[3]];
        match ipc::call(endpoint(self.0)?, w) {
            Ok(r) => {
                let mut rep = MsgDesc { version: azos_idl::MSG_VERSION, n_words: 4, ..MsgDesc::default() };
                rep.words[..4].copy_from_slice(&r);
                *msg = rep;
                Ok(())
            }
            Err(e) => Err(transport(e)),
        }
    }
}

/// This task's endpoint for host key `key` (`azos_devif::key`) and `badge`, or `None` if the topology row does not grant it.
pub fn lookup(key: u16, badge: u32) -> Option<azos_abi::cap::HandleWord> {
    let h = cap_lookup_host(key, badge);
    (h > 0).then_some(h as azos_abi::cap::HandleWord)
}

pub fn succeeded<T>(r: azos_idl::Result<Out<T>>) -> bool {
    matches!(r, Ok(ref o) if o.is_ok())
}

/// The op's value, or the interface outcome (`DENIED`, `BAD_ARGUMENT`, `REFUSED`, ...). [`outcome::NO_SERVER`] when the call did not reach the interface.
pub fn value<T>(r: azos_idl::Result<Out<T>>) -> Result<T, u32> {
    match r {
        Ok(o) if o.is_ok() => Ok(o.value),
        Ok(o) => Err(o.code),
        Err(_) => Err(outcome::NO_SERVER),
    }
}

/// Request header (`<Name>Idl::ID`, `LEVEL`, `OP_*`) for a call that travels as its own words (an io_ring `OP_CALL`).
#[inline]
pub fn header(id: u32, level: u16, op: u16) -> u64 {
    azos_idl::header(id, level, op)
}

/// [`value`] for a word reply (io_ring `OP_CALL` window, status first). `NO_SERVER` if the status is not served or does not decode.
pub fn reply_value<T: Wire>(words: &[u64; azos_idl::MSG_WORDS_MAX]) -> Result<T, u32> {
    let msg = MsgDesc { version: azos_idl::MSG_VERSION, n_words: words.len() as u8, words: *words, ..MsgDesc::default() };
    let mut r = Reader::new(&msg);
    let out = r.status().map(|()| <Out<T> as Wire>::get(&mut r));
    value(out.and_then(|o| r.finish().map(|()| o)))
}

/// Fill `buf` from the entropy pool behind `ep` (`READ`). `NOT_READY` leaves `buf` untouched (pool unseeded). `DENIED` without `READ`. `NO_SERVER` if the call missed the kernel.
pub fn entropy_read(ep: azos_abi::cap::HandleWord, buf: &mut [u8]) -> Result<(), u32> {
    let mut c = EntropyClient::new(Ep(ep));
    let mut done = 0;
    while done < buf.len() {
        let want = (buf.len() - done).min(entropy::DRAW_WORDS * 8);
        let words = want.div_ceil(8);
        let mut out = match c.draw(words as u32) {
            Ok(o) => o,
            Err(_) => return Err(outcome::NO_SERVER),
        };
        if !out.is_ok() {
            return Err(out.code);
        }
        for (i, b) in buf[done..done + want].iter_mut().enumerate() {
            *b = out.value[i / 8].to_le_bytes()[i % 8];
        }
        // The words were key material on this stack: not left behind.
        // SAFETY: a valid, aligned `&mut [u64; N]`; volatile so it is not elided.
        unsafe { core::ptr::write_volatile(&mut out.value, [0; entropy::DRAW_WORDS]) };
        done += want;
    }
    Ok(())
}

/// Mix `bytes` into the pool behind `ep` (`WRITE`), credited. `DENIED` without `WRITE`. `NO_SERVER` if the call missed the kernel.
pub fn entropy_feed(ep: azos_abi::cap::HandleWord, bytes: &[u8]) -> Result<(), u32> {
    let mut c = EntropyClient::new(Ep(ep));
    for chunk in bytes.chunks(entropy::FEED_WORDS * 8) {
        let mut words = [0u64; entropy::FEED_WORDS];
        for (i, b) in chunk.iter().enumerate() {
            words[i / 8] |= (*b as u64) << (8 * (i % 8));
        }
        let r = c.feed(words, chunk.len().div_ceil(8) as u32);
        // The words were entropy on this stack: not left behind.
        // SAFETY: a valid, aligned `&mut [u64; N]`; volatile so it is not elided.
        unsafe { core::ptr::write_volatile(&mut words, [0; entropy::FEED_WORDS]) };
        match r {
            Ok(o) if o.is_ok() => {}
            Ok(o) => return Err(o.code),
            Err(_) => return Err(outcome::NO_SERVER),
        }
    }
    Ok(())
}

/// `X25519(link static key, peer)` into `shared` through `ep` (`READ`): the kernel's `LinkKey::link_dh`. The key stays in the kernel; the base point as `peer` gives the link's public key.
/// `NOT_READY` if the kernel holds no key, `BAD_ARGUMENT` for a low-order `peer`, `DENIED` without `READ`, `NO_SERVER` if the call missed the kernel.
pub fn link_dh(ep: azos_abi::cap::HandleWord, peer: &[u8; linkkey::KEY_WORDS * 8], shared: &mut [u8; linkkey::KEY_WORDS * 8]) -> Result<(), u32> {
    let mut words = [0u64; linkkey::KEY_WORDS];
    for (i, b) in peer.iter().enumerate() {
        words[i / 8] |= (*b as u64) << (8 * (i % 8));
    }
    let mut out = match LinkKeyClient::new(Ep(ep)).link_dh(words) {
        Ok(o) => o,
        Err(_) => return Err(outcome::NO_SERVER),
    };
    if !out.is_ok() {
        return Err(out.code);
    }
    for (i, b) in shared.iter_mut().enumerate() {
        *b = out.value[i / 8].to_le_bytes()[i % 8];
    }
    // The words were the secret on this stack: not left behind.
    // SAFETY: a valid, aligned `&mut [u64; N]`; volatile so it is not elided.
    unsafe { core::ptr::write_volatile(&mut out.value, [0; linkkey::KEY_WORDS]) };
    Ok(())
}

/// Pinned companion Noise public key from `ep` (`READ`): `Ok(Some)` is the `Noise_IK` pin, `Ok(None)` is nothing pinned (no link).
/// `Err` (`DENIED`, `NO_SERVER`) is a failed call, not "nothing pinned".
pub fn companion_pk_read(ep: azos_abi::cap::HandleWord) -> Result<Option<[u8; linkkey::KEY_WORDS * 8]>, u32> {
    let mut c = LinkKeyClient::new(Ep(ep));
    let out = match c.companion_pk() {
        Ok(o) => o,
        Err(_) => return Err(outcome::NO_SERVER),
    };
    match out.code {
        outcome::OK => {
            let mut pk = [0u8; linkkey::KEY_WORDS * 8];
            for (i, b) in pk.iter_mut().enumerate() {
                *b = out.value[i / 8].to_le_bytes()[i % 8];
            }
            Ok(Some(pk))
        }
        outcome::NO_RESOURCE => Ok(None),
        code => Err(code),
    }
}

/// Read the sensor behind `ep` (`READ`) into `buf`, as far as it fits. The stamp is on [`crate::vdso_now_ns`]'s clock.
/// `NOT_READY` if the driver has nothing yet. `UNSUPPORTED` for LiDAR and camera. `DENIED` without `READ`. `NO_SERVER` if the call missed the kernel.
pub fn sensor_read(ep: azos_abi::cap::HandleWord, buf: &mut [u8]) -> Result<Sample, u32> {
    let s = value(SensorClient::new(Ep(ep)).read())?;
    s.copy_to(buf);
    Ok(s)
}

/// Value `index` of the record of the sensor behind `ep` (`READ`): what it measures, its place and its scale. `UNSUPPORTED` past the last.
pub fn sensor_describe(ep: azos_abi::cap::HandleWord, index: u32) -> Result<sensor::Channel, u32> {
    value(SensorClient::new(Ep(ep)).describe(index))
}

/// Publish the sensor behind `ep` into this task's vDSO page ([`crate::vdso_task_map`] first). `Ok(false)`: only `read` samples it, and the slot stays unpublished.
pub fn sensor_bind_vdso(ep: azos_abi::cap::HandleWord) -> Result<bool, u32> {
    value(SensorClient::new(Ep(ep)).bind_vdso())
}

/// Anonymous read-write memory the kernel copies a camera frame into. Released on drop.
pub struct FrameBuffer(crate::mem::Mapped);

impl FrameBuffer {
    /// First `len` bytes, at most the buffer: the last [`frame_next`] copy. `len` is [`frame::Meta::len`].
    pub fn bytes(&self, len: usize) -> &[u8] {
        let map = self.0.shared();
        // SAFETY: a mapping of this task until the drop; the kernel writes it only in `frame_next` (`&mut FrameBuffer`), so no slice from here is live then.
        unsafe { core::slice::from_raw_parts(map.base() as *const u8, len.min(map.len())) }
    }
}

/// A [`FrameBuffer`] of at least `bytes` (ask with [`frame_buffer_bytes`]). `FAULT` if the object could not be made or mapped.
pub fn frame_buffer(bytes: usize) -> Result<FrameBuffer, u32> {
    let whole = bytes.div_ceil(crate::page_size()).max(1) * crate::page_size();
    crate::mem::mapped(whole).map(FrameBuffer).map_err(|_| outcome::FAULT)
}

/// Least buffer [`frame_next`] accepts, from `ep` (`READ`). `NO_SERVER` if the call missed the kernel.
pub fn frame_buffer_bytes(ep: azos_abi::cap::HandleWord) -> Result<u32, u32> {
    value(FrameClient::new(Ep(ep)).buffer_bytes())
}

/// Copy the newest frame this task has not taken into `buf`. The first call joins as a reader.
/// `NOT_READY` if none yet, `BUSY` if every reader slot is taken, `DENIED` without `READ`, `BAD_ARGUMENT` if too small, `UNSUPPORTED` if the kernel cannot write it, `REFUSED` with no `cam` effect.
pub fn frame_next(ep: azos_abi::cap::HandleWord, buf: &mut FrameBuffer) -> Result<frame::Meta, u32> {
    value(FrameClient::new(Ep(ep)).next(Cap::<frame::FrameBuf>::from_raw(buf.0.cap().raw())))
}

pub fn frame_close(ep: azos_abi::cap::HandleWord) -> Result<(), u32> {
    value(FrameClient::new(Ep(ep)).close())
}

/// Login name as the keystore's words, NUL-padded. `None` if longer than the interface carries.
fn name_words(user: &[u8]) -> Option<[u64; keys::NAME_WORDS]> {
    let mut b = [0u8; 8 * keys::NAME_WORDS];
    b.get_mut(..user.len())?.copy_from_slice(user);
    let w = |i: usize| u64::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3], b[i + 4], b[i + 5], b[i + 6], b[i + 7]]);
    Some([w(0), w(8)])
}

/// Report a login decision to `ep` (`WRITE`). `kind` is a [`keys::report_kind`]. `user` is the name (empty: none).
pub fn keys_login_report(ep: azos_abi::cap::HandleWord, kind: u32, admitted: bool, attempt: u32, reason: u32, user: &[u8]) -> Result<(), u32> {
    // A name the interface cannot carry is about nobody. The decision is reported all the same.
    let user = name_words(user).unwrap_or([0; keys::NAME_WORDS]);
    value(KeysClient::new(Ep(ep)).login_report(kind, admitted as u32, attempt, reason, user))
}

/// Arm this task's one-shot grant for `user`, whom it admitted. Its next `SPAWN_F_USER` spawn is that user's session.
pub fn keys_login_grant(ep: azos_abi::cap::HandleWord, user: &[u8]) -> Result<u64, u32> {
    let user = name_words(user).ok_or(outcome::BAD_ARGUMENT)?;
    value(KeysClient::new(Ep(ep)).login_grant(user))
}

/// Answer for the USB device `claim` that waits, as `user`, who came in over SSH and is an administrator. `credential` is made from their passphrase; it is wiped, whatever the answer.
/// The message had its words: out of line, so a caller's `scrub_stack` covers this frame.
#[inline(never)]
pub fn keys_device_answer(ep: azos_abi::cap::HandleWord, user: &[u8], credential: &mut [u64; keys::BLOCK_WORDS], claim: u64, yes: bool) -> Result<(), u32> {
    let credential = keys::Credential::take(credential);
    // `NOT_READY` is then the device's answer alone.
    keys_login_grant(ep, user).map_err(|e| if e == outcome::NOT_READY { outcome::BUSY } else { e })?;
    // Whatever the answer, the kernel took the grant.
    value(KeysClient::new(Ep(ep)).device_answer(claim, yes as u32, credential))
}

/// [`keys_login_grant`], and `credential`, made from the user's passphrase, for the one `order` that needs it. It is wiped, whatever the answer.
#[inline(never)]
pub fn keys_login_confirm(ep: azos_abi::cap::HandleWord, user: &[u8], order: [u64; 2], credential: &mut [u64; keys::BLOCK_WORDS]) -> Result<(), u32> {
    let credential = keys::Credential::take(credential);
    keys_login_grant(ep, user)?;
    value(KeysClient::new(Ep(ep)).login_confirm(order, credential))
}

/// Drop this task's armed grant, and with `end_session` its open key session.
pub fn keys_login_drop(ep: azos_abi::cap::HandleWord, end_session: bool) -> Result<(), u32> {
    value(KeysClient::new(Ep(ep)).login_drop(end_session as u32))
}

/// Run `f` with a read-write memory object the kernel can touch, `input` copied to its start, mapped at the pointer. One page, or the whole pages of a longer input in one contiguous run. Released before return.
fn with_buf<T, R>(input: &[u8], f: impl FnOnce(*const u8, Cap<T>) -> Result<R, u32>) -> Result<R, u32> {
    use azos_abi::syscall_nr::{SHM_CREATE_KIND_SHIFT, SHM_KIND_CONTIG};
    if input.len() > keys::KEX_INPUT_MAX {
        return Err(outcome::BAD_ARGUMENT);
    }
    let pages = input.len().div_ceil(crate::page_size()).max(1);
    let kind = if pages > 1 { SHM_KIND_CONTIG << SHM_CREATE_KIND_SHIFT } else { 0 };
    let (cap, base) = crate::mem::create_mapped(pages as u64, crate::SHM_RW | kind).map_err(|_| outcome::FAULT)?;
    // SAFETY: `base` is the start of a `pages`-page read-write mapping this task owns until the release below, and `input` fits in it.
    let mapped = unsafe { core::slice::from_raw_parts_mut(base.as_ptr(), pages * crate::page_size()) };
    mapped[..input.len()].copy_from_slice(input);
    let result = f(mapped.as_mut_ptr(), Cap::<T>::from_raw(cap.raw()));
    // The exchange input ends with the shared secret, including when signing fails.
    crate::rand::wipe(&mut mapped[..input.len()]);
    let _ = crate::mem::release(cap);
    result
}

/// Sign `msg` (1..=[`keys::SIGN_MSG_MAX`] bytes) with key `key` on `ep` (`READ`), through a memory object released before return. The answer is the signature and its length, [`keys::alg::sig_bytes`] of the key's algorithm; the rest is zeros.
/// `DENIED` (policy, owner, image, or uses), `NO_RESOURCE` if `key` is not a key, `BAD_ARGUMENT`, `FAULT` if the object failed or the length is no signature's, `NO_SERVER` if the call missed the interface.
pub fn keys_sign(ep: azos_abi::cap::HandleWord, key: u32, msg: &[u8]) -> Result<([u8; keys::SIG_MAX], usize), u32> {
    if msg.is_empty() || msg.len() > keys::SIGN_MSG_MAX {
        return Err(outcome::BAD_ARGUMENT);
    }
    signed(msg, |cap| KeysClient::new(Ep(ep)).sign(key, cap, msg.len() as u32))
}

/// A fresh cookie for this task's next server KEXINIT (`WRITE`); [`keys_sign_kex`] spends it.
pub fn keys_kex_cookie(ep: azos_abi::cap::HandleWord) -> Result<[u8; keys::COOKIE_BYTES], u32> {
    let [a, b] = value(KeysClient::new(Ep(ep)).kex_cookie())?;
    let mut c = [0u8; keys::COOKIE_BYTES];
    c[..8].copy_from_slice(&a.to_le_bytes());
    c[8..].copy_from_slice(&b.to_le_bytes());
    Ok(c)
}

/// Sign the SSH exchange hash of `input` (the RFC 4253 section 8 hash input, 1..=[`keys::KEX_INPUT_MAX`] bytes) with `key` (`READ`): the kernel hashes it, finds this task's cookie in the server KEXINIT, and takes the hash as the session id a login proof may name.
/// `DENIED` with no cookie or one the input does not carry; otherwise as [`keys_sign`].
pub fn keys_sign_kex(ep: azos_abi::cap::HandleWord, key: u32, input: &[u8]) -> Result<([u8; keys::SIG_MAX], usize), u32> {
    if input.is_empty() || input.len() > keys::KEX_INPUT_MAX {
        return Err(outcome::BAD_ARGUMENT);
    }
    signed(input, |cap| KeysClient::new(Ep(ep)).sign_kex(key, cap, input.len() as u32))
}

/// One transaction with the I2C device of `ep`: send `out` (needs `WRITE` when not empty), then read `back` (`READ`) after a repeated start. At most [`i2c::TRANSFER_MAX`] bytes together, fewer where the build says so.
/// The error is the outcome code, and with `FAULT` how the bus failed ([`i2c::fault`]), else 0. `back` is written only by a transfer that worked.
pub fn i2c_transfer(ep: azos_abi::cap::HandleWord, out: &[u8], back: &mut [u8]) -> Result<(), (u32, u32)> {
    if out.len() + back.len() > i2c::TRANSFER_MAX {
        return Err((outcome::BAD_ARGUMENT, 0));
    }
    let mut why = 0;
    let done = with_buf(out, |base, cap| match I2cClient::new(Ep(ep)).transfer(out.len() as u32, back.len() as u32, cap) {
        Ok(o) if o.is_ok() => {
            // SAFETY: `base` is the mapping `with_buf` holds until it returns, a page at least; the kernel wrote `back.len()` bytes at its start.
            unsafe { core::ptr::copy_nonoverlapping(base, back.as_mut_ptr(), back.len()) };
            Ok(())
        }
        Ok(o) => {
            why = o.value;
            Err(o.code)
        }
        Err(_) => Err(outcome::NO_SERVER),
    });
    done.map_err(|code| (code, why))
}

fn signed(input: &[u8], call: impl FnOnce(Cap<keys::KeyBuf>) -> azos_idl::Result<Out<u32>>) -> Result<([u8; keys::SIG_MAX], usize), u32> {
    with_buf(input, |base, cap| match call(cap) {
        Ok(o) if o.is_ok() => {
            let n = o.value as usize;
            if n == 0 || n > keys::SIG_MAX {
                return Err(outcome::FAULT);
            }
            let mut sig = [0u8; keys::SIG_MAX];
            // SAFETY: `base` is the mapping `with_buf` holds until it returns, at least `SIGN_BUF_MIN` bytes; the kernel wrote the `n` bytes of the signature at its start.
            unsafe { core::ptr::copy_nonoverlapping(base, sig.as_mut_ptr(), n) };
            Ok((sig, n))
        }
        Ok(o) => Err(o.code),
        Err(_) => Err(outcome::NO_SERVER),
    })
}

/// Show the kernel the client's signature of the public-key login of `user` (`WRITE`): the ssh-ed25519 `key`, the SSH session id and the 64-byte signature. Good for the next admitted [`keys_login_report`] of this task, once.
/// `DENIED` if the key is not the user's or the signature does not verify, `BAD_ARGUMENT` for a name the interface cannot carry.
pub fn keys_login_prove(ep: azos_abi::cap::HandleWord, user: &[u8], key: &[u8; 32], session_id: &[u8; 32], signature: &[u8; 64]) -> Result<(), u32> {
    let user = name_words(user).ok_or(outcome::BAD_ARGUMENT)?;
    let mut proof = [0u8; keys::PROOF_BYTES];
    proof[..32].copy_from_slice(key);
    proof[32..64].copy_from_slice(session_id);
    proof[64..].copy_from_slice(signature);
    with_buf(&proof, |_, cap| match KeysClient::new(Ep(ep)).login_prove(cap, user) {
        Ok(o) if o.is_ok() => Ok(()),
        Ok(o) => Err(o.code),
        Err(_) => Err(outcome::NO_SERVER),
    })
}
