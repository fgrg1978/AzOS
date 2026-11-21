// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Clients of the interfaces the kernel hosts and of driver endpoints
//! (`azos_devif`, D6 part A).
//!
//! A device or a kernel service is an endpoint: the capability a topology row
//! grants, found with [`lookup`], called through a transport ([`Ep`], the v2
//! call, or [`Regs`], the register form for an interface declared
//! `words = 4`) by the generated `<Name>Client`. Nothing here says whether
//! the kernel or a ring-3 driver serves it.

pub use azos_devif::*;

use crate::cap_lookup_host;
use crate::ipc;
use azos_abi::cap::{targets::Endpoint, CapRef};

/// The descriptor-form call (`SYS_IPC_CALL`) on the endpoint capability
/// `.0`: any interface.
#[derive(Clone, Copy, Debug)]
pub struct Ep(pub u32);

impl Transport for Ep {
    fn call(&self, msg: &mut MsgDesc) -> azos_idl::Result {
        ipc::call_msg(endpoint(self.0)?, msg).map_err(transport)
    }
}

/// The view of an endpoint word, or the refusal a call through another word
/// would meet.
fn endpoint(w: u32) -> Result<CapRef<'static, Endpoint>, IdlError> {
    CapRef::from_raw(w).ok_or(IdlError::Transport(-(azos_abi::error::Status::CapKind as isize)))
}

/// The transport's code: the failed call's word.
fn transport(e: azos_abi::call_error::IpcError) -> IdlError {
    if matches!(e, azos_abi::call_error::IpcError::Deadline) {
        return IdlError::DeadlineExpired;
    }
    IdlError::Transport(-(e.code() as isize))
}

/// The register form (`SYS_IPC_CALL`) on the endpoint capability
/// `.0`: four words each way, no capability. Only for an interface declared
/// `words = 4` (a request is the header and up to three arguments; a reply
/// the status and up to three words): the hot paths of the actuators and the
/// sensors.
#[derive(Clone, Copy, Debug)]
pub struct Regs(pub u32);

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

/// This task's endpoint capability to the kernel-hosted interface `key`
/// (`azos_devif::key`) that carries `badge`, or `None`: the task's topology
/// row does not grant it.
pub fn lookup(key: u16, badge: u32) -> Option<u32> {
    let h = cap_lookup_host(key, badge);
    (h > 0).then_some(h as u32)
}

/// Did the call reach the interface, and did the op succeed? The one
/// question most callers of an actuator interface ask of a reply.
pub fn succeeded<T>(r: azos_idl::Result<Out<T>>) -> bool {
    matches!(r, Ok(ref o) if o.is_ok())
}

/// The op's value, or why there is none: the interface's outcome (`DENIED`,
/// `BAD_ARGUMENT`, `REFUSED`, ...), or [`outcome::NO_SERVER`] when the call
/// did not reach the interface at all.
pub fn value<T>(r: azos_idl::Result<Out<T>>) -> Result<T, u32> {
    match r {
        Ok(o) if o.is_ok() => Ok(o.value),
        Ok(o) => Err(o.code),
        Err(_) => Err(outcome::NO_SERVER),
    }
}

/// The request header word of an op (`<Name>Idl::ID`, `LEVEL`, `OP_*`), for a
/// call that travels as words of its own: an io_ring `OP_CALL`
/// (`crate::ring::Ring::call`).
#[inline]
pub fn header(id: u32, level: u16, op: u16) -> u64 {
    azos_idl::header(id, level, op)
}

/// [`value`] for a reply that came back as words: the message window of an
/// io_ring `OP_CALL` (`crate::ring::Ring::reply`), status first.
/// `NO_SERVER` for a reply whose status is not served or that does not decode.
pub fn reply_value<T: Wire>(words: &[u64; azos_idl::MSG_WORDS_MAX]) -> Result<T, u32> {
    let msg = MsgDesc { version: azos_idl::MSG_VERSION, n_words: words.len() as u8, words: *words, ..MsgDesc::default() };
    let mut r = Reader::new(&msg);
    let out = r.status().map(|()| <Out<T> as Wire>::get(&mut r));
    value(out.and_then(|o| r.finish().map(|()| o)))
}

/// Fill `buf` from the kernel entropy pool behind the entropy endpoint `ep`
/// (`READ`). `Err` is the outcome: `NOT_READY` when the pool is unseeded (no
/// entropy source fed it at boot, and no ring-3 entropy driver has fed it
/// since; `buf` is untouched), `DENIED` for a capability
/// without `READ`, `NO_SERVER` when the call did not reach the kernel's
/// interface.
pub fn entropy_read(ep: u32, buf: &mut [u8]) -> Result<(), u32> {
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

/// Mix `bytes`, read from an entropy device, into the kernel pool behind the
/// entropy endpoint `ep` (`WRITE`), credited: what a ring-3 entropy driver
/// feeds. `Err` is the outcome: `DENIED` for a capability without `WRITE`,
/// `NO_SERVER` when the call did not reach the kernel's interface.
pub fn entropy_feed(ep: u32, bytes: &[u8]) -> Result<(), u32> {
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

/// The two statics the companion link needs, from the kernel-hosted `linkkey`
/// endpoint `ep` (`READ`): the robot's static private key (`kernel_static`) and
/// the public key the `Noise_XX` companion must show (`companion_static_pk`).
/// The board key they derive from stays in the kernel. `Err` is the outcome:
/// `NOT_READY` when the kernel holds no key (absent, unprovisioned or all zero),
/// `DENIED` for a capability without `READ`, `NO_SERVER` when the call did not
/// reach the kernel's interface.
pub fn link_statics_read(ep: u32, kernel_sk: &mut [u8; linkkey::KEY_WORDS * 8], companion_xx_pk: &mut [u8; linkkey::KEY_WORDS * 8]) -> Result<(), u32> {
    let mut c = LinkKeyClient::new(Ep(ep));
    let mut sk = match c.kernel_static() {
        Ok(o) => o,
        Err(_) => return Err(outcome::NO_SERVER),
    };
    if !sk.is_ok() {
        return Err(sk.code);
    }
    for (i, b) in kernel_sk.iter_mut().enumerate() {
        *b = sk.value[i / 8].to_le_bytes()[i % 8];
    }
    // The words were the key on this stack: not left behind.
    // SAFETY: a valid, aligned `&mut [u64; N]`; volatile so it is not elided.
    unsafe { core::ptr::write_volatile(&mut sk.value, [0; linkkey::KEY_WORDS]) };
    let pk = match c.companion_static_pk() {
        Ok(o) => o,
        Err(_) => return Err(outcome::NO_SERVER),
    };
    if !pk.is_ok() {
        return Err(pk.code);
    }
    for (i, b) in companion_xx_pk.iter_mut().enumerate() {
        *b = pk.value[i / 8].to_le_bytes()[i % 8];
    }
    Ok(())
}

/// The companion's pinned static Noise public key from the kernel-hosted `linkkey`
/// endpoint `ep` (`READ`): `Ok(Some(key))` when the signed topology's
/// `[peer.companion]` row pins one (the link is `Noise_IK` toward it), `Ok(None)`
/// when nothing is pinned (`Noise_XX`). `Err` is the outcome of a call that
/// failed: `DENIED` for a capability without `READ`, `NO_SERVER` when the
/// call did not reach the kernel's interface. A caller must not read an `Err`
/// as "nothing pinned": that would let a failed call downgrade `IK` to `XX`.
pub fn companion_pk_read(ep: u32) -> Result<Option<[u8; linkkey::KEY_WORDS * 8]>, u32> {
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

/// Read the sensor behind the sensor endpoint `ep` (`READ`): the record is
/// copied into `buf` (as far as it fits) and the sample, with its acquisition
/// stamp on the clock [`crate::vdso_now_ns`] reads, is returned. `Err` is the
/// outcome: `NOT_READY` when the driver has nothing yet, `UNSUPPORTED` for the
/// LiDAR and the camera (their records do not fit a reply), `DENIED`
/// for a capability without `READ`, `NO_SERVER` when the call did not reach the
/// kernel's interface.
pub fn sensor_read(ep: u32, buf: &mut [u8]) -> Result<Sample, u32> {
    let s = value(SensorClient::new(Ep(ep)).read())?;
    s.copy_to(buf);
    Ok(s)
}

/// Publish the sensor behind `ep` into this task's vDSO page
/// ([`crate::vdso_task_map`] first). `Ok(true)`: refreshed at every timer
/// interrupt; `Ok(false)`: bound, but the type has no interrupt-safe source and
/// its slot stays unpublished (read it with [`sensor_read`]).
pub fn sensor_bind_vdso(ep: u32) -> Result<bool, u32> {
    value(SensorClient::new(Ep(ep)).bind_vdso())
}

/// A buffer for [`frame_next`]: an anonymous read-write memory object, mapped
/// in this task, that the kernel copies a camera frame into. Given back on drop.
pub struct FrameBuffer {
    cap: u32,
    base: *const u8,
    bytes: usize,
}

impl FrameBuffer {
    /// The first `len` bytes of the buffer (at most its size): the frame the
    /// last [`frame_next`] copied, with `len` its [`frame::Meta::len`].
    pub fn bytes(&self, len: usize) -> &[u8] {
        // SAFETY: `base` is the start of a mapping of `self.bytes` bytes this
        // task made and owns until the drop; the kernel writes it only during
        // `frame_next`, which takes `&mut FrameBuffer`, so no slice from here
        // is live then.
        unsafe { core::slice::from_raw_parts(self.base, len.min(self.bytes)) }
    }
}

/// A [`FrameBuffer`] of at least `bytes` bytes (ask the camera with
/// [`frame_buffer_bytes`]). `Err` is the outcome: `FAULT` when the object could
/// not be made or mapped.
pub fn frame_buffer(bytes: usize) -> Result<FrameBuffer, u32> {
    let pages = bytes.div_ceil(crate::PAGE_SIZE).max(1);
    let cap = crate::shm_create_typed(pages as u64, crate::SHM_RW);
    if cap <= 0 {
        return Err(outcome::FAULT);
    }
    let cap = cap as u32;
    let va = crate::shm_map_typed(cap);
    if va <= 0 {
        let _ = crate::shm_release_typed(cap);
        return Err(outcome::FAULT);
    }
    Ok(FrameBuffer { cap, base: va as usize as *const u8, bytes: pages * crate::PAGE_SIZE })
}

impl Drop for FrameBuffer {
    fn drop(&mut self) {
        let _ = crate::shm_release_typed(self.cap);
    }
}

/// The least size of the buffer [`frame_next`] takes, from the `frame`
/// endpoint `ep` (`READ`). `Err` is the outcome (`NO_SERVER` when the call did
/// not reach the kernel's interface).
pub fn frame_buffer_bytes(ep: u32) -> Result<u32, u32> {
    value(FrameClient::new(Ep(ep)).buffer_bytes())
}

/// Copy the camera's newest frame this task has not taken into `buf` (and
/// become a reader of the camera if this is the first call): what the bytes are
/// and when they were acquired come back. `Err` is the outcome: `NOT_READY`
/// while there is no new frame (or no camera), `BUSY` when every reader slot is
/// taken, `DENIED` without `READ`, `BAD_ARGUMENT` for a buffer too small,
/// `UNSUPPORTED` for one the kernel cannot write, `REFUSED` when the task's
/// class has no `cam` effect.
pub fn frame_next(ep: u32, buf: &mut FrameBuffer) -> Result<frame::Meta, u32> {
    value(FrameClient::new(Ep(ep)).next(Cap::<frame::FrameBuf>::from_raw(buf.cap)))
}

/// End this task's reading of the camera behind `ep`.
pub fn frame_close(ep: u32) -> Result<(), u32> {
    value(FrameClient::new(Ep(ep)).close())
}

/// A login name in the keystore interface's words: its bytes, NUL-padded.
/// `None` for one longer than the interface carries.
fn name_words(user: &[u8]) -> Option<[u64; keys::NAME_WORDS]> {
    let mut b = [0u8; 8 * keys::NAME_WORDS];
    b.get_mut(..user.len())?.copy_from_slice(user);
    let w = |i: usize| u64::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3], b[i + 4], b[i + 5], b[i + 6], b[i + 7]]);
    Some([w(0), w(8)])
}

/// Report a decision the caller took to the kernel-hosted `keys` endpoint `ep`
/// (`WRITE`), which writes its `login` record
/// ([`azos_devif::Keys::login_report`]): `kind` is one of
/// [`keys::report_kind`], `user` the login name it is about (empty: none).
pub fn keys_login_report(ep: u32, kind: u32, admitted: bool, attempt: u32, reason: u32, user: &[u8]) -> Result<(), u32> {
    // A name the interface cannot carry is about nobody: the decision is
    // reported all the same.
    let user = name_words(user).unwrap_or([0; keys::NAME_WORDS]);
    value(KeysClient::new(Ep(ep)).login_report(kind, admitted as u32, attempt, reason, user))
}

/// Arm the one-shot grant of this task's Domain for `user`, whose key login
/// this task reported admitted ([`azos_devif::Keys::login_grant`]): the next
/// `SPAWN_F_USER` spawn starts an image as that user's session. The root of the
/// user.
pub fn keys_login_grant(ep: u32, user: &[u8]) -> Result<u32, u32> {
    let user = name_words(user).ok_or(outcome::BAD_ARGUMENT)?;
    value(KeysClient::new(Ep(ep)).login_grant(user))
}

/// Drop this task's armed grant, and with `end_session` its open key session
/// too ([`azos_devif::Keys::login_drop`]).
pub fn keys_login_drop(ep: u32, end_session: bool) -> Result<(), u32> {
    value(KeysClient::new(Ep(ep)).login_drop(end_session as u32))
}

/// Sign `msg` (1..=[`keys::SIGN_MSG_MAX`] bytes) with the key `key` of the
/// kernel-hosted `keys` endpoint `ep` (`READ`): the message goes to the kernel
/// in a memory object made for the call, the signature (Ed25519, 64 bytes)
/// comes back in the same one, and the object is given back before this
/// returns. `Err` is the outcome: `DENIED` for a key the caller may not use (its
/// policy, its owner, its image, its uses), `NO_RESOURCE` for a handle that is
/// not a key, `BAD_ARGUMENT` for a length outside the range or a key that does not
/// sign, `FAULT` when the object could not be made or mapped, `NO_SERVER` when
/// the call did not reach the interface.
pub fn keys_sign(ep: u32, key: u32, msg: &[u8]) -> Result<[u8; keys::SIG_BYTES], u32> {
    if msg.is_empty() || msg.len() > keys::SIGN_MSG_MAX {
        return Err(outcome::BAD_ARGUMENT);
    }
    let cap = crate::shm_create_typed(1, crate::SHM_RW);
    if cap <= 0 {
        return Err(outcome::FAULT);
    }
    let cap = cap as u32;
    let va = crate::shm_map_typed(cap);
    let out = if va <= 0 {
        Err(outcome::FAULT)
    } else {
        let base = va as usize as *mut u8;
        // SAFETY: `base` is the start of a one-page read-write mapping this task
        // made just now and owns until `shm_release_typed`; the message is at
        // most `SIGN_MSG_MAX` bytes and the signature `SIG_BYTES`, both within
        // the page.
        unsafe { core::ptr::copy_nonoverlapping(msg.as_ptr(), base, msg.len()) };
        let mut c = KeysClient::new(Ep(ep));
        match c.sign(key, Cap::<keys::KeyBuf>::from_raw(cap), msg.len() as u32) {
            Ok(o) if o.is_ok() => {
                let mut sig = [0u8; keys::SIG_BYTES];
                // SAFETY: as above; the kernel wrote the signature over the message.
                unsafe { core::ptr::copy_nonoverlapping(base, sig.as_mut_ptr(), keys::SIG_BYTES) };
                Ok(sig)
            }
            Ok(o) => Err(o.code),
            Err(_) => Err(outcome::NO_SERVER),
        }
    };
    let _ = crate::shm_release_typed(cap);
    out
}
