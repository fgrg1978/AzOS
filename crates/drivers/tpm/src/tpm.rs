// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The commands AzOS sends a TPM 2.0. Password and policy sessions authorize NV commands. Every
//! parse goes through [`wire::Reader`], so a size on the wire cannot read past the response.
//!
//! * `pcr_*`: measured boot submits one event per stage. The TPM hashes it for each allocated bank.
//! * The kernel's three NV index kinds ([`Bound`]) are the anti-rollback floor (the highest set bit
//!   of a `TPM_NT_BITS` index: the TPM only lets it gain bits, so it only rises, and further indexes
//!   continue one that is full, up to [`FLOOR_MAX`]), the sealed security log's anchor (an extend index) and its
//!   counter. Each is defined in the owner hierarchy with an empty auth value and a policy that
//!   allows its one write command (`PolicyCommandCode`) once the board PCRs of a
//!   [`crate::root::Binding`] hold their values (`PolicyPCR`): software that can only send commands
//!   cannot write them, and a password derived from public inputs opens nothing. An existing index
//!   is adopted only if `NV_ReadPublic` shows exactly that definition, so an earlier build's
//!   password index fails closed. An owner-hierarchy index can still be undefined and redefined
//!   at zero, and only the platform's undeletable variant keeps it.
//! * `floor_*`, `chain_*` and `counter_*` on [`Tpm`]: the same commands under a password, for the
//!   earlier password definition ([`FLOOR_ATTRS`], [`CHAIN_ATTRS`], [`COUNTER_ATTRS`]), which the
//!   kernel no longer defines or adopts.
//! * In a salted session, [`crate::salted::Sealed`] authenticates successful NV reads and mutations,
//!   encrypts read and extend payloads, and authenticates the visible set-bits mask.
//! * [`crate::root`] protects the keystore NV index with a PCR policy and locks it until reset.
//!
//! `TPM_RC_RETRY` and `TPM_RC_TESTING` mean the command did not run: it is sent again after
//! 20 ms, doubling up to 2 s (Linux `tpm_transmit`'s backoff), seven times; then the code is
//! the answer.

use crate::tis::{DeviceInfo, Duration, CMD_MAX, HEADER_BYTES, RESP_MAX};
use crate::wire::{self, Cmd, Reader};
use crate::{Error, Transport};

pub const PCR_COUNT: u8 = 24;
pub const DIGEST_BYTES: usize = 32;
/// A `TPM2B_AUTH` holds at most a digest; 32 covers the floor index's SHA-256.
pub const AUTH_MAX: usize = 32;
pub const NV_MAX: usize = 128;
pub const FLOOR_BYTES: u16 = 8;
/// What one index holds: floor `n` is bit `n - 1`.
pub const FLOOR_BITS: u32 = 64;
/// The highest floor of a bound floor index and the banks after it ([`floor_bank`]).
pub const FLOOR_MAX: u32 = 253;
pub const FLOOR_BANKS: u32 = 4;
const _: () = assert!(bank_base(FLOOR_BANKS) == FLOOR_MAX && FLOOR_BANKS <= 16);

/// The lowest bit of a bank after the first says the bank was opened: it is set before the bank below fills up. One that
/// somebody undefined and defined again lacks it, and only the bound PCRs' session can set it.
pub(crate) const BANK_OPENED: u32 = 1;

/// The floor when every bank before `bank` is full: the first holds 64 levels, the others 63 beside their mark.
pub(crate) const fn bank_base(bank: u32) -> u32 {
    if bank == 0 { 0 } else { FLOOR_BITS + (bank - 1) * (FLOOR_BITS - BANK_OPENED) }
}

/// The index that continues floor `index` after `bank` full ones; bank 0 is `index` itself.
/// Floors are numbered below 0x10, so no bank meets another index of ours.
pub const fn floor_bank(index: u32, bank: u32) -> u32 {
    if bank == 0 { index } else { index & !0xF | (index & 0xF) << 4 | bank }
}
/// In the owner range (`0x01000000..=0x01BFFFFF`), a number of our own.
pub const FLOOR_INDEX: u32 = 0x0150_0001;
/// `AUTHWRITE | AUTHREAD | NO_DA`: the dictionary-attack lockout must not be able to freeze
/// the boot's floor read.
pub const ORDINARY_ATTRS: u32 = (1 << 2) | (1 << 18) | (1 << 25);
/// `TPM_NT_*` types sit in `TPMA_NV` bits 7:4.
pub const NV_NT_BITS: u32 = 2 << 4;
pub const FLOOR_ATTRS: u32 = ORDINARY_ATTRS | NV_NT_BITS;
/// `POLICYWRITE | AUTHREAD | NO_DA`, defined with an empty auth value: anyone reads the floor,
/// only a session satisfying its policy ([`crate::policy::bound`], [`crate::policy::floor_names`]) raises it.
pub const FLOOR_POLICY_ATTRS: u32 = NV_POLICYWRITE | (1 << 18) | (1 << 25) | NV_NT_BITS;
pub const CHAIN_POLICY_ATTRS: u32 = NV_POLICYWRITE | (1 << 18) | (1 << 25) | NV_NT_EXTEND;
pub const COUNTER_POLICY_ATTRS: u32 = NV_POLICYWRITE | (1 << 18) | (1 << 25) | NV_NT_COUNTER;
pub const NV_NT_EXTEND: u32 = 4 << 4;
/// The earlier password definition of the three kinds below: refused at adoption, kept for the tests that must show it.
pub const CHAIN_ATTRS: u32 = ORDINARY_ATTRS | NV_NT_EXTEND;
pub const CHAIN_BYTES: u16 = DIGEST_BYTES as u16;
pub const CHAIN_INDEX: u32 = 0x0150_0003;
pub const NV_NT_COUNTER: u32 = 1 << 4;
pub const COUNTER_ATTRS: u32 = ORDINARY_ATTRS | NV_NT_COUNTER;
pub const COUNTER_BYTES: u16 = 8;
pub const COUNTER_INDEX: u32 = 0x0150_0004;
/// The key set's floors (update key epoch, module key epoch, record sequence), one floor-type index each.
pub const KEY_FLOOR_INDEX: [u32; 3] = [0x0150_0005, 0x0150_0006, 0x0150_0007];
/// The [`Bound::Chain`] index that vouches for the OTA floors kept in files.
pub const FLOOR_ANCHOR_INDEX: u32 = 0x0150_0008;
/// Counts the changes of the first user's SSH key. Defined by [`Tpm::counter_provision`] with an empty password and bound
/// to no PCR, so it outlives an update: whoever raises it only ends the key, and the TPM never lets it go back.
pub const SSH_KEY_COUNTER_INDEX: u32 = 0x0150_0009;
/// Where a floor or an extend index is kept while it is defined again ([`crate::salted::Sealed::floor_carry`],
/// [`crate::salted::Sealed::chain_rebind`]).
pub const fn floor_spare(index: u32) -> u32 {
    index | 0x100
}
/// Only `NV_UndefineSpaceSpecial`, under the index's policy, deletes it.
pub const NV_POLICY_DELETE: u32 = 1 << 10;
/// The owner hierarchy's `NV_UndefineSpace` and `Clear` cannot remove it.
pub const NV_PLATFORMCREATE: u32 = 1 << 30;
pub const UNDELETABLE_ATTRS: u32 = NV_POLICY_DELETE | NV_PLATFORMCREATE;
pub const UNDELETABLE_POLICY_LEN: u16 = DIGEST_BYTES as u16;
/// `SHA-256("azos/tpm/an index nothing deletes")`, a digest no sequence of policy commands is
/// known to produce.
pub const UNDELETABLE_POLICY: [u8; DIGEST_BYTES] = [
    0x2a, 0xab, 0x5a, 0xf8, 0x60, 0x44, 0x7b, 0xfe, 0x6b, 0xc4, 0x5c, 0xfc, 0x57, 0x42, 0xf1, 0xad, 0x57, 0xad, 0x40, 0x2b,
    0xbb, 0xc0, 0x39, 0xbc, 0xd9, 0x22, 0x20, 0x12, 0xe8, 0xa8, 0xbd, 0xf7,
];
/// Whether `p` is the definition the driver would make of `index` with `attrs`, `size` and `policy`, and in which hierarchy.
pub(crate) fn nv_definition(p: &NvPublic, attrs: u32, size: u16, policy: &[u8]) -> Result<Adopted, Error> {
    let defined = p.attrs & !nv_state(attrs);
    let same_policy = usize::from(p.policy_len) == policy.len() && p.policy[..policy.len()] == *policy;
    if p.size != size || p.name_alg != wire::ALG_SHA256 {
        return Err(Error::NvMismatch);
    }
    if defined == attrs && same_policy {
        return Ok(Adopted::Owner);
    }
    let platform_policy = if policy.is_empty() { undeletable_policy(p) } else { same_policy };
    if defined == attrs | UNDELETABLE_ATTRS && platform_policy {
        return Ok(Adopted::Undeletable);
    }
    Err(Error::NvMismatch)
}

/// A same-length digest of another value is not the undeletable policy.
fn undeletable_policy(p: &NvPublic) -> bool {
    p.policy_len == UNDELETABLE_POLICY_LEN && p.policy == UNDELETABLE_POLICY
}

/// The highest set bit of a floor index's value, 0 while none is set; stray lower bits do not move it.
pub(crate) const fn floor_level(b: [u8; FLOOR_BYTES as usize]) -> u32 {
    u64::BITS - u64::from_be_bytes(b).leading_zeros()
}

/// `TPM_RC_AUTH_FAIL` or `TPM_RC_BAD_AUTH` (format one): an index that refuses the driver's
/// password is someone else's.
pub const fn rc_is_auth_refused(rc: u32) -> bool {
    rc & 0x80 != 0 && matches!(rc & 0x3F, 0x0E | 0x22)
}
pub const SECRET_BYTES: u16 = 32;
pub const SECRET_INDEX: u32 = 0x0150_0002;
/// The [`Bound::Chain`] index that vouches for the recorder's stop state on the medium.
pub const STOP_ANCHOR_INDEX: u32 = 0x0150_000A;
pub const NV_WRITE_STCLEAR: u32 = 1 << 14;
pub const NV_READ_STCLEAR: u32 = 1 << 31;
pub const NV_POLICYWRITE: u32 = 1 << 3;
pub const NV_POLICYREAD: u32 = 1 << 19;
pub const SECRET_ATTRS: u32 = NV_POLICYREAD | NV_POLICYWRITE | NV_WRITE_STCLEAR | NV_READ_STCLEAR;
/// Set by the TPM after the first write: state, not compared.
pub const NV_WRITTEN: u32 = 1 << 29;
/// State too, but ignored only on an index defined with the matching `_STCLEAR`; a lock on
/// any other index is a right the definition did not ask for.
const NV_WRITELOCKED: u32 = 1 << 11;
const NV_READLOCKED: u32 = 1 << 28;

pub(crate) const fn nv_state(attrs: u32) -> u32 {
    NV_WRITTEN
        | if attrs & NV_WRITE_STCLEAR != 0 { NV_WRITELOCKED } else { 0 }
        | if attrs & NV_READ_STCLEAR != 0 { NV_READLOCKED } else { 0 }
}

/// The three NV index kinds the kernel defines under a [`crate::root::Binding`], each written by one command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    /// `NV_SetBits`: the anti-rollback floor and the key set's floors.
    Floor,
    /// `NV_Extend`: the security log's anchor and the OTA floors'.
    Chain,
    /// `NV_Increment`: the security log's counter.
    Counter,
}

impl Bound {
    pub const fn attrs(self) -> u32 {
        match self {
            Bound::Floor => FLOOR_POLICY_ATTRS,
            Bound::Chain => CHAIN_POLICY_ATTRS,
            Bound::Counter => COUNTER_POLICY_ATTRS,
        }
    }

    pub const fn size(self) -> u16 {
        match self {
            Bound::Floor => FLOOR_BYTES,
            Bound::Chain => CHAIN_BYTES,
            Bound::Counter => COUNTER_BYTES,
        }
    }

    /// The only command its policy allows.
    pub const fn command(self) -> u32 {
        match self {
            Bound::Floor => wire::CC_NV_SET_BITS,
            Bound::Chain => wire::CC_NV_EXTEND,
            Bound::Counter => wire::CC_NV_INCREMENT,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Adopted {
    /// The driver's own definition; whoever can send owner commands can undefine it.
    Owner,
    Undeletable,
}

/// `TPMS_NV_PUBLIC`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvPublic {
    pub index: u32,
    pub name_alg: u16,
    pub attrs: u32,
    /// `authPolicy`'s length and its first [`DIGEST_BYTES`] bytes, zero padded.
    pub policy_len: u16,
    pub policy: [u8; DIGEST_BYTES],
    pub size: u16,
}

#[derive(Clone, Copy)]
pub enum Auth<'a> {
    Password(&'a [u8]),
    Policy(u32),
    /// The salted session of a sealed command proves this auth value by its HMAC, which never
    /// crosses the bus.
    Session(&'a [u8]),
}

impl Auth<'_> {
    pub(crate) fn entry(self, c: &mut Cmd) -> Result<(), Error> {
        match self {
            Auth::Password(p) if p.len() > AUTH_MAX => return Err(Error::BadArgument),
            Auth::Password(p) => c.pw_entry(p),
            Auth::Policy(s) if s >> 24 == 0x03 => c.policy_entry(s),
            Auth::Policy(_) => return Err(Error::BadArgument),
            Auth::Session(_) => return Err(Error::BadArgument),
        }
        Ok(())
    }

    pub(crate) fn put(self, c: &mut Cmd) -> Result<(), Error> {
        let at = c.pos();
        c.u32(0);
        self.entry(c)?;
        c.put_u32_at(at, (c.pos() - at - 4) as u32);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupType {
    Clear = 0,
    /// Resumes what a `Shutdown(STATE)` saved.
    State = 1,
}

const RETRY_FIRST_US: u32 = 20_000;
const RETRY_MAX_US: u32 = 2_000_000;

/// A TPM implements a handful of hashes; more banks than this is `Malformed`.
pub const MAX_BANKS: usize = 8;

/// Bit `n` of `pcrs` is PCR `n`; a PCR above 31 is not a PC-client one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PcrBank {
    pub alg: u16,
    pub pcrs: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PcrBanks {
    banks: [PcrBank; MAX_BANKS],
    n: usize,
}

impl PcrBanks {
    pub fn banks(&self) -> &[PcrBank] {
        &self.banks[..self.n]
    }

    pub fn holds(&self, alg: u16, pcrs: core::ops::Range<u8>) -> bool {
        self.banks().iter().any(|b| b.alg == alg && pcrs.clone().all(|p| p < 32 && b.pcrs & 1 << p != 0))
    }
}

/// Maximum wire sizes, bounded by both the TPM properties and our buffers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub command: usize,
    pub response: usize,
    pub nv: usize,
}

pub struct Tpm<T: Transport> {
    pub(crate) salt_primary: Option<crate::policy::Name>,
    pub(crate) salt_ek: Option<crate::policy::Name>,
    limits: Option<Limits>,
    t: T,
}

impl<T: Transport> Tpm<T> {
    pub fn new(t: T) -> Self {
        Tpm { t, limits: None, salt_primary: None, salt_ek: None }
    }

    pub fn transport(&mut self) -> &mut T {
        &mut self.t
    }

    pub fn probe(&mut self) -> Result<DeviceInfo, Error> {
        self.t.probe()
    }

    pub(crate) fn run<'a>(
        &mut self, cmd: Cmd, dur: Duration, tag: u16, out: &'a mut [u8; RESP_MAX],
    ) -> Result<&'a [u8], Error> {
        let (command, response) = self.limits.map_or((CMD_MAX, RESP_MAX), |l| (l.command, l.response));
        if cmd.bytes_out().len() > command {
            return Err(Error::BadCommand);
        }
        let mut pause = RETRY_FIRST_US;
        loop {
            let n = self.t.transmit(cmd.bytes_out(), &mut out[..response], dur)?;
            if n > response {
                return Err(Error::BadResponseSize);
            }
            let rc = (n >= HEADER_BYTES).then(|| u32::from_be_bytes([out[6], out[7], out[8], out[9]]));
            let again = matches!(rc, Some(wire::RC_RETRY | wire::RC_TESTING));
            if !again || pause > RETRY_MAX_US {
                return wire::parse_response(&out[..n], tag);
            }
            self.t.pause_us(pause);
            pause *= 2;
        }
    }

    /// `TPM_RC_INITIALIZE` is success: the firmware ran Startup before us.
    pub fn startup(&mut self, kind: StartupType) -> Result<(), Error> {
        self.salt_primary = None;
        let mut c = Cmd::new(wire::ST_NO_SESSIONS, wire::CC_STARTUP);
        c.u16(kind as u16);
        let mut out = [0u8; RESP_MAX];
        match self.run(c.finish()?, Duration::Medium, wire::ST_NO_SESSIONS, &mut out) {
            Ok(_) | Err(Error::Tpm(wire::RC_INITIALIZE)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// The last command before power goes: without it the next `Startup` counts an unorderly
    /// shutdown, which feeds the dictionary-attack lockout. `State` saves what `Startup(State)`
    /// resumes (TPM 2.0 Part 1, Startup).
    pub fn shutdown(&mut self, kind: StartupType) -> Result<(), Error> {
        let mut c = Cmd::new(wire::ST_NO_SESSIONS, wire::CC_SHUTDOWN);
        c.u16(kind as u16);
        let mut out = [0u8; RESP_MAX];
        self.run(c.finish()?, Duration::Medium, wire::ST_NO_SESSIONS, &mut out).map(|_| ())
    }

    pub fn get_random(&mut self, out: &mut [u8]) -> Result<(), Error> {
        let mut done = 0;
        while done < out.len() {
            let want = (out.len() - done).min(DIGEST_BYTES);
            let mut c = Cmd::new(wire::ST_NO_SESSIONS, wire::CC_GET_RANDOM);
            c.u16(want as u16);
            let mut buf = [0u8; RESP_MAX];
            let body = self.run(c.finish()?, Duration::Short, wire::ST_NO_SESSIONS, &mut buf)?;
            let mut r = Reader::new(body);
            let got = r.tpm2b()?;
            // An empty answer would loop forever; more than asked is a lie.
            if got.is_empty() || got.len() > want || r.remaining() != 0 {
                return Err(Error::Malformed);
            }
            out[done..done + got.len()].copy_from_slice(got);
            done += got.len();
        }
        Ok(())
    }

    pub fn limits(&mut self) -> Result<Limits, Error> {
        if let Some(limits) = self.limits {
            return Ok(limits);
        }
        let last = wire::PT_NV_BUFFER_MAX;
        let mut next = wire::PT_MAX_COMMAND_SIZE;
        let (mut command, mut response, mut nv) = (0, 0, 0);
        while next <= last {
            let mut c = Cmd::new(wire::ST_NO_SESSIONS, wire::CC_GET_CAPABILITY);
            c.u32(wire::CAP_TPM_PROPERTIES);
            c.u32(next);
            c.u32(last - next + 1);
            let mut buf = [0; RESP_MAX];
            let mut r = Reader::new(self.run(c.finish()?, Duration::Short, wire::ST_NO_SESSIONS, &mut buf)?);
            let more = r.u8()?;
            if more > 1 || r.u32()? != wire::CAP_TPM_PROPERTIES {
                return Err(Error::Malformed);
            }
            let count = r.u32()?;
            if count == 0 {
                return Err(Error::Malformed);
            }
            for _ in 0..count {
                let property = r.u32()?;
                let value = r.u32()? as usize;
                if property < next {
                    return Err(Error::Malformed);
                }
                next = property.saturating_add(1);
                match property {
                    wire::PT_MAX_COMMAND_SIZE => command = value.min(CMD_MAX),
                    wire::PT_MAX_RESPONSE_SIZE => response = value.min(RESP_MAX),
                    wire::PT_NV_BUFFER_MAX => nv = value.min(CMD_MAX / 2),
                    _ => {}
                }
            }
            if r.remaining() != 0 {
                return Err(Error::Malformed);
            }
            if more == 0 {
                break;
            }
        }
        if command < HEADER_BYTES || response < HEADER_BYTES || nv == 0 {
            return Err(Error::Malformed);
        }
        let limits = Limits { command, response, nv };
        self.limits = Some(limits);
        Ok(limits)
    }

    #[cfg(feature = "test-support")]
    /// Hash the event in every allocated bank. Return the SHA-256 measurement for the boot log.
    /// Password authorization: nothing the bus carries is authenticated (see [`crate::salted::Sealed::pcr_event`]).
    pub fn pcr_event(&mut self, pcr: u8, event: &[u8]) -> Result<[u8; DIGEST_BYTES], Error> {
        self.unsealed(|s| s.pcr_event(pcr, event))
    }

    #[cfg(feature = "test-support")]
    /// The image ID is already a SHA-256 measurement: extend it as the SHA-256 value of every bank.
    pub fn pcr_image_id(&mut self, pcr: u8, id: &[u8; DIGEST_BYTES]) -> Result<[u8; DIGEST_BYTES], Error> {
        self.unsealed(|s| s.pcr_image_id(pcr, id))
    }

    #[cfg(feature = "test-support")]
    pub fn pcr_extend(&mut self, pcr: u8, digest: &[u8; DIGEST_BYTES]) -> Result<(), Error> {
        self.unsealed(|s| s.pcr_extend(pcr, digest))
    }

    pub fn pcr_read(&mut self, pcr: u8) -> Result<[u8; DIGEST_BYTES], Error> {
        if pcr >= PCR_COUNT {
            return Err(Error::BadArgument);
        }
        let selection = crate::policy::selection(1 << pcr)?;
        let mut c = Cmd::new(wire::ST_NO_SESSIONS, wire::CC_PCR_READ);
        c.bytes(&selection);
        let mut out = [0u8; RESP_MAX];
        let body = self.run(c.finish()?, Duration::Short, wire::ST_NO_SESSIONS, &mut out)?;
        let mut r = Reader::new(body);
        let _update_counter = r.u32()?;
        // The selection actually read: it must be exactly the one asked for
        // (a PCR the bank does not have comes back unselected).
        if r.bytes(selection.len())? != selection {
            return Err(Error::Malformed);
        }
        if r.u32()? != 1 {
            return Err(Error::Malformed);
        }
        let d = r.tpm2b()?;
        if d.len() != DIGEST_BYTES || r.remaining() != 0 {
            return Err(Error::Malformed);
        }
        let mut v = [0u8; DIGEST_BYTES];
        v.copy_from_slice(d);
        Ok(v)
    }

    /// `GetCapability(TPM_CAP_PCRS)`: at most [`MAX_BANKS`] banks, each selection inside the
    /// response, nothing after them.
    pub fn pcr_banks(&mut self) -> Result<PcrBanks, Error> {
        let mut c = Cmd::new(wire::ST_NO_SESSIONS, wire::CC_GET_CAPABILITY);
        c.u32(wire::CAP_PCRS);
        c.u32(0);
        c.u32(1);
        let mut out = [0u8; RESP_MAX];
        let body = self.run(c.finish()?, Duration::Short, wire::ST_NO_SESSIONS, &mut out)?;
        let mut r = Reader::new(body);
        let _more_data = r.u8()?;
        if r.u32()? != wire::CAP_PCRS {
            return Err(Error::Malformed);
        }
        let count = r.u32()? as usize;
        if count > MAX_BANKS {
            return Err(Error::Malformed);
        }
        let mut b = PcrBanks::default();
        for slot in b.banks.iter_mut().take(count) {
            let alg = r.u16()?;
            let n = r.u8()? as usize;
            let sel = r.bytes(n)?;
            let pcrs = sel.iter().take(4).enumerate().fold(0u32, |a, (i, &v)| a | (v as u32) << (8 * i));
            *slot = PcrBank { alg, pcrs };
        }
        if r.remaining() != 0 {
            return Err(Error::Malformed);
        }
        b.n = count;
        Ok(b)
    }

    /// An ordinary index in the owner hierarchy (the slow class: it allocates NV flash).
    /// `TPM_RC_NV_DEFINED` comes back as `Err(Tpm(..))`.
    pub fn nv_define(
        &mut self, owner_auth: &[u8], index: u32, attrs: u32, size: u16, auth: &[u8],
    ) -> Result<(), Error> {
        self.nv_define_in(wire::RH_OWNER, owner_auth, index, attrs, size, auth, &[])
    }

    #[expect(clippy::too_many_arguments, reason = "the parameters mirror TPM2_NV_DefineSpace")]
    fn nv_define_in(
        &mut self, hierarchy: u32, hier_auth: &[u8], index: u32, attrs: u32, size: u16, auth: &[u8], policy: &[u8],
    ) -> Result<(), Error> {
        if hier_auth.len() > AUTH_MAX || auth.len() > AUTH_MAX || !(policy.is_empty() || policy.len() == DIGEST_BYTES) {
            return Err(Error::BadArgument);
        }
        let mut c = Cmd::new(wire::ST_SESSIONS, wire::CC_NV_DEFINE_SPACE);
        c.u32(hierarchy);
        c.pw_auth(hier_auth);
        c.tpm2b(auth);
        // TPM2B_NV_PUBLIC: index, nameAlg, attributes, policy, size.
        c.u16((4 + 2 + 4 + 2 + policy.len() + 2) as u16);
        c.u32(index);
        c.u16(wire::ALG_SHA256);
        c.u32(attrs);
        c.tpm2b(policy);
        c.u16(size);
        let mut out = [0u8; RESP_MAX];
        let body = self.run(c.finish()?, Duration::Long, wire::ST_SESSIONS, &mut out)?;
        wire::session_params(body).map(|_| ())
    }

    /// Has the owner hierarchy a password? Then nothing here defines or deletes an index.
    pub(crate) fn owner_has_password(&mut self) -> Result<bool, Error> {
        let mut c = Cmd::new(wire::ST_NO_SESSIONS, wire::CC_GET_CAPABILITY);
        c.u32(wire::CAP_TPM_PROPERTIES);
        c.u32(wire::PT_PERMANENT);
        c.u32(1);
        let mut out = [0u8; RESP_MAX];
        let mut r = Reader::new(self.run(c.finish()?, Duration::Short, wire::ST_NO_SESSIONS, &mut out)?);
        let _more_data = r.u8()?;
        if (r.u32()?, r.u32()?, r.u32()?) != (wire::CAP_TPM_PROPERTIES, 1, wire::PT_PERMANENT) {
            return Err(Error::Malformed);
        }
        let state = r.u32()?;
        if r.remaining() != 0 {
            return Err(Error::Malformed);
        }
        Ok(state & wire::OWNER_AUTH_SET != 0)
    }

    /// Delete an owner-hierarchy index. The TPM refuses a platform one.
    pub(crate) fn nv_undefine(&mut self, owner_auth: &[u8], index: u32) -> Result<(), Error> {
        if owner_auth.len() > AUTH_MAX {
            return Err(Error::BadArgument);
        }
        let mut c = Cmd::new(wire::ST_SESSIONS, wire::CC_NV_UNDEFINE_SPACE);
        c.u32(wire::RH_OWNER);
        c.u32(index);
        c.pw_auth(owner_auth);
        let mut out = [0u8; RESP_MAX];
        let body = self.run(c.finish()?, Duration::Long, wire::ST_SESSIONS, &mut out)?;
        wire::session_params(body).map(|_| ())
    }

    /// The kernel does not call this; it is the platform-hierarchy form that board provisioning and the tests use.
    ///
    /// The undeletable variant in the platform hierarchy (empty platform password): no policy
    /// session gives [`UNDELETABLE_POLICY`], and the owner's commands do not reach a platform
    /// index. Firmware that disabled the platform hierarchy makes the TPM refuse it. An index
    /// with a `policy` keeps it: deleting it is an ADMIN command, which only a policy holding
    /// `PolicyCommandCode(NV_UndefineSpaceSpecial)` authorizes.
    pub fn nv_create_undeletable(
        &mut self, index: u32, attrs: u32, size: u16, auth: &[u8], policy: &[u8],
    ) -> Result<Adopted, Error> {
        let delete = if policy.is_empty() { &UNDELETABLE_POLICY[..] } else { policy };
        match self.nv_define_in(wire::RH_PLATFORM, &[], index, attrs | UNDELETABLE_ATTRS, size, auth, delete) {
            Ok(()) => Ok(Adopted::Undeletable),
            Err(Error::Tpm(wire::RC_NV_DEFINED)) => self.nv_adopt(&[], index, attrs, size, auth, policy),
            Err(e) => Err(e),
        }
    }

    /// The reply must name the index asked for and carry nothing past the area and the name.
    pub fn nv_read_public(&mut self, index: u32) -> Result<NvPublic, Error> {
        let mut c = Cmd::new(wire::ST_NO_SESSIONS, wire::CC_NV_READ_PUBLIC);
        c.u32(index);
        let mut out = [0u8; RESP_MAX];
        let body = self.run(c.finish()?, Duration::Short, wire::ST_NO_SESSIONS, &mut out)?;
        let mut r = Reader::new(body);
        let area = r.tpm2b()?;
        let _name = r.tpm2b()?;
        if r.remaining() != 0 {
            return Err(Error::Malformed);
        }
        let mut a = Reader::new(area);
        let (named, name_alg, attrs) = (a.u32()?, a.u16()?, a.u32()?);
        let policy = a.tpm2b()?;
        let mut digest = [0u8; DIGEST_BYTES];
        let kept = policy.len().min(DIGEST_BYTES);
        digest[..kept].copy_from_slice(&policy[..kept]);
        let p = NvPublic { index: named, name_alg, attrs, policy_len: policy.len() as u16, policy: digest, size: a.u16()? };
        if a.remaining() != 0 || p.index != index {
            return Err(Error::Malformed);
        }
        Ok(p)
    }

    pub fn nv_write(&mut self, index: u32, auth: &[u8], offset: u16, data: &[u8]) -> Result<(), Error> {
        if auth.len() > AUTH_MAX || data.is_empty() || data.len() > NV_MAX || data.len() > self.limits()?.nv {
            return Err(Error::BadArgument);
        }
        let mut c = Cmd::new(wire::ST_SESSIONS, wire::CC_NV_WRITE);
        c.u32(index);
        c.u32(index);
        c.pw_auth(auth);
        c.tpm2b(data);
        c.u16(offset);
        let mut out = [0u8; RESP_MAX];
        let body = self.run(c.finish()?, Duration::Medium, wire::ST_SESSIONS, &mut out)?;
        wire::session_params(body).map(|_| ())
    }

    /// The TPM has no command that clears a bit.
    pub fn nv_set_bits(&mut self, index: u32, auth: &[u8], bits: u64) -> Result<(), Error> {
        self.nv_set_bits_as(index, Auth::Password(auth), bits)
    }

    pub fn nv_set_bits_as(&mut self, index: u32, auth: Auth, bits: u64) -> Result<(), Error> {
        let mut c = Cmd::new(wire::ST_SESSIONS, wire::CC_NV_SET_BITS);
        c.u32(index);
        c.u32(index);
        auth.put(&mut c)?;
        c.u64(bits);
        let mut out = [0u8; RESP_MAX];
        let body = self.run(c.finish()?, Duration::Medium, wire::ST_SESSIONS, &mut out)?;
        wire::session_params(body).map(|_| ())
    }

    pub fn nv_extend(&mut self, index: u32, auth: &[u8], data: &[u8]) -> Result<(), Error> {
        if auth.len() > AUTH_MAX || data.is_empty() || data.len() > self.limits()?.nv {
            return Err(Error::BadArgument);
        }
        let mut c = Cmd::new(wire::ST_SESSIONS, wire::CC_NV_EXTEND);
        c.u32(index);
        c.u32(index);
        c.pw_auth(auth);
        c.tpm2b(data);
        let mut out = [0u8; RESP_MAX];
        let body = self.run(c.finish()?, Duration::Medium, wire::ST_SESSIONS, &mut out)?;
        wire::session_params(body).map(|_| ())
    }

    pub fn nv_increment(&mut self, index: u32, auth: &[u8]) -> Result<(), Error> {
        if auth.len() > AUTH_MAX {
            return Err(Error::BadArgument);
        }
        let mut c = Cmd::new(wire::ST_SESSIONS, wire::CC_NV_INCREMENT);
        c.u32(index);
        c.u32(index);
        c.pw_auth(auth);
        let mut out = [0u8; RESP_MAX];
        let body = self.run(c.finish()?, Duration::Medium, wire::ST_SESSIONS, &mut out)?;
        wire::session_params(body).map(|_| ())
    }

    pub fn nv_read(&mut self, index: u32, auth: &[u8], offset: u16, out: &mut [u8]) -> Result<(), Error> {
        if auth.len() > AUTH_MAX || out.is_empty() || out.len() > NV_MAX || out.len() > self.limits()?.nv {
            return Err(Error::BadArgument);
        }
        let mut c = Cmd::new(wire::ST_SESSIONS, wire::CC_NV_READ);
        c.u32(index);
        c.u32(index);
        c.pw_auth(auth);
        c.u16(out.len() as u16);
        c.u16(offset);
        let mut buf = [0u8; RESP_MAX];
        let body = self.run(c.finish()?, Duration::Medium, wire::ST_SESSIONS, &mut buf)?;
        let params = wire::session_params(body)?;
        let mut r = Reader::new(params);
        let data = r.tpm2b()?;
        if data.len() != out.len() || r.remaining() != 0 {
            return Err(Error::Malformed);
        }
        out.copy_from_slice(data);
        Ok(())
    }

    pub fn nv_lock(&mut self, cc: u32, index: u32, auth: Auth) -> Result<(), Error> {
        if !matches!(cc, wire::CC_NV_WRITE_LOCK | wire::CC_NV_READ_LOCK) {
            return Err(Error::BadArgument);
        }
        let mut c = Cmd::new(wire::ST_SESSIONS, cc);
        c.u32(index);
        c.u32(index);
        auth.put(&mut c)?;
        let mut out = [0u8; RESP_MAX];
        let body = self.run(c.finish()?, Duration::Short, wire::ST_SESSIONS, &mut out)?;
        wire::session_params(body).map(|_| ())
    }

    /// Read first so a provisioned index can be adopted with the owner hierarchy closed.
    pub fn nv_adopt(
        &mut self, owner_auth: &[u8], index: u32, attrs: u32, size: u16, auth: &[u8], policy: &[u8],
    ) -> Result<Adopted, Error> {
        if owner_auth.len() > AUTH_MAX || auth.len() > AUTH_MAX || !(policy.is_empty() || policy.len() == DIGEST_BYTES) {
            return Err(Error::BadArgument);
        }
        let p = match self.nv_read_public(index) {
            Ok(p) => p,
            Err(Error::Tpm(wire::RC_HANDLE_1)) => {
                match self.nv_define_in(wire::RH_OWNER, owner_auth, index, attrs, size, auth, policy) {
                    Ok(()) => return Ok(Adopted::Owner),
                    Err(Error::Tpm(wire::RC_NV_DEFINED)) => self.nv_read_public(index)?,
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        };
        nv_definition(&p, attrs, size, policy)
    }

    pub fn floor_provision(&mut self, owner_auth: &[u8], index: u32, auth: &[u8]) -> Result<Adopted, Error> {
        self.nv_adopt(owner_auth, index, FLOOR_ATTRS, FLOOR_BYTES, auth, &[])
    }

    pub fn floor_read(&mut self, index: u32, auth: &[u8]) -> Result<u32, Error> {
        let mut b = [0u8; FLOOR_BYTES as usize];
        match self.nv_read(index, auth, 0, &mut b) {
            Ok(()) => Ok(floor_level(b)),
            Err(Error::Tpm(wire::RC_NV_UNINITIALIZED)) => Ok(0),
            Err(e) => Err(e),
        }
    }

    /// Raise to `to` if higher; returns the floor in force. A lower value is not sent, and one
    /// above [`FLOOR_BITS`] has no bit: `BadArgument`.
    pub fn floor_raise(&mut self, index: u32, auth: &[u8], to: u32) -> Result<u32, Error> {
        if to > FLOOR_BITS {
            return Err(Error::BadArgument);
        }
        let cur = self.floor_read(index, auth)?;
        if to <= cur {
            return Ok(cur);
        }
        self.nv_set_bits(index, auth, crate::policy::floor_bits(to))?;
        Ok(to)
    }

    pub fn chain_provision(&mut self, owner_auth: &[u8], index: u32, auth: &[u8]) -> Result<Adopted, Error> {
        self.nv_adopt(owner_auth, index, CHAIN_ATTRS, CHAIN_BYTES, auth, &[])
    }

    pub fn counter_provision(&mut self, owner_auth: &[u8], index: u32, auth: &[u8]) -> Result<Adopted, Error> {
        self.nv_adopt(owner_auth, index, COUNTER_ATTRS, COUNTER_BYTES, auth, &[])
    }

    /// 0 until the first increment, which the TPM starts above any counter it has held.
    pub fn counter_read(&mut self, index: u32, auth: &[u8]) -> Result<u64, Error> {
        let mut b = [0u8; COUNTER_BYTES as usize];
        match self.nv_read(index, auth, 0, &mut b) {
            Ok(()) => Ok(u64::from_be_bytes(b)),
            Err(Error::Tpm(wire::RC_NV_UNINITIALIZED)) => Ok(0),
            Err(e) => Err(e),
        }
    }

    pub fn counter_increment(&mut self, index: u32, auth: &[u8]) -> Result<u64, Error> {
        self.nv_increment(index, auth)?;
        self.counter_read(index, auth)
    }

    /// Zeros until the first extend: the value the TPM starts an extend index from.
    pub fn chain_read(&mut self, index: u32, auth: &[u8]) -> Result<[u8; DIGEST_BYTES], Error> {
        let mut b = [0u8; DIGEST_BYTES];
        match self.nv_read(index, auth, 0, &mut b) {
            Ok(()) => Ok(b),
            Err(Error::Tpm(wire::RC_NV_UNINITIALIZED)) => Ok([0; DIGEST_BYTES]),
            Err(e) => Err(e),
        }
    }

    /// `None` while the index was never written.
    pub fn secret_read(&mut self, index: u32, auth: &[u8]) -> Result<Option<[u8; SECRET_BYTES as usize]>, Error> {
        let mut b = [0u8; SECRET_BYTES as usize];
        match self.nv_read(index, auth, 0, &mut b) {
            Ok(()) => Ok(Some(b)),
            Err(Error::Tpm(wire::RC_NV_UNINITIALIZED)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The stored secret, else `fresh` (the caller's random bytes) written and read back, so a
    /// second boot reads what the TPM holds; `fresh` never overwrites a stored secret.
    pub fn secret_load_or_create(
        &mut self, index: u32, auth: &[u8], fresh: &[u8; SECRET_BYTES as usize],
    ) -> Result<[u8; SECRET_BYTES as usize], Error> {
        if let Some(s) = self.secret_read(index, auth)? {
            return Ok(s);
        }
        self.nv_write(index, auth, 0, fresh)?;
        self.secret_read(index, auth)?.ok_or(Error::Malformed)
    }

    /// No write, then no read, until the next TPM Reset or Restart; issued whether or not a
    /// secret is stored, so nobody can plant one for the next boot. Both locks are asked for even
    /// when the first is refused; the first refusal is the answer.
    pub fn secret_lock(&mut self, index: u32, auth: &[u8]) -> Result<(), Error> {
        let w = self.nv_lock(wire::CC_NV_WRITE_LOCK, index, Auth::Password(auth));
        let r = self.nv_lock(wire::CC_NV_READ_LOCK, index, Auth::Password(auth));
        w.and(r)
    }
}
