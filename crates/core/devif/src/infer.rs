// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One endpoint capability is one client context, and the service picks the variant. Only [`Infer::infer`] and [`Done`] are ABI.
//! `NO_RESOURCE` means no such model. `BAD_ARGUMENT` means a bad tensor, hint, or arena. `UNSUPPORTED` means no backend. `BUSY` means no working memory. `REFUSED` means the deadline cannot be met, so nothing ran. `FAULT` means the backend failed. `NOT_READY` means the variant is not loaded.

use crate::outcome::Out;
use azos_idl::{azos_interface, Cap, Reader, Wire, Writer};

/// The interface id (ASCII "INFR").
pub const INFER_ID: u32 = 0x494E_4652;

pub const ENDPOINT: &str = "endpoint.infer";

/// Badge of the calling grant of [`ENDPOINT`]: the context the broker admits. Stamped by the kernel when the row's capability is minted.
pub const CALLER_BADGE: u32 = 1;

/// [`CALLER_BADGE`] when `perms` is a calling grant (`WRITE`, no `READ`). `None` for the serving grant (`READ`), which is plain.
pub const fn grant_badge(perms: u8) -> Option<u32> {
    use azos_abi::cap::CapPerms;
    if perms & CapPerms::WRITE.bits() != 0 && perms & CapPerms::READ.bits() == 0 {
        Some(CALLER_BADGE)
    } else {
        None
    }
}

/// A tensor as the model's manifest lays it out. The input is held with `READ`, the output with `READ | WRITE`.
pub struct Tensor;
pub struct CmdQueue;
pub struct DoneQueue;
/// Memory the commands name tensors in, by offset. The service holds `READ | WRITE`.
pub struct Arena;

/// The publisher's order of the fallback list decides.
pub const HINT_NONE: u32 = 0;
/// Among the variants that fit, the one whose signed energy is lowest. A tie goes to the earlier in the list.
pub const HINT_LOW_ENERGY: u32 = 1;

/// Words of one slot of either queue: one 64-byte cache line.
pub const SLOT_WORDS: usize = 8;
pub const TENSOR_ALIGN: u64 = 16;

/// First eight bytes of the SHA-256 digest of the model's manifest, little-endian. Echoed as [`Done::model_hash`], so a client served after a replacement sees it.
pub fn model_ref(manifest_digest: &[u8; 32]) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&manifest_digest[..8]);
    u64::from_le_bytes(w)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Done {
    pub model_hash: u64,
    pub variant_id: u32,
    /// The backend it ran on (`azos_ml::bundle::BACKEND_*`).
    pub backend: u32,
    /// Wall time of the run, microseconds (saturating).
    pub latency_us: u32,
    /// Energy the run was charged, microjoules (saturating): the variant's signed cost-table figure. Reported to the client, not charged to its scheduling context.
    pub energy_uj: u32,
}

impl Wire for Done {
    const WORDS: usize = 5;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.model_hash.put(w);
        self.variant_id.put(w);
        self.backend.put(w);
        self.latency_us.put(w);
        self.energy_uj.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let model_hash = u64::get(r);
        let variant_id = u32::get(r);
        let backend = u32::get(r);
        let latency_us = u32::get(r);
        Done { model_hash, variant_id, backend, latency_us, energy_uj: u32::get(r) }
    }
}

/// Unstable, with [`Infer::attach`]: not an ABI layout yet. Tensor sizes are the model's, not the command's.
#[azos_idl::unstable_layout]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cmd {
    /// The client's name for the command, echoed in the completion.
    pub tag: u64,
    pub model_ref: u64,
    /// Where the input tensor starts in the arena, a multiple of [`TENSOR_ALIGN`].
    pub in_off: u64,
    /// Where the output tensor goes, a multiple of [`TENSOR_ALIGN`]. The two ranges do not overlap.
    pub out_off: u64,
    /// [`HINT_NONE`] or [`HINT_LOW_ENERGY`].
    pub energy_hint: u32,
    /// Absolute deadline, nanoseconds on `clock_id`. 0 = none.
    pub deadline: u64,
    /// The clock `deadline` is read on (`ClockId` raw value; 0 = `MONO`).
    pub clock_id: u32,
}

/// Unstable, with [`Infer::attach`]: not an ABI layout yet. `code` is an outcome. `done` is meaningful only when it is `OK` (zero otherwise).
#[azos_idl::unstable_layout]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    pub tag: u64,
    pub code: u32,
    pub done: Done,
}

impl Cmd {
    pub fn to_slot(&self) -> [u64; SLOT_WORDS] {
        [
            self.tag,
            self.model_ref,
            self.in_off,
            self.out_off,
            self.energy_hint as u64,
            self.deadline,
            self.clock_id as u64,
            0,
        ]
    }

    /// `None` when a field does not fit its type or the reserved word is not zero. A slot the service does not understand is refused, not guessed at.
    pub fn from_slot(s: &[u64; SLOT_WORDS]) -> Option<Cmd> {
        if s[7] != 0 {
            return None;
        }
        Some(Cmd {
            tag: s[0],
            model_ref: s[1],
            in_off: s[2],
            out_off: s[3],
            energy_hint: u32::try_from(s[4]).ok()?,
            deadline: s[5],
            clock_id: u32::try_from(s[6]).ok()?,
        })
    }

    /// `Err` is `BAD_ARGUMENT`. Checked before the arena is touched, so a hostile offset reaches no byte outside it.
    pub fn check(&self, arena_bytes: u64, in_bytes: u64, out_bytes: u64) -> Result<(), u32> {
        use crate::outcome::BAD_ARGUMENT;
        if self.energy_hint > HINT_LOW_ENERGY || self.in_off % TENSOR_ALIGN != 0 || self.out_off % TENSOR_ALIGN != 0 {
            return Err(BAD_ARGUMENT);
        }
        let range = |off: u64, len: u64| off.checked_add(len).filter(|&end| end <= arena_bytes).map(|end| (off, end));
        let (Some((ia, ib)), Some((oa, ob))) = (range(self.in_off, in_bytes), range(self.out_off, out_bytes)) else {
            return Err(BAD_ARGUMENT);
        };
        // Empty tensors overlap nothing. A model with none is refused by the manifest check, not here.
        if ia < ob && oa < ib {
            return Err(BAD_ARGUMENT);
        }
        Ok(())
    }
}

impl Completion {
    pub fn to_slot(&self) -> [u64; SLOT_WORDS] {
        [
            self.tag,
            self.code as u64,
            self.done.model_hash,
            self.done.variant_id as u64,
            self.done.backend as u64,
            self.done.latency_us as u64,
            self.done.energy_uj as u64,
            0,
        ]
    }

    pub fn from_slot(s: &[u64; SLOT_WORDS]) -> Option<Completion> {
        if s[7] != 0 {
            return None;
        }
        Some(Completion {
            tag: s[0],
            code: u32::try_from(s[1]).ok()?,
            done: Done {
                model_hash: s[2],
                variant_id: u32::try_from(s[3]).ok()?,
                backend: u32::try_from(s[4]).ok()?,
                latency_us: u32::try_from(s[5]).ok()?,
                energy_uj: u32::try_from(s[6]).ok()?,
            },
        })
    }
}

#[azos_interface(id = 0x494E_4652, level = 1)]
pub trait Infer {
    /// Run `model_ref` on `input` into `output` before `MsgDesc::deadline` (absolute, on the monotonic clock, set with `with_deadline`, 0 is no deadline). Both tensors move with the call and must be the model's sizes (`BAD_ARGUMENT` otherwise).
    /// A run is not idempotent in what it charges, so a lost reply is not asked again (`degrade`). Needs `WRITE`.
    #[at_most_once]
    #[on_failure(degrade)]
    #[deadline_ns = 50_000_000]
    #[budget_us = 500]
    fn infer(&mut self, model_ref: u64, input: Cap<Tensor>, output: Cap<Tensor>, energy_hint: u32) -> Out<Done>;
    /// The service pops [`Cmd`]s from `cmds`, runs them on tensors in `arena`, and pushes a [`Completion`] on `done` for each. `BUSY` while attached, `BAD_ARGUMENT` if a handle is not a memory object of the right rights, `NOT_READY` if there is no backend yet. Needs `WRITE`.
    #[unstable]
    #[once_only]
    #[on_failure(degrade)]
    #[deadline_ns = 5_000_000]
    #[budget_us = 200]
    fn attach(&mut self, cmds: Cap<CmdQueue>, done: Cap<DoneQueue>, arena: Cap<Arena>) -> Out<()>;
    /// Let go of the three objects. A command not yet popped completes with `REFUSED` first. Needs `WRITE`.
    #[unstable]
    #[idempotent]
    fn detach(&mut self) -> Out<()>;
}
