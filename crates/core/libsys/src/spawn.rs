// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Caller-owned, contiguous spawn request storage.

use azos_abi::ushell::{count_cstrs, Move, SpawnReq, SPAWN_REQ_SIZE, SPAWN_REQ_VERSION};

/// Encode the request into caller-owned storage. The kernel enforces the configured limits.
pub fn encode<'a>(out: &'a mut [u8], flags: u32, moves: &[Move], argv: &[u8], pers: &[u8]) -> Option<&'a mut [u8]> {
    let moves_end = SPAWN_REQ_SIZE.checked_add(moves.len().checked_mul(core::mem::size_of::<Move>())?)?;
    let argv_end = moves_end.checked_add(argv.len())?;
    let end = argv_end.checked_add(pers.len())?;
    let mut req = SpawnReq {
        version: SPAWN_REQ_VERSION, flags,
        nmoves: u32::try_from(moves.len()).ok()?,
        argc: u32::try_from(count_cstrs(argv)?).ok()?,
        argv_bytes: u32::try_from(argv.len()).ok()?,
        pers_bytes: u32::try_from(pers.len()).ok()?,
        ..SpawnReq::default()
    };
    req.version.size = u32::try_from(end).ok()?;
    req.check_shape(moves, argv, pers, moves.len(), argv.len().checked_add(pers.len())?).ok()?;
    let out = out.get_mut(..end)?;
    out[..SPAWN_REQ_SIZE].copy_from_slice(&req.to_bytes());
    for (dst, m) in out[SPAWN_REQ_SIZE..moves_end].chunks_exact_mut(core::mem::size_of::<Move>()).zip(moves) {
        if !cfg!(feature = "spawn-copy-tail-canary") {
            dst.copy_from_slice(&m.to_bytes());
        }
    }
    out[moves_end..argv_end].copy_from_slice(argv);
    out[argv_end..].copy_from_slice(pers);
    Some(out)
}

/// Hold the child of the request `req`, one [`encode`] wrote, to `pages` frames of the running kernel's size from before
/// its first instruction. `None`, `req` unchanged, for 0 pages or a request of a minor without the field.
pub fn set_page_limit(req: &mut [u8], pages: u32) -> Option<()> {
    let mut prefix = SpawnReq::from_bytes(req)?;
    if pages == 0 || prefix.fixed_len() < SPAWN_REQ_SIZE {
        return None;
    }
    prefix.page_limit = u64::from(pages);
    req.get_mut(..SPAWN_REQ_SIZE)?.copy_from_slice(&prefix.to_bytes());
    Some(())
}

word64! {
/// The most entries a kernel can be built to take in a move list (Kconfig `SPAWN_MOVES_MAX`).
const LENT_MAX: usize = 32;

/// The handle of each entry of the move list of `req`, a request [`encode`] wrote; zeros past them.
pub(super) fn lent(req: &[u8]) -> [u64; LENT_MAX] {
    let mut words = [0; LENT_MAX];
    let (n, at) = SpawnReq::from_bytes(req).map_or((0, req.len()), |r| (r.nmoves as usize, r.fixed_len()));
    let list = req.get(at..).unwrap_or(&[]);
    for (w, m) in words.iter_mut().zip(list.chunks_exact(core::mem::size_of::<Move>())).take(n) {
        *w = Move::from_bytes(m).map_or(0, |m| m.handle);
    }
    words
}

/// Close what the failed spawn of `req` gave back: it has a new handle, written over the one `sent`, and the word its owner
/// knows is stale.
pub(super) fn close_returned(req: &[u8], sent: &[u64; LENT_MAX]) {
    for (now, _) in lent(req).into_iter().zip(sent).filter(|(now, sent)| now != *sent) {
        if let Some(h) = azos_abi::cap::CapHandle::from_wire(now) {
            let _ = super::caps::close(h.to_word());
        }
    }
}
}

/// Read the handle the kernel wrote back, checking the wire representation.
pub fn domain_cap(req: &[u8]) -> Option<azos_abi::cap::HandleWord> {
    let cap = azos_abi::cap::CapHandle::from_wire(SpawnReq::from_bytes(req)?.domain_cap)?;
    Some(cap.to_word())
}
