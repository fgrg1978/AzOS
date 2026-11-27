// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Only the image SHA-256 is an input. The path and the caller's filter are not.

use crate::filter::SyscallFilter;
use crate::seccomp::{image_filter, image_for_digest, ImageProfile};
use azos_abi::error::Status;

#[derive(Clone, Copy)]
pub struct SpawnPlan {
    pub profile: &'static ImageProfile,
    pub filter: SyscallFilter,
    pub topology_key: &'static str,
}

pub fn plan_spawn(digest: &[u8; 32]) -> Result<SpawnPlan, Status> {
    let profile = image_for_digest(digest).ok_or(Status::Denied)?;
    Ok(SpawnPlan {
        profile,
        filter: image_filter(profile),
        topology_key: profile.image,
    })
}
