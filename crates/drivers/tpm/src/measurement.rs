// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::{policy::Digest, salted::Sealed, Error, Transport};

/// Source recorded in the kernel stage of MeasuredBoot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum KernelSource {
    BuildId = 0,
    LiveText = 1,
    ImageId = 2,
}

impl KernelSource {
    pub fn select(image_id: Digest, build_id: impl FnOnce() -> Option<Digest>, text_hash: impl FnOnce() -> Digest)
        -> (Digest, Self)
    {
        let (digest, how) = azos_crypto::dice::kernel_measurement(image_id, build_id, text_hash);
        let source = match how {
            azos_crypto::dice::HOW_IMAGE_ID => Self::ImageId,
            azos_crypto::dice::HOW_BUILD_ID => Self::BuildId,
            _ => Self::LiveText,
        };
        (digest, source)
    }

    pub fn extend<T: Transport>(self, t: &mut Sealed<T>, pcr: u8, id: &Digest) -> Result<Digest, Error> {
        match self {
            Self::ImageId => t.pcr_image_id(pcr, id),
            Self::BuildId | Self::LiveText => t.pcr_event(pcr, id),
        }
    }
}
