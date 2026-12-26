// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Is this package what one of the device's signers signed?
//!
//! Parse the container first ([`Package::parse`]). Then the algorithm, which
//! must be the device's ([`azos_crypto::sig::SigAlg::CONFIGURED`]), and the
//! key and signature lengths it allows. Then the key id against the
//! topology's `[signer.NAME]` sections. A key the device does not admit is
//! refused before its signature is looked at. Then the signature over the
//! 78-byte message, and after that the metadata. Image length is checked
//! with the head ([`verify_head`]). Each image's SHA-256 needs the bytes
//! ([`verify`]). The rows are left to [`crate::admit`].

use azos_crypto::sha256::sha256;
use azos_topology::{SignerSpec, Topology};

use crate::container::{accepted_alg, Package};
use crate::meta::Meta;
use crate::Refusal;

/// Signer, signature and metadata have checked out. [`verify`] has also
/// checked the images. `'p` borrows the package bytes, `'a` the topology.
#[derive(Clone, Copy, Debug)]
pub struct Verified<'p, 'a> {
    /// The package.
    pub pkg: Package<'p>,
    /// Metadata, parsed only after the signature verified.
    pub meta: Meta<'p>,
    /// Copy of the signer the topology admitted. The topology can then take
    /// the package's rows.
    pub signer: SignerSpec<'a>,
    /// The signer's index in the topology.
    pub signer_index: usize,
    /// [`Package::id`].
    pub id: [u8; 32],
}

/// What a package's programs' services belong to: SHA-256 of the signing key's id and the package's name. Stable across the package's versions, and no other signer or name has it.
pub fn service_owner(key_id: &[u8; 32], name: &str) -> [u8; 32] {
    let mut h = azos_crypto::sha256::Sha256::new();
    h.update(key_id);
    h.update(name.as_bytes());
    h.finalize()
}

impl<'p> Verified<'p, '_> {
    /// [`service_owner`] of this package.
    pub fn owner(&self) -> [u8; 32] {
        service_owner(&self.signer.key_id, self.meta.name)
    }

    /// Bytes of image `i` when the package was read whole. Order follows the
    /// metadata.
    pub fn image(&self, i: usize) -> Option<&'p [u8]> {
        let before: u64 = self.meta.images().iter().take(i).map(|m| m.size as u64).sum();
        let len = self.meta.images().get(i)?.size as u64;
        self.pkg.images.get(before as usize..(before + len) as usize)
    }
}

/// Check `pkg` against the signers of `topo`, image hashes aside.
///
/// The canary features of the crate each skip one step (the signature, the
/// signer lookup, the image hashes). The host suite shows the matching refusal
/// turn into an installed package.
pub fn verify_head<'p, 'a>(pkg: Package<'p>, topo: &Topology<'a>) -> Result<Verified<'p, 'a>, Refusal> {
    let (signer, signer_index) = authenticate(pkg.alg_id, pkg.key, pkg.sig, &pkg.message(), topo)?;
    let meta = Meta::parse(pkg.meta).map_err(Refusal::Meta)?;
    if meta.images_total() != pkg.images_len as u64 {
        return Err(Refusal::Images(meta.images().len() as u16));
    }
    Ok(Verified { pkg, meta, signer, signer_index, id: pkg.id() })
}

/// First of the three checks every signed file in this crate must pass,
/// and the order they are tried in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuthError {
    /// The algorithm id is not the device's, or the key or signature has a
    /// length no key or signature of that algorithm has.
    Algorithm(u16),
    /// The key is not one of the topology's signers.
    UnknownSigner,
    /// The topology names no signer, so no key would do.
    NoSigner,
    /// The signature does not verify.
    Signature,
}

impl From<AuthError> for Refusal {
    fn from(e: AuthError) -> Self {
        match e {
            AuthError::Algorithm(a) => Refusal::Algorithm(a),
            AuthError::UnknownSigner => Refusal::UnknownSigner,
            AuthError::NoSigner => Refusal::NoSigner,
            AuthError::Signature => Refusal::Signature,
        }
    }
}

/// Algorithm, signer and signature of a signed file. Packages and the
/// repository index ([`crate::index`]) share this. `message` is what was
/// signed. Returns a copy of the admitted signer and its topology index.
///
/// The canary features of the crate skip the signature and the signer lookup
/// here, so a forged package and a forged index are both accepted.
pub fn authenticate<'a>(
    alg_id: u16,
    key: &[u8],
    sig: &[u8],
    message: &[u8],
    topo: &Topology<'a>,
) -> Result<(SignerSpec<'a>, usize), AuthError> {
    let alg = accepted_alg(alg_id, key, sig).ok_or(AuthError::Algorithm(alg_id))?;
    if topo.signers().is_empty() {
        return Err(AuthError::NoSigner);
    }
    let key_id = azos_crypto::sig::key_id(alg_id, key);
    let signer_index = if cfg!(feature = "pkg-signer-canary") {
        0
    } else {
        topo.signers().iter().position(|s| s.key_id == key_id).ok_or(AuthError::UnknownSigner)?
    };
    let signer = *topo.signers().get(signer_index).ok_or(AuthError::UnknownSigner)?;
    if !cfg!(feature = "pkg-verify-skip-canary") && !alg.verify(key, message, sig) {
        return Err(AuthError::Signature);
    }
    Ok((signer, signer_index))
}

/// Check the whole file `bytes` against the signers of `topo`, image hashes
/// included.
pub fn verify<'p, 'a>(bytes: &'p [u8], topo: &Topology<'a>) -> Result<Verified<'p, 'a>, Refusal> {
    let pkg = Package::parse(bytes).map_err(Refusal::Container)?;
    let v = verify_head(pkg, topo)?;
    if !cfg!(feature = "pkg-image-canary") {
        for (i, img) in v.meta.images().iter().enumerate() {
            let data = v.image(i).ok_or(Refusal::Images(i as u16))?;
            if sha256(data) != img.sha256 {
                return Err(Refusal::Images(i as u16));
            }
        }
    }
    Ok(v)
}
