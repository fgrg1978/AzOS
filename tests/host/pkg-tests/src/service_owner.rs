// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a package's services belong to: the signing key and the package's name, not the version.

use crate::{author, build, signer_text, stranger, verify, Device0, Spec, CEILING};

/// Using the versioned package ID as the owner breaks the upgrade assertion.
#[test]
fn owner_is_signer_and_name() {
    let (a, b) = (author(), stranger());
    let device = Device0::with_signers(&(signer_text("a", &a, CEILING) + &signer_text("b", &b, CEILING)));
    let topology = device.topology();
    let owner = |spec: &Spec, key: &_| verify(&build(spec, key), &topology).unwrap().owner();
    let mut spec = Spec::acme();
    let original = owner(&spec, &a);
    spec.version.push_str("-update");
    spec.images[0].1.push(1);
    assert_eq!(owner(&spec, &a), original, "a signed upgrade changed the owner");
    assert_ne!(owner(&spec, &b), original, "another signer's package of that name");
    spec.name.push_str("-other");
    assert_ne!(owner(&spec, &a), original, "another package of that signer");
}
