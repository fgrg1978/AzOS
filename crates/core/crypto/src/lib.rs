// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Use [`entropy`] for kernel pool draws and seed handling.
//! [`dice`] derives measured node identities and replays their boot stages.

#![no_std]

pub use azos_crng::atomic64;
pub mod ct;
pub mod sha256;
pub mod aes;
pub mod x25519;
pub mod secure_channel;
pub mod ed25519;
pub mod sig;
pub mod key_handover;
pub mod keyset;
pub mod entropy;
pub mod jitter;
pub mod rng;
pub mod seed_policy;
pub mod seeded_word;
pub mod hkdf;
pub mod dice;
pub mod measure_log;
pub mod measure;
pub mod board_seed;
pub mod nic_mac;
pub mod placement;
pub mod breakglass;
pub mod chachapoly;
pub mod noise;
pub mod wkdm;
pub mod keystore;
