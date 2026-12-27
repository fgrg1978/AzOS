// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Every provider refuses an RSA private key (the `deny.toml` claim about RUSTSEC-2023-0071), with a canary that restores the provider's loader.

pub mod fuzz_entry;
#[cfg(test)]
mod handshake;

#[cfg(test)]
mod link;
#[cfg(test)]
mod relay;
#[cfg(test)]
mod rpc;
#[cfg(test)]
mod rsa;
#[cfg(test)]
mod space;
