// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The pressure service's pure parts, included from `userspace/services/pressd`.

#[path = "../../../../userspace/services/pressd/src/policy.rs"]
pub mod policy;
#[path = "../../../../userspace/services/pressd/src/service.rs"]
pub mod service;
