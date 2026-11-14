// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The real `Caller` beside the real denial sink, which nothing installs: a
// hosted op's refusal with no recorder (`devhost_denial_tests`). The crate's
// `caller` reaches the harness's sink instead.

#[path = "../../../../../crates/core/devhost/src/caller.rs"]
pub mod caller;
#[path = "../../../../../crates/core/devhost/src/denial.rs"]
pub mod denial;
