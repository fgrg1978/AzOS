// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The runtime-side crates of the personality layers, as shipped, over a fake kernel.
//!
//! `azos_lx_sys` (the foreign-ABI calls) and `azos_posix_compat` (the handle-as-integer file calls) issue traps the host cannot make. Their sources are pulled in here and name `azos_rt_core` and `azos_libsys`; those two names resolve to the stand-ins in `shims/`, which record each trap. The tests read what the kernel would have been asked. Both sources hold their `no_std` behind `cfg_attr` on the target, so they build as modules here.

#[allow(dead_code, reason = "the suite exercises selected calls of the shipped crate")]
#[path = "../../../../userspace/lib/lx-sys/src/lib.rs"]
mod lx_sys;

#[allow(dead_code, reason = "the suite exercises selected calls of the shipped crate")]
#[path = "../../../../userspace/lib/posix-compat/src/lib.rs"]
mod posix;

#[cfg(test)]
mod places;
#[cfg(test)]
mod sys_calls;
