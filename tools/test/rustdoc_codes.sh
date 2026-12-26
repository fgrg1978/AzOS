#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# rustdoc for the suites with `compile_fail` examples (`build.rustdoc` of their .cargo/config.toml).
# The stable rustdoc compares the error code of an example only with this variable, and nothing else may see
# it: a build script would take the compiler for a nightly one, and cargo would build the standard library.
RUSTC_BOOTSTRAP=1
export RUSTC_BOOTSTRAP
exec rustdoc "$@"
