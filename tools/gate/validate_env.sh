# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Sourced by validation builds only (`make check-compile`, `make check0 COMPILE_ONLY=1`):
# the environment that makes them cheaper. Nothing here reaches a build that makes
# an image, the size or unsafe budget, vsbench or a gate row: those do not source it.
#
#   CHECK_PROFILE=validate   the type-check uses the `validate` profile (.cargo/config.toml)
# The validate type-checks share one target dir by default (mk/lints.mk CHECK_TARGET_DIR;
# AZOS_SHARED_TARGET=0 turns it off).
export CHECK_PROFILE=validate
