#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# cargo for the make recipes: a `build` of `-p azos_kernel` takes the release LTO mode
# from the Kconfig choice KERNEL_LTO in $KCONFIG_CONFIG. AZOS_REAL_CARGO names the
# cargo to run (mk/vars.mk); an explicit CARGO_PROFILE_RELEASE_LTO wins.
case " $* " in
*" build "*" -p azos_kernel "*)
    if [ -z "${CARGO_PROFILE_RELEASE_LTO:-}" ] && [ -n "${KCONFIG_CONFIG:-}" ]; then
        if grep -q '^CONFIG_KERNEL_LTO_THIN=y$' "$KCONFIG_CONFIG" 2>/dev/null; then
            CARGO_PROFILE_RELEASE_LTO=thin
        elif grep -q '^CONFIG_KERNEL_LTO_FAT=y$' "$KCONFIG_CONFIG" 2>/dev/null; then
            CARGO_PROFILE_RELEASE_LTO=fat
        else
            CARGO_PROFILE_RELEASE_LTO=false
        fi
        export CARGO_PROFILE_RELEASE_LTO
    fi ;;
esac
exec "${AZOS_REAL_CARGO:-cargo}" "$@"
