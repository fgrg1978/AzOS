#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# The Cargo LTO mode of one ring-3 ELF: `user_lto.sh ELF KCONFIG_CONFIG CLASS_TABLE SYSIMG_CLIENT`
# prints thin, off or false. The class of the ELF (tools/build/user_lto_class.tsv) names the
# Kconfig choice USER_LTO_<class>; a sealed-image client and the shared runtime are never LTO.
elf=$1 config=$2 table=$3 sysimg_client=$4
class=$(awk -F '\t' -v elf="$elf" '$1 == elf {print $2}' "$table") || exit 1
case "$class" in
    drivers-hot) thin=CONFIG_USER_LTO_DRIVERS_HOT_THIN ;;
    net-stack) thin=CONFIG_USER_LTO_NET_STACK_THIN ;;
    hmi) thin=CONFIG_USER_LTO_HMI_THIN ;;
    other) thin=CONFIG_USER_LTO_OTHER_THIN ;;
    shared) thin= ;;
    *) echo "user_lto: $elf: invalid or missing LTO class" >&2; exit 1 ;;
esac

# The sealed image relinker needs the native objects and archive members
# from the original link. Cargo LTO would absorb them into the client.
if [ -n "$sysimg_client" ] || [ "$class" = shared ]; then
    echo false
elif [ -n "$thin" ] && grep -qx "$thin=y" "$config" 2>/dev/null; then
    echo thin
else
    echo off
fi
