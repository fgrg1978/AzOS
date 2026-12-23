# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Function definitions only: gen_driver.py puts each where the driver has its `#@fn` line.

# A directory minted for a subdirectory and lent to a child (Kconfig FS_SUBDIR_CAPS):
# the host suite's own cell has the option off, so the rows below set it, on and off.
# Off, `NODE_SUBDIR` is `Unsupported` and nothing is minted; on, a name cannot leave or
# be the directory, rights never widen, the handle follows its parent's revocation, no
# tree minted under /fat/PKG is writable, and a child sees exactly the directory lent.
subdir_host_cfg() { # subdir_host_cfg <file> <y|n>
    cp "${REPO_ROOT}/config/defconfigs/${GATE_LX_ROBOT_DEFC_RV}.config" "$1"
    if [ "$2" = y ]; then echo 'CONFIG_FS_SUBDIR_CAPS=y' >>"$1"; else echo '# CONFIG_FS_SUBDIR_CAPS is not set' >>"$1"; fi
    (cd "$REPO_ROOT" && KCONFIG_CONFIG="$1" python3 -m olddefconfig >/dev/null 2>&1) \
        && if [ "$2" = y ]; then grep -qxF 'CONFIG_FS_SUBDIR_CAPS=y' "$1"; else grep -qxF '# CONFIG_FS_SUBDIR_CAPS is not set' "$1"; fi
}
