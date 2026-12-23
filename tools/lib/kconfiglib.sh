# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
# Sourced by the bash scripts that run `python3 -m olddefconfig`: Python finds kconfiglib and its
# tools in third_party/kconfiglib, ahead of any installed copy. The Makefile, .cargo/config.toml
# and tools/lib/azos_tools.py say the same to what they start.
KCONFIGLIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/third_party/kconfiglib"
case ":${PYTHONPATH:-}:" in
    *":$KCONFIGLIB_DIR:"*) ;;
    *) export PYTHONPATH="$KCONFIGLIB_DIR${PYTHONPATH:+:$PYTHONPATH}" ;;
esac
