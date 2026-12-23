# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Exercise the exec prompts through the same Kconfig evaluator as menuconfig."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../tools/lib"))
import azos_tools  # noqa: E402,F401
import kconfiglib  # noqa: E402


def main():
    config = kconfiglib.Kconfig("Kconfig", warn=False)
    limits = (
        ("EXEC_BOUNCE_KB", 8, 128, 1024),
        ("EXEC_BOUNCE_SLOTS", 1, {"EMBEDDED": 1, "SBC": 2, "DESKTOP": 4, "SERVER": 8}, 64),
        ("EXEC_STREAM_MAX_MB", 1, 8, 256),
        ("EXEC_DIGEST_SLOTS", 2, 16, 256),
        ("EXEC_FRAME_SLOTS", 2, 8, 64),
    )
    for profile in ("EMBEDDED", "SBC", "DESKTOP", "SERVER"):
        hwclass = config.syms["HWCLASS_" + profile]
        hwclass.set_value("y")
        assert hwclass.str_value == "y", profile
        for name, low, default, high in limits:
            sym = config.syms[name]
            default = default[profile] if isinstance(default, dict) else default
            assert int(sym.str_value) == default, (profile, name)
            for value in (low, high, 0, low - 1, high + 1):
                sym.set_value(str(value))
                expected = value if low <= value <= high else default
                assert int(sym.str_value) == expected, (profile, name, value, sym.str_value)
            sym.unset_value()


if __name__ == "__main__":
    main()
