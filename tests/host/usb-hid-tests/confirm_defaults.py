# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Expand the keyboard policy even for presets whose stock image has no USB host."""

import kconfiglib


def main():
    config = kconfiglib.Kconfig(warn=False)
    symbols = config.syms
    # Exercise Confidential on the same simulated monitor as kconfig_posture.py.
    symbols["ARCH_HAS_HYP_MONITOR"].defaults = [(config.y, config.y)]
    confirm = symbols["USB_HID_CONFIRM"]
    weaker = symbols["SECURITY_WEAKER_USB_HID_CONFIRM"]
    trust = symbols["USB_HID_TRUST_NAMED"]
    trust_weaker = symbols["SECURITY_WEAKER_USB_HID_TRUST_NAMED"]
    general_on = {"GENERIC", "DESKTOP", "LAPTOP", "IA", "SERVER", "GATEWAY", "IOT_HMI", "WEARABLE"}
    for arch in ("riscv64", "aarch64", "x86_64"):
        for preset in symbols["PRESET_GENERIC"].choice.syms:
            config.load_config(f"config/fragments/arch/{arch}.frag")
            for name in (preset.name, "HWCLASS_SBC", "USB_HOST", "DRV_PCI", "USB_XHCI", "USB_CDC", "FB_GENERIC"):
                symbols[name].set_value("y")
            for level in symbols["SECURITY_GENERAL"].choice.syms:
                level.set_value("y")
                strict = level.name != "SECURITY_GENERAL"
                for hid, serial in (("y", "n"), ("n", "y"), ("y", "y"), ("n", "n")):
                    symbols["USB_HID"].set_value(hid)
                    symbols["USB_CDC_CONSOLE"].set_value(serial)
                    case = (arch, preset.name, level.name, hid, serial)
                    assert preset.str_value == level.str_value == "y", case
                    assert (symbols["USB_HID"].str_value, symbols["USB_CDC_CONSOLE"].str_value) == (hid, serial), case
                    available = "y" in (hid, serial)
                    on = available and (strict or preset.name.removeprefix("PRESET_") in general_on)
                    assert (confirm.str_value == "y") == on, case
                    assert (trust.str_value == "y") == (on and not strict), case
                    assert trust_weaker.str_value == "n", case
                    assert weaker.str_value == "n", case
                    confirm.set_value("n")
                    assert confirm.str_value == "n", case
                    # A contained machine asks for the code all the same, and so does a start held without a seed.
                    assert (symbols["HMI_TRUSTED_PLANE"].str_value == "y") == ("y" in (hid, symbols["ENTROPY_UNSEEDED_HOLD"].str_value)), case
                    assert (weaker.str_value == "y") == on, case
                    confirm.set_value("y")
                    assert (confirm.str_value == "y") == available, case
                    assert (trust.str_value == "y") == (available and not strict), case
                    trust.set_value("y")
                    assert (trust.str_value == "y") == available, case
                    assert (trust_weaker.str_value == "y") == (available and strict), case
                    trust.unset_value()
                    assert weaker.str_value == "n", case
                    confirm.unset_value()


if __name__ == "__main__":
    main()
