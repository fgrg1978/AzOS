# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""azos.py: AzOS kernel commands for gdb (`make debug` sources it).

    az-tasks            the task table: slot, tid, state, priority, class, running CPU
    az-cpus             the task each online CPU runs
    az-caps TID         the capability table of a task's domain
    az-dmesg [N]        the kernel log ring (the last N records)
    az-config [PATTERN] the Kconfig the build was made with ($azos_kconfig)

The commands read memory only; the structure walks are in azos_core.py.
"""
import os
import sys

import gdb

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../lib"))
import azos_tools  # noqa: E402,F401

import azos_core  # noqa: E402


def target():
    elf = gdb.current_progspace().filename
    if not elf:
        raise azos_core.AzError("no kernel ELF is loaded (`file <elf>`)")
    try:
        text = int(gdb.parse_and_eval("&_text_start"))
    except gdb.error:
        text = 0
    inferior = gdb.selected_inferior()
    return azos_core.elf_target(elf, text, lambda a, n: inferior.read_memory(a, n).tobytes())


class Command(gdb.Command):
    def __init__(self, name, run, usage):
        super().__init__(name, gdb.COMMAND_USER)
        self.run, self.__doc__ = run, usage

    def invoke(self, arg, from_tty):
        try:
            for line in self.run(arg.split()):
                gdb.write(line + "\n")
        except azos_core.AzError as e:
            raise gdb.GdbError("%s: %s" % (self.name, e))


def kconfig_path():
    value = gdb.convenience_variable("azos_kconfig")
    return str(value) if value is not None else ""


def config(args):
    path = args[1] if len(args) > 1 else kconfig_path()
    return azos_core.az_config(path, args[0] if args else "")


def caps(args):
    if len(args) != 1:
        raise azos_core.AzError("usage: az-caps TID")
    return azos_core.az_caps(target(), int(args[0], 0))


Command("az-tasks", lambda a: azos_core.az_tasks(target()), "az-tasks: the task table.")
Command("az-cpus", lambda a: azos_core.az_cpus(target()), "az-cpus: the task each online CPU runs.")
Command("az-caps", caps, "az-caps TID: the capability table of the task's domain.")
Command("az-dmesg", lambda a: azos_core.az_dmesg(target(), int(a[0], 0) if a else 0), "az-dmesg [N]: the kernel log ring.")
Command("az-config", config, "az-config [PATTERN] [PATH]: the Kconfig the build was made with.")
