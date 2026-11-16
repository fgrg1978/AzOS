# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""azos_lldb.py: the commands of azos.py for lldb (`make debug` imports it where lldb is the debugger)."""
import os
import sys

import lldb

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../lib"))
import azos_tools  # noqa: E402,F401

import azos_core  # noqa: E402

KCONFIG = os.environ.get("AZOS_KCONFIG", "")


def target(debugger):
    tgt = debugger.GetSelectedTarget()
    proc = tgt.GetProcess()
    if not proc.IsValid():
        raise azos_core.AzError("not attached: no process (gdb-remote first)")
    elf = tgt.GetModuleAtIndex(0).GetFileSpec()
    path = os.path.join(elf.GetDirectory(), elf.GetFilename())
    text = 0
    found = tgt.FindSymbols("_text_start")
    if found.GetSize():
        text = found.GetContextAtIndex(0).GetSymbol().GetStartAddress().GetLoadAddress(tgt)

    def read(addr, n):
        err = lldb.SBError()
        data = proc.ReadMemory(addr, n, err)
        if err.Fail():
            raise RuntimeError(err.GetCString())
        return data

    return azos_core.elf_target(path, text, read)


def wrap(run):
    def command(debugger, arg, ctx, result, _internal):
        try:
            result.PutCString("\n".join(run(debugger, arg.split())))
        except azos_core.AzError as e:
            result.SetError(str(e))
    return command


def caps(debugger, args):
    if len(args) != 1:
        raise azos_core.AzError("usage: az-caps TID")
    return azos_core.az_caps(target(debugger), int(args[0], 0))


COMMANDS = {
    "az-tasks": lambda d, a: azos_core.az_tasks(target(d)),
    "az-cpus": lambda d, a: azos_core.az_cpus(target(d)),
    "az-caps": caps,
    "az-dmesg": lambda d, a: azos_core.az_dmesg(target(d), int(a[0], 0) if a else 0),
    "az-config": lambda d, a: azos_core.az_config(a[1] if len(a) > 1 else KCONFIG, a[0] if a else ""),
}
for _name in COMMANDS:
    globals()["cmd_" + _name.replace("-", "_")] = wrap(COMMANDS[_name])


def __lldb_init_module(debugger, internal_dict):
    debugger.HandleCommand("script import " + __name__)
    for name in COMMANDS:
        debugger.HandleCommand("command script add -f %s.cmd_%s %s" % (__name__, name.replace("-", "_"), name))
