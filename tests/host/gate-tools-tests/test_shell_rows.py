#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""What the shell rows of the gate wait for and what they boot, run on stubs (no QEMU, no build).
Run: python3 tests/host/gate-tools-tests/test_shell_rows.py"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/lib"))
import azos_tools  # noqa: E402

SCRIPT = azos_tools.gate_text(REPO)


def function(name):
    """The definition of `name`, by the indentation of its closing brace."""
    start = re.search(rf"^( *){name}\(\) \{{", SCRIPT, re.M)
    line = SCRIPT[start.start():SCRIPT.index("\n", start.start())]
    if line.rstrip().endswith("}"):
        return line
    end = f"\n{start[1]}}}"
    return SCRIPT[start.start():SCRIPT.index(end, start.end()) + len(end)]


def bash(body, *args, **env):
    return subprocess.run(["bash", "-uo", "pipefail", "-c", body, "test", *map(str, args)], cwd=REPO,
                          env={**os.environ, **env}, text=True, capture_output=True)


class ConsoleLines(unittest.TestCase):
    """The console ends a line with `\\n\\r`: `^` must still mean the start of what the guest printed."""

    def seen(self, console, pattern):
        with tempfile.NamedTemporaryFile() as log:
            log.write(console)
            log.flush()
            return bash(function("qgrep") + "\n" + function("log_lines") + '\nlog_lines "$1" "$2"',
                        log.name, pattern).stdout.splitlines()

    def test_the_ctrl_c_row_sees_the_flood_it_waits_for(self):
        row = SCRIPT[SCRIPT.index('"sh: ctrl-c stops a job ($ush_isa)"'):]
        pattern = re.search(r"^!yes\n#wait (.*)$", row, re.M)[1]
        flood = b"azos$ yes\n\r" + b"y\n\r" * 3
        self.assertEqual(self.seen(flood, pattern), ["y"] * 3)
        self.assertEqual(self.seen(b"\n\razos$ yes\n\r", pattern), [], "the typed line is not the flood")

    def test_a_long_log_is_read_to_its_end(self):
        self.assertEqual(len(self.seen(b"y\n\r" * 200_000, "^y$")), 200_000)

    def test_the_script_runner_waits_on_console_lines(self):
        runner = function("ushell_row")
        for step in ("wait", "count"):
            with self.subTest(step=step):
                at = runner.index(f'"${{line#\\#{step} }}" != "$line"')
                self.assertIn('log_lines "$log"', runner[at:re.compile(r"^ *fi$", re.M).search(runner, at).start()])


class ImageTable(unittest.TestCase):
    def test_the_robot_cell_joins_the_table_before_the_first_one_is_made(self):
        export = SCRIPT.index('export TABLE_KCONFIG_OUT="$AZOS_OUT" TABLE_KCONFIG_ALSO="$ROBOT_PRIMARY_CONFIG"')
        self.assertLess(SCRIPT.index('gate_config "$GATE_ROBOT_DEFC_RV" "$ROBOT_PRIMARY_CONFIG"'), export)
        self.assertLess(export, SCRIPT.index('"${CI_TABLE_MAKE[@]}" $AZOS_OUT/build/image_hashes.rs'))


PORT_STUBS = r"""
note() { echo "$*" >>"$CALLS"; }
has() { grep -qx "CONFIG_USERSPACE_$USH_PORT=y" "$KCONFIG_CONFIG" && echo with || echo without; }
make_disk() { local f; note "make_disk $(has)$(for f; do printf " %s" "$(basename "$f")"; done)"; echo "$(has)" >"$1"; }
row_disk() { note "row_disk $(has) $(basename "$1")"; cp "$1" "$2"; }
kbuild() { note "kbuild $(has)"; echo kernel >"$KERNEL"; }
a64_kbuild() { KCONFIG_CONFIG="$AARCH64_CONFIG" note "a64_kbuild $(KCONFIG_CONFIG="$AARCH64_CONFIG" has)"; echo kernel >"$A64_IMG"; }
ushell_row() { note "boot volume $(cat "$USH_IMG")"; }
bad() { echo FAIL; }
"""


class PortRows(unittest.TestCase):
    def run_row(self, isa, port):
        with tempfile.TemporaryDirectory(dir=os.environ.get("AZOS_OUT")) as tmp:
            work = Path(tmp)
            (work / "build").mkdir()  # out-dir-lint: ok
            cells = {}
            for var, arch in (("PRIMARY_CONFIG", "riscv64"), ("AARCH64_CONFIG", "aarch64")):
                cells[var] = str(work / f"{arch}.config")
                (work / f"{arch}.config").write_text(
                    (REPO / f"config/defconfigs/generic-sbc-{arch}-dev+qemu+native+gui.config").read_text())
                subprocess.run([sys.executable, "-m", "olddefconfig"], cwd=REPO, check=True, capture_output=True,
                               env={**os.environ, "KCONFIG_CONFIG": cells[var]})
            run = bash(PORT_STUBS + function("port_shell_row") + '\nport_shell_row "$@"', "a row", isa, "qemu", "PASS",
                       USH_PORT=port, AZOS_OUT=tmp, ROW_DIR=tmp, CI_LOG_DIR=tmp, CALLS=str(work / "calls"), KERNEL=str(work / "k"),
                       A64_IMG=str(work / "k64"), KCONFIG_CONFIG=cells["PRIMARY_CONFIG"], **cells)
            calls = work / "calls"
            return calls.read_text().splitlines() if calls.exists() else [run.stdout + run.stderr]

    def test_a_port_row_boots_its_own_volume_and_leaves_the_shared_table_without_its_program(self):
        for isa, build, disk, table in (("rv", "kbuild", "disk-sh.img", "image_hashes.rs"),
                                        ("arm", "a64_kbuild", "disk-aarch64-sh.img", "image_hashes_aarch64.rs")):
            for port in ("FD", "RG"):
                with self.subTest(isa=isa, port=port):
                    self.assertEqual(self.run_row(isa, port), [
                        f"make_disk with {disk} {table}", f"{build} with", f"row_disk with {disk}",
                        f"make_disk without {table}", "boot volume with"])


X86_STUBS = r"""
note() { echo "$*" >>"$CALLS"; }
ok() { echo PASS; }; bad() { echo FAIL; }
qemu_count() { echo 0; }
par_ready() { [ -n "${READY:-}" ] || note ready; READY=1; }
stall_setup() { STALL_ARGS=(); }; stall_watch() { :; }; stall_settle() { :; }; stall_finish() { :; }; stall_report() { :; }
x86_kernel_check() { [ "$(cat "$1.features")" = "$WANT_FEATS" ]; }
x86_kbuild() { note "kbuild $1 ${X86_KBUILD_ARGS%% X86_64_TARGET_DIR=*}"; echo kernel >"$2"; echo "$1" >"$2.features"; }
row_disk() { note "row_disk $(basename "$1") ${*:3}"; echo volume >"$2"; }
"""

X86_QEMU = r"""#!/usr/bin/env bash
echo "qemu $*" >>"$CALLS"
touch "$AZOS_OUT/build/x86_64/OTHER.elf"  # another row builds an image meanwhile
printf '[OTA] Boot marked good\n\razos$ '
while IFS= read -r -d $'\r' line; do
    printf '%s\n\r' "$line"
    case "$line" in power*) printf '%s\n\r' "[POWER] sync by tid 9" "[ORDERLY] filesystems: 1" "[ORDERLY] disk: flush ok" "[POWER] ${line#power } by tid 9"; exit 1 ;; esac
    [ "$line" = "wc < /fat/DUR.TXT" ] && printf '1 1 11\n\r'
    printf 'azos$ '
done
"""


class X86Rows(unittest.TestCase):
    """The x86_64 half of the shell rows: which kernel, volume and machine a row boots."""

    def run_row(self, call, feats, **env):
        with tempfile.TemporaryDirectory(dir=os.environ.get("AZOS_OUT")) as tmp:
            work = Path(tmp)
            (work / "build/x86_64").mkdir(parents=True)  # out-dir-lint: ok (a scratch tree)
            (work / "qemu").write_text(X86_QEMU)
            (work / "qemu").chmod(0o755)
            names = "\n".join(re.findall(r"^GATE_\w*DEFC_X86=\S+$", SCRIPT, re.M))
            body = "\n".join([X86_STUBS, names, *map(function, (
                "qgrep", "log_lines", "ushell_row")), call])
            body = "ci_lx_feats() { false; }; ci_robot_feats() { case \",$1,\" in *,use-robot,*) ;; *) false ;; esac; }\n" + body
            run = bash(body, AZOS_OUT=tmp, CI_LOG_DIR=tmp, CALLS=str(work / "calls"), QEMU_X86=str(work / "qemu"), KERNEL="k",
                       GATE_CELLS=str(REPO / "config/defconfigs"), A64_IMG="k64", RECOVERY_PROMPT_RE="robot> ", WANT_FEATS=feats, **env)
            calls = (work / "calls").read_text().splitlines() if (work / "calls").exists() else []
            return run.stdout + run.stderr, [c.replace(tmp, "OUT") for c in calls]

    ROW = 'ushell_row "a row" x86 "$WANT_FEATS" PASS "echo hello" 20 hello'

    def test_the_volume_is_made_from_the_configuration_of_the_kernel(self):
        for own in ("ush-x86-lxrt", "desktop"):
            with self.subTest(configuration=own):
                env = {} if own == "ush-x86-lxrt" else {"USH_X86_DEFCONFIG": "OWN/desktop.defconfig"}
                out, calls = self.run_row(self.ROW, "spawn-log", **env)
                self.assertIn("PASS", out)
                cell = f"X86_64_DEFCONFIG={'OUT' if not env else 'OWN'}/{own}.defconfig X86_64_KCONFIG=OUT/build/x86_64-{own}.config"
                self.assertEqual(calls[:2], [f"kbuild spawn-log {cell}", f"row_disk disk-x86_64.img {cell}"])


LOGIN_QEMU = r"""#!/usr/bin/env python3
import os, sys

guest, seen = os.environ["GUEST"], open(os.environ["CALLS"], "a")
say = lambda t: os.write(1, t.replace("\n", "\n\r").encode())


def line():
    out = b""
    while (c := os.read(0, 1)) not in (b"\r", b"", b"\x1d"):
        out += c
    if not c:
        sys.exit()
    return c == b"\x1d", out.decode()


def shell(kept=()):
    for text in kept:
        say("gate@azos$ " + text + "\nwindow drawn\n")
    while True:
        say("gate@azos$ ")
        say(line()[1] + "\nwindow drawn\n")


say("screen claimed\n")
if guest == "open":
    shell()
say("[AzOS] press Ctrl+Alt+Del (or ^] on a serial line) to log in\n")
kept = []
while True:
    chord, text = line()
    if chord:
        break
    print("shut console:", text, file=seen, flush=True)
    if guest == "leaks":
        shell()
    if guest == "draws":
        say("window drawn\n")
    if guest == "replays":
        kept.append(text)
for question in ("device code: ", "new user: ", "passphrase: ", "passphrase again: "):
    say("\n" + question)
    print(question + line()[1], file=seen, flush=True)
shell(kept)
"""


class LoginRows(unittest.TestCase):
    """A row with `USH_LOGIN`: the session starts after the login and not before."""

    def verdict(self, guest, expect):
        with tempfile.TemporaryDirectory(dir=os.environ.get("AZOS_OUT")) as tmp:
            work = Path(tmp)
            (work / "build/x86_64").mkdir(parents=True)
            (work / "qemu").write_text(LOGIN_QEMU)
            (work / "qemu").chmod(0o755)
            label = 'python3() { case "$1" in *companion_pin_provision.py) echo 0123ABCDWXYZ ;; *) command python3 "$@" ;; esac; }'
            body = "\n".join([X86_STUBS, label, "volume_stale() { return 1; }", *map(function, (
                "qgrep", "log_lines", "first_user_answers", "ushell_row")),
                f'ushell_row "a row" x86 f {expect} "window show" 12 "gate@azos$ " "window drawn"'])
            run = bash(body, AZOS_OUT=tmp, CI_LOG_DIR=tmp, CALLS=str(work / "calls"), QEMU_X86=str(work / "qemu"), KERNEL="k",
                       A64_IMG="k64", RECOVERY_PROMPT_RE="robot> ", WANT_FEATS="f", USH_X86_DEFCONFIG="d.defconfig", GUEST=guest,
                       USH_LOGIN="^screen claimed", USH_LOGIN_TRY="window early", USH_LOGIN_FORBID="window drawn")
            return run.stdout + run.stderr, (work / "calls").read_text()

    def test_the_first_user_logs_in_and_then_the_script_runs(self):
        out, calls = self.verdict("shut", "PASS")
        self.assertIn("PASS", out)
        self.assertIn("shut console: window early\ndevice code: 0123ABCDWXYZ\nnew user: gate\npassphrase: the gate row\n"
                      "passphrase again: the gate row\n", calls)

    def test_a_session_before_the_login_is_red(self):
        for guest in ("open", "leaks", "draws"):
            with self.subTest(guest=guest):
                out, _ = self.verdict(guest, "PASS")
                self.assertIn("FAIL", out)
                self.assertIn("the session was there before the login", out)

    def test_input_replayed_after_login(self):
        out, calls = self.verdict("replays", "PASS")
        self.assertIn("passphrase again: the gate row", calls, "the login itself went through")
        self.assertIn("FAIL", out)
        self.assertIn("window early (typed at the shut console, and read)", out)

    def test_the_canary_must_show_a_session_before_the_login(self):
        self.assertIn("PASS", self.verdict("open", "FAIL")[0])
        out, _ = self.verdict("shut", "FAIL")
        self.assertIn("the canary did not show a session before the login", out)


PRESET_MAKE = r"""#!/usr/bin/env python3
import os, sys

args = dict(a.split("=", 1) for a in sys.argv[1:] if "=" in a)
goal = [a for a in sys.argv[1:] if "=" not in a and a not in ("-C", os.environ["REPO_ROOT"])][0]
calls = open(os.environ["CALLS"], "a")
if goal == "defconfig":
    open(os.environ["KCONFIG_CONFIG"], "w").write("\n".join([
        f"CONFIG_PRESET_{args['PRESET'].upper()}=y", "CONFIG_USERLAND_NATIVE=y", "CONFIG_CONSOLE_PROGRAM_SH=y",
        "CONFIG_CONSOLE_FIRST_USER=y", ""]))
    sys.exit()
if goal != "qemu":
    sys.exit()
vol, keep = args["QEMU_VOLUME"], args.get("QEMU_KEEP_VOLUME", "")
print(f"qemu keep={keep or 0} disk={args.get('QEMU_DISK', '-')} extra={args.get('QEMU_EXTRA', '')}", file=calls, flush=True)
say = lambda t: os.write(1, t.replace("\n", "\n\r").encode())
if keep:
    if not os.path.exists(vol):
        sys.exit(2)
else:
    open(vol, "w").close()
    say("[QEMU] this device's label, asked of its first user: 0123ABCDWXYZ\n")
files = dict(l.split(" ", 1) for l in open(vol).read().splitlines())


def line():
    out = b""
    while (c := os.read(0, 1)) not in (b"\r", b"", b"\x1d"):
        out += c
    if not c:
        sys.exit()
    return out.decode()


say("[AzOS] press Ctrl+Alt+Del (or ^] on a serial line) to log in\n")
while os.read(0, 1) not in (b"\x1d", b""):
    pass
for question in (("login: ", "passphrase: ") if "user" in files else
                 ("device code: ", "new user: ", "passphrase: ", "passphrase again: ")):
    say("\n" + question)
    print(question + line(), file=calls, flush=True)
files["user"] = "gate"
while True:
    say("gate@azos$ ")
    cmd = line()
    say(cmd + "\n")
    if cmd.startswith("echo ") and " > /fat/" in cmd:
        text, name = cmd[5:].split(" > /fat/")
        files[name] = text if os.environ.get("GUEST") != "forgets" else ""
    elif cmd.startswith("wc < /fat/"):
        say("1 1 11\n" if files.get(cmd[10:]) or os.environ.get("GUEST") == "liar" else f"{cmd[10:]}: no such file\n")
    elif cmd.startswith("power "):
        say(f"[POWER] {cmd[6:]} by tid 9\n")
        break
    open(vol, "w").write("".join(f"{k} {v}\n" for k, v in files.items()))
open(vol, "w").write("".join(f"{k} {v}\n" for k, v in files.items()))
"""

PRESET_STUBS = r"""
ok() { echo PASS; }; bad() { echo FAIL; }; skip_row() { echo SKIP; }
qemu_count() { echo 0; }; par_ready() { :; }
stall_setup() { STALL_ARGS=(); }; stall_watch() { :; }; stall_settle() { :; }; stall_finish() { :; }; stall_report() { :; }
"""


class PresetRows(unittest.TestCase):
    """`USH_PRESET`: the row boots the preset's own machine with `make qemu`, twice on one volume."""

    def run_rows(self, call, guest="", **env):
        with tempfile.TemporaryDirectory(dir=os.environ.get("AZOS_OUT")) as tmp:
            work = Path(tmp)
            (work / "bin").mkdir()
            (work / "pgroups").mkdir()
            (work / "bin/make").write_text(PRESET_MAKE)
            (work / "bin/make").chmod(0o755)
            body = "\n".join([PRESET_STUBS, (REPO / "tools/gate/gate_pgroup.sh").read_text(), *map(function, (
                "qgrep", "log_lines", "first_user_answers", "user_login_answers", "preset_gated", "preset_cell_config",
                "preset_cell_build", "release_two_boots", "ushell_row")), call])
            run = bash(body, AZOS_OUT=tmp, CI_LOG_DIR=tmp, CALLS=str(work / "calls"), REPO_ROOT=str(REPO),
                       GATE_PGROUP_DIR=str(work / "pgroups"), PATH=f"{work / 'bin'}:{os.environ['PATH']}", GUEST=guest, **env)
            calls = (work / "calls").read_text() if (work / "calls").exists() else ""
            return [l for l in run.stdout.split() if l in ("PASS", "FAIL", "SKIP")], run.stdout + run.stderr, calls

    def two_boots(self, expect, disk, guest=""):
        return self.run_rows(f'release_two_boots "a row" desktop x86 {expect} {disk} "echo durable-ok > /fat/DUR.TXT\n'
                             f'!power shutdown\n#wait \\[POWER\\] shutdown by" "[POWER] shutdown by tid" '
                             f'"wc < /fat/DUR.TXT" "1 1 11"', guest)

    def test_the_second_boot_logs_in_on_the_volume_the_first_left(self):
        verdicts, out, calls = self.two_boots("PASS", "kept")
        self.assertEqual(verdicts, ["PASS", "PASS"], out)
        self.assertEqual(re.findall(r"^qemu keep=(\d)", calls, re.M), ["0", "1"])
        self.assertIn("device code: 0123ABCDWXYZ\nnew user: gate\npassphrase: the gate row\npassphrase again: the gate row\n"
                      "qemu keep=1", calls)
        self.assertTrue(calls.endswith("login: gate\npassphrase: the gate row\n"), calls)
        self.assertIn("extra=-display none", calls)

    def test_a_file_the_volume_lost_is_red(self):
        self.assertEqual(self.two_boots("PASS", "kept", guest="forgets")[0], ["PASS", "FAIL"])

    def test_the_canary_boots_a_fresh_volume_and_must_miss_the_file(self):
        verdicts, out, calls = self.two_boots("FAIL", "fresh")
        self.assertEqual(verdicts, ["PASS", "PASS"], out)
        self.assertEqual(re.findall(r"^qemu keep=(\d)", calls, re.M), ["0", "0"])
        self.assertEqual(self.two_boots("FAIL", "fresh", guest="liar")[0], ["PASS", "FAIL"], "a row that does not read the volume")

    def test_the_preset_disk_reaches_the_machine(self):
        _, out, calls = self.two_boots("PASS", "kept")
        self.assertEqual(re.findall(r"^qemu keep=\d disk=(\S+)", calls, re.M), ["-", "-"], out)
        _, out, calls = self.run_rows('USH_PRESET_DISK=nvme release_two_boots "a row" desktop x86 PASS kept '
                                      '"echo x" "x" "echo y" "y"')
        self.assertEqual(re.findall(r"^qemu keep=\d disk=(\S+)", calls, re.M), ["nvme", "nvme"], out)

    def test_a_preset_the_gate_does_not_boot_is_skipped(self):
        status = subprocess.run([sys.executable, "tools/build/defconfig_menu.py", "--status", "desktop", "aarch64"],
                                cwd=REPO, text=True, capture_output=True).stdout.strip()
        self.assertNotEqual(status, "green", "the test needs a preset that is not green")
        verdicts, _, calls = self.run_rows('USH_PRESET=desktop ushell_row "a row" arm - PASS "echo x" 20 x')
        self.assertEqual((verdicts, calls), (["SKIP"], ""))


if __name__ == "__main__":
    unittest.main()
