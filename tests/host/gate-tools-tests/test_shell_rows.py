#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""What the shell rows of the gate wait for and what they boot, run on stubs (no QEMU, no build).
Run: python3 tests/host/gate-tools-tests/test_shell_rows.py"""
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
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
        export = SCRIPT.index('export TABLE_KCONFIG_OUT="$AZOS_OUT" TABLE_KCONFIG_ALSO="$PRIMARY_CONFIG $ROBOT_PRIMARY_CONFIG"')
        self.assertLess(SCRIPT.index('gate_config "$GATE_ROBOT_DEFC_RV" "$ROBOT_PRIMARY_CONFIG"'), export)
        self.assertLess(export, SCRIPT.index('"${CI_TABLE_MAKE[@]}" $AZOS_OUT/build/image_hashes.rs'))


CHAIN_STUBS = r"""
AZOS_OUT="$WORK"; CI_LOG_DIR="$WORK/logs"; REPO_ROOT="$PWD"; OTAE2E_KEY=key; boot=0
par_ready() { :; }
x86_kbuild() { echo "$1" >"$WORK/selection"; }
row_disk() { mkdir -p "$2.d"; : >"$2"; }
python3() { local out="" a; for a; do [ "$out" = next ] && { echo "record $a" >"$a"; return; }; [ "$a" = --out ] && out=next; done; return 0; }
# The volume is a directory: `mcopy [-o] -i IMAGE FROM TO`, one of the two on the volume.
mcopy() { [ "$1" = -o ] && shift; if [ "${3#::}" != "$3" ]; then cp "$2.d/${3#::}" "$4"; else cp "$3" "$2.d/${4#::}"; fi; }
otae2e_field() { echo "$REMEMBERS"; }
x86_qemu() {
    boot=$((boot + 1))
    if [ $boot = 1 ]; then cp "$WORK/logs/keyset-x86_64/disk.img.d/KEYSET.A" "$WORK/logs/keyset-x86_64/disk.img.d/$SECOND"; printf '%b' "$FIRST" >"$2"
    else cat "$WORK"/logs/keyset-x86_64/disk.img.d/KEYSET.? >"$WORK/cut"; printf '%b' "$CUT" >"$2"; fi
}
ok() { echo OK; }
bad() { echo FAIL; }
"""


class KeyChainRow(unittest.TestCase):
    """The x86_64 row of the key chain, on boots that are only their console."""
    FIRST = "[KEYS] update key set: 2 record(s) applied\n"
    CUT = "[KEYS] update key set: 1 record(s) applied\n"
    REFUSED = "[KEYS] the record chain is shorter than BOOTMETA remembers\n"

    def row(self, first=FIRST, cut=CUT + REFUSED, remembers="2", second="KEYSET.B"):
        with tempfile.TemporaryDirectory() as work:
            r = bash(function("x86_key_set_boot_row") + CHAIN_STUBS + "x86_key_set_boot_row", WORK=work, FIRST=first, CUT=cut,
                     REMEMBERS=remembers, SECOND=second)
            self.cut = Path(work, "cut").read_text().splitlines() if Path(work, "cut").exists() else []
        return ("OK" if r.stdout.rstrip().endswith("OK") else "FAIL"), r.stdout + r.stderr

    def test_a_refused_cut_chain_is_green(self):
        verdict, text = self.row()
        self.assertEqual(verdict, "OK", text)
        self.assertEqual([Path(line).name for line in self.cut], ["r1", "r1"], "both mirrors are cut to the first record")

    def test_a_cut_chain_that_boots_unnoticed_is_red(self):
        for said in (self.CUT, self.FIRST + self.REFUSED, self.CUT + self.REFUSED + "KERNEL PANIC\n", ""):
            with self.subTest(said=said):
                self.assertIn("the cut chain was not refused", self.row(cut=said)[1])

    def test_a_chain_that_is_not_remembered_is_red(self):
        for one in ({"first": self.CUT}, {"remembers": "0"}, {"second": "OTHER"}):
            with self.subTest(one=one):
                self.assertEqual(self.row(**one)[0], "FAIL")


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
qemu_wait() { :; }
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
            (work / "build/x86_64").mkdir(parents=True)  # out-dir-lint: ok (a scratch tree)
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
        "CONFIG_CONSOLE_FIRST_USER=y", *os.environ.get("CELL_LINES", "").splitlines(), ""]))
    sys.exit()
if goal != "qemu":
    sys.exit()
vol, keep = args.get("QEMU_VOLUME", os.environ["CALLS"] + ".img"), args.get("QEMU_KEEP_VOLUME", "")
print(f"qemu keep={keep or 0} disk={args.get('QEMU_DISK', '-')} port={args.get('QEMU_SSH_PORT', '-')} extra={args.get('QEMU_EXTRA', '')}", file=calls, flush=True)
say = lambda t: os.write(1, t.replace("\n", "\n\r").encode())
if keep:
    if not os.path.exists(vol):
        sys.exit(2)
else:
    open(vol, "w").close()
    say("[QEMU] this device's label, asked of its first user: 0123ABCDWXYZ\n")
files = dict(l.split(" ", 1) for l in open(vol).read().splitlines())
guest = os.environ.get("GUEST", "")
if keep and not files.pop("clean", ""):
    # What the mount prints of a volume it checked. `clean` is there when the last boot powered off: no check then.
    say(f"[FAT32] check: unclean=true hard_error=false complete=true fat_mismatch=0 lost={int('lost' in guest)} "
        f"reclaimed=0 cross_linked=0 broken={int('broken' in guest)}\n")


def line():
    out = b""
    while (c := os.read(0, 1)) not in (b"\r", b"", b"\x1d"):
        out += c
    if not c:
        sys.exit()
    return out.decode()


say(os.environ.get("EARLY_LINES", ""))
say("[AzOS] press Ctrl+Alt+Del (or ^] on a serial line) to log in\n")
while os.read(0, 1) not in (b"\x1d", b""):
    pass
if keep and "user" not in files:
    say("\ndevice code: ")
    sys.exit()
for question in (("login: ", "passphrase: ") if "user" in files else
                 ("device code: ", "new user: ", "passphrase: ", "passphrase again: ")):
    say("\n" + question)
    print(question + line(), file=calls, flush=True)
if "no-account" not in guest:
    files["user"] = "gate"
say(os.environ.get("BOOT_LINES", ""))
while True:
    say("gate@azos$ ")
    cmd = line()
    say(cmd + "\n")
    if "locked" in guest and (" > /fat/" in cmd or cmd.startswith("fsck")):
        say("sh: this console may not\n")
    elif cmd.startswith("echo ") and " > /fat/" in cmd:
        text, name = cmd[5:].split(" > /fat/")
        files[name] = text if os.environ.get("GUEST") != "forgets" else ""
    elif cmd.startswith("wc < /fat/"):
        say("1 1 11\n" if files.get(cmd[10:]) or os.environ.get("GUEST") == "liar" else f"{cmd[10:]}: no such file\n")
    elif cmd.startswith("echo "):
        say(cmd[5:] + "\n")
        if "one command" in guest:
            break
    elif cmd.startswith("power "):
        say(f"[POWER] {cmd[6:]} by tid 9\n")
        if "unmarked" in guest:
            say("[ORDERLY] boot volume: not unmounted (the next mount checks it)\n")
        else:
            files["clean"] = "1"
            say("[ORDERLY] boot volume: unmounted, marked clean\n")
        break
    open(vol, "w").write("".join(f"{k} {v}\n" for k, v in files.items()))
open(vol, "w").write("".join(f"{k} {v}\n" for k, v in files.items()))
"""

PRESET_STUBS = r"""
ok() { echo " PASS"; }; bad() { echo " FAIL"; }; skip_row() { echo " SKIP"; }
qemu_wait() { :; }; par_ready() { :; }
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
                "qgrep", "log_lines", "free_tcp_port", "first_user_answers", "user_login_answers", "preset_gated",
                "preset_cell_config", "preset_cell_build", "release_two_boots", "ushell_row")), call])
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

    def durable(self, verb, expect, disk, guest):
        return self.run_rows(f'{function("release_durable_rows")}\nrelease_durable_rows "a row" server {verb} {expect} {disk}', guest,
                             RECOVERY_PROMPT_RE="robot> ")

    def test_the_durable_rows_ask_only_what_the_locked_console_lets(self):
        for verb in ("shutdown", "reboot"):
            with self.subTest(verb=verb):
                verdicts, out, calls = self.durable(verb, "PASS", "kept", "locked")
                self.assertEqual(verdicts, ["PASS", "PASS"], out)
                self.assertNotIn("this console may not", out)
                self.assertTrue(calls.endswith("login: gate\npassphrase: the gate row\n"), "the account boot 1 made logs in: " + calls)

    def test_a_durable_row_whose_account_is_lost_is_red(self):
        self.assertEqual(self.durable("shutdown", "PASS", "kept", "locked no-account")[0], ["PASS", "FAIL"])

    def test_a_durable_row_whose_volume_needs_a_check_is_red(self):
        verdicts, out, _ = self.durable("reboot", "PASS", "kept", "locked unmarked")
        self.assertEqual(verdicts, ["PASS", "FAIL"], out)
        self.assertIn("forbidden line printed: [FAT32] check: unclean=true", out)

    def test_the_durable_canary_finds_no_account_on_a_fresh_volume(self):
        verdicts, out, calls = self.durable("shutdown", "FAIL", "fresh", "locked")
        self.assertEqual(verdicts, ["PASS", "PASS"], out)
        self.assertIn("canary failed as it must: [^login: ]", out)
        self.assertEqual(re.findall(r"^qemu keep=(\d)", calls, re.M), ["0", "0"])

    def power_cut(self, expect, guest):
        return self.run_rows(f'{function("release_cut_row")}\nrelease_cut_row "a row" x86 {expect}', guest,
                             RECOVERY_PROMPT_RE="robot> ")

    def test_the_power_cut_row_asks_only_what_the_locked_console_lets(self):
        verdicts, out, calls = self.power_cut("PASS", "locked")
        self.assertEqual(verdicts, ["PASS", "PASS"], out)
        self.assertEqual(re.findall(r"^qemu keep=(\d)", calls, re.M), ["0", "1"])
        self.assertTrue(calls.endswith("login: gate\npassphrase: the gate row\n"), "the account boot 1 made logs in: " + calls)

    def test_the_power_cut_row_reads_the_check_of_the_mount(self):
        for guest in ("locked lost", "locked broken"):
            with self.subTest(guest=guest):
                self.assertEqual(self.power_cut("PASS", guest)[0], ["PASS", "FAIL"])

    def test_the_power_cut_canary_shuts_down_cleanly(self):
        verdicts, out, _ = self.power_cut("FAIL", "locked")
        self.assertEqual(verdicts, ["PASS", "PASS"], out)
        self.assertIn("canary failed as it must: [\\[FAT32\\] check: unclean=true", out)

    def test_the_preset_disk_reaches_the_machine(self):
        _, out, calls = self.two_boots("PASS", "kept")
        self.assertEqual(re.findall(r"^qemu keep=\d disk=(\S+)", calls, re.M), ["-", "-"], out)
        _, out, calls = self.run_rows('USH_PRESET_DISK=nvme release_two_boots "a row" desktop x86 PASS kept '
                                      '"echo x" "x" "echo y" "y"')
        self.assertEqual(re.findall(r"^qemu keep=\d disk=(\S+)", calls, re.M), ["nvme", "nvme"], out)

    SERVICES = "[compmgr] start PKGD.ELF tid=7\n[compmgr] settled started=1\n"

    def disk_lines(self, disk):
        """What the kernel prints of a disk it drives, and of its unit: the texts of its own source, so a row that waits for another is red."""
        def printed(path, pattern):
            return re.search(rf'kprintln!\("({pattern})"', (REPO / path).read_text())[1]
        source, drv = {"nvme": ("nvme_boot.rs", "nvme"), "sata": ("ahci_boot.rs", "ahci")}[disk]
        driven = printed(f"crates/drivers/block/src/{source}", r"[^\"]*completions by \{\}")
        unit = printed("kernel/src/boot/dma.rs", r"\[IOMMU\] \{\} \{\}: translating\{\}")
        return driven.replace("{}", "1") + "\n", unit.format("00:03.0", drv, "") + "\n"

    def disk_row(self, boot, disk="nvme"):
        call = "\n".join([*map(function, ("preset_cell_lines", "preset_boot_row", "preset_disk_row")), f"preset_disk_row ia x86_64 {disk}"])
        return self.run_rows(call, "one command", RECOVERY_PROMPT_RE="robot> ", PRESET_BOOT_LIMIT="60", PRESET_BOOT_ALL="0", BOOT_LINES=boot,
                             CELL_LINES="CONFIG_DRV_NVME=y\nCONFIG_DRV_AHCI=y\nCONFIG_DMA_MASTER_NEEDS_IOMMU=y")

    def test_the_disk_row_of_ia_is_run_on_each_bus(self):
        for disk in ("nvme", "sata"):
            driven, unit = self.disk_lines(disk)
            # riscv64 says more on the same line.
            for unit in (unit, unit.replace("\n", ", its messages raise its own interrupts only\n")):
                with self.subTest(disk=disk, unit=unit):
                    verdicts, out, calls = self.disk_row(driven + unit + self.SERVICES, disk)
                    self.assertEqual(verdicts, ["PASS"], out)
                    self.assertEqual(re.findall(r"^qemu keep=\d disk=(\S+)", calls, re.M), [disk])

    def test_the_disk_row_of_ia_reads_its_unit_and_its_services(self):
        driven, unit = self.disk_lines("nvme")
        for boot, why in ((driven + self.SERVICES, "nvme is not translated by the IOMMU"),
                          (unit + self.SERVICES, "the volume is not on nvme"),
                          (driven + unit, "PKGD.ELF did not start")):
            with self.subTest(why=why):
                verdicts, out, _ = self.disk_row(boot)
                self.assertEqual(verdicts, ["FAIL"], out)
                self.assertIn(why, out)

    def test_the_disk_row_with_no_unit_reads_what_the_person_is_told(self):
        pci = (REPO / "kernel/src/boot/pci.rs").read_text()
        said = re.search(r'kwarn!\("(\[PCI\] left out, [^"]*)"', pci)[1].replace("{}", "1", 1).replace("{}", "0")
        refused = re.search(r'kprintln!\("(\[PCI\] \{\} not probed: no IOMMU unit [^"]*)"', pci)[1].replace("{}", "00:03.0")
        advice = re.search(r'"(Turn on the IOMMU [^"]*)"', (REPO / "crates/drivers/pci/src/left_out.rs").read_text())[1]
        driven, _ = self.disk_lines("nvme")
        call = "\n".join([*map(function, ("preset_cell_lines", "preset_boot_row", "preset_disk_row")), "preset_disk_row desktop x86_64 nvme off"])
        for lines, verdict, why in (((refused, said, "[PCI] " + advice), "PASS", ""),
                                    ((refused, "[PCI] " + advice), "FAIL", "nobody was told that the disk was left out"),
                                    ((refused, said), "FAIL", "nobody was told how to turn the IOMMU on"),
                                    ((refused, said, "[PCI] " + advice, driven), "FAIL", "the nvme driver ran with no IOMMU")):
            with self.subTest(why=why):
                verdicts, out, _ = self.run_rows(call, RECOVERY_PROMPT_RE="robot> ", PRESET_BOOT_LIMIT="60", EARLY_LINES="\n".join(lines) + "\n",
                                                 CELL_LINES="CONFIG_DRV_NVME=y\nCONFIG_DMA_MASTER_NEEDS_IOMMU=y")
                self.assertEqual(verdicts, [verdict], out)
                self.assertIn(why, out)

    def server_row(self, boot, row="preset_lines_row server x86_64 nossh CONFIG_SSHD=n", cell=""):
        call = "\n".join([*map(function, ("preset_cell_kconfig_line", "preset_cell_lines", "preset_boot_row", "preset_lines_row")), row])
        return self.run_rows(call, "one command", RECOVERY_PROMPT_RE="robot> ", PRESET_BOOT_LIMIT="60", PRESET_BOOT_ALL="1",
                             BOOT_LINES=boot, CELL_LINES=cell)

    def test_an_option_off_is_written_as_kconfig_writes_it(self):
        line = function("preset_cell_kconfig_line")
        self.assertEqual(bash(line + "\npreset_cell_kconfig_line CONFIG_SSHD=n").stdout, "# CONFIG_SSHD is not set\n")
        self.assertEqual(bash(line + "\npreset_cell_kconfig_line CONFIG_SSHD=y").stdout, "CONFIG_SSHD=y\n")

    def test_a_server_without_ssh_boots_and_starts_no_ssh_server(self):
        verdicts, out, _ = self.server_row(self.SERVICES)
        self.assertEqual(verdicts, ["PASS"], out)
        self.assertIn("preset boot: server x86_64 (nossh)", out)
        verdicts, out, _ = self.server_row("[compmgr] start SSHD.ELF tid=8\n" + self.SERVICES)
        self.assertEqual(verdicts, ["FAIL"], out)
        self.assertIn("SSHD.ELF started with CONFIG_SSHD off", out)

    def test_a_server_with_ssh_waits_for_its_ssh_server(self):
        row = "preset_boot_row server x86_64"
        verdicts, out, _ = self.server_row(self.SERVICES, row, "CONFIG_SSHD=y")
        self.assertEqual(verdicts, ["FAIL"], out)
        self.assertIn("SSHD.ELF did not start", out)
        verdicts, out, _ = self.server_row("[compmgr] start SSHD.ELF tid=8\n" + self.SERVICES, row, "CONFIG_SSHD=y")
        self.assertEqual(verdicts, ["PASS"], out)

    def test_the_server_without_ssh_is_a_row_on_every_isa(self):
        loop = re.search(r'^for pb_isa in ([a-z0-9_ ]+); do\n(?:(?!done$).*\n)*? +par -s "preset boot: server \$pb_isa \(nossh\)" '
                         r'preset_lines_row server "\$pb_isa" nossh CONFIG_SSHD=n$', SCRIPT, re.M)
        self.assertIsNotNone(loop, "no ISA loop calls the row")
        self.assertEqual(loop[1].split(), ["riscv64", "aarch64", "x86_64"])

    def test_each_boot_of_a_preset_takes_a_free_ssh_port(self):
        boots = {"a shell row": 'USH_PRESET=desktop ushell_row "a row" x86 - PASS "echo x" 60 x',
                 "a preset boot": function("preset_cell_lines") + "\n" + function("preset_boot_row") + "\npreset_boot_row generic x86_64"}
        for name, call in boots.items():
            with self.subTest(name=name), socket.socket() as taken:
                verdicts, out, calls = self.run_rows(call, RECOVERY_PROMPT_RE="robot> ", PRESET_BOOT_LIMIT="60")
                self.assertEqual(verdicts, ["PASS"], out)
                port = int(re.search(r" port=(\d+) ", calls)[1])
                self.assertNotEqual(port, 2222)
                taken.bind(("127.0.0.1", port))

    def test_a_preset_the_gate_does_not_boot_is_skipped(self):
        # Any of them: one that earns its green leaves the table's experimental lines.
        table = [l.split("\t") for l in (REPO / "tools/gate/preset_boot_green.tsv").read_text().splitlines() if l and l[0] != "#"]
        experimental = [r[:2] for r in table if r[2] == "experimental"]
        self.assertTrue(experimental, "every preset boots: this check has nothing left to skip")
        preset, isa = experimental[0]
        ush_isa = {"riscv64": "rv", "aarch64": "arm", "x86_64": "x86"}[isa]
        call = f'USH_PRESET={preset} ushell_row "a row" {ush_isa} - PASS "echo x" 20 x'
        verdicts, _, calls = self.run_rows(call)
        self.assertEqual((verdicts, calls), (["SKIP"], ""))
        self.assertNotEqual(self.run_rows(call, PRESET_BOOT_ALL="1")[0], ["SKIP"], "the opt-in runs it")


class PortRefuses(unittest.TestCase):
    """The rows that hold the SSH port closed: only a refused connection counts, never silence."""

    def look(self, answer):
        """`answer` gets each connection QEMU would forward; None leaves it without a word."""
        held = []
        with socket.create_server(("127.0.0.1", 0)) as port:
            def serve():
                while True:
                    try:
                        held.append(port.accept()[0])
                    except OSError:
                        return
                    if answer:
                        answer(held[-1])
            threading.Thread(target=serve, daemon=True).start()
            run = bash(function("port_refuses") + '\nport_refuses "$1" 2', port.getsockname()[1])
        for s in held:
            s.close()
        return run.returncode, run.stdout.strip()

    def test_an_answer_is_an_open_port(self):
        rc, said = self.look(lambda s: s.sendall(b"SSH-2.0-x\r\n"))
        self.assertEqual((rc, said[:29]), (1, "the port answers: b'SSH-2.0-x"))

    def test_only_a_closed_connection_is_a_refusal(self):
        self.assertEqual(self.look(lambda s: s.close()), (0, ""))
        self.assertEqual(self.look(None), (1, "nobody refused the connection"))

    def test_the_canaries_wait_for_what_the_script_says(self):
        script, row = function("ssh_keys_script"), function("release_ssh_row")
        self.assertIn('SK_WHY="with no key, $got"', script)
        self.assertIn("\"early:no:with no key, the port answers: b'SSH-2.0-\"*) ok", row)


FRESH_STUBS = r"""
ok() { echo " PASS"; }; bad() { echo " FAIL"; }
preset_cell_build() {
    local root="${BUILD_ROOT:-$REPO_ROOT}"
    echo "$1 $2 out=$AZOS_OUT" >>"$CALLS"
    [ ! -e "$AZOS_OUT" ] || { PRESET_WHY="$AZOS_OUT was there"; return 1; }
    mkdir -p "$AZOS_OUT"
    [ ! -e "$root/stray" ] || { PRESET_WHY="it built an untracked file"; return 1; }
    [ -f "$root/prepared" ] || { PRESET_WHY="the tree was not prepared"; return 1; }
    [ -f "$root/kernel/src/main.rs" ] && return 0
    echo "error: couldn't read kernel/src/main.rs" >"$4"; PRESET_WHY="make build failed: error"; return 1
}
"""


class FreshTreeRow(unittest.TestCase):
    """`fresh_tree_row`: the presets build from a detached tree of HEAD into output folders that start empty."""

    def run_row(self, *args, **env):
        with tempfile.TemporaryDirectory(dir=os.environ.get("AZOS_OUT")) as tmp:
            work = Path(tmp)
            repo, out = work / "repo", work / "out"
            (repo / "kernel/src").mkdir(parents=True)
            (repo / "tools/dev").mkdir(parents=True)
            out.mkdir()
            (repo / "kernel/src/main.rs").write_text("fn main() {}\n")
            (repo / "tools/dev/wt_prepare.sh").write_text(
                '[ -z "${PREP_FAIL:-}" ] || { echo "FAILED   .config"; exit 1; }\ntouch "$1/prepared"\n')
            git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run([*git, "add", "-A"], check=True)
            subprocess.run([*git, "commit", "-qm", "t"], check=True)
            (repo / "stray").write_text("untracked\n")
            env.setdefault("BUILD_ROOT", "")
            if env["BUILD_ROOT"] == "repo":
                env["BUILD_ROOT"] = str(repo)
            run = bash("\n".join([FRESH_STUBS, function("fresh_tree_row"), "fresh_tree_row " + " ".join(args)]),
                       AZOS_OUT=str(out), CI_LOG_DIR=str(work / "log"), CALLS=str(work / "calls"), REPO_ROOT=str(repo), **env)
            worktrees = subprocess.run(["git", "-C", str(repo), "worktree", "list", "--porcelain"], text=True,
                                       capture_output=True).stdout.count("worktree ")
            calls = (work / "calls").read_text() if (work / "calls").exists() else ""
            left = sorted(p.name for p in out.iterdir())
            return [l for l in run.stdout.split() if l in ("PASS", "FAIL")], run.stdout + run.stderr, calls, worktrees, left

    def test_both_presets_build_from_the_tracked_tree_into_empty_folders(self):
        verdicts, out, calls, worktrees, left = self.run_row("x86_64")
        self.assertEqual(verdicts, ["PASS"], out)
        self.assertEqual(re.findall(r"^(\w+) x86_64 out=.*/out-(\w+)$", calls, re.M), [("desktop", "desktop"), ("server", "server")])
        self.assertEqual((worktrees, left), (1, []), "the row leaves no worktree and no scratch folder")

    def test_a_build_of_the_checkout_itself_is_red(self):
        verdicts, out, _, _, _ = self.run_row("x86_64", BUILD_ROOT="repo")
        self.assertEqual(verdicts, ["FAIL"], out)
        self.assertIn("it built an untracked file", out)

    def test_the_canary_must_fail_on_the_file_it_took_out(self):
        verdicts, out, calls, worktrees, _ = self.run_row("aarch64", "canary")
        self.assertEqual(verdicts, ["PASS"], out)
        self.assertIn("canary caught", out)
        self.assertEqual((calls.count("\n"), worktrees), (1, 1))

    def test_a_canary_that_builds_another_tree_is_red(self):
        verdicts, out, _, _, _ = self.run_row("aarch64", "canary", BUILD_ROOT="repo")
        self.assertEqual(verdicts, ["FAIL"], out)
        self.assertIn("did not fail on kernel/src/main.rs", out)

    def test_a_failed_preparation_is_red_and_keeps_its_log(self):
        verdicts, out, calls, worktrees, _ = self.run_row("riscv64", PREP_FAIL="1")
        self.assertEqual((verdicts, calls, worktrees), (["FAIL"], "", 1), out)
        self.assertIn("tools/dev/wt_prepare.sh failed: FAILED   .config", out)

    def test_the_row_runs_on_every_isa_and_its_canary_once(self):
        loop = re.search(r'^for pb_isa in ([a-z0-9_ ]+); do\n +par -s "[^"]+ \(\$pb_isa\)" fresh_tree_row "\$pb_isa"\ndone$', SCRIPT, re.M)
        self.assertIsNotNone(loop, "no ISA loop calls the row")
        self.assertEqual(loop[1].split(), ["riscv64", "aarch64", "x86_64"])
        self.assertIn('par -s "presets: clean tree canary (aarch64)" fresh_tree_row aarch64 canary', SCRIPT)


if __name__ == "__main__":
    unittest.main()
