#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""volume_contents.py -- every volume the build makes carries the licence texts.

Reads mk/*.mk and refuses
  - a recipe that runs mkfs.fat and does not run $(volume_notices) after it, or whose rule does not
    list $(VOLUME_NOTICES) as a prerequisite;
  - a volume_notices body that stops copying LICENSES/, NOTICE.TXT or THIRDPTY.TXT;
  - the x86-pc-esp recipe missing the same files plus LIMINE.TXT.
--self-test: the canary, each rule seeded wrong on a small makefile text.
"""
import glob
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

NOTICES = ("::LICENSES", "::NOTICE.TXT", "::THIRDPTY.TXT")
ESP_COPIES = ("LIMINE.TXT", "LICENSES/", "NOTICE.TXT", "THIRDPTY.TXT")


def logical_lines(text):
    out, cur = [], ""
    for raw in text.split("\n"):
        cur += raw[:-1] + " " if raw.endswith("\\") else raw
        if not raw.endswith("\\"):
            out.append(cur)
            cur = ""
    return out + ([cur] if cur else [])


def parse(text):
    """-> (rules [(target line, [recipe lines])], defines {name: body})."""
    rules, defines, define, rule = [], {}, None, None
    for line in logical_lines(text):
        if define is not None:
            if line.strip() == "endef":
                define = None
            else:
                defines[define].append(line)
            continue
        m = re.match(r"define\s+(\w+)", line)
        if m:
            define = m.group(1)
            defines[define] = []
            rule = None
            continue
        if line.startswith("\t") and rule is not None:
            rule[1].append(line.strip())
        elif line.strip() and not line.startswith("#") and re.match(r"[^\s:=][^=]*:(?!=)", line) and ":=" not in line.split(":")[0] + ":":
            rule = (line, [])
            rules.append(rule)
        elif line.strip() and not line.startswith("#"):
            rule = None
    return rules, {k: "\n".join(v) for k, v in defines.items()}


def variables(texts):
    found = {}
    for text in texts.values():
        for line in logical_lines(text):
            m = re.match(r"(\w+)\s*[:?]?=\s*(.*)", line)
            if m:
                found[m.group(1)] = m.group(2)
    return found


def mentions(text, needle, known, depth=3):
    if needle in text:
        return True
    return depth > 0 and any(mentions(known.get(v, ""), needle, known, depth - 1) for v in re.findall(r"\$\((\w+)\)", text))


def check_makefiles(texts):
    errors, mkfs = [], 0
    known = variables(texts)
    every = {}
    for text in texts.values():
        every.update(parse(text)[1])
    for name, text in texts.items():
        rules, defines = parse(text)
        for head, recipe in rules:
            body = "\n".join(recipe)
            for use in re.findall(r"\$\((\w+)\)", body):
                if use in every and use != "volume_notices":
                    body = body.replace(f"$({use})", every[use])
            if "mkfs.fat" in body:
                mkfs += 1
                rest = body.split("mkfs.fat", 1)[1]
                if "$(volume_notices)" not in rest:
                    errors.append(f"{name}: `{head.split(':')[0].strip()}` runs mkfs.fat and then not $(volume_notices)")
                if not mentions(head.split(":", 1)[1], "$(VOLUME_NOTICES)", known):
                    errors.append(f"{name}: `{head.split(':')[0].strip()}` has $(VOLUME_NOTICES) missing from its prerequisites")
            if head.split(":")[0].strip() == "x86-pc-esp":
                errors += [f"{name}: x86-pc-esp does not copy {need}" for need in ESP_COPIES if need not in body]
        if "volume_notices" in defines:
            errors += [f"{name}: volume_notices does not copy {need}" for need in NOTICES if need not in defines["volume_notices"]]
    return errors, mkfs


def lint(root):
    texts = {}
    for path in sorted(glob.glob(os.path.join(root, "mk", "*.mk"))):
        with open(path, encoding="utf-8") as fh:
            texts[os.path.relpath(path, root)] = fh.read()
    errors, mkfs = check_makefiles(texts)
    if mkfs == 0:
        errors.append("volume contents: no mkfs.fat recipe found in mk/*.mk, nothing was checked")
    if not any("define volume_notices" in t for t in texts.values()):
        errors.append("volume contents: define volume_notices not found")
    return errors


GOOD = """
define volume_notices
	mmd -i $@ ::LICENSES
	mcopy -i $@ $(LICENSE_TEXTS) ::LICENSES
	mcopy -i $@ NOTICE ::NOTICE.TXT
	mcopy -i $@ $(THIRD_PARTY_TXT) ::THIRDPTY.TXT
endef
disk.img: a.elf $(VOLUME_NOTICES)
	mkfs.fat -F 32 $@ 1
	$(volume_notices)
x86-pc-esp: x $(VOLUME_NOTICES)
	cp LICENSE LIMINE.TXT; cp $(LICENSE_TEXTS) E/LICENSES/; cp NOTICE E/NOTICE.TXT; cp t E/THIRDPTY.TXT
"""


def self_test():
    ok, _ = check_makefiles({"good": GOOD})
    seeded = {
        "no notices call": GOOD.replace("\t$(volume_notices)\n", ""),
        "no prerequisite": GOOD.replace("disk.img: a.elf $(VOLUME_NOTICES)", "disk.img: a.elf"),
        "notice dropped": GOOD.replace("\tmcopy -i $@ NOTICE ::NOTICE.TXT\n", ""),
        "esp loses licence": GOOD.replace("cp t E/THIRDPTY.TXT", ""),
    }
    bad = [name for name, text in seeded.items() if not check_makefiles({"seed": text})[0]]
    if ok or bad:
        print(f"volume_contents self-test FAILED: good text gave {ok}, undetected: {bad}")
        return 1
    print("volume_contents self-test ok")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    errs = lint(azos_tools.ROOT)
    print("\n".join(errs) or "volume_contents: ok")
    sys.exit(1 if errs else 0)
