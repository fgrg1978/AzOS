#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Licence lint for model weights: third_party/models/MODELS.tsv.

One row per model, no weights in the repository. A row is refused unless its
licence is on the allow-list (no non-commercial, no GPL-3 or LGPL-3/AGPL, no
unknown), it carries a source URL, a pinned revision and a sha256, and a
notice file under third_party/models/notices/ names that licence. CC-BY rows
also say whether the weights were modified and must not be sealed.

    python3 tools/lint/model_licenses.py              # the tracked table
    python3 tools/lint/model_licenses.py --self-test  # every rule bites

MODEL_LICENSES_CANARY=1 appends a CC-BY-NC row to the table text, so the
tree check must fail.
"""
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
DIR = "third_party/models"
TABLE = DIR + "/MODELS.tsv"
COLS = ["id", "file", "sha256", "spdx", "source", "revision", "notice", "modified", "sealed"]
ALLOWED = {"Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD", "Zlib", "Unlicense", "CC0-1.0", "CC-BY-4.0"}
ATTRIBUTION = {"CC-BY-4.0"}
ID = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
URL = re.compile(r"^https://[^\s/]+/\S+$")
MAX_TRACKED = 64 * 1024


def refusal(spdx):
    s = spdx.lower()
    if "-nc" in s or "noncommercial" in s or "non-commercial" in s:
        return "non-commercial licence"
    if re.search(r"gpl-3|agpl|lgpl-3", s):
        return "GPL-3 family licence"
    if spdx not in ALLOWED:
        return "licence not on the allow-list"
    return None


def parse(text):
    rows = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        f = line.split("\t")
        rows.append((n, dict(zip(COLS, f)), len(f)))
    return rows


def check_table(text, notices):
    """notices: {path relative to DIR/notices: text}. Returns the error lines."""
    errs = []
    seen = set()
    for n, r, width in parse(text):
        who = "%s:%d (%s)" % (TABLE, n, r.get("id", "?"))
        if width != len(COLS):
            errs.append("%s: %d columns, expected %d" % (who, width, len(COLS)))
            continue
        if not ID.match(r["id"]):
            errs.append("%s: bad id" % who)
        if r["id"] in seen:
            errs.append("%s: duplicate id" % who)
        seen.add(r["id"])
        why = refusal(r["spdx"])
        if why:
            errs.append("%s: %s %s" % (who, r["spdx"], why))
        if not HEX64.match(r["sha256"]):
            errs.append("%s: sha256 missing or not 64 lower-case hex" % who)
        if not URL.match(r["source"]):
            errs.append("%s: source is not an https URL" % who)
        if not r["revision"] or r["revision"] == "-":
            errs.append("%s: no pinned revision" % who)
        if not r["file"] or "/" in r["file"] or r["file"].startswith("."):
            errs.append("%s: file must be a plain name" % who)
        if r["modified"] not in ("yes", "no"):
            errs.append("%s: modified must be yes or no" % who)
        if r["sealed"] not in ("yes", "no"):
            errs.append("%s: sealed must be yes or no" % who)
        if r["spdx"] in ATTRIBUTION and r["sealed"] != "no":
            errs.append("%s: %s weights must stay readable by the recipient" % (who, r["spdx"]))
        body = notices.get(r["notice"], "")
        if not r["notice"] or "/" in r["notice"] or not body.strip():
            errs.append("%s: notice file %s missing or empty" % (who, r["notice"] or "-"))
        elif r["spdx"] not in body or r["source"] not in body:
            errs.append("%s: notice must name %s and the source URL" % (who, r["spdx"]))
        elif r["spdx"] in ATTRIBUTION and r["modified"] == "yes" and "modif" not in body.lower():
            errs.append("%s: notice must say how the weights were modified" % who)
    return errs


def tracked_files():
    out = subprocess.check_output(["git", "ls-files", "-z", "--", DIR], cwd=ROOT).decode()
    return [p for p in out.split("\0") if p]


def check_tree():
    errs = []
    notices = {}
    for p in tracked_files():
        rel = p[len(DIR) + 1:]
        full = os.path.join(ROOT, p)
        if rel == "MODELS.tsv":
            continue
        if not re.match(r"^notices/[A-Za-z0-9._-]+\.txt$", rel):
            errs.append("%s: only MODELS.tsv and notices/*.txt are tracked here (no weights)" % p)
            continue
        if os.path.getsize(full) > MAX_TRACKED:
            errs.append("%s: larger than %d bytes" % (p, MAX_TRACKED))
            continue
        with open(full, encoding="utf-8") as f:
            notices[rel[len("notices/"):]] = f.read()
    try:
        with open(os.path.join(ROOT, TABLE), encoding="utf-8") as f:
            text = f.read()
    except OSError:
        return ["%s: missing" % TABLE], 0
    if os.environ.get("MODEL_LICENSES_CANARY") == "1":
        text += "canary-nc\tm.bin\t%s\tCC-BY-NC-4.0\thttps://example.org/m\tv1\tcanary-nc.txt\tno\tno\n" % ("0" * 64)
        notices["canary-nc.txt"] = "CC-BY-NC-4.0 https://example.org/m"
    return errs + check_table(text, notices), len(parse(text))


GOOD = {"id": "up-int8", "file": "up.int8", "sha256": "a" * 64, "spdx": "Apache-2.0",
        "source": "https://example.org/up", "revision": "v1", "notice": "up-int8.txt", "modified": "no", "sealed": "yes"}


def row(**kw):
    r = dict(GOOD, **kw)
    return "\t".join(r[c] for c in COLS) + "\n"


def notice_for(r):
    return {r["notice"]: "%s %s" % (r["spdx"], r["source"])}


def self_test():
    fails = []

    def expect(name, text, notices, want):
        errs = check_table(text, notices)
        got = any(want in e for e in errs) if want else not errs
        print("%s %s" % ("ok  " if got else "FAIL", name))
        if not got:
            fails.append(name)
            for e in errs:
                print("      " + e)

    base = notice_for(GOOD)
    expect("a_good_row_is_accepted", row(), base, None)
    expect("a_noncommercial_model_row_is_refused", row(spdx="CC-BY-NC-4.0"), notice_for(dict(GOOD, spdx="CC-BY-NC-4.0")), "non-commercial")
    expect("a_gpl3_model_row_is_refused", row(spdx="GPL-3.0-or-later"), notice_for(dict(GOOD, spdx="GPL-3.0-or-later")), "GPL-3")
    expect("an_unknown_licence_is_refused", row(spdx="LicenseRef-x"), notice_for(dict(GOOD, spdx="LicenseRef-x")), "allow-list")
    expect("a_model_without_notice_is_refused", row(), {}, "notice file")
    expect("a_notice_without_the_licence_is_refused", row(), {"up-int8.txt": "see upstream"}, "must name")
    expect("a_row_without_hash_is_refused", row(sha256="-"), base, "sha256")
    expect("a_row_without_source_is_refused", row(source="-"), base, "source")
    expect("a_row_without_revision_is_refused", row(revision="-"), base, "revision")
    expect("a_duplicate_id_is_refused", row() + row(), base, "duplicate")
    ccby = dict(GOOD, spdx="CC-BY-4.0")
    expect("a_sealed_ccby_model_is_refused", row(spdx="CC-BY-4.0"), notice_for(ccby), "readable")
    ccby = dict(ccby, sealed="no", modified="yes")
    expect("a_modified_ccby_notice_must_say_so", row(spdx="CC-BY-4.0", sealed="no", modified="yes"), notice_for(ccby), "modified")
    expect("a_ccby_notice_that_says_so_is_accepted", row(spdx="CC-BY-4.0", sealed="no", modified="yes"),
           {"up-int8.txt": "CC-BY-4.0 https://example.org/up quantised: modified"}, None)
    with tempfile.TemporaryDirectory() as d:
        env = dict(os.environ, MODEL_LICENSES_CANARY="1")
        p = subprocess.run([sys.executable, os.path.abspath(__file__)], env=env, capture_output=True, text=True, cwd=d)
        ok = p.returncode != 0 and "non-commercial" in p.stdout
        print("%s the_canary_row_turns_the_tree_check_red" % ("ok  " if ok else "FAIL"))
        if not ok:
            fails.append("canary")
    return 1 if fails else 0


def main():
    if "--self-test" in sys.argv:
        return self_test()
    errs, n = check_tree()
    for e in errs:
        print("FAIL " + e)
    if errs:
        return 1
    print("model licences: %d rows ok" % n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
