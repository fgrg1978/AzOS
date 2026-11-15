#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""crates/drivers/hwbus/ID_FILES lists exactly the drivers with a hwbus.ids.

azos_hwbus and azos_safety_list watch only the listed files (a directory watch
reran both after any edit under crates/drivers), so a new hwbus.ids reaches an
incremental build only through the list.

    python3 tools/lint/hwbus_id_files.py              check the tree (exit 1 on a finding)
    python3 tools/lint/hwbus_id_files.py --self-test  the canary: an unlisted file must turn it red
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

LIST = "crates/drivers/hwbus/ID_FILES"


def lint(root):
    drivers = os.path.join(root, "crates/drivers")
    try:
        with open(os.path.join(root, LIST), encoding="utf-8") as f:
            listed = {l.strip() for l in f if l.strip() and not l.lstrip().startswith("#")}
    except OSError as e:
        return [f"{LIST} cannot be read ({e})"]
    on_disk = {d for d in os.listdir(drivers) if os.path.isfile(os.path.join(drivers, d, "hwbus.ids"))}
    return [f"crates/drivers/{d}/hwbus.ids is not listed in {LIST}" for d in sorted(on_disk - listed)] + \
           [f"{LIST} lists {d}, which has no hwbus.ids" for d in sorted(listed - on_disk)]


def self_test():
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        def put(rel, text):
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w", encoding="utf-8").write(text)
        put(LIST, "# drivers\nnet\n")
        put("crates/drivers/net/hwbus.ids", "virtio_net virtio:1\n")
        put("crates/drivers/rtc/src/lib.rs", "")
        clean = lint(d)
        put("crates/drivers/rtc/hwbus.ids", "rtc dt:x\n")
        unlisted = lint(d)
        os.remove(os.path.join(d, "crates/drivers/net/hwbus.ids"))
        missing = lint(d)
    if clean or len(unlisted) != 1 or "rtc" not in unlisted[0] or not any("lists net" in m for m in missing):
        print(f"hwbus_id_files self-test FAILED: clean={clean} unlisted={unlisted} missing={missing}")
        return 1
    return 0


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    out = lint(os.path.realpath(azos_tools.ROOT))
    for line in out:
        print(line)
    return 1 if out else 0


if __name__ == "__main__":
    sys.exit(main())
