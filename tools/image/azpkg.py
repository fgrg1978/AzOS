#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""azpkg — build, sign, verify and inspect AzOS application packages.

A package is images plus a manifest of what they ask for, signed by their
AUTHOR (crates/core/pkg is the device side; this is the author's and the
reviewer's). The container, the signed message and the metadata are specified
in crates/core/pkg/src/{container,meta}.rs; this file mirrors them byte for
byte, and tests/host/pkg-tests builds a package with this tool and verifies it
with the Rust crate.

    azpkg.py keygen  PREFIX                   # PREFIX.priv (32-byte seed), PREFIX.pub
    azpkg.py keyid   PUBFILE                  # the id a [signer.NAME] key_id names
    azpkg.py build   package.toml -o X.azpkg  # unsigned container + X.spdx.json (SBOM)
    azpkg.py sign    X.azpkg --key PREFIX.priv [-o Y.azpkg]
    azpkg.py verify  X.azpkg (--signer KEYID ... | --signers FILE) [--sbom X.spdx.json]
    azpkg.py index   --key PREFIX.priv --serial N -o INDEX.AZX [--floor NAME=VERSION ...] [--issued SECS] [--valid-days N] X.azpkg ...
    azpkg.py inspect X.azpkg
    azpkg.py lint    package.toml | --sbom X.spdx.json   # licence allowlist
    azpkg.py selftest                          # every refusal, on a package it builds

package.toml (TOML; paths relative to the file):

    [package]
    name = "acme-vision"
    version = "1.2.0"
    hardware = ["sbc", "desktop"]       # embedded | sbc | desktop | server
    licence = "Apache-2.0"              # SPDX expression of the package itself
    rows = "rows.toml"                  # [task.NAME] sections, CAPS.TOM syntax
    abi = 1                             # default: ABI_VERSION (major | minor << 16) of crates/core/abi
    sec_epoch = 0                       # default 0: the system security epoch it is signed against
    supplier = "Organization: Acme"     # optional
    sources = ["src"]                   # optional: trees whose SPDX tags are linted

    [api]                               # lowest level needed of each IDL interface
    Names = 1

    [driver]                            # only for a package that drives devices
    place = "ring3"
    match = ["virtio:4"]                # its rows' mmio. and irq. grants must be of these
    [image."ACME.ELF"]                  # upper case, .ELF, at most 28 before it (a name above 8.3 requires metadata minor 4 or later); its row has its name
    path = "out/acme.elf"
    licence = "Apache-2.0 OR MIT"
    syscalls = [2, 8, 20]               # optional: the calls it makes, by number, in order; it loses the others
    ops = [33025]                       # optional: the invoke ops it makes

    [image."HELPER.ELF"]
    path = "out/helper.elf"
    licence = "Apache-2.0"
    row = "ACME.ELF"                    # optional: it runs under the row of that image, and has none of its own

    [[component]]                       # third-party code inside the images (SBOM)
    name = "libfoo"
    version = "1.0"
    licence = "MIT"
    in = ["ACME.ELF"]                   # optional: default every image

    [sbom]
    created = "2026-10-01T00:00:00Z"    # optional; else SOURCE_DATE_EPOCH, else 1970

The SBOM is SPDX 2.3 JSON, deterministic, and its SHA-256 is a signed key of the
manifest (`sbom_sha256`), so the document that travels beside the package is the
one the author signed. The licence allowlist is tools/image/azpkg_licences.txt.

Exit status: 0 ok, 1 refused (what is wrong is printed), 2 usage.
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import struct
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

try:
    import tomllib
except ImportError:
    print("error: azpkg needs Python 3.11+ (tomllib); the Makefile's PYTHON is one", file=sys.stderr)
    sys.exit(2)

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
except ImportError:
    print("error: install the 'cryptography' package: pip install --require-hashes -r tools/build/requirements-build.txt", file=sys.stderr)
    sys.exit(2)

ROOT = Path(azos_tools.ROOT).resolve()

# ── the container (crates/core/pkg/src/container.rs) ────────────────────────
MAGIC = b"AZPK"
FORMAT = 1
HEADER_LEN = 24
DOMAIN = b"azos-pkg-v1\0"
ALG_NONE = 0
ALG_ED25519 = 1
ALG_KEY_SIG = {ALG_ED25519: (32, 64)}   # algorithm id -> (key length, signature length)
KEY_LEN_MAX = 4096
SIG_LEN_MAX = 8192
HW_BITS = {"embedded": 1, "sbc": 2, "desktop": 4, "server": 8}

NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
VERSION_RE = re.compile(r"^[A-Za-z0-9._+-]{1,24}$")
IFACE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,23}$")
IMAGE_RE = re.compile(r"^[A-Z0-9_]{1,8}\.ELF$")
# From metadata minor 4 an image name may be longer than 8.3 (crates/core/pkg/src/meta.rs, LONG_IMAGE_NAME_META_MINOR);
# the kernel holds the real bound (a row name, Kconfig TOPOLOGY_NAME_MAX), this is the longest a package file name allows.
ROW_MINOR = 1
LONG_NAME_MINOR = 4
CALLS_MINOR = 5
LONG_IMAGE_RE = re.compile(r"^[A-Z0-9_]{1,28}\.ELF$")


class Refused(Exception):
    pass


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def key_id(alg: int, key: bytes) -> bytes:
    """sha256(alg_le16 || key): what a topology's [signer.NAME] key_id names."""
    return sha(struct.pack("<H", alg) + key)


def message(alg: int, meta: bytes, rows: bytes) -> bytes:
    """The bytes the author signs: crates/core/pkg container::message."""
    return DOMAIN + struct.pack("<H", alg) + sha(meta) + sha(rows)


def package_id(alg: int, key: bytes, meta: bytes, rows: bytes) -> bytes:
    """sha256(message || key_id): crates/core/pkg Package::id."""
    return sha(message(alg, meta, rows) + key_id(alg, key))


def pack(alg: int, key: bytes, sig: bytes, meta: bytes, rows: bytes, images: bytes) -> bytes:
    head = MAGIC + struct.pack("<HHHHIII", FORMAT, alg, len(key), len(sig), len(meta), len(rows), len(images))
    assert len(head) == HEADER_LEN
    return head + key + sig + meta + rows + images


def unpack(data: bytes) -> dict:
    if len(data) < HEADER_LEN:
        raise Refused("short: not a package")
    if data[:4] != MAGIC:
        raise Refused("not a package (magic)")
    fmt, alg, kl, sl, ml, rl, il = struct.unpack("<HHHHIII", data[4:HEADER_LEN])
    if fmt != FORMAT:
        raise Refused(f"container format {fmt}")
    if kl > KEY_LEN_MAX or sl > SIG_LEN_MAX:
        raise Refused("key or signature length past its ceiling")
    if HEADER_LEN + kl + sl + ml + rl + il != len(data):
        raise Refused("the declared parts do not add up to the file")
    at = HEADER_LEN
    parts = {}
    for name, n in (("key", kl), ("sig", sl), ("meta", ml), ("rows", rl), ("images", il)):
        parts[name] = data[at:at + n]
        at += n
    parts["alg"] = alg
    return parts


# ── licences ─────────────────────────────────────────────────────────────────
def allowlist(extra=()) -> set:
    ids = set(extra)
    for line in (ROOT / "tools/image/azpkg_licences.txt").read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            ids.add(line)
    return ids


TOKEN_RE = re.compile(r"\(|\)|[A-Za-z0-9.+:-]+")


def licence_ok(expr: str, allowed: set) -> bool:
    """An SPDX expression passes when every AND operand does and some OR operand does.

    `X WITH exception` is X: an exception only loosens a licence, so it cannot
    make an allowed one unacceptable. `NONE`, `NOASSERTION` and `LicenseRef-*`
    are not on any allowlist.
    """
    toks = TOKEN_RE.findall(expr)
    if not toks or "".join(toks).replace(" ", "") != expr.replace(" ", ""):
        return False
    pos = 0

    def peek():
        return toks[pos] if pos < len(toks) else None

    def atom():
        nonlocal pos
        t = peek()
        if t == "(":
            pos += 1
            v = orx()
            if peek() != ")":
                raise ValueError("unclosed (")
            pos += 1
            return v
        if t is None or t in (")", "AND", "OR", "WITH"):
            raise ValueError("operand expected")
        pos += 1
        ok = t in allowed or (t.endswith("+") and t[:-1] in allowed)
        if peek() == "WITH":
            pos += 1
            if peek() is None:
                raise ValueError("exception expected")
            pos += 1
        return ok

    def andx():
        nonlocal pos
        v = atom()
        while peek() == "AND":
            pos += 1
            v = atom() and v
        return v

    def orx():
        nonlocal pos
        v = andx()
        while peek() == "OR":
            pos += 1
            v = andx() or v
        return v

    try:
        v = orx()
    except ValueError:
        return False
    return v and pos == len(toks)


SPDX_TAG_RE = re.compile(rb"SPDX-License-Identifier:[ \t]*([^\r\n*]*?)[ \t]*(?:\*/|-->)?[ \t]*(?:\r?\n|$)")


def scan_sources(trees, base: Path):
    """(path, expression) for every SPDX tag in the first 4 KiB of a file."""
    for t in trees:
        for p in sorted((base / t).rglob("*")):
            if not p.is_file():
                continue
            try:
                head = p.read_bytes()[:4096]
            except OSError:
                continue
            for m in SPDX_TAG_RE.finditer(head):
                yield p, m.group(1).decode("utf-8", "replace")


def lint_items(items, allowed) -> list:
    """items: (what, expression). The refusals, as lines."""
    return [f"licence not on the allowlist: {what}: {expr!r}" for what, expr in items if not licence_ok(expr, allowed)]


# ── package.toml ─────────────────────────────────────────────────────────────
def abi_version() -> int:
    """`azos_abi::ABI` as its word: major in bits 0..16, minor in 16..32."""
    m = re.search(r"pub const ABI: version::Version = version::Version::new\((\d+), (\d+)\);",
                  (ROOT / "crates/core/abi/src/lib.rs").read_text())
    if not m:
        raise Refused("cannot read ABI from crates/core/abi/src/lib.rs; set abi in [package]")
    return int(m.group(1)) | int(m.group(2)) << 16


def rows_ok(rows: bytes) -> list:
    """Section names of the rows; only [task.NAME] is allowed (admit.rs)."""
    names = []
    for line in rows.decode("utf-8").split("\n"):
        s = line.lstrip(" \t")
        if s.startswith("["):
            if not s.startswith("[task."):
                raise Refused(f"rows hold a section other than [task.NAME]: {s.strip()!r}")
            names.append(s[len("[task."):].split("]", 1)[0].strip())
    return names


CALL_KEYS = ("syscalls", "ops")


def row_marks_ok(marks: dict, rows: list) -> None:
    """One row per image without a mark, and every mark names such an image (meta.rs, admit.rs)."""
    leaders = sorted(n for n, r in marks.items() if r is None)
    if any(r is not None and r not in leaders for r in marks.values()):
        raise Refused("an image runs under the row of an image that is not in the package or has no row itself")
    if sorted(rows) != leaders:
        raise Refused(f"rows {sorted(rows)} and the images with a row {leaders} are not one to one")


def twins_ok(images: list) -> None:
    """The device finds a program by its digest, so one digest has one row and one list of calls (`binding_conflict`).
    `images`: (name, digest, row or None, calls)."""
    seen = {}
    for name, digest, row, calls in images:
        said = (row or name, {k: calls[k] for k in CALL_KEYS if k in calls})
        if seen.setdefault(digest, said) != said:
            raise Refused(f"image {name} is another image's bytes under another row or with other calls")


def call_list(v, what) -> list:
    """A list of call numbers as meta.rs reads it: 16 bits each, in order, none twice."""
    if not isinstance(v, list) or any(type(n) is not int or not 0 <= n <= 0xFFFF for n in v) or v != sorted(set(v)):
        raise Refused(f"{what} = {v!r}: numbers up to 65535, in order, none twice")
    return v


def load_spec(path: Path) -> dict:
    spec = tomllib.loads(path.read_text())
    pk = spec.get("package") or {}
    base = path.parent
    for k in ("name", "version", "hardware", "licence", "rows"):
        if k not in pk:
            raise Refused(f"package.toml: [package] lacks {k}")
    if not NAME_RE.match(pk["name"]):
        raise Refused(f"package name {pk['name']!r} outside [A-Za-z0-9._-]{{1,32}}")
    if not VERSION_RE.match(pk["version"]):
        raise Refused(f"version {pk['version']!r} outside [A-Za-z0-9._+-]{{1,24}}")
    hw = pk["hardware"]
    if not hw or len(set(hw)) != len(hw) or any(h not in HW_BITS for h in hw):
        raise Refused(f"hardware {hw!r}: one or more of {sorted(HW_BITS)}, none twice")
    api = spec.get("api", {})
    for n, lvl in api.items():
        if not IFACE_RE.match(n) or not isinstance(lvl, int) or not 0 < lvl <= 0xFFFF:
            raise Refused(f"[api] {n} = {lvl!r}")
    driver = spec.get("driver")
    if driver is not None:
        if set(driver) != {"place", "match"}:
            raise Refused("[driver] has place and match, and nothing else")
        driver_ok(driver["place"], driver["match"])
    images, calls, marks = [], {}, {}
    for name, im in spec.get("image", {}).items():
        if not LONG_IMAGE_RE.match(name):
            raise Refused(f"image {name!r}: upper case, at most 28 before .ELF")
        if "path" not in im or "licence" not in im:
            raise Refused(f"image {name}: path and licence are required")
        data = (base / im["path"]).read_bytes()
        if not data:
            raise Refused(f"image {name} is empty")
        images.append((name, data, im["licence"]))
        calls[name] = {k: call_list(im[k], f"image {name}: {k}") for k in CALL_KEYS if k in im}
        marks[name] = im.get("row")
    if not images:
        raise Refused("a package carries at least one image")
    rows = (base / pk["rows"]).read_bytes()
    row_marks_ok(marks, rows_ok(rows))
    twins_ok([(n, sha(data), marks[n], calls[n]) for n, data, _ in images])
    return {"pk": pk, "api": api, "driver": driver, "images": images, "calls": calls, "marks": marks, "rows": rows, "components": spec.get("component", []),
            "sbom": spec.get("sbom", {}), "base": base, "abi": pk.get("abi", None), "epoch": pk.get("sec_epoch", 0)}


# ── SBOM (SPDX 2.3 JSON) ─────────────────────────────────────────────────────
def created(spec) -> str:
    if "created" in spec["sbom"]:
        return spec["sbom"]["created"]
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def spdx_id(s: str) -> str:
    return "SPDXRef-" + re.sub(r"[^A-Za-z0-9.-]", "-", s)


def make_sbom(spec) -> bytes:
    pk = spec["pk"]
    root = spdx_id("Package-" + pk["name"])
    packages = [{
        "SPDXID": root, "name": pk["name"], "versionInfo": pk["version"],
        "supplier": pk.get("supplier", "NOASSERTION"), "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
        "licenseConcluded": pk["licence"], "licenseDeclared": pk["licence"], "copyrightText": "NOASSERTION",
    }]
    files, rels = [], [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": root}]
    for name, data, lic in spec["images"]:
        fid = spdx_id("File-" + name)
        files.append({
            "SPDXID": fid, "fileName": "./" + name, "fileTypes": ["BINARY"],
            "checksums": [{"algorithm": "SHA256", "checksumValue": sha(data).hex()}],
            "licenseConcluded": lic, "licenseInfoInFiles": [lic], "copyrightText": "NOASSERTION",
        })
        rels.append({"spdxElementId": root, "relationshipType": "CONTAINS", "relatedSpdxElement": fid})
    names = [n for n, _, _ in spec["images"]]
    for c in spec["components"]:
        cid = spdx_id("Component-" + c["name"] + "-" + c.get("version", ""))
        packages.append({
            "SPDXID": cid, "name": c["name"], "versionInfo": c.get("version", "NOASSERTION"),
            "supplier": c.get("supplier", "NOASSERTION"), "downloadLocation": c.get("download", "NOASSERTION"),
            "filesAnalyzed": False, "licenseConcluded": c["licence"], "licenseDeclared": c["licence"],
            "copyrightText": "NOASSERTION",
        })
        rels.append({"spdxElementId": root, "relationshipType": "DEPENDS_ON", "relatedSpdxElement": cid})
        for im in c.get("in", names):
            rels.append({"spdxElementId": spdx_id("File-" + im), "relationshipType": "STATIC_LINK", "relatedSpdxElement": cid})
    doc = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{pk['name']}-{pk['version']}",
        "creationInfo": {"created": created(spec), "creators": ["Tool: azpkg"]},
        "packages": packages, "files": files, "relationships": rels,
    }
    # The namespace names the content, so two builds of one package agree.
    seed = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    doc["documentNamespace"] = f"https://azos.invalid/spdx/{pk['name']}-{pk['version']}-{sha(seed).hex()[:16]}"
    return json.dumps(doc, sort_keys=True, indent=1).encode() + b"\n"


def sbom_licences(sbom: bytes):
    d = json.loads(sbom)
    for p in d.get("packages", []):
        for k in ("licenseConcluded", "licenseDeclared"):
            yield f"package {p.get('name')} {k}", p.get(k, "NOASSERTION")
    for f in d.get("files", []):
        yield f"file {f.get('fileName')}", f.get("licenseConcluded", "NOASSERTION")


# ── metadata text (crates/core/pkg/src/meta.rs) ──────────────────────────────
DRIVER_MINOR = 3
SELECTOR_RE = re.compile(
    r"pci:([0-9a-fA-F]{1,4}|\*):([0-9a-fA-F]{1,4}|\*)|pciclass:[0-9a-fA-F]{1,6}:[0-9a-fA-F]{1,6}|dt:[^\s#\"\\]+|virtio:[0-9]{1,9}")


def driver_ok(place, match) -> None:
    """The `[driver]` section (crates/core/pkg/src/driver.rs)."""
    if place != "ring3":
        raise Refused(f"[driver] place {place!r}: only ring3 has a consumer")
    if not isinstance(match, list) or not match or not all(isinstance(m, str) for m in match) or len(set(match)) != len(match):
        raise Refused(f"[driver] match {match!r}: one or more selectors, none twice")
    for m in match:
        if not SELECTOR_RE.fullmatch(m):
            raise Refused(f"[driver] match: {m!r} is no selector")


def make_meta(spec, sbom: bytes) -> bytes:
    pk = spec["pk"]
    abi = spec["abi"] if spec["abi"] is not None else abi_version()
    hw = ", ".join(f'"{h}"' for h in pk["hardware"])
    long_names = any(not IMAGE_RE.match(n) for n, _, _ in spec["images"])
    minor = CALLS_MINOR if any(spec["calls"].values()) else LONG_NAME_MINOR if long_names else DRIVER_MINOR if spec["driver"] else ROW_MINOR if any(spec["marks"].values()) else 0
    out = [
        f'format = "1.{minor}"', f'name = "{pk["name"]}"', f'version = "{pk["version"]}"', f"abi = {abi}",
        f"sec_epoch = {spec['epoch']}", f"hardware = [{hw}]", f'sbom_sha256 = "{sha(sbom).hex()}"',
    ]
    if spec["api"]:
        out += ["", "[api]"] + [f"{n} = {lvl}" for n, lvl in spec["api"].items()]
    for name, data, _ in spec["images"]:
        out += ["", f"[image.{name}]", f"size = {len(data)}", f'sha256 = "{sha(data).hex()}"']
        out += [f'row = "{spec["marks"][name]}"'] if spec["marks"][name] else []
        out += [f"{k} = [{', '.join(map(str, v))}]" for k, v in spec["calls"][name].items()]
    if spec["driver"]:
        match = ", ".join(f'"{m}"' for m in spec["driver"]["match"])
        out += ["", "[driver]", f'place = "{spec["driver"]["place"]}"', f"match = [{match}]"]
    return ("\n".join(out) + "\n").encode()


def parse_meta(meta: bytes) -> dict:
    """The metadata as data, with the checks meta.rs makes (same grammar)."""
    try:
        text = meta.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("metadata: not UTF-8")
    top, api, images, driver = {}, {}, {}, {}
    minor = 0
    sect, cur = "top", None

    def quoted(v):
        m = re.fullmatch(r'"([^"\\]*)"', v)
        if not m:
            raise Refused(f"metadata: {v!r} is not a quoted string")
        return m.group(1)

    def uint(v):
        if not re.fullmatch(r"0|[1-9][0-9]{0,9}", v) or int(v) > 0xFFFFFFFF:
            raise Refused(f"metadata: {v!r} is not an unsigned integer")
        return int(v)

    for raw in text.split("\n"):
        line = raw.strip(" \t\r")
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            if not line.endswith("]"):
                raise Refused("metadata: unterminated section")
            if len(top) != 7:
                raise Refused("metadata: a section before every top-level key")
            inner = line[1:-1]
            if sect == "driver":
                raise Refused(f"metadata: section {inner!r} after [driver]")
            if inner == "driver" and minor >= DRIVER_MINOR and images:
                sect = "driver"
            elif inner == "api" and sect != "api" and not images and not api:
                sect = "api"
            elif inner.startswith("image."):
                n = inner[len("image."):]
                if not (LONG_IMAGE_RE if minor >= LONG_NAME_MINOR else IMAGE_RE).match(n) or n in images:
                    raise Refused(f"metadata: image {n!r}")
                cur = images.setdefault(n, {})
                sect = "image"
            else:
                raise Refused(f"metadata: section {inner!r}")
            continue
        if "=" not in line:
            raise Refused(f"metadata: {line!r}")
        k, v = (x.strip(" \t") for x in line.split("=", 1))
        if sect == "top":
            if not top and k != "format":
                raise Refused("metadata: format leads")
            if k in top or k not in ("format", "name", "version", "abi", "sec_epoch", "hardware", "sbom_sha256"):
                raise Refused(f"metadata: key {k!r}")
            if k == "format":
                if re.fullmatch(r"(0|[1-9][0-9]{0,9})\..*", v):
                    raise Refused('metadata: format is a string, write format = "1.0"')
                if v != "1" and not any(v == f'"1.{m}"' for m in (0, ROW_MINOR, DRIVER_MINOR, LONG_NAME_MINOR, CALLS_MINOR)):
                    raise Refused("metadata: unsupported format")
                minor = 0 if v == "1" else int(v[3:-1])
                top[k] = 1
            elif k in ("abi", "sec_epoch"):
                top[k] = uint(v)
            elif k == "hardware":
                m = re.fullmatch(r"\[(.*)\]", v)
                top[k] = [quoted(x.strip(" \t")) for x in m.group(1).split(",")] if m else None
                if not m:
                    raise Refused("metadata: hardware")
            else:
                top[k] = quoted(v)
        elif sect == "api":
            if not IFACE_RE.match(k) or k in api:
                raise Refused(f"metadata: interface {k!r}")
            api[k] = uint(v)
            if not 0 < api[k] <= 0xFFFF:
                raise Refused(f"metadata: level of {k}")
        elif sect == "driver":
            if k not in ("place", "match") or k in driver:
                raise Refused(f"metadata: driver key {k!r}")
            m = re.fullmatch(r'\[[ \t]*("[^"\\]*"(?:[ \t]*,[ \t]*"[^"\\]*")*)[ \t]*\]', v)
            driver[k] = quoted(v) if k == "place" else re.findall(r'"([^"]*)"', m.group(1)) if m else []
        else:
            keys = ("size", "sha256", *(("row",) if minor >= ROW_MINOR else ()), *(CALL_KEYS if minor >= CALLS_MINOR else ()))
            if k not in keys or k in cur:
                raise Refused(f"metadata: image key {k!r}")
            if k in CALL_KEYS:
                m = re.fullmatch(r"\[(.*)\]", v)
                if not m:
                    raise Refused(f"metadata: {k}")
                items = m.group(1).strip(" \t")
                cur[k] = call_list([uint(x.strip(" \t")) for x in items.split(",")] if items else [], f"metadata: {k}")
            else:
                cur[k] = uint(v) if k == "size" else quoted(v)
    if len(top) != 7 or top["format"] != 1 or not images:
        raise Refused("metadata: missing keys or no image")
    if not NAME_RE.match(top["name"]) or not VERSION_RE.match(top["version"]):
        raise Refused("metadata: name or version")
    hw = top["hardware"]
    if not hw or len(set(hw)) != len(hw) or any(h not in HW_BITS for h in hw):
        raise Refused("metadata: hardware")
    if not re.fullmatch(r"[0-9a-f]{64}", top["sbom_sha256"]):
        raise Refused("metadata: sbom_sha256")
    for n, im in images.items():
        if set(im) - {"row", *CALL_KEYS} != {"size", "sha256"} or not im["size"] or not re.fullmatch(r"[0-9a-f]{64}", im["sha256"]):
            raise Refused(f"metadata: image {n!r}")
    if sect == "driver":
        driver_ok(driver.get("place"), driver.get("match"))
    return {**top, "api": api, "image": images, "driver": driver}


# ── commands ─────────────────────────────────────────────────────────────────
def cmd_keygen(a):
    if any(os.path.lexists(a.prefix + end) for end in (".priv", ".pub")):
        raise Refused(f"{a.prefix} already has a key: what it signed would be lost with it")
    priv = Ed25519PrivateKey.generate()
    seed = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    Path(a.prefix + ".priv").write_bytes(seed)
    os.chmod(a.prefix + ".priv", 0o600)
    Path(a.prefix + ".pub").write_bytes(pub)
    print(f'key_id = "{key_id(ALG_ED25519, pub).hex()}"   # for [signer.NAME] in CAPS.TOM')
    return 0


def cmd_keyid(a):
    pub = Path(a.pub).read_bytes()
    if len(pub) != 32:
        raise Refused("an Ed25519 public key is 32 bytes")
    print(key_id(ALG_ED25519, pub).hex())
    return 0


def cmd_lint(a):
    allowed = allowlist(a.allow)
    if a.sbom:
        items = list(sbom_licences(Path(a.sbom).read_bytes()))
    else:
        spec = load_spec(Path(a.package))
        items = lint_items_of(spec)
    bad = lint_items(items, allowed)
    for b in bad:
        print(b, file=sys.stderr)
    if not bad:
        print(f"licences: {len(items)} checked, all on the allowlist")
    return 1 if bad else 0


def lint_items_of(spec):
    pk = spec["pk"]
    items = [("package", pk["licence"])]
    items += [(f"image {n}", lic) for n, _, lic in spec["images"]]
    items += [(f"component {c['name']}", c["licence"]) for c in spec["components"]]
    items += [(f"{p.relative_to(spec['base'])}", e) for p, e in scan_sources(pk.get("sources", []), spec["base"])]
    return items


def cmd_build(a):
    spec = load_spec(Path(a.package))
    bad = lint_items(lint_items_of(spec), allowlist(a.allow))
    if bad:
        for b in bad:
            print(b, file=sys.stderr)
        return 1
    sbom = make_sbom(spec)
    meta = make_meta(spec, sbom)
    images = b"".join(d for _, d, _ in spec["images"])
    out = Path(a.out)
    out.write_bytes(pack(ALG_NONE, b"", b"", meta, spec["rows"], images))
    sbom_out = Path(a.sbom_out) if a.sbom_out else out.with_suffix(".spdx.json")
    sbom_out.write_bytes(sbom)
    print(f"built {out} ({out.stat().st_size} bytes, unsigned) and {sbom_out}")
    return 0


def read_key(path: str) -> Ed25519PrivateKey:
    seed = Path(path).read_bytes()
    if len(seed) != 32:
        raise Refused("a private key is a raw 32-byte seed (azpkg keygen)")
    return Ed25519PrivateKey.from_private_bytes(seed)


def cmd_sign(a):
    p = unpack(Path(a.package).read_bytes())
    priv = read_key(a.key)
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    sig = priv.sign(message(ALG_ED25519, p["meta"], p["rows"]))
    out = Path(a.out or a.package)
    out.write_bytes(pack(ALG_ED25519, pub, sig, p["meta"], p["rows"], p["images"]))
    print(f"signed {out}: key_id {key_id(ALG_ED25519, pub).hex()}")
    return 0


def check(data: bytes, signers: set, sbom: bytes | None):
    """Everything the device's verify checks, but admission; returns (parts, meta, kid)."""
    p = unpack(data)
    alg = p["alg"]
    if alg not in ALG_KEY_SIG or (len(p["key"]), len(p["sig"])) != ALG_KEY_SIG[alg]:
        raise Refused(f"unsigned or unsupported signature algorithm {alg}")
    kid = key_id(alg, p["key"]).hex()
    if signers is not None and kid not in signers:
        raise Refused(f"signer {kid} is not one the device admits")
    try:
        Ed25519PublicKey.from_public_bytes(p["key"]).verify(p["sig"], message(alg, p["meta"], p["rows"]))
    except InvalidSignature:
        raise Refused("the signature does not verify")
    meta = parse_meta(p["meta"])
    names = list(meta["image"])
    if sum(meta["image"][n]["size"] for n in names) != len(p["images"]):
        raise Refused("the images are not the length the metadata says")
    at = 0
    for n in names:
        size = meta["image"][n]["size"]
        if sha(p["images"][at:at + size]).hex() != meta["image"][n]["sha256"]:
            raise Refused(f"image {n} is not the signed one")
        at += size
    row_marks_ok({n: meta["image"][n].get("row") for n in names}, rows_ok(p["rows"]))
    twins_ok([(n, im["sha256"], im.get("row"), im) for n, im in meta["image"].items()])
    if sbom is not None and sha(sbom).hex() != meta["sbom_sha256"]:
        raise Refused("the SBOM is not the one the manifest names")
    return p, meta, kid


def signer_set(a):
    ids = {s.lower() for s in (a.signer or [])}
    if a.signers:
        for line in Path(a.signers).read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                ids.add(line.lower())
    if not ids and not a.any_signer:
        raise Refused("name the signers the device admits (--signer, --signers) or pass --any-signer")
    return None if a.any_signer else ids


def cmd_verify(a):
    sbom = Path(a.sbom).read_bytes() if a.sbom else None
    p, meta, kid = check(Path(a.package).read_bytes(), signer_set(a), sbom)
    if sbom is not None:
        bad = lint_items(sbom_licences(sbom), allowlist(a.allow))
        if bad:
            raise Refused("; ".join(bad))
    print(f"ok: {meta['name']} {meta['version']} signed by {kid}, id {package_id(p['alg'], p['key'], p['meta'], p['rows']).hex()}")
    return 0


# ── the repository index (crates/core/pkg/src/index.rs) ──────────────────────
INDEX_MAGIC = b"AZIX"
INDEX_FORMAT = 1
INDEX_DOMAIN = b"azos-idx-v1\0"
ORDERED_VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,4})(\.(0|[1-9][0-9]{0,4})){0,3}$")


def ordered_version(v: str) -> bool:
    """A version the device can order: one to four decimals, each at most 65535."""
    return bool(ORDERED_VERSION_RE.match(v)) and all(int(c) <= 0xFFFF for c in v.split("."))


def index_message(alg: int, body: bytes) -> bytes:
    """The bytes the index signer signs: crates/core/pkg index::message."""
    return INDEX_DOMAIN + struct.pack("<H", alg) + sha(body)


def index_body(serial: int, issued: int, expires: int, offers: list) -> bytes:
    """offers: (name, version, floor or None, package id hex, file) sorted by name. `issued` and `expires`: UTC seconds."""
    if not 0 <= issued < expires <= 0xFFFF_FFFF:
        raise Refused("the window must satisfy 0 <= issued < expires <= 2^32 - 1")
    lines = ["format = 1", f"serial = {serial}", f"issued = {issued}", f"expires = {expires}"]
    names = set()
    for name, version, floor, pid, file in sorted(offers):
        if name in names:
            raise Refused(f"{name}: listed twice")
        names.add(name)
        if not NAME_RE.match(file):
            raise Refused(f"{file!r}: a file name beside the index is [A-Za-z0-9._-]{{1,32}}")
        for what, v in (("version", version), ("sec_floor", floor)):
            if v is not None and not ordered_version(v):
                raise Refused(f"{name}: {what} {v!r} has no order (one to four decimals, 0..65535)")
        lines += ["", f"[pkg.{name}]", f'version = "{version}"']
        if floor is not None:
            lines.append(f'sec_floor = "{floor}"')
        lines += [f'id = "{pid}"', f'file = "{file}"']
    return ("\n".join(lines) + "\n").encode()


def cmd_index(a):
    priv = read_key(a.key)
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    floors = {}
    for f in a.floor:
        name, _, ver = f.partition("=")
        floors[name] = ver
    offers = []
    for path in a.packages:
        p = unpack(Path(path).read_bytes())
        meta = parse_meta(p["meta"])
        offers.append((meta["name"], meta["version"], floors.pop(meta["name"], None),
                       package_id(p["alg"], p["key"], p["meta"], p["rows"]).hex(), Path(path).name))
    if floors:
        raise Refused(f"--floor names no listed package: {', '.join(sorted(floors))}")
    issued = int(time.time()) if a.issued is None else a.issued
    body = index_body(a.serial, issued, issued + a.valid_days * 86400, offers)
    sig = priv.sign(index_message(ALG_ED25519, body))
    head = INDEX_MAGIC + struct.pack("<HHHHI", INDEX_FORMAT, ALG_ED25519, len(pub), len(sig), len(body))
    Path(a.out).write_bytes(head + pub + sig + body)
    print(f"index {a.out}: serial {a.serial}, {len(offers)} package(s), signed by key_id {key_id(ALG_ED25519, pub).hex()}")
    return 0


def cmd_inspect(a):
    data = Path(a.package).read_bytes()
    p = unpack(data)
    print(f"container   {len(data)} bytes: key {len(p['key'])}, signature {len(p['sig'])}, metadata {len(p['meta'])}, "
          f"rows {len(p['rows'])}, images {len(p['images'])}")
    if p["alg"] == ALG_NONE:
        print("signature   none (unsigned: a device refuses it)")
    else:
        print(f"signature   algorithm {p['alg']}{' (Ed25519)' if p['alg'] == ALG_ED25519 else ' (unsupported)'}")
        print(f"signer      key_id {key_id(p['alg'], p['key']).hex()}")
        print(f"id          {package_id(p['alg'], p['key'], p['meta'], p['rows']).hex()}")
    print("\n-- metadata --\n" + p["meta"].decode("utf-8", "replace").rstrip())
    print("\n-- rows (warrants and scheduling budgets) --\n" + p["rows"].decode("utf-8", "replace").rstrip())
    return 0


def cmd_selftest(_):
    """Build a package and show that each refusal fires: the tool's own canary."""
    allowed = allowlist()
    fails = []

    def expect(what, fn):
        try:
            fn()
        except Refused:
            return
        fails.append(what)

    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "a.elf").write_bytes(bytes(range(200)))
        (d / "rows.toml").write_text(
            'format = 1\n[task.ACME.ELF]\nclass = "best_effort"\npriority = 20\nmem_pages = 32\n'
            'caps = [\n    { kind = "endpoint", target = "endpoint.acme", perm = "rw" },\n]\n')
        (d / "package.toml").write_text(
            '[package]\nname = "acme"\nversion = "1"\nhardware = ["sbc"]\nlicence = "Apache-2.0"\nrows = "rows.toml"\nabi = 2\n'
            '[image."ACME.ELF"]\npath = "a.elf"\nlicence = "MIT OR GPL-3.0-only"\n'
            '[[component]]\nname = "z"\nversion = "1"\nlicence = "Zlib"\n')
        spec = load_spec(d / "package.toml")
        sbom = make_sbom(spec)
        assert make_sbom(spec) == sbom, "the SBOM is not deterministic"
        unsigned = pack(ALG_NONE, b"", b"", make_meta(spec, sbom), spec["rows"], spec["images"][0][1])
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        p = unpack(unsigned)
        signed = pack(ALG_ED25519, pub, priv.sign(message(ALG_ED25519, p["meta"], p["rows"])), p["meta"], p["rows"], p["images"])
        good = {key_id(ALG_ED25519, pub).hex()}
        check(signed, good, sbom)
        expect("unsigned", lambda: check(unsigned, good, sbom))
        expect("wrong signer", lambda: check(signed, {"00" * 32}, sbom))
        flipped = bytearray(signed)
        flipped[HEADER_LEN + 32 + 3] ^= 1
        expect("forged signature", lambda: check(bytes(flipped), good, sbom))
        bad_img = bytearray(signed)
        bad_img[-1] ^= 1
        expect("tampered image", lambda: check(bytes(bad_img), good, sbom))
        expect("other SBOM", lambda: check(signed, good, sbom + b" "))
        expect("trailing byte", lambda: check(signed + b"\0", good, sbom))
        expect("unknown algorithm", lambda: check(signed[:6] + b"\x02\x00" + signed[8:], good, sbom))
        expect("foreign section", lambda: rows_ok(b"[operator]\npubkey = \"00\"\n"))
        meta = make_meta(spec, sbom)
        parse_meta(meta.replace(b'format = "1.0"', b"format = 1", 1))
        expect("format as a float", lambda: parse_meta(meta.replace(b'format = "1.0"', b"format = 1.0", 1)))
        spec["calls"]["ACME.ELF"] = {"syscalls": [2, 8], "ops": []}
        told = make_meta(spec, sbom)
        assert parse_meta(told)["image"]["ACME.ELF"]["syscalls"] == [2, 8], "the declared calls do not read back"
        expect("calls in an older format", lambda: parse_meta(told.replace(f'format = "1.{CALLS_MINOR}"'.encode(), f'format = "1.{LONG_NAME_MINOR}"'.encode(), 1)))
        expect("calls out of order", lambda: parse_meta(told.replace(b"[2, 8]", b"[8, 2]", 1)))
        expect("format 1.2", lambda: parse_meta(meta.replace(b'format = "1.0"', b'format = "1.2"', 1)))
        pair = dict(spec, images=[*spec["images"], ("HELPER.ELF", b"h", "MIT")], calls={"ACME.ELF": {}, "HELPER.ELF": {}},
                    marks={"ACME.ELF": None, "HELPER.ELF": "ACME.ELF"})
        pair_meta = make_meta(pair, sbom)
        assert pair_meta.startswith(f'format = "1.{ROW_MINOR}"\n'.encode())
        assert parse_meta(pair_meta)["image"]["HELPER.ELF"]["row"] == "ACME.ELF", "the row does not read back"
        expect("a row key in an older format", lambda: parse_meta(pair_meta.replace(b'"1.1"', b'"1.0"', 1)))
        row_marks_ok(pair["marks"], ["ACME.ELF"])
        expect("a set with a row for each image", lambda: row_marks_ok(pair["marks"], ["ACME.ELF", "HELPER.ELF"]))
        expect("the row of an image that is not there", lambda: row_marks_ok({"ACME.ELF": None, "HELPER.ELF": "OTHER.ELF"}, ["ACME.ELF"]))
        twins_ok([("A.ELF", "d", None, {"ops": [1]}), ("B.ELF", "d", "A.ELF", {"ops": [1]}), ("C.ELF", "e", None, {})])
        expect("a digest under two rows", lambda: twins_ok([("A.ELF", "d", None, {}), ("B.ELF", "d", None, {})]))
        expect("a digest with other calls", lambda: twins_ok([("A.ELF", "d", None, {}), ("B.ELF", "d", "A.ELF", {"ops": []})]))
        expect("the row of an image with none", lambda: row_marks_ok({"A.ELF": None, "B.ELF": "A.ELF", "C.ELF": "B.ELF"}, ["A.ELF"]))
        expect("a later minor", lambda: parse_meta(meta.replace(b'format = "1.0"', b'format = "1.6"', 1)))
        drv = b'\n[driver]\nplace = "ring3"\nmatch = ["virtio:4", "dt:sifive,test1"]\n'
        got = parse_meta(meta.replace(b'format = "1.0"', b'format = "1.3"', 1) + drv)["driver"]
        if got != {"place": "ring3", "match": ["virtio:4", "dt:sifive,test1"]}:
            raise SystemExit(f"selftest: [driver] read as {got}")
        expect("[driver] in format 1.0", lambda: parse_meta(meta + drv))
        expect("a device by its place on the bus", lambda: parse_meta(
            meta.replace(b'format = "1.0"', b'format = "1.3"', 1) + drv.replace(b"virtio:4", b"virtio:4#1")))
        long_meta = meta.replace(b"ACME.ELF", b"ACME_VISION_DAEMON.ELF")
        expect("a long image name at minor 0", lambda: parse_meta(long_meta))
        parse_meta(long_meta.replace(b'format = "1.0"', f'format = "1.{LONG_NAME_MINOR}"'.encode(), 1))
        long_name = "ACME_VISION_DAEMON.ELF"
        both = dict(spec, images=[(long_name, data, licence) for _, data, licence in spec["images"]],
                    calls={long_name: spec["calls"]["ACME.ELF"]}, marks={long_name: None})
        both_meta = make_meta(both, sbom)
        assert both_meta.startswith(f'format = "1.{CALLS_MINOR}"\n'.encode())
        assert parse_meta(both_meta)["image"][long_name]["ops"] == []
        pid = "ab" * 32
        index_body(1, 1, 2, [("a", "1.0", "0.9", pid, "A.PKG")])
        expect("floor without an order", lambda: index_body(1, 1, 2, [("a", "1.0", "1.0-rc1", pid, "A.PKG")]))
        expect("version without an order", lambda: index_body(1, 1, 2, [("a", "1+b", None, pid, "A.PKG")]))
        expect("a path as the file", lambda: index_body(1, 1, 2, [("a", "1.0", None, pid, "../A.PKG")]))
        expect("a package listed twice", lambda: index_body(1, 1, 2, [("a", "1.0", None, pid, "A.PKG")] * 2))
        for what, expr in (("GPL-only package", "GPL-3.0-only"), ("licence ref", "LicenseRef-x"),
                           ("AND with one bad", "MIT AND GPL-3.0-only"), ("empty", ""), ("dangling", "MIT OR")):
            if licence_ok(expr, allowed):
                fails.append(what)
        for what, expr in (("OR with one good", "MIT OR GPL-3.0-only"), ("exception", "Apache-2.0 WITH LLVM-exception"),
                           ("parens", "(MIT OR BSD-2-Clause) AND Zlib")):
            if not licence_ok(expr, allowed):
                fails.append(what)
    for f in fails:
        print(f"selftest: {f}: NOT refused as it should be", file=sys.stderr)
    if not fails:
        print("selftest: every refusal fires")
    return 1 if fails else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("keygen"); s.add_argument("prefix"); s.set_defaults(fn=cmd_keygen)
    s = sub.add_parser("keyid"); s.add_argument("pub"); s.set_defaults(fn=cmd_keyid)
    s = sub.add_parser("lint"); s.add_argument("package", nargs="?"); s.add_argument("--sbom")
    s.add_argument("--allow", action="append", default=[], help="extra SPDX id to accept"); s.set_defaults(fn=cmd_lint)
    s = sub.add_parser("build"); s.add_argument("package"); s.add_argument("-o", "--out", required=True)
    s.add_argument("--sbom-out"); s.add_argument("--allow", action="append", default=[]); s.set_defaults(fn=cmd_build)
    s = sub.add_parser("sign"); s.add_argument("package"); s.add_argument("--key", required=True)
    s.add_argument("-o", "--out"); s.set_defaults(fn=cmd_sign)
    s = sub.add_parser("verify"); s.add_argument("package"); s.add_argument("--signer", action="append")
    s.add_argument("--signers"); s.add_argument("--any-signer", action="store_true"); s.add_argument("--sbom")
    s.add_argument("--allow", action="append", default=[]); s.set_defaults(fn=cmd_verify)
    s = sub.add_parser("index"); s.add_argument("packages", nargs="+"); s.add_argument("--key", required=True)
    s.add_argument("--serial", type=int, required=True); s.add_argument("-o", "--out", required=True)
    s.add_argument("--floor", action="append", default=[], metavar="NAME=VERSION")
    s.add_argument("--issued", type=int, default=None, help="UTC seconds (default: now)")
    s.add_argument("--valid-days", type=int, default=30, help="days from --issued the device accepts the index")
    s.set_defaults(fn=cmd_index)
    s = sub.add_parser("inspect"); s.add_argument("package"); s.set_defaults(fn=cmd_inspect)
    s = sub.add_parser("selftest"); s.set_defaults(fn=cmd_selftest)
    a = ap.parse_args(argv)
    if a.cmd == "lint" and not (a.package or a.sbom):
        ap.error("lint needs package.toml or --sbom")
    try:
        return a.fn(a)
    except Refused as e:
        print(f"azpkg: refused: {e}", file=sys.stderr)
        return 1
    except (OSError, tomllib.TOMLDecodeError, KeyError) as e:
        print(f"azpkg: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
