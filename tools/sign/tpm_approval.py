#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The release's approval of its own TPM keystore root: `KERN_<slot>.TPL` (TPOL v2).

    tpm_approval.py request  --elf KERNEL (--loader EFI ... | --no-loader) -o DIR
    tpm_approval.py assemble DIR --policy-sig DER --loaders-sig DER [--pub PEM] -o KERN_A.TPL
    tpm_approval.py check    KERN_A.TPL --elf KERNEL (--loader EFI ... | --no-loader) [--pub PEM]
    tpm_approval.py pubkey   (PEM | --test)
    tpm_approval.py build    --elf KERNEL (--loader EFI ... | --no-loader) [--approval TPL] --request DIR -o TPL

With Kconfig KEYSTORE_TPM_NV_AUTHORIZE the TPM opens the root only for a kernel the release key
KEYSTORE_TPM_POLICY_KEY (P-256) approved. The approval holds two signatures by that key: one over
the TPM policy "the kernel stage PCR holds this image", one over the Authenticode digests of the
loaders the release may start from, bound to the image (`crates/drivers/tpm/src/approval.rs`).

What is approved comes from the built files: the image id from the kernel ELF, which must carry it,
and each loader's digest from the EFI application. No option takes a digest.

This tool reads no private key but the TEST key of this tree. `request` writes the two messages to
sign, `policy.msg` and `loaders.msg`; their owner signs them wherever the key lives (ECDSA P-256 with
SHA-256, DER, as `openssl dgst -sha256 -sign` writes it) and `assemble` puts the signatures in, or
refuses them. `build` is the image build's step: it takes a finished approval and checks it, or signs
with the TEST key where a development configuration names that key, or leaves the request and says so.

Record, little endian: "TPOL" | version u16 = 2 | loaders u16 | epoch u32 = 0xFFFFFFFF (none: the
kernel takes no other) | image id [32] | policy r||s [64] | loaders r||s [64] | loader digest [32] each.
"""

import argparse
import hashlib
import os
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402
import image_id  # noqa: E402

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
except ImportError:
    sys.exit("error: install the 'cryptography' package: pip install --require-hashes -r tools/build/requirements-build.txt")

ALG_SHA256, CC_POLICY_PCR = 0x000B, 0x17F
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
ZERO = bytes(32)

POLICY_REF = b"azos/keystore-root/v1\0"
BOOT_CODE_REF = b"azos/boot-code/v1\0"
MAGIC, VERSION, NO_EPOCH, LOADERS_MAX = b"TPOL", 2, 0xFFFF_FFFF, 8
HEAD = struct.Struct("<4sHHI32s64s64s")
# What a build with no EFI loader signs in place of one: the digest of no file, which no firmware log holds.
NO_LOADER = hashlib.sha256(b"azos/boot-code/no-loader").digest()
TEST_KEY_TAG = b"azos/keystore-tpm-policy/test/v1"


class Refused(Exception):
    """Why an approval is not made or not taken."""


# ── The built files ─────────────────────────────────────────────────────────

def kernel_id(path):
    """The image id the kernel ELF at `path` carries, which is what the kernel extends."""
    data = Path(path).read_bytes()
    try:
        offset, digest = image_id.measure(data)
    except (ValueError, struct.error) as e:
        raise Refused(f"{path}: no image id: {e}") from None
    if data[offset:offset + image_id.ID_SIZE] != digest:
        raise Refused(f"{path}: the image id it carries is not its own (tools/sign/image_id.py --embed)")
    return digest


def authenticode(data):
    """SHA-256 of a PE image as the firmware takes it for PCR 4: headers without the checksum and the certificate
    table's entry, the sections in file order, then what follows them except the certificates."""
    try:
        if data[:2] != b"MZ":
            raise ValueError("no MZ header")
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            raise ValueError("no PE header")
        n_sections, optional_size = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
        optional = pe + 24
        magic = struct.unpack_from("<H", data, optional)[0]
        if magic not in (0x10B, 0x20B):
            raise ValueError("not a PE32 or PE32+ image")
        dirs = optional + (96 if magic == 0x10B else 112)
        headers = struct.unpack_from("<I", data, optional + 60)[0]
        n_dirs = struct.unpack_from("<I", data, dirs - 4)[0]
        table = optional + optional_size
        if n_dirs < 5 or dirs + 8 * n_dirs > table or not table + 40 * n_sections <= headers <= len(data):
            raise ValueError("headers out of bounds")
        cert_at, cert_size = struct.unpack_from("<II", data, dirs + 32)
        if cert_size and cert_at + cert_size != len(data):
            raise ValueError("the certificate table is not the end of the file")
        checksum, entry = optional + 64, dirs + 32
        h = hashlib.sha256(data[:checksum] + data[checksum + 4:entry] + data[entry + 8:headers])
        hashed = headers
        raw = sorted(struct.unpack_from("<II", data, table + 40 * i + 16)[::-1] for i in range(n_sections))
        for start, size in raw:
            if size == 0:
                continue
            if start + size > len(data):
                raise ValueError("a section past the end of the file")
            h.update(data[start:start + size])
            hashed += size
        end = len(data) - cert_size
        if hashed > end:
            raise ValueError("sections overlap or cover the certificates")
        h.update(data[hashed:end])
        return h.digest()
    except (struct.error, ValueError) as e:
        raise Refused(f"not an EFI application: {e}") from None


def loader_digests(paths, no_loader):
    if no_loader:
        return [NO_LOADER]
    if not 1 <= len(paths) <= LOADERS_MAX:
        raise Refused(f"{len(paths)} loaders: an approval signs 1 to {LOADERS_MAX}")
    found = {}
    for path in paths:
        try:
            digest = authenticode(Path(path).read_bytes())
        except Refused as e:
            raise Refused(f"{path}: {e}") from None
        if digest in found:
            raise Refused(f"{path} is the same loader as {found[digest]}")
        found[digest] = path
    return list(found)


# ── What is signed ──────────────────────────────────────────────────────────

def _h(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def stage(pcr, image):
    """The policy digest of PolicyPCR over the kernel stage PCR alone, extended once with `image`."""
    selection = struct.pack(">IHB", 1, ALG_SHA256, 3) + (1 << pcr).to_bytes(3, "little")
    return _h(ZERO, struct.pack(">I", CC_POLICY_PCR), selection, _h(_h(ZERO, image)))


def policy_message(pcr, image):
    """What TPM2_VerifySignature takes for PolicyAuthorize: the approved policy and the root's reference."""
    return stage(pcr, image) + POLICY_REF


def loaders_message(image, loaders):
    return BOOT_CODE_REF + struct.pack("<I", NO_EPOCH) + image + struct.pack("<H", len(loaders)) + b"".join(loaders)


def record(image, loaders, policy_sig=bytes(64), loaders_sig=bytes(64)):
    return HEAD.pack(MAGIC, VERSION, len(loaders), NO_EPOCH, image, policy_sig, loaders_sig) + b"".join(loaders)


def parse(b):
    """(image id, loader digests, policy signature, loaders signature)."""
    if b[:4] != MAGIC:
        raise Refused("not an approval")
    if len(b) >= 6 and struct.unpack_from("<H", b, 4)[0] != VERSION:
        raise Refused(f"version {struct.unpack_from('<H', b, 4)[0]}, this kernel takes {VERSION}: make it again")
    if len(b) < HEAD.size:
        raise Refused(f"{len(b)} bytes, too short")
    _, _, n, epoch, image, policy_sig, loaders_sig = HEAD.unpack_from(b)
    if not 1 <= n <= LOADERS_MAX or len(b) != HEAD.size + 32 * n:
        raise Refused(f"{len(b)} bytes for {n} loaders")
    if epoch != NO_EPOCH:
        raise Refused(f"it names epoch {epoch}: the kernel takes an approval without one")
    return image, [b[i:i + 32] for i in range(HEAD.size, len(b), 32)], policy_sig, loaders_sig


# ── Keys ────────────────────────────────────────────────────────────────────

def public_key(xy):
    try:
        return ec.EllipticCurvePublicNumbers(int.from_bytes(xy[:32], "big"), int.from_bytes(xy[32:], "big"),
                                             ec.SECP256R1()).public_key()
    except ValueError:
        raise Refused("the public key is not a point of P-256") from None


def key_xy(key):
    n = key.public_numbers()
    return n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")


def pem_xy(path):
    try:
        key = serialization.load_pem_public_key(Path(path).read_bytes())
    except ValueError:
        raise Refused(f"{path} is not a PEM public key (openssl pkey -pubout)") from None
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise Refused(f"{path} is not a P-256 key")
    return key_xy(key)


def test_key():
    """The TEST release key, derived from this tree's test seed: every clone has its own."""
    folder = Path(os.environ.get("AZOS_TEST_KEYS_DIR") or Path(azos_tools.ROOT) / "tools/keys")
    try:
        seed = (folder / "test_priv.bin").read_bytes()
    except OSError:
        raise Refused(f"no TEST key in {folder} (tools/sign/gen_test_key.py)") from None
    return ec.derive_private_key(int.from_bytes(_h(TEST_KEY_TAG, seed), "big") % (P256_N - 1) + 1, ec.SECP256R1())


def raw_signature(der):
    try:
        r, s = decode_dss_signature(der)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    except (ValueError, OverflowError):
        raise Refused("not a DER signature of P-256") from None


def verifies(xy, message, rs):
    der = encode_dss_signature(int.from_bytes(rs[:32], "big"), int.from_bytes(rs[32:], "big"))
    try:
        public_key(xy).verify(der, message, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def sign(key, pcr, image, loaders):
    """The approval signed by `key` (RFC 6979, so the same inputs give the same bytes)."""
    rs = [raw_signature(key.sign(m, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
          for m in (policy_message(pcr, image), loaders_message(image, loaders))]
    return record(image, loaders, *rs)


def check_signatures(b, xy, pcr):
    image, loaders, policy_sig, loaders_sig = parse(b)
    if not verifies(xy, policy_message(pcr, image), policy_sig):
        raise Refused(f"the policy signature is not by this key, for this image and PCR {pcr}")
    if not verifies(xy, loaders_message(image, loaders), loaders_sig):
        raise Refused("the loaders' signature is not by this key, for this list and image")
    return image, loaders


def check(b, xy, pcr, image, loaders):
    """`b` is signed by `xy` and approves exactly `image` started by exactly `loaders`."""
    got, signed = check_signatures(b, xy, pcr)
    if got != image:
        raise Refused(f"it approves image {got.hex()}, the kernel is {image.hex()}")
    for digest in loaders:
        if digest not in signed:
            raise Refused(f"loader {digest.hex()} is not in the signed list: a boot from it gets no root")
    for digest in signed:
        if digest not in loaders:
            raise Refused(f"the signed list has loader {digest.hex()}, which is none of the files given")


# ── Configuration ───────────────────────────────────────────────────────────

class Config:
    def __init__(self, path):
        self.path = path
        try:
            text = Path(path).read_text()
        except OSError:
            raise Refused(f"no configuration {path}: give --kconfig") from None
        self.values = {m[1]: m[2].strip('"') for m in re.finditer(r"^CONFIG_(\w+)=(.*)$", text, re.M)}

    def on(self, name):
        return self.values.get(name) == "y"

    def pcr(self):
        pcr = int(self.values.get("TPM_PCR_BASE", -1))
        if not 0 <= pcr <= 23:
            raise Refused(f"{self.path} has no TPM_PCR_BASE")
        return pcr

    def key(self):
        """KEYSTORE_TPM_POLICY_KEY, or None when it is empty."""
        text = self.values.get("KEYSTORE_TPM_POLICY_KEY", "")
        if not text:
            return None
        if not re.fullmatch(r"[0-9a-fA-F]{128}", text):
            raise Refused(f"{self.path}: KEYSTORE_TPM_POLICY_KEY is not 128 hex digits")
        public_key(bytes.fromhex(text))
        return bytes.fromhex(text)


def release_key(cfg, pem):
    configured = cfg.key()
    if pem:
        given = pem_xy(pem)
        if configured and configured != given:
            raise Refused(f"{pem} is not {cfg.path}'s KEYSTORE_TPM_POLICY_KEY: no device of it would take the approval")
        return given
    if configured is None:
        raise Refused(f"{cfg.path} has no KEYSTORE_TPM_POLICY_KEY (tpm_approval.py pubkey)")
    return configured


# ── Commands ────────────────────────────────────────────────────────────────

def approved_files(a, cfg):
    if a.no_loader and cfg.on("KEYSTORE_TPM_BOOT_CODE"):
        raise Refused(f"{cfg.path} has KEYSTORE_TPM_BOOT_CODE: the approval must name the loaders")
    return kernel_id(a.elf), loader_digests(a.loader, a.no_loader)


def describe(a, image, loaders):
    print(f"  kernel  {image.hex()}  {a.elf}")
    for digest, path in zip(loaders, a.loader or ["(no EFI loader)"]):
        print(f"  loader  {digest.hex()}  {path}")


def write_request(folder, pcr, image, loaders):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "policy.msg").write_bytes(policy_message(pcr, image))
    (folder / "loaders.msg").write_bytes(loaders_message(image, loaders))
    (folder / "unsigned.tpl").write_bytes(record(image, loaders))


def cmd_request(a, cfg):
    image, loaders = approved_files(a, cfg)
    write_request(a.out, cfg.pcr(), image, loaders)
    print(f"{a.out}: policy.msg and loaders.msg to sign with the release key")
    describe(a, image, loaders)


def cmd_assemble(a, cfg):
    image, loaders, _, _ = parse((Path(a.dir) / "unsigned.tpl").read_bytes())
    b = record(image, loaders, raw_signature(a.policy_sig.read_bytes()), raw_signature(a.loaders_sig.read_bytes()))
    check_signatures(b, release_key(cfg, a.pub), cfg.pcr())
    a.out.write_bytes(b)
    print(f"{a.out}: approval of image {image.hex()}, {len(loaders)} loader(s)")


def cmd_check(a, cfg):
    image, loaders = approved_files(a, cfg)
    check(a.approval.read_bytes(), release_key(cfg, a.pub), cfg.pcr(), image, loaders)
    print(f"{a.approval}: valid")
    describe(a, image, loaders)


def cmd_pubkey(a, _):
    if a.test == bool(a.pem):
        raise Refused("give a PEM public key, or --test")
    print((key_xy(test_key().public_key()) if a.test else pem_xy(a.pem)).hex())


def cmd_build(a, cfg):
    a.out.unlink(missing_ok=True)
    if not cfg.on("KEYSTORE_TPM_NV_AUTHORIZE"):
        raise Refused(f"{cfg.path} has no KEYSTORE_TPM_NV_AUTHORIZE: nothing to approve")
    dev = cfg.on("BUILD_TYPE_DEV")
    if a.approval == "none":
        print("[TPM] WARNING: no approval in this image (TPM_APPROVAL=none): its kernel refuses the TPM keystore root")
        return
    image, loaders = approved_files(a, cfg)
    key, pcr = cfg.key(), cfg.pcr()
    try:
        test = test_key()
    except Refused:
        test = None
    if key and test and key == key_xy(test.public_key()):
        if not dev:
            raise Refused(f"{cfg.path} is not a development build and its KEYSTORE_TPM_POLICY_KEY is the TEST key")
        if not a.approval:
            a.out.write_bytes(sign(test, pcr, image, loaders))
            print(f"[TPM] {a.out}: approval by the TEST key")
            describe(a, image, loaders)
            return
    if a.approval:
        b = Path(a.approval).read_bytes()
        check(b, release_key(cfg, None), pcr, image, loaders)
        a.out.write_bytes(b)
        print(f"[TPM] {a.approval}: valid for this kernel and its loaders")
        return
    if key is None and dev:
        print(f"[TPM] WARNING: {cfg.path} has no KEYSTORE_TPM_POLICY_KEY: the kernel refuses the TPM keystore root")
        return
    write_request(a.request, pcr, image, loaders)
    describe(a, image, loaders)
    raise Refused(f"this kernel has no signed TPM approval. Sign the two messages in {a.request} with the release key, then "
                  "build again with TPM_APPROVAL=<file> (Documentation/update.md, \"The release's TPM approval\"), or with "
                  "TPM_APPROVAL=none for an image whose kernel refuses the TPM keystore root")


def main(argv):
    p = argparse.ArgumentParser(prog="tpm_approval.py", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="command", required=True)

    def command(name, run, files=True):
        c = sub.add_parser(name)
        c.set_defaults(run=run)
        c.add_argument("--kconfig", type=Path,
                       default=Path(os.environ.get("KCONFIG_CONFIG") or Path(azos_tools.ROOT) / ".config"))
        if files:
            c.add_argument("--elf", type=Path, required=True, help="the kernel ELF, with its image id embedded")
            which = c.add_mutually_exclusive_group(required=True)
            which.add_argument("--loader", type=Path, action="append", default=[], help="an EFI application the firmware starts")
            which.add_argument("--no-loader", action="store_true", help="nothing starts through EFI on this board")
        return c

    command("request", cmd_request).add_argument("-o", "--out", type=Path, required=True)
    c = command("assemble", cmd_assemble, files=False)
    c.add_argument("dir", type=Path)
    c.add_argument("--policy-sig", type=Path, required=True)
    c.add_argument("--loaders-sig", type=Path, required=True)
    c.add_argument("--pub", type=Path, help="the release key's public half, PEM (default: the configuration's)")
    c.add_argument("-o", "--out", type=Path, required=True)
    c = command("check", cmd_check)
    c.add_argument("approval", type=Path)
    c.add_argument("--pub", type=Path)
    c = sub.add_parser("pubkey")
    c.set_defaults(run=cmd_pubkey, kconfig=None)
    c.add_argument("pem", type=Path, nargs="?")
    c.add_argument("--test", action="store_true")
    c = command("build", cmd_build)
    c.add_argument("--approval", default="", help="a finished approval, or `none`")
    c.add_argument("--request", type=Path, required=True, help="where the messages to sign go when there is none")
    c.add_argument("-o", "--out", type=Path, required=True)

    a = p.parse_args(argv)
    try:
        a.run(a, Config(a.kconfig) if a.kconfig else None)
        return 0
    except (Refused, OSError) as e:
        print(f"tpm_approval: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
