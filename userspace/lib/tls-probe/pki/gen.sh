#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#
# Regenerates the three DER files the probe's loopback handshake trusts and
# serves: ca.der (a test CA, the only trust anchor), leaf.der (its certificate for
# probe.azos, serverAuth) and leaf_key.der (the leaf's Ed25519 key, PKCS#8).
# TEST KEYS: they exist to be committed and protect nothing. Nothing outside the
# probe's own in-memory handshake and the host test trusts this CA.
#
#     OPENSSL=<path to openssl> sh userspace/lib/tls-probe/pki/gen.sh   # OpenSSL >= 3.4 (-not_before)
#
# Both certificates are valid from 2026-01-01 for a hundred years, and the probe
# checks them at the fixed instant `tls::FIXED_UNIX_SECS`, so the result does not
# depend on the device's clock.
set -eu
cd "$(dirname "$0")"
OPENSSL=${OPENSSL:-openssl}
tmp=$(mktemp -d)
trap 'rm -rf "${tmp:?}"' EXIT
"$OPENSSL" genpkey -algorithm ed25519 -out "$tmp/ca.key"
"$OPENSSL" req -x509 -new -key "$tmp/ca.key" -subj "/CN=AzOS tls-probe test CA" \
  -not_before 20260101000000Z -not_after 21251231000000Z -config /dev/stdin -out "$tmp/ca.pem" <<'CNF'
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = AzOS tls-probe test CA
[ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
CNF
"$OPENSSL" genpkey -algorithm ed25519 -out "$tmp/leaf.key"
"$OPENSSL" req -new -key "$tmp/leaf.key" -subj "/CN=probe.azos" -out "$tmp/leaf.csr"
cat > "$tmp/leaf.ext" <<'CNF'
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:probe.azos
CNF
"$OPENSSL" x509 -req -in "$tmp/leaf.csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" -CAcreateserial \
  -not_before 20260101000000Z -not_after 21251231000000Z -extfile "$tmp/leaf.ext" -out "$tmp/leaf.pem"
"$OPENSSL" x509 -in "$tmp/ca.pem" -outform DER -out ca.der
"$OPENSSL" x509 -in "$tmp/leaf.pem" -outform DER -out leaf.der
"$OPENSSL" pkcs8 -topk8 -nocrypt -in "$tmp/leaf.key" -outform DER -out leaf_key.der
