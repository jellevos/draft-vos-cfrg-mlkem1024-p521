#!/usr/bin/env python3
"""Independent check of the MLKEM1024-P521 test vectors.

This script shares no code with the Rust reference implementation.  It uses
only the Python standard library and the OpenSSL command-line tool (version
3.5 or later, which supports ML-KEM).

* Hybrid vectors: the seed expansion and RandomScalar are recomputed in Python;
  ML-KEM-1024 key generation and decapsulation, and P-521 scalar
  multiplication and ECDH, are done by OpenSSL; the combiner is recomputed with
  hashlib.
* RandomScalar vectors: recomputed in Python.
* Invalid element vectors: checked against the validation rules in the draft,
  implemented in Python.

The P-521 curve parameters are read from OpenSSL rather than hard-coded.

Usage: python3 scripts/check_with_openssl.py test-vectors.json
Set the OPENSSL environment variable to use a different openssl binary.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

OPENSSL = os.environ.get("OPENSSL", "openssl")
LABEL = b"MLKEM1024-P521"
N_MLKEM_SEED, N_GROUP_SEED, N_MLKEM_EK, N_ELEM = 64, 66, 1568, 133


def openssl(*args):
    return subprocess.run([OPENSSL, *args], check=True, capture_output=True).stdout


def der(tag, body):
    n = len(body)
    if n < 0x80:
        length = bytes([n])
    elif n < 0x100:
        length = bytes([0x81, n])
    else:
        length = bytes([0x82, n >> 8, n & 0xFF])
    return bytes([tag]) + length + body


OID_SECP521R1 = der(0x06, bytes.fromhex("2b81040023"))
OID_EC_PUBLIC_KEY = der(0x06, bytes.fromhex("2a8648ce3d0201"))
OID_ML_KEM_1024 = der(0x06, bytes.fromhex("608648016503040403"))


def curve_parameters():
    text = openssl("ecparam", "-name", "secp521r1", "-param_enc", "explicit",
                   "-text", "-noout").decode()
    fields = {}
    for name in ("Prime", "A", "B", "Generator \\(uncompressed\\)", "Order"):
        m = re.search(name + r":\s*\n((?:\s+[0-9a-f:]+\n)+)", text)
        fields[name.split(" ")[0]] = int(re.sub(r"[\s:]", "", m.group(1)), 16)
    return fields


CURVE = curve_parameters()
P, A, B, ORDER = CURVE["Prime"], CURVE["A"], CURVE["B"], CURVE["Order"]


def is_valid_element(e):
    """The element validation rules from the draft."""
    if len(e) != N_ELEM or e[0] != 0x04:
        return False
    x, y = int.from_bytes(e[1:67], "big"), int.from_bytes(e[67:], "big")
    if x >= P or y >= P:
        return False
    return (y * y - (x * x * x + A * x + B)) % P == 0


def random_scalar(seed):
    candidate = bytearray(seed)
    candidate[0] &= 0x01
    sk = int.from_bytes(candidate, "big")
    return None if sk == 0 or sk >= ORDER else bytes(candidate)


class OpenSSLOps:
    def __init__(self, workdir):
        self.dir = workdir

    def _write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    @staticmethod
    def _ec_private_der(sk):
        # SEC1 ECPrivateKey without the public key; OpenSSL computes it.
        return der(0x30, der(0x02, b"\x01") + der(0x04, sk) + der(0xA0, OID_SECP521R1))

    @staticmethod
    def _ec_spki(point):
        return der(0x30, der(0x30, OID_EC_PUBLIC_KEY + OID_SECP521R1)
                   + der(0x03, b"\x00" + point))

    @staticmethod
    def _mlkem_pkcs8(seed):
        # PKCS#8 with the seed-only ML-KEM private key format
        return der(0x30, der(0x02, b"\x00") + der(0x30, OID_ML_KEM_1024)
                   + der(0x04, der(0x80, seed)))

    def ec_public(self, sk):
        key = self._write("ec.der", self._ec_private_der(sk))
        spki = openssl("ec", "-inform", "DER", "-in", key, "-pubout",
                       "-outform", "DER", "-conv_form", "uncompressed")
        return spki[-N_ELEM:]

    def ecdh(self, sk, peer):
        key = self._write("ec.der", self._ec_private_der(sk))
        peer_key = self._write("peer.der", self._ec_spki(peer))
        return openssl("pkeyutl", "-derive", "-inkey", key, "-keyform", "DER",
                       "-peerkey", peer_key, "-peerform", "DER")

    def mlkem_public(self, seed):
        key = self._write("mlkem.der", self._mlkem_pkcs8(seed))
        return openssl("pkey", "-inform", "DER", "-in", key, "-pubout",
                       "-outform", "DER")[-N_MLKEM_EK:]

    def mlkem_decap(self, seed, ct):
        key = self._write("mlkem.der", self._mlkem_pkcs8(seed))
        ct_file = self._write("ct.bin", ct)
        secret = os.path.join(self.dir, "ss.bin")
        openssl("pkeyutl", "-decap", "-inkey", key, "-keyform", "DER",
                "-in", ct_file, "-secret", secret)
        with open(secret, "rb") as f:
            return f.read()


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 scripts/check_with_openssl.py test-vectors.json")

    version = openssl("version").decode()
    m = re.match(r"OpenSSL (\d+)\.(\d+)", version)
    if not m or (int(m.group(1)), int(m.group(2))) < (3, 5):
        sys.exit(f"OpenSSL 3.5 or later is required for ML-KEM; found: {version.strip()}")

    with open(sys.argv[1]) as f:
        vectors = json.load(f)

    failures = 0

    def check(condition, what):
        nonlocal failures
        print(("  ok    " if condition else "  FAIL  ") + what)
        failures += not condition

    gx = CURVE["Generator"].to_bytes(N_ELEM, "big")
    check(is_valid_element(gx), "sanity: the P-521 generator passes element validation")

    with tempfile.TemporaryDirectory() as workdir:
        ops = OpenSSLOps(workdir)

        for i, v in enumerate(vectors["mlkem1024_p521"]):
            print(f"MLKEM1024-P521 vector {i}")
            h = {k: bytes.fromhex(x) for k, x in v.items()}
            expanded = hashlib.shake_256(h["seed"]).digest(N_MLKEM_SEED + N_GROUP_SEED)
            seed_pq, seed_t = expanded[:N_MLKEM_SEED], expanded[N_MLKEM_SEED:]
            ek_pq, ek_t = h["encapsulation_key"][:N_MLKEM_EK], h["encapsulation_key"][N_MLKEM_EK:]
            ct_pq, ct_t = h["ciphertext"][:N_MLKEM_EK], h["ciphertext"][N_MLKEM_EK:]

            dk_t = random_scalar(seed_t)
            sk_e = random_scalar(h["randomness"][32:])
            check(h["decapsulation_key"] == h["seed"], "decapsulation_key is the seed")
            check(h["decapsulation_key_pq"] == seed_pq, "decapsulation_key_pq = SHAKE256(seed)[0:64]")
            check(dk_t is not None and h["decapsulation_key_t"] == dk_t,
                  "decapsulation_key_t = RandomScalar(SHAKE256(seed)[64:130])")
            check(ops.mlkem_public(seed_pq) == ek_pq, "ML-KEM-1024 encapsulation key (OpenSSL)")
            check(ops.ec_public(dk_t) == ek_t, "P-521 encapsulation key (OpenSSL)")
            check(sk_e is not None and ops.ec_public(sk_e) == ct_t, "P-521 ciphertext (OpenSSL)")
            check(is_valid_element(ek_t) and is_valid_element(ct_t),
                  "P-521 parts pass element validation")

            ss_t = ops.ecdh(dk_t, ct_t)
            check(len(ss_t) == 66 and ss_t == ops.ecdh(sk_e, ek_t),
                  "P-521 shared secret agrees for both parties (OpenSSL)")
            ss_pq = ops.mlkem_decap(seed_pq, ct_pq)
            ss = hashlib.sha3_256(ss_pq + ss_t + ct_t + ek_t + LABEL).digest()
            check(ss == h["shared_secret"],
                  "shared_secret = SHA3-256(ss_pq || ss_t || ct_t || ek_t || label)")

    print("P-521 RandomScalar vectors")
    for v in vectors["p521_random_scalar"]:
        result = random_scalar(bytes.fromhex(v["seed"]))
        check((result.hex() if result else None) == v["scalar"], v["description"])

    print("P-521 invalid element vectors")
    for v in vectors["p521_invalid_element"]:
        check(not is_valid_element(bytes.fromhex(v["element"])), v["description"])

    print("ALL OK" if failures == 0 else f"{failures} CHECK(S) FAILED")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
