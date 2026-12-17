"""Encrypt the development fixture, including all platform metadata."""

import gzip
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

BUNDLE = Path(__file__).with_name("wallets.enc")
CONTEXT = b"wallet-recovery-cli/development-fixture/v1"


def cipher(keys, salt):
    material = b"".join(
        bytes.fromhex(keys[str(i)].decode("ascii")) for i in range(1, 4)
    )
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=CONTEXT).derive(
        material
    )
    return AESGCM(key)


def seal(keys, data):
    salt, nonce = os.urandom(32), os.urandom(12)
    return (
        salt + nonce + cipher(keys, salt).encrypt(nonce, gzip.compress(data), CONTEXT)
    )


def unseal(keys, data):
    compressed = cipher(keys, data[:32]).decrypt(data[32:44], data[44:], CONTEXT)
    return gzip.decompress(compressed)


def read_keys():
    # Remove the secrets before spawning any Docker clients.
    return {
        str(i): os.environ.pop(f"WR44_RSA_{i}").encode("ascii") for i in range(1, 4)
    }


if __name__ == "__main__":
    keys = read_keys()
    if sys.argv[1:] == ["pack"]:
        raw = sys.stdin.buffer.read()
        json.loads(raw)
        with BUNDLE.open("xb") as out:
            out.write(seal(keys, raw))
    elif sys.argv[1:] == ["unpack"]:
        if sys.stdout.isatty():
            sys.exit("Redirect output to a private file.")
        sys.stdout.buffer.write(unseal(keys, BUNDLE.read_bytes()))
    else:
        sys.exit("Use pack or unpack.")
