"""Public generator-point vectors. No development wallets are used here."""

import os
import tempfile
import unittest
from pathlib import Path

from verify import LABELS, check, field, invoke

ONE = (1).to_bytes(32, "big")
X = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
Y = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
VECTORS = {
    "SOLANA": ("58" + "66" * 31, "6x5SYnLroiN7WYq8NQYU9KHcH4YjpBbwpUfVu3EB7ieH"),
    "XRP_LEDGER": ("02" + X, "rBgGZ9tc4him9KBzD8fKFiQz3fSZpaSwMH"),
    "ETHEREUM": ("04" + X + Y, "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"),
    "BITCOIN": ("02" + X, "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"),
}


class VerificationTests(unittest.TestCase):
    def test_addresses(self):
        self.assertEqual(set(VECTORS), set(LABELS))
        for chain, (public, address) in VECTORS.items():
            with self.subTest(chain=chain):
                wallet = {"publicKey": public, "address": address}
                recovered, printed = [f"{label}: {address}" for label in LABELS[chain]]
                check(chain, wallet, ONE, recovered, printed)
                for bad in (
                    dict(wallet, address=address + "x"),
                    dict(wallet, publicKey="00"),
                ):
                    with self.assertRaises(ValueError):
                        check(chain, bad, ONE, recovered, printed)
                with self.assertRaises(ValueError):
                    check(chain, wallet, (2).to_bytes(32, "big"), recovered, printed)
                for a, b in (
                    (recovered + "x", printed),
                    (recovered, printed + "x"),
                    ("", printed),
                    (recovered, printed + "\n" + printed),
                ):
                    with self.assertRaises(ValueError):
                        check(chain, wallet, ONE, a, b)

    @unittest.skipUnless(
        os.getenv("CLI_IMAGE"), "Set CLI_IMAGE to exercise print-address"
    )
    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp).resolve()
            (directory / "private").write_bytes(ONE)
            for algorithm in ("ED25519", "SECP256K1"):
                output = invoke(
                    os.environ["CLI_IMAGE"],
                    directory,
                    [
                        "print-address",
                        "--private-key-file",
                        "/input/private",
                        "--key-type",
                        algorithm,
                    ],
                )
                for chain, (_, address) in VECTORS.items():
                    if (chain == "SOLANA") == (algorithm == "ED25519"):
                        self.assertEqual(field(output, LABELS[chain][1]), address)


class BundleTests(unittest.TestCase):
    def test_authenticated_bundle(self):
        from bundle import seal, unseal
        from cryptography.exceptions import InvalidTag

        keys = {"1": b"01", "2": b"02", "3": b"03"}
        encrypted = seal(keys, b"test fixture")
        self.assertEqual(unseal(keys, encrypted), b"test fixture")
        with self.assertRaises(InvalidTag):
            unseal(keys, encrypted[:-1] + bytes([encrypted[-1] ^ 1]))
        for index in keys:
            with self.assertRaises(InvalidTag):
                unseal({**keys, index: b"ff"}, encrypted)
