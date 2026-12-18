"""Independent address derivation for the four development wallet types."""

from hashlib import new, sha256

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from nacl.bindings import crypto_scalarmult_ed25519_base_noclamp

try:
    from Cryptodome.Hash import keccak
except ImportError:
    from Crypto.Hash import keccak


def base58(data, alphabet):
    value = int.from_bytes(data, "big")
    result = ""
    while value:
        value, digit = divmod(value, 58)
        result = alphabet[digit] + result
    return alphabet[0] * (len(data) - len(data.lstrip(b"\0"))) + result


def bitcoin_testnet(program):
    """Encode a 20-byte witness v0 program as testnet Bech32 (BIP 173)."""
    alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    generators = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    number = int.from_bytes(program, "big")
    words = [0] + [(number >> shift) & 31 for shift in range(155, -1, -5)]
    prefix = "tb"
    expanded = [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix]
    checksum = 1
    for word in expanded + words + [0] * 6:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ word
        for i, generator in enumerate(generators):
            if (top >> i) & 1:
                checksum ^= generator
    checksum ^= 1
    words.extend((checksum >> shift) & 31 for shift in range(25, -1, -5))
    return prefix + "1" + "".join(alphabet[word] for word in words)


def keccak_hex(data):
    return keccak.new(digest_bits=256, data=data).hexdigest()


def derive(chain, private):
    if len(private) != 32:
        raise ValueError("Invalid private key length")
    if chain == "SOLANA":
        # TSM returns a big-endian scalar. Ed25519 seed expansion would change it.
        public = crypto_scalarmult_ed25519_base_noclamp(private[::-1])
        return public, base58(
            public, "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        )

    key = ec.derive_private_key(int.from_bytes(private, "big"), ec.SECP256K1())
    if chain == "ETHEREUM":
        public = key.public_key().public_bytes(
            Encoding.X962, PublicFormat.UncompressedPoint
        )
        address = keccak_hex(public[1:])[-40:]
        checksum = keccak_hex(address.encode("ascii"))
        return public, "0x" + "".join(
            c.upper() if int(checksum[i], 16) >= 8 else c for i, c in enumerate(address)
        )

    public = key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    account = new("ripemd160", sha256(public).digest()).digest()
    if chain == "BITCOIN":
        return public, bitcoin_testnet(account)
    if chain == "XRP_LEDGER":
        payload = b"\0" + account
        checksum = sha256(sha256(payload).digest()).digest()[:4]
        return public, base58(
            payload + checksum,
            "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz",
        )
    raise ValueError("Unknown chain")
