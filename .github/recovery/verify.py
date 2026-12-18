"""Exercise a static Linux CLI in disposable, offline containers. Never log CLI output."""

import asyncio
import base64
import json
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from uuid import UUID

from addresses import derive
from bundle import BUNDLE, read_keys, unseal

# Expected lines are specific to the chain. Bitcoin recovery also prints mainnet.
LABELS = {
    "SOLANA": ("Solana address", "Solana address"),
    "XRP_LEDGER": ("XRP address", "XRP address"),
    "ETHEREUM": ("Ethereum address", "EVM-compatible address"),
    "BITCOIN": ("Bitcoin address (testnet)", "Bitcoin address (testnet)"),
}


def require(ok):
    if not ok:
        raise ValueError("Verification failed")


def fixtures(keys):
    manifest = json.loads(unseal(keys, BUNDLE.read_bytes()))
    require(manifest["network"] == "development")
    require(set(manifest["wallets"]) == set(LABELS))
    files = manifest["files"]
    require(len(files) == 12 and len(set(files.values())) == 12)
    require(all(keys.values()) and len(set(keys.values())) == 3)
    require(len({w["keyId"] for w in manifest["wallets"].values()}) == 4)
    used = set()
    for chain, wallet in manifest["wallets"].items():
        require(set(wallet["backups"]) == set(keys))
        require(
            wallet["keyAlgorithm"] == ("ED25519" if chain == "SOLANA" else "SECP256K1")
        )
        for index, name in wallet["backups"].items():
            require(name in files and name not in used)
            used.add(name)
            yield (
                chain,
                wallet,
                str(UUID(manifest["quorumId"])),
                keys[index],
                files[name].encode(),
            )


def field(output, label):
    prefix = label + ": "
    matches = [
        line[len(prefix) :] for line in output.splitlines() if line.startswith(prefix)
    ]
    require(len(matches) == 1)
    return matches[0]


def check(chain, wallet, key, recovered, printed):
    public, address = derive(chain, key)
    require(public == bytes.fromhex(wallet["publicKey"]))
    require(address == wallet["address"])
    for label, output in zip(LABELS[chain], (recovered, printed)):
        require(field(output, label) == address)


def invoke(image, directory, args):
    # Only the individual inputs are mounted. The runner's environment, Docker
    # socket, expected results and other fixtures are unavailable to the CLI.
    name = "verify-" + secrets.token_hex(12)
    cmd = [
        "docker",
        "run",
        "--rm",
        "--name",
        name,
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--log-driver=none",
        "--memory=512m",
        "--cpus=2",
        "--pids-limit=64",
        "--ulimit",
        "core=0",
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "--mount",
        f"type=bind,source={directory},target=/input,readonly",
        image,
        "/recovery",
        *args,
    ]
    try:
        return asyncio.run(capture(cmd))
    except Exception:
        subprocess.run(
            ["docker", "rm", "-f", name],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        raise


async def capture(cmd):
    # Bound output even when the candidate binary floods stdout or hangs.
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT
    )
    try:
        async with asyncio.timeout(30):
            output = bytearray()
            while chunk := await proc.stdout.read(4096):
                output.extend(chunk)
                require(len(output) <= 16384)
            require(await proc.wait() == 0)
            return output.decode()
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.communicate()


def verify(image):
    references = {}
    count = 0
    for chain, wallet, quorum, rsa, backup in fixtures(read_keys()):
        algorithm = wallet["keyAlgorithm"]
        with tempfile.TemporaryDirectory() as tmp:
            inputs = Path(tmp).resolve()
            (inputs / "rsa").write_bytes(rsa)
            (inputs / "backup").write_bytes(backup)
            recovered = invoke(
                image,
                inputs,
                [
                    "recover",
                    "--recovery-kit-file",
                    "/input/backup",
                    "--private-key-file",
                    "/input/rsa",
                    "--quorum-id",
                    quorum,
                    "--key-id",
                    str(UUID(wallet["keyId"])),
                    "--key-type",
                    algorithm,
                ],
            )
        key = base64.b64decode(field(recovered, "Recovered private key"), validate=True)
        require(
            len(key) == 32
            and secrets.compare_digest(key, references.setdefault(chain, key))
        )
        with tempfile.TemporaryDirectory() as tmp:
            inputs = Path(tmp).resolve()
            (inputs / "private").write_bytes(key)
            printed = invoke(
                image,
                inputs,
                [
                    "print-address",
                    "--private-key-file",
                    "/input/private",
                    "--key-type",
                    algorithm,
                ],
            )
        check(chain, wallet, key, recovered, printed)
        count += 1
    require(count == 12 and set(references) == set(LABELS))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        verify(sys.argv[1])
    except Exception:  # noqa: BLE001
        # Even exception messages may contain a private key or hostile CLI text.
        sys.exit(
            "Recovery verification failed. Reproduce privately with the trusted test harness."
        )
    print("All 12 recoveries matched the stored public keys and addresses.")
