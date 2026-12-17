# Wallet recovery regression checks

CI checks public generator-point vectors on pull requests and pushes. It needs no
recovery secrets. The separate **Verify recovery** workflow starts after successful
CI for a PR to main or a push to main. It posts **Wallet recovery** on the CI
head SHA. For PRs this tests the branch head, while ordinary CI tests the merge.

## What the protected check proves

The snapshot contains three backups per wallet for four unfunded development
wallets. Each backup must recover a 32-byte scalar with its own RSA key.
All three scalars for a wallet must match. A separate process runs
`print-address` on each recovered scalar. Python derives the public key and
address independently and checks both against the platform snapshot. Both
CLI commands must also report that exact address under the expected label.

The comparison covers Solana, XRP classic addresses, checksummed Ethereum,
and native SegWit Bitcoin testnet. It needs no signers, platform credentials,
live platform queries or S3 access. Never fund these wallets.

## Trust boundary and rollout

The workflow and verifier come from the default branch. The candidate is
compiled with vendored dependencies on a separate runner without fixture
access. The only artifact is the compiled CLI. The protected runner uses a
fresh offline, read-only container per command, mounts only the inputs for
that command and discards command output after checking it. Never stream
candidate output to Actions logs or upload the inputs or failure diagnostics.

Candidate code can read the mounted inputs. Isolation reduces exposure but
cannot eliminate side channels such as timing and pass/fail. Review changes
to the verifier, workflows and fixture carefully. Any approved workflow on
main that can use the environment can potentially read all three keys.

The workflow becomes active after merge. After a successful run, add
**Wallet recovery** to required checks for main to block merges. Protect
workflow and verifier changes with mandatory owner review. A failure on
a push reports a regression after merge and cannot undo that push.

## Local use

Use Python 3.11+, Docker, Go and the Ubuntu packages python3-cryptography,
python3-pycryptodome and python3-nacl. From the repository root, with a
trusted checkout on a Linux host, run the public tests first.

```sh
build=$(mktemp -d)
CGO_ENABLED=0 go build -mod=vendor -trimpath -o "$build/recovery" ./main.go
docker build --network=none -t recovery-test -f .github/recovery/Dockerfile "$build"
CLI_IMAGE=recovery-test /usr/bin/python3 -B -m unittest discover -s .github/recovery
```

For the full check, supply WR44_RSA_1 through WR44_RSA_3 as hex DER through
a private environment on a trusted machine. Keep an independent private copy.
GitHub secrets can be replaced but cannot be retrieved through the settings UI.
Do not run with shell tracing enabled.

```sh
/usr/bin/python3 -B .github/recovery/verify.py recovery-test
```

The CLI kits encrypt recovery data but expose public keys. The outer AES-GCM
envelope also protects the snapshot metadata and authenticates the entire
fixture using HKDF-SHA256 over the three ordered DER keys. To inspect it
privately, use `umask 077` and redirect `bundle.py unpack` to a file outside
the checkout. To replace it, preserve the original, move wallets.enc aside,
and pipe the updated JSON to `bundle.py pack`. Verify all cases before
committing only the ciphertext. The JSON contains network, quorumId, wallets
and files. Files maps kit filenames to the original base64 text. Each wallet
records keyId, keyAlgorithm, publicKey (hex), address, and backups indexed
by RSA key number. Source expected values from the platform independently.
