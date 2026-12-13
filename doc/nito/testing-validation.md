# Testing And Validation

Use the checks that match how Nito Core will be installed and operated. A file
that compiles is not necessarily the same file distributed in a release, and a
node that starts is not necessarily synchronized or ready for wallet use.

## Verify Release Downloads

Download the binaries, `SHA256SUMS` and, when supplied,
`SHA256SUMS.minisig` from the same release. First confirm that the release tag
is annotated, displays GitHub's **Verified** status and targets the complete
source commit named in the release notes. This signature authenticates the tag
and source revision, not the attached binary files.

When a Minisign signature is supplied, obtain the release public key from the
independently hosted
[official Nito.network copy](https://nito.network/security/nito-core-release.pub).
The expected Nito Core key ID is `D060C20B3417848D`:

```bash
minisign -Vm SHA256SUMS \
  -x SHA256SUMS.minisig \
  -P RWSNhBc0C8Jg0H6yw7+V3qiCv/k/7NZox9P9oIGV/veXmCUrI6Bmn9oJ
```

The repository copy is
[`contrib/release/nito-core-release.pub`](../../contrib/release/nito-core-release.pub).
Successful verification must report the trusted comment
`Nito Core vX.Y.Z SHA256SUMS` for the release being checked.
Confirm that the official Nito.network copy and the repository file contain the
same key and ID; a copy obtained only from the Release being checked is not
independent. When no Minisign signature is supplied, `SHA256SUMS` provides
integrity checking but is not independently authenticated by the signed source
tag.

After authenticating the checksum index when its detached signature is
available, verify every file you intend to install:

```bash
sha256sum --ignore-missing -c SHA256SUMS
```

On macOS, use `shasum -a 256 <file>`. On Windows, use:

```powershell
Get-FileHash .\<file> -Algorithm SHA256
```

Compare the complete hash with its line in `SHA256SUMS`.

## Validate A Source Build

Build an exact release tag or commit using the profile in
[source-builds.md](source-builds.md). Record the revision and run the tests
enabled by that profile:

```bash
git rev-parse HEAD
make check
cargo fmt --manifest-path src/private/orchard_ffi/Cargo.toml --check
cargo test --manifest-path src/private/orchard_ffi/Cargo.toml --locked --release
```

The [Qt sanitizer workflow](../../.github/workflows/qt-sanitizers.yml) runs
native Rust checks on the same revision as the Qt suites. It checks the
locked dependency features, tests the fixed circuit and private spends with
and without multicore support, and exercises the
[50-note benchmark](../../src/private/orchard_ffi/README.md#measuring-consolidation)
on revisions that use Zakura. With the full builder, the tests compare signed
Zakura bundles with Orchard, exercise concurrent first use in a fresh process
and check the proof thread budget in both build profiles. The C++ sanitizers
cover the Qt and wallet code at the FFI boundary.

Run `test/functional/wallet_private_selection.py` on regtest for the headless
wallet. It checks thread settings across restarts, confirmed note selection,
a locked wallet, fee limits and stale plan IDs. Verify that unexpected
arguments are rejected, that **51 → 2** leaves a single note untouched
and that **100 → 2** stops after the two approved transfers. A later
**2 → 1** requires its own RPC preview and approval. Check the total and
net maximum with pending notes and when a group cannot cover its fee.
The Qt `OptionTests` suite checks persistence and command-line precedence.

For the desktop wallet, exercise a fragmented balance on regtest.

1. Verify that **Consolidate notes** stays hidden with **Use private
   balance** unchecked. Enable private spending and check that the button
   appears at 11 confirmed notes and remains hidden at 10.
2. Enter an amount requiring more than 50 notes. Check that **Send** is
   disabled and the form explains how to proceed. Lower the amount and
   verify that **Send** becomes available again.
3. Open **Use available balance** and **Consolidate notes** for the same
   fragmented payment. Check that both previews show the same plan,
   private total and net maximum. **Use maximum** should only update
   the form.
4. With 52 confirmed notes, verify **52 → 2** and the total fee. Select
   **Continue**. Check the three-second countdown and that **Cancel** is
   the default. Cancelling must leave the wallet locked without a prompt
   or a transfer. Check that cancelling during a proof prevents submission.
5. Approve a plan. Compare the balance change with the actual fees and
   verify that the wallet relocks. The original recipient must remain
   unpaid. With 412 confirmed notes, verify **412 → 9**. Confirm the nine
   transfers over multiple blocks. Check that the button disappears below
   11 confirmed notes and no further prompt or transfer occurs.

A desktop build must also run its Qt tests. A headless wallet build must contain
the daemon, command tools and wallet RPCs but no Qt executable. A
`--disable-wallet` build intentionally omits wallet functionality and is not a
substitute for an exchange wallet build.

Cross-compiled binaries must be executed on the target platform or a suitable
emulated environment. Compilation alone does not validate runtime behavior.

## Check A Running Node

After installation, verify the selected network, synchronization and indexes:

```bash
nito-cli getnetworkinfo
nito-cli getblockchaininfo
nito-cli getorchardpools
nito-cli getindexinfo
```

Confirm that the chain is synchronized and that each index required by the
deployment reports ready. After mainnet activation, peers must support protocol
`70017` or later and advertise `NITO_PRIVATE`.

Testnet is the shared public test network. Regtest is appropriate for local,
repeatable wallet and activation scenarios. Signet requires an operator who can
satisfy the configured signing challenge and produce blocks.

## Validate Wallet Operation

Use a separate test wallet and valueless coins before enabling production
deposits or withdrawals. Verify the flows used by the deployment:

- transparent receive and send;
- transparent to Bech32x;
- Bech32x to transparent;
- Bech32x to Bech32x;
- encrypted-wallet opening and a new passphrase request for every send;
- backup and restore with the wallet backend in use;
- restart, synchronization and index catch-up.

For a v3 upgrade, retain an untouched v3 backup. Confirm that the wallet keeps
its transparent addresses, labels and spending behavior before calling
`upgradeorchardwallet`. After the upgrade, keep both the pre-upgrade backup and
the returned `orchard_only` phrase, then verify transparent and private spends.

Phrase recovery against existing history must use an unpruned node with
`transparenthistoryindex` and `orchardindex` ready. Do not accept a balance-only
result as a complete restore: transactions, current spendable funds and the
reported recovery state must all agree.

## Validate Mining And Pool Integration

Mining hardware and block headers remain SHA-256 compatible. Pool software
must nevertheless use a v4 daemon and pass complete Orchard transactions from
`getblocktemplate` without rewriting their bytes or order. Submit both a
transparent-only block and, after activation, a block containing an Orchard
transaction on a controlled network before enabling production mining.

See [mining-pool-compatibility.md](mining-pool-compatibility.md) for the complete
integration contract.

## Report A Problem

Record the Nito Core version, source commit or artifact checksum, operating
system, network, wallet backend and exact command or UI action. Remove recovery
phrases, private keys, wallet files, authentication cookies and other secrets
before sharing logs.
