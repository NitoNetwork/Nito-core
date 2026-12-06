# Nito Core 4.1.2

Nito Core 4.1.2 is a maintenance release for wallets with long transaction
histories. It reduces delays when using the desktop wallet. The upgrade from
4.1.1 is optional.

## Changes since 4.1.1

- **Desktop wallet.** The overview displays the five most recent transactions
  without walking through the entire history to hide older entries. An update
  further down the list preserves a click in progress on a recent transaction.
  When a transaction still has the same rows, the wallet updates them in place.
- **Pending payments.** An idle wallet skips repeated checks of the same
  mempool transactions. When it starts watching additional addresses, it picks
  up payments to them that are already waiting for confirmation. Unlocking an
  encrypted wallet also checks for pending Orchard payments.
- **Initial sync.** The README now links to the optional mainnet bootstrap
  archive. A new node can import the archive and validate the blocks locally.
  [Bootstrap and verification instructions](https://github.com/NitoNetwork/nito-bootstrap/blob/main/README.md).

Thanks to Presage0007 for tracking down the desktop freezes, adding regression
tests and checking the improvement with the wallet owner.
[Pull request #17](https://github.com/NitoNetwork/Nito-core/pull/17).

## Downloads and verification

Packages are available for Linux x86_64, Linux ARM64, Windows x64 and macOS
ARM64. Download the package for your platform, `SHA256SUMS` and
`SHA256SUMS.minisig`. Verify the index signature with the official public key,
then compare the SHA-256 hash of your download with its entry in the index.
The expected Minisign trusted comment is `Nito Core v4.1.2 SHA256SUMS`.
[Public key](https://nito.network/security/nito-core-release.pub) /
[Verification instructions](https://github.com/NitoNetwork/Nito-core/blob/v4.1.2/README.md#download-and-verify).

[Full change list from v4.1.1](https://github.com/NitoNetwork/Nito-core/compare/v4.1.1...v4.1.2)
