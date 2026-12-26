# Nito Core 4.2.1

This optional update for Nito Core 4.2.0 improves the desktop wallet.
It leaves consensus rules, activation heights, wallet formats and the
50-action Orchard limit unchanged.

## Changes since 4.2.0

- **Update notifications.** When a newer stable release is available, Qt
  offers to open the [official release page](https://github.com/NitoNetwork/Nito-core/releases/latest),
  remind you later or skip that version. No software is downloaded or installed
  automatically. Always verify the package before installing it.
- **Wallet history.** Transfers between your own transparent and private
  balances show the amount moved in the transaction list and overview.
- **Language support.** Standard buttons and wallet dialogs follow the
  selected language more consistently. This update also corrects German
  spelling and expands coverage across the regional catalogs.

## Startup checks and privacy

Checks are **on by default** in the desktop app. To opt out before first
launch, start `nito-qt -checkupdates=0` or set `checkupdates=0` in
`nito.conf`. Otherwise, use **Settings → Options → Main → Check GitHub for
updates at startup**. A command-line or configuration setting overrides
the checkbox. The daemon does not perform this check.

At startup, once the main window is active, Qt can make one HTTPS request
to `api.github.com` per settings profile every 24 hours, including failed
attempts. GitHub can see your IP address. The request contains no wallet
data, addresses, balances or installed version. Offline mode, a detected
proxy or restricted networking can prevent the check. A failed check
leaves the wallet running normally. Linux release builds need the system
OpenSSL 3 runtime and valid CA certificates for this feature.

## Initial sync

New nodes can use the optional [mainnet bootstrap archive](https://github.com/NitoNetwork/nito-bootstrap/blob/main/README.md)
to speed up the initial block download. Follow the archive's verification
instructions before importing it. Your node still validates blocks locally.

## Downloads and verification

For the official release, download the package for your platform,
`SHA256SUMS` and `SHA256SUMS.minisig` from
[Nito Core v4.2.1](https://github.com/NitoNetwork/Nito-core/releases/tag/v4.2.1).
Packages target Linux x86_64, Linux ARM64, Windows x64 and macOS ARM64.

Verify the checksum signature with the
[official public key](https://nito.network/security/nito-core-release.pub).
Check that the Minisign trusted comment reads `Nito Core v4.2.1 SHA256SUMS`,
then compare the SHA-256 hash of your download with its entry in the signed
index. See the [verification instructions](https://github.com/NitoNetwork/Nito-core/blob/v4.2.1/README.md#download-and-verify).

[Full change list from v4.2.0](https://github.com/NitoNetwork/Nito-core/compare/v4.2.0...v4.2.1)
