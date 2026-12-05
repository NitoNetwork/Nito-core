# Nito Core 4.1.1

Nito Core 4.1.1 is a maintenance release for the mainnet desktop wallet on
macOS and Windows. The upgrade from 4.1.0 is optional for wallet users, node
operators and mining pools.

## Changes since 4.1.0

- **macOS.** Finder and the Dock now show the Nito logo on the same dark blue
  rounded square, including while the wallet is running.
- **Windows.** The mainnet logo fills more of the window and taskbar icon.
  The Windows icon files also include 24, 30 and 36 pixel sizes for use at
  different display scales.
- **Documentation.** The README now explains that Nito's shielded pool starts
  with a zero balance and describes the Orchard proof rules that apply from
  activation.

Thanks to Olly for the icon files and the Finder and Dock comparisons.
[Issue #15](https://github.com/NitoNetwork/Nito-core/issues/15).

## Downloads and verification

Packages are available for Linux x86_64, Linux ARM64, Windows x64 and macOS
ARM64. Download the package for your platform, `SHA256SUMS` and
`SHA256SUMS.minisig`. Verify the index signature with the official public key,
then compare the SHA-256 hash of your download with its entry in the index.
The expected Minisign trusted comment is `Nito Core v4.1.1 SHA256SUMS`.
[Public key](https://nito.network/security/nito-core-release.pub) /
[Verification instructions](https://github.com/NitoNetwork/Nito-core/blob/v4.1.1/README.md#download-and-verify).

[Full change list from v4.1.0](https://github.com/NitoNetwork/Nito-core/compare/v4.1.0...v4.1.1)
