# Nito Core 4.2.0

Nito Core 4.2.0 helps desktop and command-line wallet users spend a
private balance spread across many notes. Upgrading from 4.1.2 is
optional. The consensus rules, activation height and limit of 50 Orchard
actions per transaction are unchanged.

## Changes since 4.1.2

- **Private payments.** Qt shows your private balance, note count and the
  maximum you can send in one transaction after fees. If the amount needs
  more than 50 notes, **Send** stays disabled. Reduce the amount or open
  **Consolidate notes** to review your options.
- **Note consolidation.** Enable **Use private balance** to see
  **Consolidate notes** when you have at least 11 eligible confirmed notes.
  Each transfer combines up to 50 notes. For example, 412 notes become 9
  after confirmation.
  Review the total fees, select **Continue** and wait three seconds before
  choosing **Sign and send**. No further transfers start automatically.
- **Private transaction performance.** Zakura builds, encrypts, proves and
  signs Orchard V2 bundles locally. Orchard continues to verify the proofs
  and signatures independently. The consensus rules are unchanged.
- **Proof threads.** Choose Automatic or a limit from 1 to 16 in Qt wallet
  options or with `-orchardthreads`. Check the active limit with
  `getorchardproverinfo` and change it for this session with `setorchardthreads`.
- **Command-line consolidation.** `planprivateconsolidation [fee_rate]`
  shows the private total, the maximum after fees and the proposed transfers.
  `consolidateprivatenotes plan_id [fee_rate]` approves all listed transfers.
  RPC users can request a plan with as few as two eligible confirmed notes.
  [See the CLI example](nito/bech32x-private-wallet.md#consolidation-with-nito-cli).
- **Translations.** The desktop wallet now displays more private payment
  errors and controls in your selected language, including French.

**Consolidation does not pay the recipient.** Wait for the transfers to
confirm, then review and confirm the payment separately. Cancelling stops
the remaining work. Transfers already submitted still incur fees if they
confirm. See the [private wallet guide](nito/bech32x-private-wallet.md#when-a-payment-needs-more-than-50-notes)
for requirements and examples.

## Initial sync

New nodes can use the optional [mainnet bootstrap archive](https://github.com/NitoNetwork/nito-bootstrap/blob/main/README.md)
to speed up the initial block download. Follow the archive's verification
instructions before importing it. Your node still validates blocks locally.

## Downloads and verification

For the official release, download the package for your platform,
`SHA256SUMS` and `SHA256SUMS.minisig` from
[Nito Core v4.2.0](https://github.com/NitoNetwork/Nito-core/releases/tag/v4.2.0).
Packages target Linux x86_64, Linux ARM64, Windows x64 and macOS ARM64.

Verify the checksum signature with the
[official public key](https://nito.network/security/nito-core-release.pub).
Check that the Minisign trusted comment reads `Nito Core v4.2.0 SHA256SUMS`,
then compare the SHA-256 hash of your download with its entry in the signed
index. See the [verification instructions](https://github.com/NitoNetwork/Nito-core/blob/v4.2.0/README.md#download-and-verify).

[Full change list from v4.1.2](https://github.com/NitoNetwork/Nito-core/compare/v4.1.2...v4.2.0)
