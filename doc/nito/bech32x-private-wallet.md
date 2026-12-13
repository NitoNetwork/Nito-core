# Bech32x Private Wallet

Bech32x is the Nito private receive family. Mainnet addresses start with
`nito1x...`; testnet and Signet use `tn1x...`, and regtest uses `nrt1x...`.
They use Orchard note encryption, commitments, nullifiers and zero-knowledge proofs.

## Address Families

| Type | Purpose |
| --- | --- |
| `legacy` | P2PKH transparent receive address. |
| `p2sh-segwit` | P2SH-wrapped SegWit transparent receive address. |
| `bech32` | Native SegWit transparent receive address and wallet default. |
| `bech32m` | Taproot transparent receive address. |
| `bech32x` | Orchard private receive address. |

Qt labels the private option `Bech32x (Orchard)`. It is visible only when
activation, index and wallet state permit private operation. Bech32 is never
silently replaced as the default.

## Key And Phrase Scopes

Nito Core stores Orchard external and internal branches and the full viewing
keys required to scan them. A full viewing key can find and decrypt notes for
its branch but cannot spend them.

A native v4 root can cover deterministic transparent and Orchard authority and
is exported with scope `full_wallet`. Orchard added to an existing v3 wallet is
exported with scope `orchard_only`; the v3 wallet backup remains required for
older transparent and imported keys.

Nito Core never derives an Orchard root from an arbitrary V3 descriptor, WIF,
imported key or existing transparent master key. `upgradeorchardwallet` is the
explicit operation that adds and verifies a canonical Orchard root.

For encrypted wallets, Qt asks for the passphrase before it displays wallet
data. It then removes the spending key from memory while retaining an
authenticated, viewing-only session for the open wallet. Each Bech32x address
creation or send that needs private keys asks for the passphrase again and
relocks the spending key when the operation finishes. Explicitly locking or
closing the wallet ends the viewing session and clears decrypted private
viewing state.

## Private Index

`orchardindex` stores compact public bundle data, anchors, note commitments,
nullifiers and the metadata required for wallet discovery. It also retains
complete public transactions containing Orchard for history hydration after
block pruning; it never stores wallet keys or decrypted notes. The wallet checks
view tags, batches candidate decryption across stored full viewing keys and
hydrates only matching transactions.

Complete recovery-phrase import requires unpruned blocks and both wallet
indexes synchronized to the requested stop height. Private spending remains unavailable when the index
is disabled, incomplete or behind the chain target.

### Pruned Wallets

An already synchronized wallet can use Bech32x addresses, display Orchard
balances and spend notes whose original blocks have been deleted. Orchard
indexing is enabled by default on both archival and new pruned nodes. For example:

```ini
prune=550
orchardindex=1
```

The explicit `orchardindex=1` above documents the default; it is not required.
An explicit `orchardindex=0` is respected and disables Bech32x wallet features.
Switching an indexed archival node to pruning preserves the same index, with
no format conversion or second pruning-specific index. Index prune locks retain
blocks until indexing catches up. Compact note discovery, nullifier tracking
and the Merkle tree remain available independently of old block files. Full
public Orchard transactions are retained separately so unlocking a wallet can
recover its pending private history without discarding transaction details.
In an authorized Qt viewing session, the wallet can retain the Orchard viewing
state needed to display balances and history while its spending key remains
locked. A fully locked or closed wallet clears that viewing state. Neither
state places spending keys in the public index.

The prune target applies to block/undo files, not the index or wallet database.
Index size grows with Orchard use; this is not a fixed-size light wallet.
An absent or rebuilt index needs the blocks from private activation; a lagging
index needs its missing range. If the required blocks still exist, normal index
catch-up is sufficient. Otherwise startup stops with recovery guidance; it does
not start a redownload or silently disable Orchard. Follow the
[recovery procedure](wallet-backup-restore.md#recovering-after-required-blocks-were-pruned)
or explicitly use `orchardindex=0` to continue without Orchard. Do not delete index files from a
pruned datadir. Reorganizations beyond retained block data still require the
normal full-node recovery procedure.

This does not make complete phrase recovery possible on pruned history. A
wallet that missed deleted transparent blocks also still needs an archival
node or full reindex. Keep the wallet loaded and synchronized, and retain
`wallet.dat` backups.

A wallet restored from a recovery phrase automatically reconstructs its
complete chain-derived transaction table and current spendable notes. On an
existing post-activation chain, recovery waits for both wallet indexes to reach
the saved target before the wallet is reported complete.

When an encrypted wallet is loaded after falling behind, its transparent state
can catch up while the wallet remains locked. Nito Core persists the exact
missed Orchard range as pending work without loading full viewing keys. The
next successful unlock scans that range through `orchardindex`, clears it only
after reaching the recorded block target, and then checks the current mempool.
This is an incremental catch-up for an existing wallet, not a new
recovery-phrase import.

## Sending

Private notes are never selected silently for a normal send. Use an explicit
private-source control:

- Qt: enable `Use private balance`;
- RPC: call `sendprivate` or select the documented private source option.

Automatic private-note selection prefers larger confirmed notes to reduce the
number of actions and avoid excluding a usable note behind many small notes.
Explicit Qt coin control instead spends exactly the selected private notes.

An Orchard transaction is limited to 50 actions by consensus. A wallet can
hold more than 50 private notes. Transaction weight and fee limits also apply.

### When a payment needs more than 50 notes

On the **Send** tab, enable **Use private balance**. Check the total private
balance and the maximum you can send after fees in one transaction.
The total includes incoming notes waiting for confirmation. The
**Available** row excludes pending private notes. The maximum uses only
eligible confirmed notes and respects any manual selection.
With **Subtract fee from amount** enabled, the input shows the gross
amount and the recipient receives that amount minus the fee.

You can have hundreds of notes and still make a small payment immediately.
If the amount needs more than 50 notes, Qt disables **Send** and explains
how to proceed before starting a proof.

Reduce the amount or choose **Consolidate notes**. For a balance spread
over more than 50 notes, **Use available balance** opens the same preview.

- **Use maximum** fills in the amount for one transaction and enables fee
  subtraction. The wallet may leave out small notes that would cost more
  to spend than they add. Check the net amount before sending. Choosing
  the maximum requires no signature and sends nothing.
- **Continue** opens the confirmation for transfers back to your own
  wallet. The recipient receives nothing until you separately approve
  a payment.

### Consolidating private notes

Enable **Use private balance** on the **Send** tab. **Consolidate notes**
appears when the wallet has at least 11 eligible confirmed notes. This
threshold only controls the desktop shortcut. You can preview a consolidation
without entering a payment address. Clear any manual selection and wait
for pending private transfers to confirm before starting.

Qt and RPC use the same grouping rule. Each transfer combines up to
50 confirmed notes into one. A single leftover note stays untouched.
For example, **412 → 9** uses eight groups of 50 and one group of 12.
Once those nine transfers confirm, all nine notes can fund a single
payment. The wallet stops there, avoiding an extra transfer and its fee.

1. Review the projected note count, number of transfers and total fees.
   Each group must cover its fee.
2. Select **Continue** to open the confirmation. **Cancel** is the default.
   You can still go back without unlocking the wallet or paying a fee.
3. After the three-second countdown, choose **Sign and send** to approve
   all listed transfers. Unlock the wallet if prompted.
4. Wait for the transfers to confirm. A plan includes at most 50 transfers
   covering up to 2,500 notes. If you have more, review a new plan and
   its fees before approving any further transfers.

The progress window shows the current group and elapsed time. Proof time
depends on the processor and group size. Cancelling during a proof discards
its result when the calculation finishes and stops later groups. A relock
also prevents the next submission. You cannot cancel a transfer already
submitted. Check the submitted count before trying again.

When you are ready to pay, review the amount and confirm the payment
separately. To send everything, select **Use available balance** again
to account for fees already paid.

Assisted consolidation requires automatic selection and a wallet that signs
locally with PSBT controls disabled. Manual selection is always respected.
To consolidate manually, select at most 50 confirmed notes in Qt coin
control, send them to one of your own Bech32x addresses and subtract the fee
from the amount. Select fewer notes if a batch exceeds the weight limit.

### Proof threads

In Qt wallet options, set **Threads for Orchard proofs** and restart Core.
For a persistent setting on a node, put `orchardthreads=4` in `nito.conf`
or start Core with `-orchardthreads=4`. An explicit configuration or command
line setting overrides the Qt preference. The limit applies to proof
generation across all wallets in one process. It leaves block verification
and the script verification setting `-par` unchanged.

Automatic (`0`) uses up to 16 available logical CPUs. A limit of 1 to 16
is capped at the available CPU count. A single-threaded build always uses
one thread. Lower the limit if the computer needs to stay responsive during
large transfers.

```sh
nito-cli getorchardproverinfo
nito-cli setorchardthreads 4
nito-cli getorchardproverinfo
nito-cli setorchardthreads 0
```

The status shows `requested`, `effective` and `maximum`. A runtime change
lasts until restart. If the prover is busy, wait for the calculation to
finish before changing its limit.

### Consolidation with nito-cli

Use a synchronized wallet with local signing keys, an active private index
and at least two eligible confirmed notes to consolidate. Unlock an encrypted
wallet first. Previewing a plan reserves and spends nothing. The example
uses a wallet named `main` and an explicit rate of 1 nitoshi/vB. Omit
`fee_rate` from both calls to use the wallet estimate.

```sh
nito-cli -rpcwallet=main planprivateconsolidation 1
```

- Compare `total_unspent` (including pending notes) with `max_amount`
  (the maximum private payment after fees in one transaction). A maximum
  of zero means no payment is currently available.
- `spendable_notes` and `remaining_notes` give the confirmed note count
  before and after the planned transfers. Review `batch_count`, each
  entry in `batches` and the combined `total_fee`.
- Only `ready` returns a `plan_id`. For `waiting_confirmation`, wait for
  pending transfers. For `not_needed`, there are too few notes to combine.
  For `unavailable`, check the fees and available notes.

Only proceed if you approve every listed transfer and its fee. Set the
shell variable `reviewed_id` to the reviewed `plan_id`. The next command
**spends funds** and requires wallet broadcasting. Use the same fee
settings as in the preview. If the plan changes, review a fresh preview.

```sh
nito-cli -rpcwallet=main consolidateprivatenotes "$reviewed_id" 1
```

Check `status`, `submitted`, `txids` and `total_fee`. Submission can stop
partway through. If `status` is `partial`, check the submitted transfers
and the reported error. If it is `uncertain`, check `uncertain_txid` in
wallet history before retrying. Its possible `uncertain_fee` is excluded
from `total_fee`. Never retry blindly after an interrupted request.

If `needs_another_round` is true, wait for confirmation, unlock again if
necessary and request a new preview. Check its fees and authorize the new
identifier separately. A payment to a recipient always requires a separate
transaction.

### Supported flows after activation

| Source | Destination | Result |
| --- | --- | --- |
| Transparent | Transparent | Standard transparent transaction. |
| Transparent | Bech32x | Transparent value creates Orchard notes. |
| Bech32x | Transparent | Orchard value creates a public transparent output. |
| Bech32x | Bech32x | Private note transfer. |

Automatic transparent change uses a fresh internal address, separate from receive
addresses. Its type follows Bitcoin Core's recipient-adaptive policy:

- An explicit `-changetype` overrides automatic type selection.
- Otherwise, `-addresstype=legacy` selects legacy change.
- Otherwise, prefer a supported recipient type in this order: Taproot, native
  SegWit key hash (P2WPKH), P2SH (using P2SH-SegWit change), then legacy P2PKH.
- If no recipient type matches, prefer Taproot when supported, then Bech32,
  then the configured default address type. A P2WSH recipient is not a P2WPKH
  match. An Orchard-only recipient also uses this fallback for transparent change.

Selection depends on recipients and wallet capabilities, not the type of input
UTXOs. Legacy wallets cannot generate Taproot addresses. Imported or watch-only
wallets without an internal keypool retain the compatible source-return fallback.
A standard transparent fee replacement reuses the original transaction's change destination.
`getrawchangeaddress` without a type uses `-changetype` or the default address type;
it has no recipients to match. Orchard change returns to an Orchard source
recipient and is not affected by this transparent policy.

For an individual transaction, `fundrawtransaction` and `walletcreatefundedpsbt`
accept `changeAddress`; `send` accepts `change_address`. These RPCs also accept
`change_type` when no custom change address is supplied. The overrides apply to
transparent change, including shielding from transparent UTXOs. With
`private=true`, change stays in Orchard and transparent change overrides are
rejected.

## History And Accounting

The Qt transaction list groups a wallet operation by transaction. The
`gettransaction` RPC returns one transaction object with a `details` array;
`listtransactions` can return several entries for the same transaction.
Details distinguish recipients, debit, credit, fee, net wallet effect and output index.
Multiple outputs to the same address remain distinct outputs. OP_RETURN data is
metadata, not a user-visible recipient.
