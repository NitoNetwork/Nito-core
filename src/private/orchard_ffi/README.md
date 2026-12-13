# Nito Orchard FFI

This crate is the native proof engine for the Nito.network Bech32x transaction
layer. It embeds Orchard locally and exposes the C ABI used by Nito Core.

It is not a mixer, server, pool or trusted coordinator.

## Consensus Baseline

The lock file pins `orchard 0.15.0` and `halo2_gadgets 0.5.0`. Nito explicitly
selects:

- `BundleVersion::orchard_v2()`;
- `OrchardCircuitVersion::FixedPostNu6_2`;
- canonical V2 flags and exact proof length.

The crate may contain upstream code for later Orchard versions, but no later
bundle or circuit can become active through a dependency default. It requires
an explicit Nito consensus change and new fixed vectors.

## Local proof generation

[`prover.rs`](src/prover.rs) uses `zakura-orchard 2.1.0` for the whole
V2 builder. It constructs the bundle and encrypts the outputs. A draft
stops before proving and authorization. For a signed transfer, the builder
obtains the transaction signature hash from Core, generates the proof and
signs the spends and binding commitment. Spending keys and the C++ callback
stay on the calling thread. Witnesses and keys remain in the local process.

The independent `orchard 0.15.0` implementation continues to scan notes and
verify the canonical V2 bundle, including proof and signatures. There is no
remote proving service, circuit substitution or automatic engine fallback.
The lock file pins the Zakura Halo2 libraries at 2.2.0 and the shared
`zcash_note_encryption` library at 0.4.2.

[`threads.rs`](src/threads.rs) shares a dedicated Rayon pool across wallets.
Both cold proving-key generation and proof creation use the same budget.
The key is initialized once. A change to the requested limit is refused
while the pool is in use. The pool is created lazily and reused between
proofs. The `multicore` feature controls both Orchard stacks. Without it,
local proof jobs run one at a time. Verification is independent of the
[proof thread setting](../../../doc/nito/bech32x-private-wallet.md#proof-threads).

## Responsibilities

The bridge:

- derives Orchard addresses and full viewing keys;
- encrypts and batch-decrypts note candidates;
- constructs and verifies V2 bundles;
- verifies RedPallas spend authorization and binding signatures;
- validates canonical encodings and exact field sizes;
- appends commitments and exposes deterministic frontier/root operations;
- computes note nullifiers and spend authorization paths.

C++ consensus remains responsible for transaction parsing, activation,
nullifier uniqueness, anchor selection, value-pool accounting and atomic
chainstate updates.

## Build Integration

- Autotools builds and links the Rust static library through
  `NITO_ORCHARD_FFI_LINK`.
- MinGW uses Cargo target `x86_64-pc-windows-gnu`.
- Linux aarch64 uses `aarch64-unknown-linux-gnu`.
- MSVC builds `nito_orchard_ffi.lib` and links the native libraries reported by
  `cargo rustc -- --print native-static-libs`.

## Validation

```bash
cargo fmt --manifest-path src/private/orchard_ffi/Cargo.toml --check
cargo test --manifest-path src/private/orchard_ffi/Cargo.toml --locked --release
```

The locked release suite covers cross-library bundle consistency, cold starts,
thread limits, bundle construction and verification, malformed inputs,
viewing-key decryption, distant diversifier indices, note commitments,
Merkle frontiers and private spends.
Committed [fixed vectors](test_vectors/README.md) check the selected circuit
against a proof made independently of the Nito FFI builder and reject the
incompatible circuit versions. Multi-spend tests also reject changes to the
generated proof, binding signature and spend authorization.

### Measuring consolidation

Run the optional benchmark in a fresh process from the repository root.

```bash
NITO_BENCH_ORCHARD_THREADS=8 cargo test --manifest-path src/private/orchard_ffi/Cargo.toml --locked --release benchmark_private_consolidation -- --ignored --nocapture
```

The benchmark spends 50 distinct synthetic notes into one private output
twice, using the same fixture and fresh randomness for each run. It checks
the proof, authorizations, fee, recipient and recovered amount. The first
run includes initialization of the proving and verifying keys. The second
reuses both keys. The build timer includes signing with a test signature
hash. Neither timer includes fixture construction, wallet indexing, network
propagation or block confirmation. For comparisons, record the processor,
thread count and concurrent workload.
