//! Wallet-only Orchard V2 construction. The wire parser, note scanner and
//! consensus verifier in the parent module use the independent Orchard crate.

use std::{
    collections::BTreeSet,
    sync::{Mutex, OnceLock},
};

use incrementalmerkletree::Hashable;
use rand_core_10::UnwrapErr;
use zakura_orchard::{
    builder::{Builder, BundleType, SpendError, UnauthorizedBundle},
    bundle::{Authorized, BundleVersion, Flags},
    circuit::{OrchardCircuitVersion, ProvingKey},
    keys::{FullViewingKey, Scope, SpendAuthorizingKey, SpendValidatingKey, SpendingKey},
    note::{Note, RandomSeed, Rho},
    tree::{MerkleHashOrchard, MerklePath},
    value::NoteValue,
    Address, Anchor, Bundle,
};

use super::{
    read_array, NitoOrchardOutputRequest, NitoOrchardSpendInput, NITO_PRIVATE_ERR_BAD_ENCODING,
    NITO_PRIVATE_ERR_BUILD, NITO_PRIVATE_ERR_NULL_PTR, ORCHARD_MERKLE_DEPTH_USIZE,
    ORCHARD_RAW_ADDRESS_SIZE,
};

const VERSION: BundleVersion = BundleVersion::orchard_v2();
fn proving_key() -> Result<&'static ProvingKey, (i32, String)> {
    static KEY: OnceLock<ProvingKey> = OnceLock::new();
    if let Some(key) = KEY.get() {
        return Ok(key);
    }
    // Key generation is itself parallel. Queue concurrent first callers
    // outside Rayon so no worker can block on another worker's initializer.
    static INITIALIZE: Mutex<()> = Mutex::new(());
    let _guard = INITIALIZE.lock().unwrap_or_else(|e| e.into_inner());
    crate::threads::prove(|| {
        Ok(KEY.get_or_init(|| ProvingKey::build(OrchardCircuitVersion::FixedPostNu6_2)))
    })
}

fn build_error(message: &str) -> (i32, String) {
    (NITO_PRIVATE_ERR_BUILD, message.to_owned())
}

fn invalid(message: &str) -> (i32, String) {
    (NITO_PRIVATE_ERR_BAD_ENCODING, message.to_owned())
}

unsafe fn bytes<const N: usize>(data: *const u8, name: &str) -> Result<[u8; N], (i32, String)> {
    read_array(data, name).map_err(|e| (NITO_PRIVATE_ERR_NULL_PTR, e))
}

unsafe fn address(raw: *const u8, name: &str) -> Result<Address, (i32, String)> {
    let encoded = bytes::<ORCHARD_RAW_ADDRESS_SIZE>(raw, name)?;
    Option::from(Address::from_raw_address_bytes(&encoded))
        .ok_or_else(|| invalid(&format!("{name}: invalid Orchard raw address")))
}

unsafe fn spend_note(input: &NitoOrchardSpendInput) -> Result<Note, (i32, String)> {
    let recipient = address(input.note_recipient_raw, "note_recipient")?;
    let rho = Option::<Rho>::from(Rho::from_bytes(&bytes(input.note_rho, "note_rho")?))
        .ok_or_else(|| invalid("note_rho: non-canonical"))?;
    let rseed = Option::<RandomSeed>::from(RandomSeed::from_bytes(
        bytes(input.note_rseed, "note_rseed")?,
        &rho,
    ))
    .ok_or_else(|| invalid("note_rseed: invalid for rho"))?;
    Option::from(Note::from_parts(
        recipient,
        NoteValue::from_raw(input.note_value),
        rho,
        rseed,
        VERSION.note_version(),
    ))
    .ok_or_else(|| invalid("note: commitment could not be derived"))
}

unsafe fn path(input: &NitoOrchardSpendInput) -> Result<MerklePath, (i32, String)> {
    if input.merkle_path.is_null() {
        return Err((
            NITO_PRIVATE_ERR_NULL_PTR,
            "merkle_path: null pointer".to_string(),
        ));
    }
    let mut path = [MerkleHashOrchard::empty_leaf(); ORCHARD_MERKLE_DEPTH_USIZE];
    for (index, node) in path.iter_mut().enumerate() {
        let hash = bytes(input.merkle_path.add(32 * index), "merkle_path")?;
        *node = Option::<MerkleHashOrchard>::from(MerkleHashOrchard::from_bytes(&hash))
            .ok_or_else(|| invalid(&format!("cmx: non-canonical at path index {index}")))?;
    }
    Ok(MerklePath::from_parts(input.note_position, path))
}

pub(super) struct Prepared {
    pub(super) effects: UnauthorizedBundle<i64>,
    signing_keys: Vec<SpendAuthorizingKey>,
}

impl Prepared {
    pub(super) fn authorize(
        self,
        sighash: [u8; 32],
    ) -> Result<Bundle<Authorized, i64>, (i32, String)> {
        let Self {
            effects,
            signing_keys,
        } = self;
        // Only the in-memory proof computation uses the dedicated pool. The
        // real signing keys and the C++ sighash callback stay on the caller.
        let pk = proving_key()?;
        let proven = crate::threads::prove(move || {
            effects
                .create_proof(pk, UnwrapErr(getrandom::SysRng))
                .map_err(|_| build_error("Orchard proof creation failed"))
        })?;
        proven
            .apply_signatures(UnwrapErr(getrandom::SysRng), sighash, &signing_keys)
            .map_err(|_| build_error("Orchard signing failed"))
    }
}

// Input buffers are borrowed from the caller for this call only. Do not retain
// raw pointers or serialize witness data between construction and signing.
pub(super) unsafe fn prepare(
    spends: &[NitoOrchardSpendInput],
    outputs: &[NitoOrchardOutputRequest],
    raw_anchor: *const u8,
    sign: bool,
) -> Result<Prepared, (i32, String)> {
    let anchor = Option::<Anchor>::from(Anchor::from_bytes(bytes(raw_anchor, "anchor")?))
        .ok_or_else(|| invalid("anchor: non-canonical"))?;
    let mut builder = Builder::new(BundleType::DEFAULT, VERSION, Flags::ENABLED, anchor)
        .map_err(|_| build_error("Orchard builder initialization failed"))?;
    let mut signing_keys = Vec::with_capacity(if sign { spends.len() } else { 0 });
    let mut signing_accounts = BTreeSet::new();
    let mut sender_fvk = None;
    for input in spends {
        let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(bytes(
            input.spending_key,
            "spending_key",
        )?))
        .ok_or_else(|| invalid("spending_key: invalid Orchard spending key"))?;
        let fvk = FullViewingKey::from(&sk);
        let note = spend_note(input)?;
        let witness = path(input)?;
        // The fixed-anchor builder checks the path for every nonzero spend.
        // Zero-valued inputs are exempt in Orchard, but the FFI checks them too.
        if input.note_value == 0 && witness.root(note.commitment().into()) != anchor {
            return Err(invalid("merkle_path: root does not match anchor"));
        }
        builder
            .add_spend(fvk.clone(), note, witness)
            .map_err(|e| match e {
                SpendError::AnchorMismatch => invalid("merkle_path: root does not match anchor"),
                _ => build_error("Orchard spend rejected"),
            })?;
        // apply_signatures signs every matching action, including shuffled
        // spends. Give it each key once and never keep signing keys for drafts.
        if sign && signing_accounts.insert(SpendValidatingKey::from(fvk.clone())) {
            signing_keys.push(SpendAuthorizingKey::from(&sk));
        }
        if sender_fvk.is_none() {
            sender_fvk = Some(fvk);
        }
    }
    for output in outputs {
        let recipient = address(output.recipient_raw, "output_recipient")?;
        let scope = if output.ovk_internal {
            Scope::Internal
        } else {
            Scope::External
        };
        let ovk = sender_fvk.as_ref().map(|fvk| fvk.to_ovk(scope));
        builder
            .add_output(ovk, recipient, NoteValue::from_raw(output.value), [0; 512])
            .map_err(|_| build_error("Orchard output rejected"))?;
    }
    let (effects, _) = builder
        .build::<i64>(UnwrapErr(getrandom::SysRng))
        .map_err(|_| build_error("Orchard build failed"))?
        .ok_or_else(|| build_error("Orchard build produced no bundle"))?;
    if effects.flags().to_byte(VERSION)
        != Some(super::nito_orchard_flags_byte(
            orchard::bundle::Flags::ENABLED,
        ))
    {
        return Err(build_error("unexpected Orchard flags"));
    }
    Ok(Prepared {
        effects,
        signing_keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Barrier, thread};

    #[test]
    fn concurrent_first_use_shares_one_proving_key() {
        // Run this test in a fresh process to exercise the cold start.
        let gate = Barrier::new(4);
        thread::scope(|scope| {
            let callers: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        gate.wait();
                        proving_key().unwrap()
                    })
                })
                .collect();
            let keys: Vec<_> = callers.into_iter().map(|t| t.join().unwrap()).collect();
            assert!(keys.iter().all(|&key| std::ptr::eq(keys[0], key)));
        });
    }
}
