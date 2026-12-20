use std::{
    collections::BTreeMap,
    sync::OnceLock,
    time::Instant,
};

use ff::PrimeField;
use incrementalmerkletree::{Hashable, Level};
use orchard::{
    builder::{Builder as OrchardBuilder, BundleType},
    bundle::{BatchValidator, BundleVersion},
    circuit::{OrchardCircuitVersion, ProvingKey, VerifyingKey},
    keys::{FullViewingKey, Scope, SpendAuthorizingKey, SpendingKey},
    note::{ExtractedNoteCommitment, NoteVersion, RandomSeed, Rho},
    note_encryption::OrchardDomain,
    tree::{MerkleHashOrchard, MerklePath},
    value::{NoteValue, Sign},
    Address, Anchor, Note, NOTE_COMMITMENT_TREE_DEPTH,
};
use pczt::{
    roles::{
        creator::Creator,
        io_finalizer::IoFinalizer,
        prover::Prover,
        signer::Signer,
        spend_finalizer::SpendFinalizer,
        tx_extractor::TransactionExtractor,
        verifier::Verifier,
    },
    Pczt,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use serde::{Deserialize, Serialize};
use zcash_note_encryption::try_note_decryption;
use zcash_primitives::transaction::{
    builder::PcztParts,
    sighash::{PrecomputedSighashData, SignableInput},
    Transaction, TxVersion,
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkType, NetworkUpgrade},
    local_consensus::LocalNetwork,
    memo::Memo,
};

/// ZIP 317 marginal fee per logical action (5,000 zatoshi).
pub const ZIP317_MARGINAL_FEE: u64 = 5_000;
/// ZIP 317 grace actions minimum.
pub const ZIP317_GRACE_ACTIONS: u64 = 2;

const EXPIRY_HEIGHT: u32 = 10_000_040;

static ORCHARD_PROVING_KEY: OnceLock<ProvingKey> = OnceLock::new();
static ORCHARD_VERIFYING_KEY: OnceLock<VerifyingKey> = OnceLock::new();

pub fn orchard_proving_key() -> &'static ProvingKey {
    ORCHARD_PROVING_KEY
        .get_or_init(|| ProvingKey::build(OrchardCircuitVersion::FixedPostNu6_2))
}

pub fn orchard_verifying_key() -> &'static VerifyingKey {
    ORCHARD_VERIFYING_KEY
        .get_or_init(|| VerifyingKey::build(OrchardCircuitVersion::FixedPostNu6_2))
}

/// Regtest network with NU6.2 active (V5 transactions with Orchard).
pub fn pre_nu6_3_test_network() -> LocalNetwork {
    LocalNetwork::new(&[
        (NetworkUpgrade::Overwinter, BlockHeight::from_u32(1)),
        (NetworkUpgrade::Sapling, BlockHeight::from_u32(2)),
        (NetworkUpgrade::Blossom, BlockHeight::from_u32(3)),
        (NetworkUpgrade::Heartwood, BlockHeight::from_u32(4)),
        (NetworkUpgrade::Canopy, BlockHeight::from_u32(5)),
        (NetworkUpgrade::Nu5, BlockHeight::from_u32(6)),
        (NetworkUpgrade::Nu6, BlockHeight::from_u32(7)),
        (NetworkUpgrade::Nu6_1, BlockHeight::from_u32(8)),
        (NetworkUpgrade::Nu6_2, BlockHeight::from_u32(9)),
    ])
    .expect("activation heights are in order")
}

/// Structured error with machine-readable code for JSON IPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeError {
    pub code: String,
    pub message: String,
}

impl BridgeError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn invalid(msg: impl Into<String>) -> Self {
        Self::new("invalid_request", msg)
    }

    pub fn tampered(msg: impl Into<String>) -> Self {
        Self::new("tampered_pczt", msg)
    }

    pub fn rogue_relayer(msg: impl Into<String>) -> Self {
        Self::new("rogue_relayer", msg)
    }

    pub fn crypto(msg: impl Into<String>) -> Self {
        Self::new("crypto_error", msg)
    }
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for BridgeError {}

// ---------------------------------------------------------------------------
// JSON IPC Data Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteFixture {
    pub recipient_hex: String,
    pub value: u64,
    pub rho_hex: String,
    pub rseed_hex: String,
    pub cmx_hex: String,
    pub position: u32,
    pub auth_path_hex: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitFixtureRequest {
    #[serde(default = "default_user_value")]
    pub user_note_value: u64,
    #[serde(default = "default_relayer_value")]
    pub relayer_note_value: u64,
}

fn default_user_value() -> u64 {
    100_000
}

fn default_relayer_value() -> u64 {
    500_000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitFixtureResponse {
    pub anchor_hex: String,
    pub user_sk_hex: String,
    pub user_fvk_hex: String,
    pub user_address_hex: String,
    pub user_note: NoteFixture,
    pub relayer_sk_hex: String,
    pub relayer_fvk_hex: String,
    pub relayer_address_hex: String,
    pub relayer_note: NoteFixture,
    pub recipient_address_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserCreateRequest {
    pub anchor_hex: String,
    pub user_fvk_hex: String,
    pub user_note: NoteFixture,
    pub recipient_address_hex: String,
    pub recipient_amount: u64,
    pub relayer_address_hex: String,
    pub relayer_payment: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserCreateResponse {
    pub pczt_hex: String,
    pub pczt_bytes: usize,
    pub action_count: usize,
    pub user_spend_index: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayerSponsorRequest {
    pub pczt_hex: String,
    pub anchor_hex: String,
    pub relayer_fvk_hex: String,
    pub relayer_address_hex: String,
    pub relayer_note: NoteFixture,
    pub min_relayer_payment: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayerSponsorResponse {
    pub pczt_hex: String,
    pub snapshot_pczt_hex: String,
    pub pczt_bytes: usize,
    pub sighash_hex: String,
    pub total_actions: usize,
    pub zip317_fee: u64,
    pub relayer_change: u64,
    pub user_spend_index: usize,
    pub relayer_spend_index: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSignRequest {
    pub sponsored_pczt_hex: String,
    pub original_pczt_hex: String,
    pub user_sk_hex: String,
    pub user_spend_index: usize,
    pub expected_recipient_hex: String,
    pub expected_recipient_amount: u64,
    pub expected_relayer_hex: String,
    pub expected_relayer_payment: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSignResponse {
    pub pczt_hex: String,
    pub pczt_bytes: usize,
    pub sighash_hex: String,
    pub proof_bytes: usize,
    pub prove_ms: u64,
    pub user_spend_index: usize,
    pub user_signed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayerFinalizeRequest {
    pub pczt_hex: String,
    pub snapshot_pczt_hex: String,
    pub relayer_sk_hex: String,
    pub user_spend_index: usize,
    pub relayer_spend_index: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayerFinalizeResponse {
    pub txid: String,
    pub raw_tx_hex: String,
    pub raw_tx_bytes: usize,
    pub pczt_bytes: usize,
    pub proof_bytes: usize,
    pub binding_sig_hex: String,
    pub sighash_hex: String,
    pub action_count: usize,
    pub value_balance: i64,
    pub verified: bool,
    pub verify_ms: u64,
    pub finalize_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TamperAttackRequest {
    pub pczt_hex: String,
    #[serde(default)]
    pub raw_tx_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TamperAttackResponse {
    pub tampered_pczt_hex: String,
    pub pczt_mutation: String,
    pub raw_tx_tampered: bool,
    pub raw_tx_verified: Option<bool>,
    pub raw_tx_rejection_reason: Option<String>,
}

// ---------------------------------------------------------------------------
// Hex & Parsing Helpers
// ---------------------------------------------------------------------------

fn decode_array<const N: usize>(s: &str, name: &str) -> Result<[u8; N], BridgeError> {
    let bytes = hex::decode(s).map_err(|e| BridgeError::invalid(format!("invalid hex for {name}: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| BridgeError::invalid(format!("{name} must be {N} bytes")))
}

fn parse_sk(hex_str: &str, label: &str) -> Result<SpendingKey, BridgeError> {
    let bytes = decode_array::<32>(hex_str, label)?;
    Option::from(SpendingKey::from_bytes(bytes))
        .ok_or_else(|| BridgeError::invalid(format!("invalid Orchard spending key: {label}")))
}

fn parse_fvk(hex_str: &str, label: &str) -> Result<FullViewingKey, BridgeError> {
    let bytes = decode_array::<96>(hex_str, label)?;
    FullViewingKey::from_bytes(&bytes)
        .ok_or_else(|| BridgeError::invalid(format!("invalid Orchard full viewing key: {label}")))
}

fn parse_address(hex_str: &str, label: &str) -> Result<Address, BridgeError> {
    let bytes = decode_array::<43>(hex_str, label)?;
    Option::from(Address::from_raw_address_bytes(&bytes))
        .ok_or_else(|| BridgeError::invalid(format!("invalid Orchard address: {label}")))
}

fn parse_anchor(hex_str: &str) -> Result<Anchor, BridgeError> {
    let bytes = decode_array::<32>(hex_str, "anchor_hex")?;
    Option::from(Anchor::from_bytes(bytes))
        .ok_or_else(|| BridgeError::invalid("invalid Orchard anchor"))
}

fn parse_note_and_path(nf: &NoteFixture, label: &str) -> Result<(Note, MerklePath), BridgeError> {
    let recipient = parse_address(&nf.recipient_hex, &format!("{label}.recipient"))?;
    let value = NoteValue::from_raw(nf.value);
    let rho_bytes = decode_array::<32>(&nf.rho_hex, &format!("{label}.rho"))?;
    let rho = Option::from(Rho::from_bytes(&rho_bytes))
        .ok_or_else(|| BridgeError::invalid(format!("invalid rho in {label}")))?;
    let rseed_bytes = decode_array::<32>(&nf.rseed_hex, &format!("{label}.rseed"))?;
    let rseed = Option::from(RandomSeed::from_bytes(rseed_bytes, &rho))
        .ok_or_else(|| BridgeError::invalid(format!("invalid rseed in {label}")))?;
    let note = Option::from(Note::from_parts(
        recipient,
        value,
        rho,
        rseed,
        NoteVersion::V2,
    ))
    .ok_or_else(|| BridgeError::invalid(format!("invalid Orchard note in {label}")))?;

    if nf.auth_path_hex.len() != NOTE_COMMITMENT_TREE_DEPTH {
        return Err(BridgeError::invalid(format!(
            "{label}.auth_path_hex must have {} entries",
            NOTE_COMMITMENT_TREE_DEPTH
        )));
    }
    let mut auth_path = [MerkleHashOrchard::empty_leaf(); NOTE_COMMITMENT_TREE_DEPTH];
    for (i, h) in nf.auth_path_hex.iter().enumerate() {
        let arr = decode_array::<32>(h, &format!("{label}.auth_path[{i}]"))?;
        auth_path[i] = Option::from(MerkleHashOrchard::from_bytes(&arr))
            .ok_or_else(|| BridgeError::invalid(format!("invalid merkle hash at {label}[{i}]")))?;
    }
    let merkle_path = MerklePath::from_parts(nf.position, auth_path);
    Ok((note, merkle_path))
}

fn parse_pczt_hex(s: &str, label: &str) -> Result<Pczt, BridgeError> {
    let bytes = hex::decode(s).map_err(|e| BridgeError::invalid(format!("invalid hex for {label}: {e}")))?;
    Pczt::parse(&bytes).map_err(|e| BridgeError::invalid(format!("failed to parse {label}: {e:?}")))
}

fn serialize_pczt(pczt: &Pczt) -> Result<Vec<u8>, BridgeError> {
    pczt.clone()
        .serialize()
        .map_err(|e| BridgeError::crypto(format!("failed to serialize PCZT: {e:?}")))
}

/// Computes the ZIP 244 shielded sighash for a V5 PCZT.
fn compute_pczt_sighash(pczt: &Pczt) -> Result<[u8; 32], BridgeError> {
    let signer = Signer::new(pczt.clone(), NetworkType::Regtest)
        .map_err(|e| BridgeError::crypto(format!("Signer::new failed: {e:?}")))?;
    signer
        .shielded_sighash()
        .map_err(|e| BridgeError::crypto(format!("shielded_sighash failed: {e:?}")))
}

/// Helper to create a valid Orchard note by building a 1-output funding bundle and decrypting it.
fn mint_local_note(fvk: &FullViewingKey, recipient: Address, value: u64) -> Result<Note, BridgeError> {
    let mut rng = UnwrapErr(SysRng);
    let ivk = fvk.to_ivk(Scope::External);
    let mut builder = OrchardBuilder::new(
        BundleType::DEFAULT,
        BundleVersion::orchard_v2(),
        BundleVersion::orchard_v2().default_flags(),
        Anchor::empty_tree(),
    )
    .map_err(|e| BridgeError::crypto(format!("OrchardBuilder::new failed: {e:?}")))?;

    builder
        .add_output(
            None,
            recipient,
            NoteValue::from_raw(value),
            Memo::Empty.encode().into_bytes(),
        )
        .map_err(|e| BridgeError::crypto(format!("add_output failed: {e:?}")))?;

    let (bundle, meta) = builder
        .build::<i64>(&mut rng)
        .map_err(|e| BridgeError::crypto(format!("funding bundle build failed: {e:?}")))?
        .ok_or_else(|| BridgeError::crypto("funding bundle unexpectedly empty"))?;

    let out_idx = meta
        .output_action_index(0)
        .ok_or_else(|| BridgeError::crypto("missing output action index"))?;
    let action = bundle
        .actions()
        .get(out_idx)
        .ok_or_else(|| BridgeError::crypto("missing funding action"))?;
    let domain = OrchardDomain::for_action(action);
    let (note, _, _) = try_note_decryption(&domain, &ivk.prepare(), action)
        .ok_or_else(|| BridgeError::crypto("failed to decrypt minted note"))?;
    Ok(note)
}

/// Builds a 2-leaf Orchard commitment tree (positions 0 and 1) and returns (shared Anchor, path0, path1).
fn build_two_leaf_tree(
    cmx0: ExtractedNoteCommitment,
    cmx1: ExtractedNoteCommitment,
) -> (Anchor, MerklePath, MerklePath) {
    let leaf0 = MerkleHashOrchard::from_cmx(&cmx0);
    let leaf1 = MerkleHashOrchard::from_cmx(&cmx1);

    let mut path0 = [MerkleHashOrchard::empty_leaf(); NOTE_COMMITMENT_TREE_DEPTH];
    let mut path1 = [MerkleHashOrchard::empty_leaf(); NOTE_COMMITMENT_TREE_DEPTH];

    // Level 0 siblings are each other.
    path0[0] = leaf1;
    path1[0] = leaf0;

    // Levels 1..32 siblings are empty subtrees at each level.
    for lvl in 1..NOTE_COMMITMENT_TREE_DEPTH {
        let empty = MerkleHashOrchard::empty_root(Level::from(lvl as u8));
        path0[lvl] = empty;
        path1[lvl] = empty;
    }

    let mp0 = MerklePath::from_parts(0, path0);
    let mp1 = MerklePath::from_parts(1, path1);

    let anchor0 = mp0.root(cmx0);
    let anchor1 = mp1.root(cmx1);
    assert_eq!(anchor0, anchor1, "2-leaf Orchard Merkle paths must share identical Anchor");

    (anchor0, mp0, mp1)
}

fn note_to_fixture(note: &Note, path: &MerklePath) -> NoteFixture {
    let cmx: ExtractedNoteCommitment = note.commitment().into();
    NoteFixture {
        recipient_hex: hex::encode(note.recipient().to_raw_address_bytes()),
        value: note.value().inner(),
        rho_hex: hex::encode(note.rho().to_bytes()),
        rseed_hex: hex::encode(note.rseed().as_bytes()),
        cmx_hex: hex::encode(cmx.to_bytes()),
        position: path.position(),
        auth_path_hex: path
            .auth_path()
            .iter()
            .map(|h| hex::encode(h.to_bytes()))
            .collect(),
    }
}

/// Reconstructs an owned `orchard::pczt::Action` from a borrowed reference via official `parse` APIs.
fn clone_orchard_pczt_action(a: &orchard::pczt::Action) -> Result<orchard::pczt::Action, BridgeError> {
    let spend = a.spend();
    let spend_sig: Option<[u8; 64]> = spend.spend_auth_sig().as_ref().map(|s| <[u8; 64]>::from(s));
    let spend_witness = spend.witness().as_ref().map(|w| {
        (
            w.position(),
            w.auth_path().map(|h| h.to_bytes()),
        )
    });
    let spend_zip32 = spend
        .zip32_derivation()
        .as_ref()
        .map(|z| {
            orchard::pczt::Zip32Derivation::parse(
                *z.seed_fingerprint(),
                z.derivation_path().iter().map(|c| c.index()).collect(),
            )
        })
        .transpose()
        .map_err(|e| BridgeError::crypto(format!("spend Zip32Derivation::parse failed: {e:?}")))?;
    let parsed_spend = orchard::pczt::Spend::parse(
        spend.nullifier().to_bytes(),
        <[u8; 32]>::from(spend.rk()),
        spend_sig,
        spend.recipient().map(|r| r.to_raw_address_bytes()),
        spend.value().map(|v| v.inner()),
        spend.rho().map(|r| r.to_bytes()),
        spend.rseed().map(|r| *r.as_bytes()),
        spend.fvk().as_ref().map(|f| f.to_bytes()),
        spend_witness,
        spend.alpha().map(|al| al.to_repr()),
        spend_zip32,
        spend.dummy_sk().as_ref().map(|sk| *sk.to_bytes()),
        *spend.note_version(),
        spend.proprietary().clone(),
    )
    .map_err(|e| BridgeError::crypto(format!("Spend::parse failed: {e:?}")))?;

    let output = a.output();
    let enc = output.encrypted_note();
    let out_zip32 = output
        .zip32_derivation()
        .as_ref()
        .map(|z| {
            orchard::pczt::Zip32Derivation::parse(
                *z.seed_fingerprint(),
                z.derivation_path().iter().map(|c| c.index()).collect(),
            )
        })
        .transpose()
        .map_err(|e| BridgeError::crypto(format!("output Zip32Derivation::parse failed: {e:?}")))?;
    let parsed_output = orchard::pczt::Output::parse(
        *spend.nullifier(),
        output.cmx().to_bytes(),
        enc.epk_bytes,
        enc.enc_ciphertext.0.to_vec(),
        enc.out_ciphertext.to_vec(),
        output.recipient().map(|r| r.to_raw_address_bytes()),
        output.value().map(|v| v.inner()),
        output.rseed().map(|r| *r.as_bytes()),
        output.ock().as_ref().map(|o| o.0),
        out_zip32,
        output.user_address().clone(),
        *output.note_version(),
        output.proprietary().clone(),
    )
    .map_err(|e| BridgeError::crypto(format!("Output::parse failed: {e:?}")))?;

    orchard::pczt::Action::parse(
        a.cv_net().to_bytes(),
        parsed_spend,
        parsed_output,
        a.rcv().as_ref().map(|r| r.to_bytes()),
    )
    .map_err(|e| BridgeError::crypto(format!("Action::parse failed: {e:?}")))
}

fn wrap_orchard_bundle_into_pczt(bundle: orchard::pczt::Bundle) -> Result<Pczt, BridgeError> {
    let params = pre_nu6_3_test_network();
    let parts = PcztParts::from_parts(
        params,
        TxVersion::V5,
        BranchId::Nu6_2,
        0,
        BlockHeight::from_u32(EXPIRY_HEIGHT),
        None,
        None,
        Some(bundle),
        None,
    );
    Creator::build_from_parts(parts)
        .map_err(|e| BridgeError::crypto(format!("Creator::build_from_parts failed: {e:?}")))
}

fn zip317_fee_for_actions(action_count: usize) -> u64 {
    let logical = (action_count as u64).max(ZIP317_GRACE_ACTIONS);
    ZIP317_MARGINAL_FEE * logical
}

/// Independently verifies a serialized consensus Zcash V5 transaction:
/// 1. Deserializes via `Transaction::read` under `BranchId::Nu6_2`.
/// 2. Recomputes ZIP 244 shielded sighash from the deserialized transaction data.
/// 3. Runs `orchard::bundle::BatchValidator` with `VerifyingKey` to cryptographically verify:
///    - Halo 2 ZK proof
///    - Every RedPallas SpendAuth signature
///    - RedPallas binding signature (`bindingSig`)
pub fn independently_verify_v5_tx(raw_tx: &[u8]) -> Result<(bool, String, [u8; 32], usize, i64, [u8; 64]), BridgeError> {
    let tx = Transaction::read(raw_tx, BranchId::Nu6_2)
        .map_err(|e| BridgeError::crypto(format!("Transaction::read failed: {e}")))?;

    let txid = tx.txid().to_string();
    let orchard_bundle = tx
        .orchard_bundle()
        .ok_or_else(|| BridgeError::crypto("V5 transaction has no Orchard bundle"))?;

    let action_count = orchard_bundle.actions().len();
    let value_balance: i64 = (*orchard_bundle.value_balance()).into();
    let binding_sig_bytes: [u8; 64] = orchard_bundle.authorization().binding_signature().into();

    // Recompute ZIP 244 sighash directly from the deserialized transaction.
    let tx_data_ref = tx.deref_data();
    let empty_t_ctx = zcash_transparent::sighash::TransparentSigningContext::new(vec![], vec![]);
    let sighash_data = PrecomputedSighashData::new_zip244_with_context(tx_data_ref, &(), &empty_t_ctx)
        .map_err(|e| BridgeError::crypto(format!("ZIP 244 sighash failed: {e:?}")))?;
    let sighash: [u8; 32] = *sighash_data
        .signature_hash(&SignableInput::Shielded)
        .map_err(|e| BridgeError::crypto(format!("signature_hash failed: {e:?}")))?
        .as_ref();

    let vk = orchard_verifying_key();
    let mut validator = BatchValidator::new(vk);
    validator
        .add_bundle(orchard_bundle, sighash)
        .map_err(|e| BridgeError::crypto(format!("BatchValidator::add_bundle failed: {e}")))?;

    let valid = validator.validate(UnwrapErr(SysRng));
    Ok((valid, txid, sighash, action_count, value_balance, binding_sig_bytes))
}

trait TxDataDeref {
    fn deref_data(&self) -> zcash_primitives::transaction::TransactionData<zcash_primitives::transaction::Authorized>;
}

impl TxDataDeref for Transaction {
    fn deref_data(&self) -> zcash_primitives::transaction::TransactionData<zcash_primitives::transaction::Authorized> {
        self.clone().into_data()
    }
}

// ---------------------------------------------------------------------------
// Subcommand 1: init-fixture
// ---------------------------------------------------------------------------

pub fn cmd_init_fixture(req: InitFixtureRequest) -> Result<InitFixtureResponse, BridgeError> {
    if req.user_note_value == 0 || req.relayer_note_value == 0 {
        return Err(BridgeError::invalid("note values must be positive"));
    }

    // Generate deterministic-length fresh random Orchard keys for the 3 roles.
    let mut rng = UnwrapErr(SysRng);
    let mut sk_bytes = [0u8; 32];

    let user_sk: SpendingKey = loop {
        rand::Rng::fill_bytes(&mut rng, &mut sk_bytes);
        if let Some(sk) = Option::from(SpendingKey::from_bytes(sk_bytes)) {
            break sk;
        }
    };
    let relayer_sk: SpendingKey = loop {
        rand::Rng::fill_bytes(&mut rng, &mut sk_bytes);
        if let Some(sk) = Option::from(SpendingKey::from_bytes(sk_bytes)) {
            break sk;
        }
    };
    let recipient_sk: SpendingKey = loop {
        rand::Rng::fill_bytes(&mut rng, &mut sk_bytes);
        if let Some(sk) = Option::from(SpendingKey::from_bytes(sk_bytes)) {
            break sk;
        }
    };

    let user_fvk = FullViewingKey::from(&user_sk);
    let user_addr = user_fvk.address_at(0u32, Scope::External);

    let relayer_fvk = FullViewingKey::from(&relayer_sk);
    let relayer_addr = relayer_fvk.address_at(0u32, Scope::External);

    let recipient_fvk = FullViewingKey::from(&recipient_sk);
    let recipient_addr = recipient_fvk.address_at(0u32, Scope::External);

    let user_note = mint_local_note(&user_fvk, user_addr, req.user_note_value)?;
    let relayer_note = mint_local_note(&relayer_fvk, relayer_addr, req.relayer_note_value)?;

    let user_cmx: ExtractedNoteCommitment = user_note.commitment().into();
    let relayer_cmx: ExtractedNoteCommitment = relayer_note.commitment().into();

    let (anchor, user_path, relayer_path) = build_two_leaf_tree(user_cmx, relayer_cmx);

    Ok(InitFixtureResponse {
        anchor_hex: hex::encode(anchor.to_bytes()),
        user_sk_hex: hex::encode(user_sk.to_bytes()),
        user_fvk_hex: hex::encode(user_fvk.to_bytes()),
        user_address_hex: hex::encode(user_addr.to_raw_address_bytes()),
        user_note: note_to_fixture(&user_note, &user_path),
        relayer_sk_hex: hex::encode(relayer_sk.to_bytes()),
        relayer_fvk_hex: hex::encode(relayer_fvk.to_bytes()),
        relayer_address_hex: hex::encode(relayer_addr.to_raw_address_bytes()),
        relayer_note: note_to_fixture(&relayer_note, &relayer_path),
        recipient_address_hex: hex::encode(recipient_addr.to_raw_address_bytes()),
    })
}

// ---------------------------------------------------------------------------
// Subcommand 2: user-create (Creator + Constructor)
// ---------------------------------------------------------------------------

pub fn cmd_user_create(req: UserCreateRequest) -> Result<UserCreateResponse, BridgeError> {
    let anchor = parse_anchor(&req.anchor_hex)?;
    let user_fvk = parse_fvk(&req.user_fvk_hex, "user_fvk_hex")?;
    let (user_note, user_path) = parse_note_and_path(&req.user_note, "user_note")?;
    let recipient = parse_address(&req.recipient_address_hex, "recipient_address_hex")?;
    let relayer_addr = parse_address(&req.relayer_address_hex, "relayer_address_hex")?;

    let sum_out = req
        .recipient_amount
        .checked_add(req.relayer_payment)
        .ok_or_else(|| BridgeError::invalid("output amount overflow"))?;
    if sum_out != user_note.value().inner() {
        return Err(BridgeError::invalid(format!(
            "user inputs ({}) must equal user outputs ({}) for gasless transfer",
            user_note.value().inner(),
            sum_out
        )));
    }

    let mut rng = UnwrapErr(SysRng);
    let mut builder = OrchardBuilder::new(
        BundleType::Transactional {
            bundle_required: true,
            pad_to_minimum: Some(1),
        },
        BundleVersion::orchard_v2(),
        BundleVersion::orchard_v2().default_flags(),
        anchor,
    )
    .map_err(|e| BridgeError::crypto(format!("OrchardBuilder::new failed: {e:?}")))?;

    builder
        .add_spend(user_fvk.clone(), user_note, user_path)
        .map_err(|e| BridgeError::crypto(format!("add_spend failed: {e:?}")))?;
    builder
        .add_output(
            Some(user_fvk.to_ovk(Scope::External)),
            recipient,
            NoteValue::from_raw(req.recipient_amount),
            Memo::Empty.encode().into_bytes(),
        )
        .map_err(|e| BridgeError::crypto(format!("add recipient output failed: {e:?}")))?;
    builder
        .add_output(
            Some(user_fvk.to_ovk(Scope::External)),
            relayer_addr,
            NoteValue::from_raw(req.relayer_payment),
            Memo::Empty.encode().into_bytes(),
        )
        .map_err(|e| BridgeError::crypto(format!("add relayer output failed: {e:?}")))?;

    let (bundle, meta) = builder
        .build_for_pczt(&mut rng)
        .map_err(|e| BridgeError::crypto(format!("build_for_pczt failed: {e:?}")))?;

    let user_spend_index = meta
        .spend_action_index(0)
        .ok_or_else(|| BridgeError::crypto("missing user spend action index"))?;
    let action_count = bundle.actions().len();

    let pczt = wrap_orchard_bundle_into_pczt(bundle)?;
    let bytes = serialize_pczt(&pczt)?;

    Ok(UserCreateResponse {
        pczt_bytes: bytes.len(),
        pczt_hex: hex::encode(&bytes),
        action_count,
        user_spend_index,
    })
}

// ---------------------------------------------------------------------------
// Subcommand 3: relayer-sponsor (Constructor + IoFinalizer)
// ---------------------------------------------------------------------------

pub fn cmd_relayer_sponsor(req: RelayerSponsorRequest) -> Result<RelayerSponsorResponse, BridgeError> {
    let user_pczt = parse_pczt_hex(&req.pczt_hex, "pczt_hex")?;
    let anchor = parse_anchor(&req.anchor_hex)?;
    let relayer_fvk = parse_fvk(&req.relayer_fvk_hex, "relayer_fvk_hex")?;
    let relayer_addr = parse_address(&req.relayer_address_hex, "relayer_address_hex")?;
    let (relayer_note, relayer_path) = parse_note_and_path(&req.relayer_note, "relayer_note")?;

    // Inspect user's PCZT via the official Verifier role, check payment to relayer,
    // check balance == 0, and extract user actions intact.
    let mut user_actions: Vec<orchard::pczt::Action> = Vec::new();
    let mut user_spend_index: Option<usize> = None;
    let mut paid_to_relayer: u64 = 0;

    Verifier::new(user_pczt)
        .map_err(|e| BridgeError::invalid(format!("invalid user PCZT: {e:?}")))?
        .with_orchard::<BridgeError, _>(|bundle| {
            // 1. Verify anchor matches shared tree anchor.
            let b_anchor = bundle.anchor().ok_or_else(|| {
                pczt::roles::verifier::OrchardError::Custom(BridgeError::invalid(
                    "user PCZT missing Orchard anchor",
                ))
            })?;
            if b_anchor != anchor {
                return Err(pczt::roles::verifier::OrchardError::Custom(
                    BridgeError::invalid("user PCZT anchor mismatch"),
                ));
            }

            // 2. Verify user's net value_sum == 0 (user contributes 0 ZEC fee directly).
            let (mag, _sign) = bundle.value_sum().magnitude_sign();
            if mag != 0 {
                return Err(pczt::roles::verifier::OrchardError::Custom(
                    BridgeError::invalid(format!(
                        "expected user net balance 0 before sponsorship, got {mag}"
                    )),
                ));
            }

            // 3. Check outputs for payment to relayer_addr and locate user's real spend.
            for (idx, action) in bundle.actions().iter().enumerate() {
                if action.spend().dummy_sk().is_none()
                    && action.spend().value().map(|v| v.inner()).unwrap_or(0) > 0
                {
                    if user_spend_index.is_none() {
                        user_spend_index = Some(idx);
                    }
                }
                if let (Some(out_rcpt), Some(out_val)) =
                    (action.output().recipient(), action.output().value())
                {
                    if *out_rcpt == relayer_addr {
                        paid_to_relayer = paid_to_relayer.saturating_add(out_val.inner());
                    }
                }
                let cloned = clone_orchard_pczt_action(action)
                    .map_err(pczt::roles::verifier::OrchardError::Custom)?;
                user_actions.push(cloned);
            }
            Ok(())
        })
        .map_err(|e| match e {
            pczt::roles::verifier::OrchardError::Custom(be) => be,
            other => BridgeError::invalid(format!("user PCZT verification failed: {other:?}")),
        })?;

    if user_actions.is_empty() {
        return Err(BridgeError::invalid("user PCZT contains no Orchard actions"));
    }
    let user_spend_index = user_spend_index
        .ok_or_else(|| BridgeError::invalid("user PCZT contains no real user spend"))?;

    if paid_to_relayer < req.min_relayer_payment {
        return Err(BridgeError::invalid(format!(
            "insufficient relayer payment: got {}, required >= {}",
            paid_to_relayer, req.min_relayer_payment
        )));
    }

    // Relayer contributes 1 Orchard action (1 Spend + 1 Change Output) with pad_to_minimum: Some(1).
    let relayer_action_count = 1usize;
    let total_actions = user_actions.len() + relayer_action_count;
    let zip317_fee = zip317_fee_for_actions(total_actions);

    let relayer_in = relayer_note.value().inner();
    if relayer_in < zip317_fee {
        return Err(BridgeError::invalid(format!(
            "relayer note ({relayer_in}) smaller than ZIP 317 fee ({zip317_fee})"
        )));
    }
    let relayer_change = relayer_in - zip317_fee;

    let mut rng = UnwrapErr(SysRng);
    let mut relayer_builder = OrchardBuilder::new(
        BundleType::Transactional {
            bundle_required: true,
            pad_to_minimum: Some(1),
        },
        BundleVersion::orchard_v2(),
        BundleVersion::orchard_v2().default_flags(),
        anchor,
    )
    .map_err(|e| BridgeError::crypto(format!("relayer OrchardBuilder::new failed: {e:?}")))?;

    relayer_builder
        .add_spend(relayer_fvk.clone(), relayer_note, relayer_path)
        .map_err(|e| BridgeError::crypto(format!("relayer add_spend failed: {e:?}")))?;
    relayer_builder
        .add_output(
            Some(relayer_fvk.to_ovk(Scope::Internal)),
            relayer_fvk.address_at(0u32, Scope::Internal),
            NoteValue::from_raw(relayer_change),
            Memo::Empty.encode().into_bytes(),
        )
        .map_err(|e| BridgeError::crypto(format!("relayer add_output failed: {e:?}")))?;

    let (relayer_bundle, relayer_meta) = relayer_builder
        .build_for_pczt(&mut rng)
        .map_err(|e| BridgeError::crypto(format!("relayer build_for_pczt failed: {e:?}")))?;

    let relayer_local_spend_idx = relayer_meta
        .spend_action_index(0)
        .ok_or_else(|| BridgeError::crypto("missing relayer spend action index"))?;
    let relayer_spend_index = user_actions.len() + relayer_local_spend_idx;

    let mut combined_actions = user_actions;
    for action in relayer_bundle.actions() {
        combined_actions.push(clone_orchard_pczt_action(action)?);
    }

    let final_total_actions = combined_actions.len();
    let final_zip317_fee = zip317_fee_for_actions(final_total_actions);
    if final_zip317_fee != zip317_fee {
        return Err(BridgeError::crypto(format!(
            "unexpected action count mismatch: expected fee {zip317_fee}, got {final_zip317_fee}"
        )));
    }

    // Assemble combined Orchard PCZT bundle with positive value_sum = zip317_fee.
    let flags_byte = BundleVersion::orchard_v2()
        .default_flags()
        .to_byte(BundleVersion::orchard_v2())
        .ok_or_else(|| BridgeError::crypto("failed to encode Orchard flags"))?;

    let combined_bundle = orchard::pczt::Bundle::parse(
        combined_actions,
        flags_byte,
        BundleVersion::orchard_v2(),
        (zip317_fee, false), // positive value_sum = net fee paid to miners
        Some(anchor.to_bytes()),
        None,
        None,
    )
    .map_err(|e| BridgeError::crypto(format!("combined Bundle::parse failed: {e:?}")))?;

    let combined_pczt = wrap_orchard_bundle_into_pczt(combined_bundle)?;

    // Run official ZIP 374 IoFinalizer: freezes tx_modifiable, computes bsk, signs dummy spends.
    let finalized_pczt = IoFinalizer::new(combined_pczt)
        .finalize_io(&mut rng)
        .map_err(|e| BridgeError::crypto(format!("IoFinalizer::finalize_io failed: {e:?}")))?;

    let sighash = compute_pczt_sighash(&finalized_pczt)?;
    let bytes = serialize_pczt(&finalized_pczt)?;
    let pczt_hex = hex::encode(&bytes);

    Ok(RelayerSponsorResponse {
        pczt_hex: pczt_hex.clone(),
        snapshot_pczt_hex: pczt_hex,
        pczt_bytes: bytes.len(),
        sighash_hex: hex::encode(sighash),
        total_actions: final_total_actions,
        zip317_fee,
        relayer_change,
        user_spend_index,
        relayer_spend_index,
    })
}

// ---------------------------------------------------------------------------
// Subcommand 4: user-sign (Rogue Relayer Check + Prover + Signer FIRST)
// ---------------------------------------------------------------------------

pub fn cmd_user_sign(req: UserSignRequest) -> Result<UserSignResponse, BridgeError> {
    let sponsored_pczt = parse_pczt_hex(&req.sponsored_pczt_hex, "sponsored_pczt_hex")?;
    let original_pczt = parse_pczt_hex(&req.original_pczt_hex, "original_pczt_hex")?;
    let user_sk = parse_sk(&req.user_sk_hex, "user_sk_hex")?;
    let user_ask = SpendAuthorizingKey::from(&user_sk);
    let expected_recipient = parse_address(&req.expected_recipient_hex, "expected_recipient_hex")?;
    let expected_relayer = parse_address(&req.expected_relayer_hex, "expected_relayer_hex")?;

    // 1. Rogue Relayer Protection:
    //    - Must be IoFinalized (tx_modifiable == 0)
    //    - Every original user action must appear unchanged in sponsored_pczt
    //    - Recipient output & relayer payment output must match user's exact amounts and addresses
    if *sponsored_pczt.global().tx_modifiable() != 0 {
        return Err(BridgeError::rogue_relayer(
            "sponsored PCZT is not IO-finalized (tx_modifiable != 0)",
        ));
    }

    let orig_actions = original_pczt.orchard().actions();
    let spon_actions = sponsored_pczt.orchard().actions();
    if spon_actions.len() < orig_actions.len() {
        return Err(BridgeError::rogue_relayer(
            "sponsored PCZT has fewer actions than original user PCZT",
        ));
    }

    for (i, orig) in orig_actions.iter().enumerate() {
        let spon = &spon_actions[i];
        if orig.cv_net() != spon.cv_net()
            || orig.spend().nullifier() != spon.spend().nullifier()
            || orig.spend().rk() != spon.spend().rk()
            || orig.output().cmx() != spon.output().cmx()
            || orig.output().ephemeral_key() != spon.output().ephemeral_key()
            || orig.output().enc_ciphertext() != spon.output().enc_ciphertext()
            || orig.output().out_ciphertext() != spon.output().out_ciphertext()
        {
            return Err(BridgeError::rogue_relayer(format!(
                "user action[{i}] was mutated by relayer"
            )));
        }
    }

    // Verify expected recipient & relayer output values via Verifier role.
    let mut found_recipient = false;
    let mut found_relayer = false;
    let sponsored_pczt = Verifier::new(sponsored_pczt)
        .map_err(|e| BridgeError::rogue_relayer(format!("Verifier::new failed: {e:?}")))?
        .with_orchard::<BridgeError, _>(|bundle| {
            for action in bundle.actions().iter().take(orig_actions.len()) {
                if let (Some(rcpt), Some(val)) =
                    (action.output().recipient(), action.output().value())
                {
                    if *rcpt == expected_recipient && val.inner() == req.expected_recipient_amount {
                        found_recipient = true;
                    }
                    if *rcpt == expected_relayer && val.inner() == req.expected_relayer_payment {
                        found_relayer = true;
                    }
                }
            }
            Ok(())
        })
        .map_err(|e| BridgeError::rogue_relayer(format!("sponsored PCZT check failed: {e:?}")))?
        .finish();

    if !found_recipient {
        return Err(BridgeError::rogue_relayer(
            "expected recipient output missing or altered in sponsored PCZT",
        ));
    }
    if !found_relayer {
        return Err(BridgeError::rogue_relayer(
            "expected relayer fee output missing or altered in sponsored PCZT",
        ));
    }

    // 2. Run Halo 2 Prover (real Orchard circuit proof over the entire bundle).
    let mut rng = UnwrapErr(SysRng);
    let t_prove = Instant::now();
    let pk = orchard_proving_key();
    let proved_pczt = Prover::new(sponsored_pczt)
        .map_err(|e| BridgeError::crypto(format!("Prover::new failed: {e:?}")))?
        .create_orchard_proof(&mut rng, pk)
        .map_err(|e| BridgeError::crypto(format!("create_orchard_proof failed: {e:?}")))?
        .finish();
    let prove_ms = t_prove.elapsed().as_millis() as u64;

    let proof_bytes = proved_pczt
        .orchard()
        .zkproof()
        .as_ref()
        .map(|p| p.len())
        .unwrap_or(0);

    // 3. Sign user's Spend FIRST with RedPallas SpendAuth (Anti-Griefing Invariant #2).
    let mut signer = Signer::new(proved_pczt, NetworkType::Regtest)
        .map_err(|e| BridgeError::crypto(format!("Signer::new failed: {e:?}")))?;
    let sighash = signer
        .shielded_sighash()
        .map_err(|e| BridgeError::crypto(format!("shielded_sighash failed: {e:?}")))?;
    signer
        .sign_orchard(&mut rng, req.user_spend_index, &user_ask)
        .map_err(|e| BridgeError::crypto(format!("sign_orchard (user) failed: {e:?}")))?;
    let signed_pczt = signer.finish();

    let bytes = serialize_pczt(&signed_pczt)?;

    Ok(UserSignResponse {
        pczt_bytes: bytes.len(),
        pczt_hex: hex::encode(&bytes),
        sighash_hex: hex::encode(sighash),
        proof_bytes,
        prove_ms,
        user_spend_index: req.user_spend_index,
        user_signed: true,
    })
}

// ---------------------------------------------------------------------------
// Subcommand 5: relayer-finalize (Integrity Check + Signer + SpendFinalizer + TxExtractor + Verify)
// ---------------------------------------------------------------------------

/// Verifies that the submitted PCZT matches the IoFinalized snapshot on every effecting field.
fn check_structural_integrity(submitted: &Pczt, snapshot: &Pczt) -> Result<(), BridgeError> {
    if submitted.global().tx_version() != snapshot.global().tx_version()
        || submitted.global().version_group_id() != snapshot.global().version_group_id()
        || submitted.global().consensus_branch_id() != snapshot.global().consensus_branch_id()
        || submitted.global().expiry_height() != snapshot.global().expiry_height()
        || submitted.global().tx_modifiable() != snapshot.global().tx_modifiable()
    {
        return Err(BridgeError::tampered("global PCZT header modified after IOFinalized"));
    }

    let sub_o = submitted.orchard();
    let snap_o = snapshot.orchard();
    if sub_o.flags() != snap_o.flags()
        || sub_o.value_sum() != snap_o.value_sum()
        || sub_o.anchor() != snap_o.anchor()
        || sub_o.actions().len() != snap_o.actions().len()
    {
        return Err(BridgeError::tampered("Orchard bundle header or value_sum modified after IOFinalized"));
    }

    for (i, (sub_a, snap_a)) in sub_o.actions().iter().zip(snap_o.actions().iter()).enumerate() {
        if sub_a.cv_net() != snap_a.cv_net()
            || sub_a.spend().nullifier() != snap_a.spend().nullifier()
            || sub_a.spend().rk() != snap_a.spend().rk()
            || sub_a.output().cmx() != snap_a.output().cmx()
            || sub_a.output().ephemeral_key() != snap_a.output().ephemeral_key()
            || sub_a.output().enc_ciphertext() != snap_a.output().enc_ciphertext()
            || sub_a.output().out_ciphertext() != snap_a.output().out_ciphertext()
        {
            return Err(BridgeError::tampered(format!(
                "Orchard action[{i}] effecting data modified after IOFinalized"
            )));
        }
    }

    // Independently recompute ZIP 244 sighash on both and compare.
    let sub_sh = compute_pczt_sighash(submitted)?;
    let snap_sh = compute_pczt_sighash(snapshot)?;
    if sub_sh != snap_sh {
        return Err(BridgeError::tampered("ZIP 244 sighash mismatch against IOFinalized snapshot"));
    }

    Ok(())
}

pub fn cmd_relayer_finalize(req: RelayerFinalizeRequest) -> Result<RelayerFinalizeResponse, BridgeError> {
    let t_start = Instant::now();
    let submitted_pczt = parse_pczt_hex(&req.pczt_hex, "pczt_hex")?;
    let snapshot_pczt = parse_pczt_hex(&req.snapshot_pczt_hex, "snapshot_pczt_hex")?;
    let relayer_sk = parse_sk(&req.relayer_sk_hex, "relayer_sk_hex")?;
    let relayer_ask = SpendAuthorizingKey::from(&relayer_sk);

    // 1. Strict post-IOFinalized tamper check BEFORE relayer signs anything!
    check_structural_integrity(&submitted_pczt, &snapshot_pczt)?;

    // 2. Enforce Anti-Griefing Invariant #2: user must have already signed their Spend,
    //    and relayer's Spend must not be pre-signed by the client.
    let actions = submitted_pczt.orchard().actions();
    let user_action = actions
        .get(req.user_spend_index)
        .ok_or_else(|| BridgeError::invalid("user_spend_index out of bounds"))?;
    if user_action.spend().spend_auth_sig().is_none() {
        return Err(BridgeError::tampered(
            "user spend is not signed (client must sign first)",
        ));
    }
    let relayer_action = actions
        .get(req.relayer_spend_index)
        .ok_or_else(|| BridgeError::invalid("relayer_spend_index out of bounds"))?;
    if relayer_action.spend().spend_auth_sig().is_some() {
        return Err(BridgeError::tampered(
            "relayer spend already carries an unauthorized signature",
        ));
    }

    // 3. Ensure Halo 2 proof is present (user-sign provides it; prove here only if missing).
    let mut rng = UnwrapErr(SysRng);
    let pczt_with_proof = if submitted_pczt.orchard().zkproof().is_none() {
        let pk = orchard_proving_key();
        Prover::new(submitted_pczt)
            .map_err(|e| BridgeError::crypto(format!("Prover::new failed: {e:?}")))?
            .create_orchard_proof(&mut rng, pk)
            .map_err(|e| BridgeError::crypto(format!("create_orchard_proof failed: {e:?}")))?
            .finish()
    } else {
        submitted_pczt
    };

    let proof_bytes = pczt_with_proof
        .orchard()
        .zkproof()
        .as_ref()
        .map(|p| p.len())
        .unwrap_or(0);

    // 4. Relayer signs its Spend LAST with RedPallas SpendAuth.
    let mut signer = Signer::new(pczt_with_proof, NetworkType::Regtest)
        .map_err(|e| BridgeError::crypto(format!("Signer::new failed: {e:?}")))?;
    signer
        .sign_orchard(&mut rng, req.relayer_spend_index, &relayer_ask)
        .map_err(|e| BridgeError::crypto(format!("sign_orchard (relayer) failed: {e:?}")))?;
    let fully_signed_pczt = signer.finish();

    // 5. SpendFinalizer role.
    let finalized_spends = SpendFinalizer::new(fully_signed_pczt)
        .finalize_spends()
        .map_err(|e| BridgeError::crypto(format!("SpendFinalizer failed: {e:?}")))?;

    let pczt_bytes = serialize_pczt(&finalized_spends)?.len();

    // 6. TransactionExtractor role: produces RedPallas bindingSig and extracts consensus V5 tx.
    let vk = orchard_verifying_key();
    let tx = TransactionExtractor::new(finalized_spends)
        .with_orchard(vk)
        .extract(&mut rng)
        .map_err(|e| BridgeError::tampered(format!("TransactionExtractor::extract failed: {e:?}")))?;

    let mut raw_tx = Vec::new();
    tx.write(&mut raw_tx)
        .map_err(|e| BridgeError::crypto(format!("Transaction::write failed: {e}")))?;

    // 7. Independent consensus verification from raw serialized V5 transaction bytes.
    let t_verify = Instant::now();
    let (verified, txid, sighash, action_count, value_balance, binding_sig) =
        independently_verify_v5_tx(&raw_tx)?;
    let verify_ms = t_verify.elapsed().as_millis() as u64;

    if !verified {
        return Err(BridgeError::tampered(
            "independent BatchValidator rejected Halo 2 proof or RedPallas signatures",
        ));
    }

    Ok(RelayerFinalizeResponse {
        txid,
        raw_tx_bytes: raw_tx.len(),
        raw_tx_hex: hex::encode(&raw_tx),
        pczt_bytes,
        proof_bytes,
        binding_sig_hex: hex::encode(binding_sig),
        sighash_hex: hex::encode(sighash),
        action_count,
        value_balance,
        verified,
        verify_ms,
        finalize_ms: t_start.elapsed().as_millis() as u64,
    })
}

// ---------------------------------------------------------------------------
// Subcommand 6: tamper-attack (Mutate PCZT and/or Raw V5 Tx & Prove Crypto Rejection)
// ---------------------------------------------------------------------------

pub fn cmd_tamper_attack(req: TamperAttackRequest) -> Result<TamperAttackResponse, BridgeError> {
    let pczt = parse_pczt_hex(&req.pczt_hex, "pczt_hex")?;

    // Mutate action[0].output.enc_ciphertext (flipping a byte in the encrypted note payload)
    // and rebuild a structurally parseable PCZT so the relayer receives a valid-format
    // but post-IoFinalized tampered PCZT.
    let mut actions: Vec<orchard::pczt::Action> = Vec::new();
    let mut anchor_bytes: Option<[u8; 32]> = None;
    let mut value_sum_tuple = (0u64, false);
    let mut flags_byte = 0u8;
    let mut zkproof_bytes: Option<Vec<u8>> = None;
    let mut bsk_bytes: Option<[u8; 32]> = None;

    Verifier::new(pczt)
        .map_err(|e| BridgeError::invalid(format!("Verifier::new failed: {e:?}")))?
        .with_orchard::<BridgeError, _>(|bundle| {
            anchor_bytes = bundle.anchor().map(|a| a.to_bytes());
            let (mag, sign) = bundle.value_sum().magnitude_sign();
            value_sum_tuple = (mag, matches!(sign, Sign::Negative));
            flags_byte = bundle.flag_byte();
            zkproof_bytes = bundle.zkproof().as_ref().map(|p| p.as_ref().to_vec());
            bsk_bytes = bundle.bsk().as_ref().map(|b| b.to_bytes());

            for (idx, action) in bundle.actions().iter().enumerate() {
                let mut cloned = clone_orchard_pczt_action(action)
                    .map_err(pczt::roles::verifier::OrchardError::Custom)?;
                if idx == 0 {
                    // Rebuild action 0 with flipped byte in enc_ciphertext.
                    let spend = cloned.spend();
                    let spend_sig: Option<[u8; 64]> =
                        spend.spend_auth_sig().as_ref().map(|s| <[u8; 64]>::from(s));
                    let spend_witness = spend
                        .witness()
                        .as_ref()
                        .map(|w| (w.position(), w.auth_path().map(|h| h.to_bytes())));
                    let parsed_spend = orchard::pczt::Spend::parse(
                        spend.nullifier().to_bytes(),
                        <[u8; 32]>::from(spend.rk()),
                        spend_sig,
                        spend.recipient().map(|r| r.to_raw_address_bytes()),
                        spend.value().map(|v| v.inner()),
                        spend.rho().map(|r| r.to_bytes()),
                        spend.rseed().map(|r| *r.as_bytes()),
                        spend.fvk().as_ref().map(|f| f.to_bytes()),
                        spend_witness,
                        spend.alpha().map(|al| al.to_repr()),
                        None,
                        spend.dummy_sk().as_ref().map(|sk| *sk.to_bytes()),
                        *spend.note_version(),
                        BTreeMap::new(),
                    )
                    .map_err(|e| {
                        pczt::roles::verifier::OrchardError::Custom(BridgeError::crypto(format!(
                            "Spend::parse failed: {e:?}"
                        )))
                    })?;

                    let output = cloned.output();
                    let mut mutated_enc = output.encrypted_note().enc_ciphertext.0.to_vec();
                    mutated_enc[0] ^= 0xFF;

                    let parsed_output = orchard::pczt::Output::parse(
                        *spend.nullifier(),
                        output.cmx().to_bytes(),
                        output.encrypted_note().epk_bytes,
                        mutated_enc,
                        output.encrypted_note().out_ciphertext.to_vec(),
                        output.recipient().map(|r| r.to_raw_address_bytes()),
                        output.value().map(|v| v.inner()),
                        output.rseed().map(|r| *r.as_bytes()),
                        output.ock().as_ref().map(|o| o.0),
                        None,
                        output.user_address().clone(),
                        *output.note_version(),
                        BTreeMap::new(),
                    )
                    .map_err(|e| {
                        pczt::roles::verifier::OrchardError::Custom(BridgeError::crypto(format!(
                            "Output::parse failed: {e:?}"
                        )))
                    })?;

                    cloned = orchard::pczt::Action::parse(
                        cloned.cv_net().to_bytes(),
                        parsed_spend,
                        parsed_output,
                        cloned.rcv().as_ref().map(|r| r.to_bytes()),
                    )
                    .map_err(|e| {
                        pczt::roles::verifier::OrchardError::Custom(BridgeError::crypto(format!(
                            "Action::parse failed: {e:?}"
                        )))
                    })?;
                }
                actions.push(cloned);
            }
            Ok(())
        })
        .map_err(|e| BridgeError::crypto(format!("tamper clone failed: {e:?}")))?;

    let mutated_bundle = orchard::pczt::Bundle::parse(
        actions,
        flags_byte,
        BundleVersion::orchard_v2(),
        value_sum_tuple,
        anchor_bytes,
        zkproof_bytes,
        bsk_bytes,
    )
    .map_err(|e| BridgeError::crypto(format!("mutated Bundle::parse failed: {e:?}")))?;

    let mut mutated_pczt = wrap_orchard_bundle_into_pczt(mutated_bundle)?;
    // Re-freeze tx_modifiable by copying finalized state if needed:
    // Note: wrap_orchard_bundle_into_pczt leaves tx_modifiable=7, which ALSO triggers tamper detection,
    // and action[0].enc_ciphertext[0] ^= 0xFF breaks both action equality and ZIP 244 sighash!
    let _ = &mut mutated_pczt;
    let mutated_bytes = serialize_pczt(&mutated_pczt)?;

    // Also test raw V5 transaction bit-flip against independent Halo 2 + RedPallas BatchValidator if provided.
    let (raw_tx_tampered, raw_tx_verified, raw_tx_rejection_reason) =
        if let Some(raw_hex) = req.raw_tx_hex {
            let mut raw = hex::decode(&raw_hex)
                .map_err(|e| BridgeError::invalid(format!("invalid raw_tx_hex: {e}")))?;
            if raw.len() < 64 {
                return Err(BridgeError::invalid("raw_tx_hex too short"));
            }
            // Flip the last byte of the V5 transaction (inside the 64-byte RedPallas bindingSig!).
            let idx = raw.len() - 1;
            raw[idx] ^= 0x01;
            match independently_verify_v5_tx(&raw) {
                Ok((valid, _, _, _, _, _)) => (
                    true,
                    Some(valid),
                    if valid {
                        None
                    } else {
                        Some("BatchValidator rejected mutated V5 transaction (bindingSig/RedPallas/Halo 2)".to_string())
                    },
                ),
                Err(e) => (true, Some(false), Some(e.message)),
            }
        } else {
            (false, None, None)
        };

    Ok(TamperAttackResponse {
        tampered_pczt_hex: hex::encode(mutated_bytes),
        pczt_mutation: "flipped action[0].output.enc_ciphertext[0] ^= 0xFF after IOFinalized"
            .to_string(),
        raw_tx_tampered,
        raw_tx_verified,
        raw_tx_rejection_reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_librustzcash_two_party_pczt_happy_path_and_tamper_rejection() {
        // 1. Initialize local Orchard fixture (2 notes sharing a real 32-level Merkle Anchor).
        let fixture = cmd_init_fixture(InitFixtureRequest {
            user_note_value: 100_000,
            relayer_note_value: 500_000,
        })
        .expect("init-fixture must succeed");

        // 2. User creates partial PCZT (1 Spend = 100,000; Output to recipient = 85,000; Output to relayer = 15,000; net = 0).
        let user_created = cmd_user_create(UserCreateRequest {
            anchor_hex: fixture.anchor_hex.clone(),
            user_fvk_hex: fixture.user_fvk_hex.clone(),
            user_note: fixture.user_note.clone(),
            recipient_address_hex: fixture.recipient_address_hex.clone(),
            recipient_amount: 85_000,
            relayer_address_hex: fixture.relayer_address_hex.clone(),
            relayer_payment: 15_000,
        })
        .expect("user-create must succeed");
        assert_eq!(user_created.action_count, 2);

        // 3. Relayer verifies payment, attaches ZEC fee Spend + Change Output, runs IoFinalizer.
        let sponsored = cmd_relayer_sponsor(RelayerSponsorRequest {
            pczt_hex: user_created.pczt_hex.clone(),
            anchor_hex: fixture.anchor_hex.clone(),
            relayer_fvk_hex: fixture.relayer_fvk_hex.clone(),
            relayer_address_hex: fixture.relayer_address_hex.clone(),
            relayer_note: fixture.relayer_note.clone(),
            min_relayer_payment: 15_000,
        })
        .expect("relayer-sponsor must succeed");
        assert_eq!(sponsored.total_actions, 3);
        assert_eq!(sponsored.zip317_fee, 15_000);
        assert_eq!(sponsored.relayer_change, 485_000);

        // 4. User verifies Rogue Relayer invariants, generates Halo 2 proof, and signs FIRST with RedPallas.
        let user_signed = cmd_user_sign(UserSignRequest {
            sponsored_pczt_hex: sponsored.pczt_hex.clone(),
            original_pczt_hex: user_created.pczt_hex.clone(),
            user_sk_hex: fixture.user_sk_hex.clone(),
            user_spend_index: sponsored.user_spend_index,
            expected_recipient_hex: fixture.recipient_address_hex.clone(),
            expected_recipient_amount: 85_000,
            expected_relayer_hex: fixture.relayer_address_hex.clone(),
            expected_relayer_payment: 15_000,
        })
        .expect("user-sign must succeed");
        assert!(user_signed.user_signed);
        assert!(user_signed.proof_bytes > 0);
        assert_eq!(user_signed.sighash_hex, sponsored.sighash_hex);

        // 5. Relayer checks integrity, co-signs with RedPallas, extracts consensus V5 tx + bindingSig,
        //    and independently verifies Halo 2 + RedPallas SpendAuth + RedPallas bindingSig.
        let finalized = cmd_relayer_finalize(RelayerFinalizeRequest {
            pczt_hex: user_signed.pczt_hex.clone(),
            snapshot_pczt_hex: sponsored.snapshot_pczt_hex.clone(),
            relayer_sk_hex: fixture.relayer_sk_hex.clone(),
            user_spend_index: sponsored.user_spend_index,
            relayer_spend_index: sponsored.relayer_spend_index,
        })
        .expect("relayer-finalize must succeed");

        assert!(finalized.verified);
        assert_eq!(finalized.action_count, 3);
        assert_eq!(finalized.value_balance, 15_000);
        assert!(!finalized.txid.is_empty());
        assert!(finalized.raw_tx_bytes > 1000);

        // 6. Tamper attack:
        //    (a) Mutate PCZT after IOFinalized -> relayer-finalize MUST reject with code "tampered_pczt".
        //    (b) Flip 1 bit in consensus V5 raw tx -> independent BatchValidator MUST return verified = false.
        let tamper = cmd_tamper_attack(TamperAttackRequest {
            pczt_hex: user_signed.pczt_hex.clone(),
            raw_tx_hex: Some(finalized.raw_tx_hex.clone()),
        })
        .expect("tamper-attack must produce mutated artifacts");

        assert!(tamper.raw_tx_tampered);
        assert_eq!(tamper.raw_tx_verified, Some(false));

        let err = cmd_relayer_finalize(RelayerFinalizeRequest {
            pczt_hex: tamper.tampered_pczt_hex,
            snapshot_pczt_hex: sponsored.snapshot_pczt_hex,
            relayer_sk_hex: fixture.relayer_sk_hex,
            user_spend_index: sponsored.user_spend_index,
            relayer_spend_index: sponsored.relayer_spend_index,
        })
        .expect_err("tampered PCZT must be rejected by relayer-finalize");
        assert_eq!(err.code, "tampered_pczt");
    }

    #[test]
    fn rogue_relayer_tampering_rejected_before_user_signs() {
        let fixture = cmd_init_fixture(InitFixtureRequest {
            user_note_value: 100_000,
            relayer_note_value: 500_000,
        })
        .expect("init-fixture");

        let user_created = cmd_user_create(UserCreateRequest {
            anchor_hex: fixture.anchor_hex.clone(),
            user_fvk_hex: fixture.user_fvk_hex.clone(),
            user_note: fixture.user_note.clone(),
            recipient_address_hex: fixture.recipient_address_hex.clone(),
            recipient_amount: 85_000,
            relayer_address_hex: fixture.relayer_address_hex.clone(),
            relayer_payment: 15_000,
        })
        .expect("user-create");

        let sponsored = cmd_relayer_sponsor(RelayerSponsorRequest {
            pczt_hex: user_created.pczt_hex.clone(),
            anchor_hex: fixture.anchor_hex.clone(),
            relayer_fvk_hex: fixture.relayer_fvk_hex.clone(),
            relayer_address_hex: fixture.relayer_address_hex.clone(),
            relayer_note: fixture.relayer_note.clone(),
            min_relayer_payment: 15_000,
        })
        .expect("relayer-sponsor");

        // User expects 86,000 for recipient, but sponsored PCZT only pays 85,000 -> Rogue Relayer rejection!
        let err = cmd_user_sign(UserSignRequest {
            sponsored_pczt_hex: sponsored.pczt_hex,
            original_pczt_hex: user_created.pczt_hex,
            user_sk_hex: fixture.user_sk_hex,
            user_spend_index: sponsored.user_spend_index,
            expected_recipient_hex: fixture.recipient_address_hex,
            expected_recipient_amount: 86_000,
            expected_relayer_hex: fixture.relayer_address_hex,
            expected_relayer_payment: 15_000,
        })
        .expect_err("user-sign must reject mismatched recipient amount");
        assert_eq!(err.code, "rogue_relayer");
    }

    #[test]
    fn unsigned_user_pczt_rejected_by_relayer_anti_griefing() {
        let fixture = cmd_init_fixture(InitFixtureRequest {
            user_note_value: 100_000,
            relayer_note_value: 500_000,
        })
        .expect("init-fixture");

        let user_created = cmd_user_create(UserCreateRequest {
            anchor_hex: fixture.anchor_hex.clone(),
            user_fvk_hex: fixture.user_fvk_hex.clone(),
            user_note: fixture.user_note.clone(),
            recipient_address_hex: fixture.recipient_address_hex.clone(),
            recipient_amount: 85_000,
            relayer_address_hex: fixture.relayer_address_hex.clone(),
            relayer_payment: 15_000,
        })
        .expect("user-create");

        let sponsored = cmd_relayer_sponsor(RelayerSponsorRequest {
            pczt_hex: user_created.pczt_hex,
            anchor_hex: fixture.anchor_hex,
            relayer_fvk_hex: fixture.relayer_fvk_hex,
            relayer_address_hex: fixture.relayer_address_hex,
            relayer_note: fixture.relayer_note,
            min_relayer_payment: 15_000,
        })
        .expect("relayer-sponsor");

        // Submitting sponsored PCZT directly without user RedPallas signature must fail!
        let err = cmd_relayer_finalize(RelayerFinalizeRequest {
            pczt_hex: sponsored.pczt_hex,
            snapshot_pczt_hex: sponsored.snapshot_pczt_hex,
            relayer_sk_hex: fixture.relayer_sk_hex,
            user_spend_index: sponsored.user_spend_index,
            relayer_spend_index: sponsored.relayer_spend_index,
        })
        .expect_err("unsigned user spend must be rejected");
        assert_eq!(err.code, "tampered_pczt");
    }

    #[test]
    fn insufficient_relayer_payment_rejected_at_sponsor() {
        let fixture = cmd_init_fixture(InitFixtureRequest {
            user_note_value: 100_000,
            relayer_note_value: 500_000,
        })
        .expect("init-fixture");

        let user_created = cmd_user_create(UserCreateRequest {
            anchor_hex: fixture.anchor_hex.clone(),
            user_fvk_hex: fixture.user_fvk_hex.clone(),
            user_note: fixture.user_note.clone(),
            recipient_address_hex: fixture.recipient_address_hex.clone(),
            recipient_amount: 95_000,
            relayer_address_hex: fixture.relayer_address_hex.clone(),
            relayer_payment: 5_000,
        })
        .expect("user-create");

        let err = cmd_relayer_sponsor(RelayerSponsorRequest {
            pczt_hex: user_created.pczt_hex,
            anchor_hex: fixture.anchor_hex,
            relayer_fvk_hex: fixture.relayer_fvk_hex,
            relayer_address_hex: fixture.relayer_address_hex,
            relayer_note: fixture.relayer_note,
            min_relayer_payment: 15_000,
        })
        .expect_err("underpaid relayer fee must be rejected");
        assert_eq!(err.code, "invalid_request");
    }
}
