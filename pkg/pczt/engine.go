package pczt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
)

// CryptoEngine abstracts all cryptographic operations required across the ZIP 374
// PCZT lifecycle (key generation, canonical sighash calculation, proof generation
// and verification, spend-authorizing signatures, binding signatures, and final
// transaction extraction).
//
// All key material, proofs, signatures, and hashes cross this interface strictly
// as opaque byte slices so that higher-level packages (relayer, mempool, client)
// remain completely decoupled from the underlying cryptographic backend. This
// enables seamless replacement of the MVP implementation with an FFI/CGo wrapper
// around librustzcash's pczt crate without altering calling code.
type CryptoEngine interface {
	// GenerateKeyPair generates a fresh spend-authorizing key pair encoded as raw bytes.
	GenerateKeyPair() (KeyPair, error)

	// ComputeSighash computes the canonical 32-byte signature hash committing to all
	// immutable structural fields of p (Version, ExpiryHeight, Fee, and all Actions'
	// Spend/Output commitments), excluding witness fields (Proof, Signature, BindingSig).
	ComputeSighash(p *PCZT) ([]byte, error)

	// GenerateProof creates a spend proof binding the specified action to sighash.
	GenerateProof(sighash []byte, action Action) ([]byte, error)

	// VerifyProof verifies that proof is valid for the given sighash and action.
	VerifyProof(sighash []byte, action Action, proof []byte) error

	// Sign produces a spend-authorizing signature over sighash using privKey.
	Sign(privKey []byte, sighash []byte) ([]byte, error)

	// VerifySignature verifies that sig is a valid signature over sighash under pubKey.
	VerifySignature(pubKey []byte, sighash []byte, sig []byte) error

	// ComputeBindingSig computes the transaction-wide binding signature for a fully
	// signed PCZT, committing to asset value balance and spend authorizations.
	ComputeBindingSig(p *PCZT) ([]byte, error)

	// VerifyBindingSig verifies that the binding signature on p is valid for p's
	// current structure, sighash, and spend authorizations.
	VerifyBindingSig(p *PCZT) error

	// ExtractTransaction verifies a combined PCZT, serializes it into a broadcast-ready
	// FinalTransaction, and transitions p to StateExtracted.
	ExtractTransaction(p *PCZT) (*FinalTransaction, error)

	// ComputeTxID computes the deterministic transaction identifier for tx.
	ComputeTxID(tx *FinalTransaction) (string, error)
}

const (
	dstSighash    = "ZCASH-PAYMASTER-SIGHASH-V1"
	dstProof      = "ZCASH-PAYMASTER-PROOF-V1"
	dstBinding    = "ZCASH-PAYMASTER-BINDING-V1"
	dstBindingMsg = "ZCASH-PAYMASTER-BINDING-MSG-V1"
	dstTx         = "ZCASH-PAYMASTER-TX-V1"
	dstTxID       = "ZCASH-PAYMASTER-TXID-V1"

	proofSize      = sha256.Size
	bindingSigSize = ed25519.PublicKeySize + ed25519.SignatureSize
)

// MockEd25519Engine is a deterministic, stateless MVP implementation of CryptoEngine
// backed by standard-library Ed25519 and SHA-256. All cryptographic primitives stay
// strictly encapsulated inside this implementation while exposing only raw []byte
// values across the CryptoEngine interface.
type MockEd25519Engine struct{}

// NewMockEd25519Engine returns a new stateless MockEd25519Engine instance.
func NewMockEd25519Engine() *MockEd25519Engine {
	return &MockEd25519Engine{}
}

var _ CryptoEngine = (*MockEd25519Engine)(nil)

// GenerateKeyPair generates a fresh Ed25519 key pair encoded as raw byte slices.
func (e *MockEd25519Engine) GenerateKeyPair() (KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, fmt.Errorf("pczt: generate key pair: %w", err)
	}
	return KeyPair{
		PublicKey:  cloneBytes(pub),
		PrivateKey: cloneBytes(priv),
	}, nil
}

// ComputeSighash computes the canonical 32-byte SHA-256 signature hash over all
// immutable structural fields of p using explicit length-prefixed binary encoding.
func (e *MockEd25519Engine) ComputeSighash(p *PCZT) ([]byte, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: pczt is nil", ErrInvalidTransaction)
	}
	if p.Version != CurrentVersion {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidVersion, p.Version, CurrentVersion)
	}
	if len(p.Actions) == 0 {
		return nil, ErrNoActions
	}
	for i, a := range p.Actions {
		if a.Index != i {
			return nil, fmt.Errorf("%w: action %d has index %d", ErrInvalidAction, i, a.Index)
		}
		if err := a.ValidateStructure(); err != nil {
			return nil, err
		}
	}

	h := sha256.New()
	if err := writeStringLP(h, dstSighash); err != nil {
		return nil, err
	}
	writeUint32(h, p.Version)
	writeUint64(h, p.ExpiryHeight)
	writeUint64(h, p.Fee)
	if err := writeSliceLen(h, len(p.Actions)); err != nil {
		return nil, err
	}
	for _, a := range p.Actions {
		if err := writeCanonicalAction(h, a, false); err != nil {
			return nil, err
		}
	}
	return h.Sum(nil), nil
}

// GenerateProof computes a deterministic 32-byte SHA-256 spend proof binding
// the action's canonical structural fields to sighash.
func (e *MockEd25519Engine) GenerateProof(sighash []byte, action Action) ([]byte, error) {
	if len(sighash) != SighashSize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidSighash, SighashSize, len(sighash))
	}
	if action.Index < 0 {
		return nil, fmt.Errorf("%w: negative action index %d", ErrInvalidAction, action.Index)
	}
	if action.Spend == nil {
		return nil, ErrNoSpendInAction
	}
	if err := action.ValidateStructure(); err != nil {
		return nil, err
	}

	h := sha256.New()
	if err := writeStringLP(h, dstProof); err != nil {
		return nil, err
	}
	if err := writeBytesLP(h, sighash); err != nil {
		return nil, err
	}
	if err := writeCanonicalAction(h, action, false); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// VerifyProof recomputes the expected proof for sighash and action and verifies it
// against proof in constant time.
func (e *MockEd25519Engine) VerifyProof(sighash []byte, action Action, proof []byte) error {
	if len(proof) != proofSize {
		return fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidProof, proofSize, len(proof))
	}
	expected, err := e.GenerateProof(sighash, action)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidProof, err)
	}
	if subtle.ConstantTimeCompare(expected, proof) != 1 {
		return fmt.Errorf("%w: proof digest mismatch", ErrInvalidProof)
	}
	return nil
}

// Sign produces an Ed25519 signature over sighash using privKey.
func (e *MockEd25519Engine) Sign(privKey []byte, sighash []byte) ([]byte, error) {
	if len(privKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: expected %d-byte private key, got %d", ErrInvalidKey, ed25519.PrivateKeySize, len(privKey))
	}
	if len(sighash) != SighashSize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidSighash, SighashSize, len(sighash))
	}
	sig := ed25519.Sign(ed25519.PrivateKey(privKey), sighash)
	return cloneBytes(sig), nil
}

// VerifySignature verifies an Ed25519 signature over sighash using pubKey.
func (e *MockEd25519Engine) VerifySignature(pubKey []byte, sighash []byte, sig []byte) error {
	if len(pubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: expected %d-byte public key, got %d", ErrInvalidKey, ed25519.PublicKeySize, len(pubKey))
	}
	if len(sighash) != SighashSize {
		return fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidSighash, SighashSize, len(sighash))
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: expected %d-byte signature, got %d", ErrInvalidSignature, ed25519.SignatureSize, len(sig))
	}
	if !ed25519.Verify(ed25519.PublicKey(pubKey), sighash, sig) {
		return fmt.Errorf("%w: ed25519 verification failed", ErrInvalidSignature)
	}
	return nil
}

// ComputeBindingSig verifies all structural, balance, proof, and signature invariants
// on a fully signed PCZT and produces a deterministic 96-byte Ed25519 binding signature
// (32-byte derived binding verification key || 64-byte signature).
func (e *MockEd25519Engine) ComputeBindingSig(p *PCZT) ([]byte, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: pczt is nil", ErrInvalidTransaction)
	}
	if !p.State.IsValid() {
		return nil, fmt.Errorf("%w: %q", ErrInvalidState, p.State)
	}
	if p.State != StateFullySigned {
		return nil, fmt.Errorf("%w: %w: ComputeBindingSig requires state %s, got %s", ErrInvalidState, ErrInvalidStateTransition, StateFullySigned, p.State)
	}

	bsk, bvk, bindingMsg, err := e.deriveBindingMaterial(p)
	if err != nil {
		return nil, err
	}

	sig := ed25519.Sign(bsk, bindingMsg)
	out := make([]byte, 0, bindingSigSize)
	out = append(out, bvk...)
	out = append(out, sig...)
	return out, nil
}

// VerifyBindingSig independently verifies all structural, sighash, balance, spend proof,
// spend signature, and Ed25519 binding signature invariants on a combined or extracted PCZT.
func (e *MockEd25519Engine) VerifyBindingSig(p *PCZT) error {
	if p == nil {
		return fmt.Errorf("%w: pczt is nil", ErrInvalidTransaction)
	}
	if !p.State.IsValid() {
		return fmt.Errorf("%w: %q", ErrInvalidState, p.State)
	}
	if p.State != StateCombined && p.State != StateExtracted {
		return fmt.Errorf("%w: %w: VerifyBindingSig requires state %s or %s, got %s", ErrInvalidState, ErrInvalidStateTransition, StateCombined, StateExtracted, p.State)
	}

	_, expectedBVK, bindingMsg, err := e.deriveBindingMaterial(p)
	if err != nil {
		return err
	}

	if len(p.BindingSig) != bindingSigSize {
		return fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidBindingSig, bindingSigSize, len(p.BindingSig))
	}
	attachedBVK := p.BindingSig[:ed25519.PublicKeySize]
	attachedSig := p.BindingSig[ed25519.PublicKeySize:]

	if subtle.ConstantTimeCompare(attachedBVK, expectedBVK) != 1 {
		return fmt.Errorf("%w: binding verification key mismatch", ErrInvalidBindingSig)
	}
	if !ed25519.Verify(expectedBVK, bindingMsg, attachedSig) {
		return fmt.Errorf("%w: binding signature verification failed", ErrInvalidBindingSig)
	}
	return nil
}

func (e *MockEd25519Engine) deriveBindingMaterial(p *PCZT) (ed25519.PrivateKey, ed25519.PublicKey, []byte, error) {
	if err := p.ValidateStructure(); err != nil {
		return nil, nil, nil, err
	}

	expectedSighash, err := e.ComputeSighash(p)
	if err != nil {
		return nil, nil, nil, err
	}
	if subtle.ConstantTimeCompare(expectedSighash, p.Sighash) != 1 {
		return nil, nil, nil, fmt.Errorf("%w: sighash does not match PCZT structure", ErrInvalidSighash)
	}

	if err := ValidateBalances(p, 0); err != nil {
		return nil, nil, nil, err
	}
	balances, err := ComputeAssetBalances(p)
	if err != nil {
		return nil, nil, nil, err
	}

	for i, a := range p.Actions {
		if a.Spend == nil {
			continue
		}
		if err := e.VerifyProof(p.Sighash, a, a.Spend.Proof); err != nil {
			return nil, nil, nil, fmt.Errorf("action %d: %w", i, err)
		}
		if err := e.VerifySignature(a.Spend.OwnerPubKey, p.Sighash, a.Spend.Signature); err != nil {
			return nil, nil, nil, fmt.Errorf("action %d: %w", i, err)
		}
	}

	h := sha256.New()
	if err := writeStringLP(h, dstBinding); err != nil {
		return nil, nil, nil, err
	}
	if err := writeBytesLP(h, p.Sighash); err != nil {
		return nil, nil, nil, err
	}
	writeUint64(h, p.Fee)
	if err := writeSliceLen(h, len(balances)); err != nil {
		return nil, nil, nil, err
	}
	for _, bal := range balances {
		if err := writeStringLP(h, string(bal.AssetID)); err != nil {
			return nil, nil, nil, err
		}
		writeUint64(h, bal.TotalSpends)
		writeUint64(h, bal.TotalOutputs)
	}
	if err := writeSliceLen(h, p.SpendCount()); err != nil {
		return nil, nil, nil, err
	}
	for _, a := range p.Actions {
		if a.Spend == nil {
			continue
		}
		writeUint32(h, uint32(a.Index))
		if err := writeBytesLP(h, a.Spend.Nullifier); err != nil {
			return nil, nil, nil, err
		}
		if err := writeBytesLP(h, a.Spend.OwnerPubKey); err != nil {
			return nil, nil, nil, err
		}
		if err := writeBytesLP(h, a.Spend.Proof); err != nil {
			return nil, nil, nil, err
		}
		if err := writeBytesLP(h, a.Spend.Signature); err != nil {
			return nil, nil, nil, err
		}
	}
	bindingDigest := h.Sum(nil)

	bsk := ed25519.NewKeyFromSeed(bindingDigest)
	bvk := bsk.Public().(ed25519.PublicKey)

	mh := sha256.New()
	if err := writeStringLP(mh, dstBindingMsg); err != nil {
		return nil, nil, nil, err
	}
	if err := writeBytesLP(mh, p.Sighash); err != nil {
		return nil, nil, nil, err
	}
	if err := writeBytesLP(mh, bindingDigest); err != nil {
		return nil, nil, nil, err
	}
	bindingMsg := mh.Sum(nil)

	return bsk, bvk, bindingMsg, nil
}

// ExtractTransaction verifies a combined PCZT, encodes its canonical binary wire format,
// computes its deterministic TxID, and marks p as StateExtracted only upon full success.
func (e *MockEd25519Engine) ExtractTransaction(p *PCZT) (*FinalTransaction, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: pczt is nil", ErrInvalidTransaction)
	}
	if err := p.CanTransition(RoleExtractor, StateExtracted); err != nil {
		return nil, err
	}
	if err := p.ValidateStructure(); err != nil {
		return nil, err
	}
	if err := e.VerifyBindingSig(p); err != nil {
		return nil, err
	}

	rawBytes, err := encodeFinalTransaction(p.Version, p.ExpiryHeight, p.Fee, p.Actions, p.Sighash, p.BindingSig)
	if err != nil {
		return nil, err
	}

	actions := make([]Action, len(p.Actions))
	for i, a := range p.Actions {
		actions[i] = a.Clone()
	}

	tx := &FinalTransaction{
		Version:      p.Version,
		ExpiryHeight: p.ExpiryHeight,
		Fee:          p.Fee,
		Actions:      actions,
		Sighash:      cloneBytes(p.Sighash),
		BindingSig:   cloneBytes(p.BindingSig),
		RawBytes:     cloneBytes(rawBytes),
	}

	txID, err := e.ComputeTxID(tx)
	if err != nil {
		return nil, err
	}
	tx.TxID = txID

	if err := p.MarkExtracted(); err != nil {
		return nil, err
	}
	return tx.Clone(), nil
}

// ComputeTxID computes the deterministic lowercase 64-character hex SHA-256 identifier
// over tx's canonical binary consensus and witness encoding.
func (e *MockEd25519Engine) ComputeTxID(tx *FinalTransaction) (string, error) {
	if tx == nil {
		return "", fmt.Errorf("%w: transaction is nil", ErrInvalidTransaction)
	}
	if tx.Version != CurrentVersion {
		return "", fmt.Errorf("%w: %w: got %d, want %d", ErrInvalidTransaction, ErrInvalidVersion, tx.Version, CurrentVersion)
	}
	if len(tx.Actions) == 0 {
		return "", fmt.Errorf("%w: %w", ErrInvalidTransaction, ErrNoActions)
	}
	if len(tx.Sighash) != SighashSize {
		return "", fmt.Errorf("%w: %w: expected %d bytes, got %d", ErrInvalidTransaction, ErrInvalidSighash, SighashSize, len(tx.Sighash))
	}
	if len(tx.BindingSig) == 0 {
		return "", fmt.Errorf("%w: %w: binding signature is empty", ErrInvalidTransaction, ErrInvalidBindingSig)
	}

	canonicalRaw, err := encodeFinalTransaction(tx.Version, tx.ExpiryHeight, tx.Fee, tx.Actions, tx.Sighash, tx.BindingSig)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidTransaction, err)
	}
	if len(tx.RawBytes) > 0 && !bytes.Equal(tx.RawBytes, canonicalRaw) {
		return "", fmt.Errorf("%w: raw_bytes does not match canonical transaction encoding", ErrInvalidTransaction)
	}

	h := sha256.New()
	if err := writeStringLP(h, dstTxID); err != nil {
		return "", err
	}
	if err := writeBytesLP(h, canonicalRaw); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func encodeFinalTransaction(
	version uint32,
	expiryHeight uint64,
	fee uint64,
	actions []Action,
	sighash []byte,
	bindingSig []byte,
) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeStringLP(&buf, dstTx); err != nil {
		return nil, err
	}
	writeUint32(&buf, version)
	writeUint64(&buf, expiryHeight)
	writeUint64(&buf, fee)
	if err := writeSliceLen(&buf, len(actions)); err != nil {
		return nil, err
	}
	for i, a := range actions {
		if a.Index != i {
			return nil, fmt.Errorf("%w: action %d has index %d", ErrInvalidAction, i, a.Index)
		}
		if err := a.ValidateStructure(); err != nil {
			return nil, err
		}
		if err := writeCanonicalAction(&buf, a, true); err != nil {
			return nil, err
		}
	}
	if err := writeBytesLP(&buf, sighash); err != nil {
		return nil, err
	}
	if err := writeBytesLP(&buf, bindingSig); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonicalAction(w io.Writer, a Action, includeWitness bool) error {
	if a.Index < 0 || uint64(a.Index) > math.MaxUint32 {
		return fmt.Errorf("%w: invalid action index %d", ErrInvalidAction, a.Index)
	}
	writeUint32(w, uint32(a.Index))
	if err := writeCanonicalSpend(w, a.Spend, includeWitness); err != nil {
		return err
	}
	if err := writeCanonicalOutput(w, a.Output); err != nil {
		return err
	}
	return nil
}

func writeCanonicalSpend(w io.Writer, s *Spend, includeWitness bool) error {
	if s == nil {
		writeByte(w, 0x00)
		return nil
	}
	writeByte(w, 0x01)
	if err := writeStringLP(w, s.NoteID); err != nil {
		return err
	}
	if err := writeBytesLP(w, s.Nullifier); err != nil {
		return err
	}
	if err := writeStringLP(w, string(s.AssetID)); err != nil {
		return err
	}
	writeUint64(w, s.Amount)
	if err := writeBytesLP(w, s.OwnerPubKey); err != nil {
		return err
	}
	if includeWitness {
		if err := writeBytesLP(w, s.Proof); err != nil {
			return err
		}
		if err := writeBytesLP(w, s.Signature); err != nil {
			return err
		}
	}
	return nil
}

func writeCanonicalOutput(w io.Writer, o *Output) error {
	if o == nil {
		writeByte(w, 0x00)
		return nil
	}
	writeByte(w, 0x01)
	if err := writeStringLP(w, o.NoteID); err != nil {
		return err
	}
	if err := writeStringLP(w, o.RecipientAddress); err != nil {
		return err
	}
	if err := writeStringLP(w, string(o.AssetID)); err != nil {
		return err
	}
	writeUint64(w, o.Amount)
	if err := writeBytesLP(w, o.Memo); err != nil {
		return err
	}
	return nil
}

func writeByte(w io.Writer, b byte) {
	var buf [1]byte
	buf[0] = b
	_, _ = w.Write(buf[:])
}

func writeUint32(w io.Writer, v uint32) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	_, _ = w.Write(buf[:])
}

func writeUint64(w io.Writer, v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	_, _ = w.Write(buf[:])
}

func writeSliceLen(w io.Writer, n int) error {
	if n < 0 || uint64(n) > math.MaxUint32 {
		return fmt.Errorf("%w: length %d exceeds uint32", ErrInvalidTransaction, n)
	}
	writeUint32(w, uint32(n))
	return nil
}

func writeBytesLP(w io.Writer, b []byte) error {
	if err := writeSliceLen(w, len(b)); err != nil {
		return err
	}
	if len(b) > 0 {
		_, _ = w.Write(b)
	}
	return nil
}

func writeStringLP(w io.Writer, s string) error {
	if err := writeSliceLen(w, len(s)); err != nil {
		return err
	}
	if len(s) > 0 {
		_, _ = io.WriteString(w, s)
	}
	return nil
}
