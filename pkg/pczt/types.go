// Package pczt implements the Partially Constructed Zcash Transaction (ZIP 374)
// domain model with Zcash Shielded Assets (ZIP 226/227) support and strict
// role-based lifecycle enforcement.
package pczt

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

const (
	// CurrentVersion is the protocol version of the PCZT data model.
	CurrentVersion uint32 = 1

	// SighashSize is the exact byte length of a canonical PCZT signature hash.
	SighashSize = 32

	// AssetZEC identifies the native ZEC asset used for network transaction fees.
	AssetZEC AssetID = "ZEC"
)

// Sentinel errors returned across PCZT lifecycle, validation, and cryptographic operations.
var (
	ErrEmptyID                = errors.New("pczt: empty identifier")
	ErrInvalidVersion         = errors.New("pczt: unsupported version")
	ErrInvalidAssetID         = errors.New("pczt: invalid asset identifier")
	ErrInvalidAmount          = errors.New("pczt: invalid amount")
	ErrInvalidSpend           = errors.New("pczt: invalid spend")
	ErrInvalidOutput          = errors.New("pczt: invalid output")
	ErrInvalidAction          = errors.New("pczt: invalid action")
	ErrUnexpectedWitness      = errors.New("pczt: unexpected witness data before IO finalization")
	ErrInvalidState           = errors.New("pczt: invalid lifecycle state")
	ErrUnauthorizedRole       = errors.New("pczt: unauthorized role for state transition")
	ErrInvalidStateTransition = errors.New("pczt: invalid state transition")
	ErrIOAlreadyFinalized     = errors.New("pczt: IO is already finalized and immutable")
	ErrNoActions              = errors.New("pczt: no actions present")
	ErrNoSpends               = errors.New("pczt: no spends present")
	ErrNilEngine              = errors.New("pczt: nil crypto engine")
	ErrActionOutOfRange       = errors.New("pczt: action index out of range")
	ErrNoSpendInAction        = errors.New("pczt: action does not contain a spend")
	ErrAlreadySigned          = errors.New("pczt: spend is already proved or signed")
	ErrIncompleteSignatures   = errors.New("pczt: not all spends are proved and signed")
	ErrInvalidSighash         = errors.New("pczt: invalid sighash")
	ErrInvalidProof           = errors.New("pczt: invalid proof")
	ErrInvalidSignature       = errors.New("pczt: invalid signature")
	ErrInvalidBindingSig      = errors.New("pczt: invalid binding signature")
	ErrInvalidKey             = errors.New("pczt: invalid key")
	ErrInvalidTransaction     = errors.New("pczt: invalid transaction")
	ErrBalanceMismatch        = errors.New("pczt: asset value balance mismatch")
	ErrInsufficientFee        = errors.New("pczt: insufficient ZEC fee")
	ErrDuplicateNullifier     = errors.New("pczt: duplicate nullifier")
)

// AssetID identifies either native ZEC or a Zcash Shielded Asset (ZIP 226/227).
type AssetID string

// IsNativeZEC reports whether the asset is native ZEC.
func (a AssetID) IsNativeZEC() bool {
	return a == AssetZEC
}

// Validate checks that the AssetID is neither empty nor whitespace-only.
func (a AssetID) Validate() error {
	if strings.TrimSpace(string(a)) == "" {
		return ErrInvalidAssetID
	}
	return nil
}

// Role represents a ZIP 374 PCZT participant role.
type Role string

const (
	RoleCreator     Role = "Creator"
	RoleConstructor Role = "Constructor"
	RoleIOFinalizer Role = "IOFinalizer"
	RoleProver      Role = "Prover"
	RoleSigner      Role = "Signer"
	RoleCombiner    Role = "Combiner"
	RoleExtractor   Role = "Extractor"
)

// IsValid reports whether r is one of the 7 defined ZIP 374 roles.
func (r Role) IsValid() bool {
	switch r {
	case RoleCreator, RoleConstructor, RoleIOFinalizer, RoleProver, RoleSigner, RoleCombiner, RoleExtractor:
		return true
	default:
		return false
	}
}

// State represents the lifecycle stage of a PCZT.
type State string

const (
	StateCreated         State = "Created"
	StateConstructing    State = "Constructing"
	StateIOFinalized     State = "IOFinalized"
	StatePartiallySigned State = "PartiallySigned"
	StateFullySigned     State = "FullySigned"
	StateCombined        State = "Combined"
	StateExtracted       State = "Extracted"
)

// IsValid reports whether s is one of the defined PCZT lifecycle states.
func (s State) IsValid() bool {
	switch s {
	case StateCreated, StateConstructing, StateIOFinalized, StatePartiallySigned, StateFullySigned, StateCombined, StateExtracted:
		return true
	default:
		return false
	}
}

// IsIOFrozen reports whether inputs, outputs, and fees are immutable in state s.
func (s State) IsIOFrozen() bool {
	switch s {
	case StateIOFinalized, StatePartiallySigned, StateFullySigned, StateCombined, StateExtracted:
		return true
	default:
		return false
	}
}

type stateEdge struct {
	from State
	to   State
}

var allowedTransitions = map[stateEdge][]Role{
	{from: StateCreated, to: StateConstructing}:            {RoleConstructor},
	{from: StateConstructing, to: StateConstructing}:       {RoleConstructor},
	{from: StateConstructing, to: StateIOFinalized}:        {RoleIOFinalizer},
	{from: StateIOFinalized, to: StatePartiallySigned}:     {RoleProver, RoleSigner},
	{from: StateIOFinalized, to: StateFullySigned}:         {RoleProver, RoleSigner},
	{from: StatePartiallySigned, to: StatePartiallySigned}: {RoleProver, RoleSigner},
	{from: StatePartiallySigned, to: StateFullySigned}:     {RoleProver, RoleSigner},
	{from: StateFullySigned, to: StateCombined}:            {RoleCombiner},
	{from: StateCombined, to: StateExtracted}:              {RoleExtractor},
}

// KeyPair holds opaque spend-authorizing public and private key material as raw bytes.
// Key representations are decoupled from any concrete cryptographic implementation.
type KeyPair struct {
	PublicKey  []byte `json:"public_key"`
	PrivateKey []byte `json:"private_key,omitempty"`
}

// Clone returns a deep copy of the KeyPair.
func (k KeyPair) Clone() KeyPair {
	return KeyPair{
		PublicKey:  cloneBytes(k.PublicKey),
		PrivateKey: cloneBytes(k.PrivateKey),
	}
}

// Spend describes a shielded note being consumed in a PCZT action.
// Proof and Signature are the canonical per-spend witness fields.
type Spend struct {
	NoteID      string  `json:"note_id"`
	Nullifier   []byte  `json:"nullifier"`
	AssetID     AssetID `json:"asset_id"`
	Amount      uint64  `json:"amount"`
	OwnerPubKey []byte  `json:"owner_pub_key"`
	Proof       []byte  `json:"proof,omitempty"`
	Signature   []byte  `json:"signature,omitempty"`
}

// ValidateStructure verifies all required structural fields of a Spend.
func (s *Spend) ValidateStructure() error {
	if s == nil {
		return fmt.Errorf("%w: spend is nil", ErrInvalidSpend)
	}
	if strings.TrimSpace(s.NoteID) == "" {
		return fmt.Errorf("%w: note_id is empty", ErrInvalidSpend)
	}
	if len(s.Nullifier) == 0 {
		return fmt.Errorf("%w: nullifier is empty", ErrInvalidSpend)
	}
	if err := s.AssetID.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSpend, err)
	}
	if s.Amount == 0 {
		return fmt.Errorf("%w: %w: spend amount must be greater than zero", ErrInvalidSpend, ErrInvalidAmount)
	}
	if len(s.OwnerPubKey) == 0 {
		return fmt.Errorf("%w: owner_pub_key is empty", ErrInvalidSpend)
	}
	return nil
}

// IsProved reports whether the spend carries a non-empty proof.
func (s *Spend) IsProved() bool {
	return s != nil && len(s.Proof) > 0
}

// IsSigned reports whether the spend carries a non-empty authorization signature.
func (s *Spend) IsSigned() bool {
	return s != nil && len(s.Signature) > 0
}

// Clone returns a deep copy of the Spend, or nil if the receiver is nil.
func (s *Spend) Clone() *Spend {
	if s == nil {
		return nil
	}
	return &Spend{
		NoteID:      s.NoteID,
		Nullifier:   cloneBytes(s.Nullifier),
		AssetID:     s.AssetID,
		Amount:      s.Amount,
		OwnerPubKey: cloneBytes(s.OwnerPubKey),
		Proof:       cloneBytes(s.Proof),
		Signature:   cloneBytes(s.Signature),
	}
}

// Output describes a shielded note being created in a PCZT action.
type Output struct {
	NoteID           string  `json:"note_id,omitempty"`
	RecipientAddress string  `json:"recipient_address"`
	AssetID          AssetID `json:"asset_id"`
	Amount           uint64  `json:"amount"`
	Memo             []byte  `json:"memo,omitempty"`
}

// ValidateStructure verifies all required structural fields of an Output.
func (o *Output) ValidateStructure() error {
	if o == nil {
		return fmt.Errorf("%w: output is nil", ErrInvalidOutput)
	}
	if strings.TrimSpace(o.RecipientAddress) == "" {
		return fmt.Errorf("%w: recipient_address is empty", ErrInvalidOutput)
	}
	if err := o.AssetID.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidOutput, err)
	}
	if o.Amount == 0 {
		return fmt.Errorf("%w: %w: output amount must be greater than zero", ErrInvalidOutput, ErrInvalidAmount)
	}
	return nil
}

// Clone returns a deep copy of the Output, or nil if the receiver is nil.
func (o *Output) Clone() *Output {
	if o == nil {
		return nil
	}
	return &Output{
		NoteID:           o.NoteID,
		RecipientAddress: o.RecipientAddress,
		AssetID:          o.AssetID,
		Amount:           o.Amount,
		Memo:             cloneBytes(o.Memo),
	}
}

// Action pairs an optional Spend and an optional Output within a PCZT.
// At least one of Spend or Output must be non-nil.
type Action struct {
	Index  int     `json:"index"`
	Spend  *Spend  `json:"spend,omitempty"`
	Output *Output `json:"output,omitempty"`
}

// ValidateStructure verifies that the Action contains at least a Spend or an Output,
// and that each present component is structurally valid.
func (a Action) ValidateStructure() error {
	if a.Spend == nil && a.Output == nil {
		return fmt.Errorf("%w: action must contain at least a spend or an output", ErrInvalidAction)
	}
	if a.Spend != nil {
		if err := a.Spend.ValidateStructure(); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidAction, err)
		}
	}
	if a.Output != nil {
		if err := a.Output.ValidateStructure(); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidAction, err)
		}
	}
	return nil
}

// Clone returns a deep copy of the Action.
func (a Action) Clone() Action {
	return Action{
		Index:  a.Index,
		Spend:  a.Spend.Clone(),
		Output: a.Output.Clone(),
	}
}

// PCZT represents a Partially Constructed Zcash Transaction (ZIP 374) carrying
// shielded ZSA and ZEC actions through a strict role-based lifecycle.
type PCZT struct {
	ID           string   `json:"id"`
	Version      uint32   `json:"version"`
	State        State    `json:"state"`
	ExpiryHeight uint64   `json:"expiry_height"`
	Fee          uint64   `json:"fee"`
	Actions      []Action `json:"actions"`
	Sighash      []byte   `json:"sighash,omitempty"`
	BindingSig   []byte   `json:"binding_sig,omitempty"`
}

// NewPCZT acts as the ZIP 374 Creator role, initializing a new PCZT in StateCreated.
func NewPCZT(id string, expiryHeight uint64) (*PCZT, error) {
	if strings.TrimSpace(id) == "" {
		return nil, ErrEmptyID
	}
	return &PCZT{
		ID:           id,
		Version:      CurrentVersion,
		State:        StateCreated,
		ExpiryHeight: expiryHeight,
		Actions:      make([]Action, 0),
	}, nil
}

// ValidateStructure verifies all structural and state-consistency invariants of a PCZT,
// including untrusted JSON-decoded instances that bypassed NewPCZT or AddAction.
func (p *PCZT) ValidateStructure() error {
	if p == nil {
		return fmt.Errorf("%w: %w: pczt is nil", ErrInvalidTransaction, ErrInvalidState)
	}
	if strings.TrimSpace(p.ID) == "" {
		return ErrEmptyID
	}
	if p.Version != CurrentVersion {
		return fmt.Errorf("%w: got %d, want %d", ErrInvalidVersion, p.Version, CurrentVersion)
	}
	if !p.State.IsValid() {
		return fmt.Errorf("%w: %q", ErrInvalidState, p.State)
	}

	seenNullifiers := make(map[string]struct{})
	for i, a := range p.Actions {
		if a.Index != i {
			return fmt.Errorf("%w: action %d has index %d", ErrInvalidAction, i, a.Index)
		}
		if err := a.ValidateStructure(); err != nil {
			return err
		}
		if a.Spend != nil {
			nfKey := string(a.Spend.Nullifier)
			if _, exists := seenNullifiers[nfKey]; exists {
				return fmt.Errorf("%w: duplicate nullifier in action %d", ErrDuplicateNullifier, i)
			}
			seenNullifiers[nfKey] = struct{}{}
		}
	}

	if !p.State.IsIOFrozen() {
		if len(p.Sighash) > 0 {
			return fmt.Errorf("%w: sighash present before IO finalization", ErrUnexpectedWitness)
		}
		if len(p.BindingSig) > 0 {
			return fmt.Errorf("%w: binding signature present before IO finalization", ErrUnexpectedWitness)
		}
		for i, a := range p.Actions {
			if a.Spend != nil && (a.Spend.IsProved() || a.Spend.IsSigned()) {
				return fmt.Errorf("%w: spend witness present in action %d before IO finalization", ErrUnexpectedWitness, i)
			}
		}
		return nil
	}

	if len(p.Actions) == 0 {
		return ErrNoActions
	}
	if p.SpendCount() == 0 {
		return ErrNoSpends
	}
	if len(p.Sighash) != SighashSize {
		return fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidSighash, SighashSize, len(p.Sighash))
	}

	switch p.State {
	case StateFullySigned, StateCombined, StateExtracted:
		if !p.AllSpendsSigned() {
			return ErrIncompleteSignatures
		}
	}

	switch p.State {
	case StateCombined, StateExtracted:
		if len(p.BindingSig) == 0 {
			return fmt.Errorf("%w: binding signature is empty", ErrInvalidBindingSig)
		}
	}

	return nil
}

// CanTransition checks whether role is permitted to move the PCZT from its current
// state to next according to the ZIP 374 lifecycle state machine.
func (p *PCZT) CanTransition(role Role, next State) error {
	if p == nil || !p.State.IsValid() {
		var cur State
		if p != nil {
			cur = p.State
		}
		return fmt.Errorf("%w: current state %q", ErrInvalidState, cur)
	}
	if !next.IsValid() {
		return fmt.Errorf("%w: target state %q", ErrInvalidState, next)
	}
	if !role.IsValid() {
		return fmt.Errorf("%w: unknown role %q", ErrUnauthorizedRole, role)
	}

	roles, ok := allowedTransitions[stateEdge{from: p.State, to: next}]
	if !ok {
		return fmt.Errorf("%w: %s -> %s", ErrInvalidStateTransition, p.State, next)
	}
	for _, allowed := range roles {
		if allowed == role {
			return nil
		}
	}
	return fmt.Errorf("%w: role %s cannot perform %s -> %s", ErrUnauthorizedRole, role, p.State, next)
}

// AddAction executes the ZIP 374 Constructor role, appending a validated deep copy of
// action to the PCZT. Allowed only before IO finalization (StateCreated or StateConstructing).
func (p *PCZT) AddAction(action Action) error {
	if p == nil || !p.State.IsValid() {
		return ErrInvalidState
	}
	if p.State.IsIOFrozen() {
		return fmt.Errorf("%w: cannot add action in state %s", ErrIOAlreadyFinalized, p.State)
	}
	if err := p.CanTransition(RoleConstructor, StateConstructing); err != nil {
		return err
	}
	if err := action.ValidateStructure(); err != nil {
		return err
	}
	if action.Spend != nil && (action.Spend.IsProved() || action.Spend.IsSigned()) {
		return fmt.Errorf("%w: spend proof or signature present before IO finalization", ErrUnexpectedWitness)
	}
	if action.Spend != nil {
		for i, existing := range p.Actions {
			if existing.Spend != nil && bytes.Equal(existing.Spend.Nullifier, action.Spend.Nullifier) {
				return fmt.Errorf("%w: matches spend in action %d", ErrDuplicateNullifier, i)
			}
		}
	}

	cloned := action.Clone()
	cloned.Index = len(p.Actions)
	p.Actions = append(p.Actions, cloned)
	p.State = StateConstructing
	return nil
}

// FinalizeIO executes the ZIP 374 IOFinalizer role, computing the canonical sighash
// over a candidate copy with the specified fee via engine, and atomically locking
// all actions, fee, and sighash while moving the PCZT to StateIOFinalized.
// On any error, the receiver is left unmodified.
func (p *PCZT) FinalizeIO(fee uint64, engine CryptoEngine) error {
	if p == nil || !p.State.IsValid() {
		return ErrInvalidState
	}
	if p.State.IsIOFrozen() {
		return fmt.Errorf("%w: %w: state is %s", ErrIOAlreadyFinalized, ErrInvalidStateTransition, p.State)
	}
	if err := p.CanTransition(RoleIOFinalizer, StateIOFinalized); err != nil {
		return err
	}
	if engine == nil {
		return ErrNilEngine
	}
	if len(p.Actions) == 0 {
		return ErrNoActions
	}
	if p.SpendCount() == 0 {
		return ErrNoSpends
	}
	if err := p.ValidateStructure(); err != nil {
		return err
	}

	candidate := p.Clone()
	candidate.Fee = fee
	sighash, err := engine.ComputeSighash(candidate)
	if err != nil {
		return err
	}
	if len(sighash) != SighashSize {
		return fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidSighash, SighashSize, len(sighash))
	}

	p.Fee = fee
	p.Sighash = cloneBytes(sighash)
	p.State = StateIOFinalized
	return nil
}

// AttachSpendAuth executes the ZIP 374 Prover/Signer roles for the spend at actionIndex.
// Allowed only in StateIOFinalized or StatePartiallySigned. Transitions to StateFullySigned
// once every spend has both proof and signature, otherwise StatePartiallySigned.
func (p *PCZT) AttachSpendAuth(actionIndex int, proof []byte, signature []byte) error {
	if p == nil || !p.State.IsValid() {
		return ErrInvalidState
	}
	if err := p.CanTransition(RoleSigner, StatePartiallySigned); err != nil {
		return err
	}
	if err := p.ValidateStructure(); err != nil {
		return err
	}
	if actionIndex < 0 || actionIndex >= len(p.Actions) {
		return fmt.Errorf("%w: index %d out of [0, %d)", ErrActionOutOfRange, actionIndex, len(p.Actions))
	}
	spend := p.Actions[actionIndex].Spend
	if spend == nil {
		return fmt.Errorf("%w: action %d", ErrNoSpendInAction, actionIndex)
	}
	if len(proof) == 0 {
		return fmt.Errorf("%w: proof is empty", ErrInvalidProof)
	}
	if len(signature) == 0 {
		return fmt.Errorf("%w: signature is empty", ErrInvalidSignature)
	}
	if spend.IsSigned() || spend.IsProved() {
		return fmt.Errorf("%w: action %d", ErrAlreadySigned, actionIndex)
	}

	spend.Proof = cloneBytes(proof)
	spend.Signature = cloneBytes(signature)

	if p.AllSpendsSigned() {
		p.State = StateFullySigned
	} else {
		p.State = StatePartiallySigned
	}
	return nil
}

// AttachBindingSig executes the ZIP 374 Combiner role, attaching the transaction-wide
// binding signature once all spends are proved and signed, and moving to StateCombined.
func (p *PCZT) AttachBindingSig(bindingSig []byte) error {
	if p == nil || !p.State.IsValid() {
		return ErrInvalidState
	}
	if err := p.CanTransition(RoleCombiner, StateCombined); err != nil {
		return err
	}
	if err := p.ValidateStructure(); err != nil {
		return err
	}
	if !p.AllSpendsSigned() {
		return ErrIncompleteSignatures
	}
	if len(bindingSig) == 0 {
		return fmt.Errorf("%w: binding signature is empty", ErrInvalidBindingSig)
	}

	p.BindingSig = cloneBytes(bindingSig)
	p.State = StateCombined
	return nil
}

// MarkExtracted executes the ZIP 374 Extractor role, verifying structural invariants,
// sighash, and binding signature, and moving the PCZT to its terminal StateExtracted.
func (p *PCZT) MarkExtracted() error {
	if p == nil || !p.State.IsValid() {
		return ErrInvalidState
	}
	if err := p.CanTransition(RoleExtractor, StateExtracted); err != nil {
		return err
	}
	if err := p.ValidateStructure(); err != nil {
		return err
	}

	p.State = StateExtracted
	return nil
}

// SpendCount returns the total number of non-nil spends across all actions.
func (p *PCZT) SpendCount() int {
	if p == nil {
		return 0
	}
	count := 0
	for _, a := range p.Actions {
		if a.Spend != nil {
			count++
		}
	}
	return count
}

// OutputCount returns the total number of non-nil outputs across all actions.
func (p *PCZT) OutputCount() int {
	if p == nil {
		return 0
	}
	count := 0
	for _, a := range p.Actions {
		if a.Output != nil {
			count++
		}
	}
	return count
}

// AllSpendsSigned reports whether there is at least one spend and every spend
// carries both a non-empty proof and a non-empty signature.
func (p *PCZT) AllSpendsSigned() bool {
	if p == nil {
		return false
	}
	spends := 0
	for _, a := range p.Actions {
		if a.Spend == nil {
			continue
		}
		spends++
		if !a.Spend.IsProved() || !a.Spend.IsSigned() {
			return false
		}
	}
	return spends > 0
}

// Clone returns a complete deep copy of the PCZT, or nil if the receiver is nil.
func (p *PCZT) Clone() *PCZT {
	if p == nil {
		return nil
	}
	actions := make([]Action, len(p.Actions))
	for i, a := range p.Actions {
		actions[i] = a.Clone()
	}
	return &PCZT{
		ID:           p.ID,
		Version:      p.Version,
		State:        p.State,
		ExpiryHeight: p.ExpiryHeight,
		Fee:          p.Fee,
		Actions:      actions,
		Sighash:      cloneBytes(p.Sighash),
		BindingSig:   cloneBytes(p.BindingSig),
	}
}

// StructuralEqual reports whether p and other have identical immutable transaction
// structure (Version, ExpiryHeight, Fee, and every action's Index, Spend structural
// fields, and Output structural fields). It intentionally ignores ID, State, Sighash,
// BindingSig, Proof, and Signature fields.
func (p *PCZT) StructuralEqual(other *PCZT) bool {
	if p == nil && other == nil {
		return true
	}
	if p == nil || other == nil {
		return false
	}
	if p.Version != other.Version ||
		p.ExpiryHeight != other.ExpiryHeight ||
		p.Fee != other.Fee ||
		len(p.Actions) != len(other.Actions) {
		return false
	}
	for i := range p.Actions {
		a, b := p.Actions[i], other.Actions[i]
		if a.Index != b.Index {
			return false
		}
		if !spendStructuralEqual(a.Spend, b.Spend) {
			return false
		}
		if !outputStructuralEqual(a.Output, b.Output) {
			return false
		}
	}
	return true
}

func spendStructuralEqual(a, b *Spend) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.NoteID == b.NoteID &&
		bytes.Equal(a.Nullifier, b.Nullifier) &&
		a.AssetID == b.AssetID &&
		a.Amount == b.Amount &&
		bytes.Equal(a.OwnerPubKey, b.OwnerPubKey)
}

func outputStructuralEqual(a, b *Output) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.NoteID == b.NoteID &&
		a.RecipientAddress == b.RecipientAddress &&
		a.AssetID == b.AssetID &&
		a.Amount == b.Amount &&
		bytes.Equal(a.Memo, b.Memo)
}

// FinalTransaction is a broadcast-ready extracted transaction produced by the
// ZIP 374 Extractor role.
type FinalTransaction struct {
	TxID         string   `json:"tx_id"`
	Version      uint32   `json:"version"`
	ExpiryHeight uint64   `json:"expiry_height"`
	Fee          uint64   `json:"fee"`
	Actions      []Action `json:"actions"`
	Sighash      []byte   `json:"sighash"`
	BindingSig   []byte   `json:"binding_sig"`
	RawBytes     []byte   `json:"raw_bytes,omitempty"`
}

// Clone returns a complete deep copy of the FinalTransaction, or nil if the receiver is nil.
func (tx *FinalTransaction) Clone() *FinalTransaction {
	if tx == nil {
		return nil
	}
	actions := make([]Action, len(tx.Actions))
	for i, a := range tx.Actions {
		actions[i] = a.Clone()
	}
	return &FinalTransaction{
		TxID:         tx.TxID,
		Version:      tx.Version,
		ExpiryHeight: tx.ExpiryHeight,
		Fee:          tx.Fee,
		Actions:      actions,
		Sighash:      cloneBytes(tx.Sighash),
		BindingSig:   cloneBytes(tx.BindingSig),
		RawBytes:     cloneBytes(tx.RawBytes),
	}
}

// ToPCZT converts the FinalTransaction into a deep-cloned PCZT in StateCombined
// so CryptoEngine implementations and validators can verify it uniformly.
func (tx *FinalTransaction) ToPCZT() *PCZT {
	if tx == nil {
		return nil
	}
	actions := make([]Action, len(tx.Actions))
	for i, a := range tx.Actions {
		actions[i] = a.Clone()
	}
	return &PCZT{
		ID:           tx.TxID,
		Version:      tx.Version,
		State:        StateCombined,
		ExpiryHeight: tx.ExpiryHeight,
		Fee:          tx.Fee,
		Actions:      actions,
		Sighash:      cloneBytes(tx.Sighash),
		BindingSig:   cloneBytes(tx.BindingSig),
	}
}

func cloneBytes(src []byte) []byte {
	if src == nil {
		return nil
	}
	dst := make([]byte, len(src))
	copy(dst, src)
	return dst
}
