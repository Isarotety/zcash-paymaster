package pczt_test

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sync"
	"testing"

	"zcash-paymaster/pkg/pczt"
)

// Compile-time assertion that stubCryptoEngine satisfies pczt.CryptoEngine.
var _ pczt.CryptoEngine = (*stubCryptoEngine)(nil)

// stubCryptoEngine is a deterministic, crypto-free test double exercising the
// full pczt.CryptoEngine interface contract.
type stubCryptoEngine struct {
	computeSighashFn func(p *pczt.PCZT) ([]byte, error)
	lastCandidate    *pczt.PCZT
	lastReturnedHash []byte
}

func (s *stubCryptoEngine) GenerateKeyPair() (pczt.KeyPair, error) {
	return pczt.KeyPair{
		PublicKey:  []byte("stub-pub-key-32-bytes-0000000001"),
		PrivateKey: []byte("stub-prv-key-32-bytes-0000000001"),
	}, nil
}

func (s *stubCryptoEngine) ComputeSighash(p *pczt.PCZT) ([]byte, error) {
	s.lastCandidate = p.Clone()
	if s.computeSighashFn != nil {
		h, err := s.computeSighashFn(p)
		s.lastReturnedHash = h
		return h, err
	}
	h := make([]byte, pczt.SighashSize)
	binary.BigEndian.PutUint32(h[0:4], p.Version)
	binary.BigEndian.PutUint64(h[4:12], p.ExpiryHeight)
	binary.BigEndian.PutUint64(h[12:20], p.Fee)
	binary.BigEndian.PutUint32(h[20:24], uint32(len(p.Actions)))
	copy(h[24:32], []byte("STUBHASH"))
	s.lastReturnedHash = h
	return h, nil
}

func (s *stubCryptoEngine) GenerateProof(sighash []byte, action pczt.Action) ([]byte, error) {
	if len(sighash) != pczt.SighashSize {
		return nil, pczt.ErrInvalidSighash
	}
	if action.Spend == nil {
		return nil, pczt.ErrNoSpendInAction
	}
	proof := append([]byte(fmt.Sprintf("proof:%d:", action.Index)), sighash...)
	return proof, nil
}

func (s *stubCryptoEngine) VerifyProof(sighash []byte, action pczt.Action, proof []byte) error {
	expected, err := s.GenerateProof(sighash, action)
	if err != nil {
		return err
	}
	if !bytes.Equal(expected, proof) {
		return pczt.ErrInvalidProof
	}
	return nil
}

func (s *stubCryptoEngine) Sign(privKey []byte, sighash []byte) ([]byte, error) {
	if len(privKey) == 0 {
		return nil, pczt.ErrInvalidKey
	}
	if len(sighash) != pczt.SighashSize {
		return nil, pczt.ErrInvalidSighash
	}
	sig := append([]byte("sig:"), privKey...)
	sig = append(sig, sighash...)
	return sig, nil
}

func (s *stubCryptoEngine) VerifySignature(pubKey []byte, sighash []byte, sig []byte) error {
	if len(pubKey) == 0 {
		return pczt.ErrInvalidKey
	}
	if len(sighash) != pczt.SighashSize {
		return pczt.ErrInvalidSighash
	}
	if !bytes.HasPrefix(sig, []byte("sig:")) || !bytes.HasSuffix(sig, sighash) {
		return pczt.ErrInvalidSignature
	}
	return nil
}

func (s *stubCryptoEngine) ComputeBindingSig(p *pczt.PCZT) ([]byte, error) {
	if err := p.ValidateStructure(); err != nil {
		return nil, err
	}
	if !p.AllSpendsSigned() {
		return nil, pczt.ErrIncompleteSignatures
	}
	bsig := append([]byte("bindsig:"), p.Sighash...)
	return bsig, nil
}

func (s *stubCryptoEngine) VerifyBindingSig(p *pczt.PCZT) error {
	expected, err := s.ComputeBindingSig(p)
	if err != nil {
		return err
	}
	if !bytes.Equal(expected, p.BindingSig) {
		return pczt.ErrInvalidBindingSig
	}
	return nil
}

func (s *stubCryptoEngine) ExtractTransaction(p *pczt.PCZT) (*pczt.FinalTransaction, error) {
	if err := s.VerifyBindingSig(p); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	tx := &pczt.FinalTransaction{
		TxID:         "tx-" + p.ID,
		Version:      p.Version,
		ExpiryHeight: p.ExpiryHeight,
		Fee:          p.Fee,
		Actions:      p.Clone().Actions,
		Sighash:      append([]byte(nil), p.Sighash...),
		BindingSig:   append([]byte(nil), p.BindingSig...),
		RawBytes:     raw,
	}
	if err := p.MarkExtracted(); err != nil {
		return nil, err
	}
	return tx, nil
}

func (s *stubCryptoEngine) ComputeTxID(tx *pczt.FinalTransaction) (string, error) {
	if tx == nil {
		return "", pczt.ErrInvalidTransaction
	}
	return "tx-" + tx.TxID, nil
}

// --- Test Fixtures ---

const assetUSDC pczt.AssetID = "ZSA:USDC"

func newValidZSASpend(id string, nfByte byte, amount uint64) *pczt.Spend {
	return &pczt.Spend{
		NoteID:      id,
		Nullifier:   []byte{nfByte, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07},
		AssetID:     assetUSDC,
		Amount:      amount,
		OwnerPubKey: []byte{0xaa, nfByte, 0xbb, 0xcc},
	}
}

func newValidZECSpend(id string, nfByte byte, amount uint64) *pczt.Spend {
	return &pczt.Spend{
		NoteID:      id,
		Nullifier:   []byte{nfByte, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77},
		AssetID:     pczt.AssetZEC,
		Amount:      amount,
		OwnerPubKey: []byte{0xdd, nfByte, 0xee, 0xff},
	}
}

func newValidOutput(id, recipient string, asset pczt.AssetID, amount uint64, memo []byte) *pczt.Output {
	return &pczt.Output{
		NoteID:           id,
		RecipientAddress: recipient,
		AssetID:          asset,
		Amount:           amount,
		Memo:             memo,
	}
}

// buildGaslessConstructingPCZT creates a valid Constructing PCZT with:
//   - Action 0: Client ZSA spend (1000 USDC) + Recipient output (950 USDC)
//   - Action 1: Output-only relayer fee output (50 USDC)
//   - Action 2: Relayer ZEC spend (100000 ZEC) + Relayer change output (90000 ZEC)
func buildGaslessConstructingPCZT(t *testing.T) *pczt.PCZT {
	t.Helper()
	p, err := pczt.NewPCZT("pczt-gasless-001", 2_500_000)
	if err != nil {
		t.Fatalf("NewPCZT failed: %v", err)
	}
	actions := []pczt.Action{
		{
			Spend:  newValidZSASpend("zsa-note-1", 0x10, 1000),
			Output: newValidOutput("zsa-out-recipient", "u1recipient", assetUSDC, 950, []byte("invoice-42")),
		},
		{
			Output: newValidOutput("zsa-out-relayer-fee", "u1relayer", assetUSDC, 50, []byte("paymaster-fee")),
		},
		{
			Spend:  newValidZECSpend("zec-note-relayer", 0x20, 100_000),
			Output: newValidOutput("zec-out-change", "u1relayer", pczt.AssetZEC, 90_000, nil),
		},
	}
	for i, act := range actions {
		if err := p.AddAction(act); err != nil {
			t.Fatalf("AddAction(%d) failed: %v", i, err)
		}
	}
	return p
}

// buildPCZTAtState deterministically advances a gasless PCZT to the requested target state.
func buildPCZTAtState(t *testing.T, target pczt.State) (*pczt.PCZT, *stubCryptoEngine) {
	t.Helper()
	eng := &stubCryptoEngine{}

	if target == pczt.StateCreated {
		p, err := pczt.NewPCZT("pczt-created", 2_500_000)
		if err != nil {
			t.Fatalf("NewPCZT: %v", err)
		}
		return p, eng
	}

	p := buildGaslessConstructingPCZT(t)
	if target == pczt.StateConstructing {
		return p, eng
	}

	if err := p.FinalizeIO(10_000, eng); err != nil {
		t.Fatalf("FinalizeIO: %v", err)
	}
	if target == pczt.StateIOFinalized {
		return p, eng
	}

	proof0, err := eng.GenerateProof(p.Sighash, p.Actions[0])
	if err != nil {
		t.Fatalf("GenerateProof(0): %v", err)
	}
	sig0, err := eng.Sign([]byte("client-priv"), p.Sighash)
	if err != nil {
		t.Fatalf("Sign(0): %v", err)
	}
	if err := p.AttachSpendAuth(0, proof0, sig0); err != nil {
		t.Fatalf("AttachSpendAuth(0): %v", err)
	}
	if target == pczt.StatePartiallySigned {
		return p, eng
	}

	proof2, err := eng.GenerateProof(p.Sighash, p.Actions[2])
	if err != nil {
		t.Fatalf("GenerateProof(2): %v", err)
	}
	sig2, err := eng.Sign([]byte("relayer-priv"), p.Sighash)
	if err != nil {
		t.Fatalf("Sign(2): %v", err)
	}
	if err := p.AttachSpendAuth(2, proof2, sig2); err != nil {
		t.Fatalf("AttachSpendAuth(2): %v", err)
	}
	if target == pczt.StateFullySigned {
		return p, eng
	}

	bsig, err := eng.ComputeBindingSig(p)
	if err != nil {
		t.Fatalf("ComputeBindingSig: %v", err)
	}
	if err := p.AttachBindingSig(bsig); err != nil {
		t.Fatalf("AttachBindingSig: %v", err)
	}
	if target == pczt.StateCombined {
		return p, eng
	}

	if err := p.MarkExtracted(); err != nil {
		t.Fatalf("MarkExtracted: %v", err)
	}
	if target == pczt.StateExtracted {
		return p, eng
	}

	t.Fatalf("unsupported target state in helper: %q", target)
	return nil, nil
}

// --- 1. Full Happy-Path ZIP 374 Gasless ZSA Lifecycle ---

func TestFullZIP374GaslessZSALifecycle(t *testing.T) {
	eng := &stubCryptoEngine{}

	// Verify key generation & AssetID helpers.
	kp, err := eng.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	if len(kp.PublicKey) == 0 || len(kp.PrivateKey) == 0 {
		t.Fatal("expected non-empty key pair bytes")
	}
	if !pczt.AssetZEC.IsNativeZEC() {
		t.Fatal("AssetZEC.IsNativeZEC() must be true")
	}
	if assetUSDC.IsNativeZEC() {
		t.Fatal("ZSA asset must not report IsNativeZEC() == true")
	}

	// Step 1: Creator creates PCZT.
	p, err := pczt.NewPCZT("pczt-gasless-e2e", 2_600_000)
	if err != nil {
		t.Fatalf("NewPCZT failed: %v", err)
	}
	if p.State != pczt.StateCreated {
		t.Fatalf("got state %s, want %s", p.State, pczt.StateCreated)
	}
	if p.Version != pczt.CurrentVersion {
		t.Fatalf("got version %d, want %d", p.Version, pczt.CurrentVersion)
	}
	if p.SpendCount() != 0 || p.OutputCount() != 0 || p.AllSpendsSigned() {
		t.Fatalf("unexpected initial counts: spends=%d outputs=%d allSigned=%v",
			p.SpendCount(), p.OutputCount(), p.AllSpendsSigned())
	}
	if err := p.ValidateStructure(); err != nil {
		t.Fatalf("Created PCZT ValidateStructure failed: %v", err)
	}

	// Step 2: Client (Constructor) adds ZSA spend + recipient output, then relayer fee output.
	if err := p.AddAction(pczt.Action{
		Index:  999, // caller-supplied index must be overwritten sequentially
		Spend:  newValidZSASpend("client-usdc-1", 0x01, 1000),
		Output: newValidOutput("recipient-usdc", "u1alice", assetUSDC, 950, []byte("payment")),
	}); err != nil {
		t.Fatalf("AddAction(0) failed: %v", err)
	}
	if p.State != pczt.StateConstructing {
		t.Fatalf("got state %s, want %s", p.State, pczt.StateConstructing)
	}
	if p.Actions[0].Index != 0 {
		t.Fatalf("expected action 0 index to be normalized to 0, got %d", p.Actions[0].Index)
	}

	if err := p.AddAction(pczt.Action{
		Output: newValidOutput("relayer-fee-usdc", "u1relayer", assetUSDC, 50, []byte("gasless-fee")),
	}); err != nil {
		t.Fatalf("AddAction(1) failed: %v", err)
	}

	// Step 3: Relayer (Constructor) adds ZEC spend + ZEC change output.
	if err := p.AddAction(pczt.Action{
		Spend:  newValidZECSpend("relayer-zec-1", 0x02, 100_000),
		Output: newValidOutput("relayer-zec-change", "u1relayer", pczt.AssetZEC, 90_000, nil),
	}); err != nil {
		t.Fatalf("AddAction(2) failed: %v", err)
	}
	if p.SpendCount() != 2 || p.OutputCount() != 3 {
		t.Fatalf("got spends=%d outputs=%d, want 2 and 3", p.SpendCount(), p.OutputCount())
	}
	if err := p.ValidateStructure(); err != nil {
		t.Fatalf("Constructing PCZT ValidateStructure failed: %v", err)
	}

	// Step 4: Relayer (IOFinalizer) locks IO and computes sighash.
	const fee uint64 = 10_000
	if err := p.FinalizeIO(fee, eng); err != nil {
		t.Fatalf("FinalizeIO failed: %v", err)
	}
	if p.State != pczt.StateIOFinalized {
		t.Fatalf("got state %s, want %s", p.State, pczt.StateIOFinalized)
	}
	if p.Fee != fee {
		t.Fatalf("got fee %d, want %d", p.Fee, fee)
	}
	if len(p.Sighash) != pczt.SighashSize {
		t.Fatalf("got sighash len %d, want %d", len(p.Sighash), pczt.SighashSize)
	}
	if !p.State.IsIOFrozen() {
		t.Fatal("StateIOFinalized must report IsIOFrozen() == true")
	}

	// Step 5: Client (Prover/Signer) signs ZSA spend (Action 0) -> StatePartiallySigned.
	proof0, err := eng.GenerateProof(p.Sighash, p.Actions[0])
	if err != nil {
		t.Fatalf("GenerateProof(0): %v", err)
	}
	sig0, err := eng.Sign(kp.PrivateKey, p.Sighash)
	if err != nil {
		t.Fatalf("Sign(0): %v", err)
	}
	if err := eng.VerifyProof(p.Sighash, p.Actions[0], proof0); err != nil {
		t.Fatalf("VerifyProof(0): %v", err)
	}
	if err := eng.VerifySignature(kp.PublicKey, p.Sighash, sig0); err != nil {
		t.Fatalf("VerifySignature(0): %v", err)
	}
	if err := p.AttachSpendAuth(0, proof0, sig0); err != nil {
		t.Fatalf("AttachSpendAuth(0) failed: %v", err)
	}
	if p.State != pczt.StatePartiallySigned {
		t.Fatalf("got state %s, want %s", p.State, pczt.StatePartiallySigned)
	}
	if p.AllSpendsSigned() {
		t.Fatal("AllSpendsSigned() must be false while relayer ZEC spend is unsigned")
	}
	if !p.Actions[0].Spend.IsProved() || !p.Actions[0].Spend.IsSigned() {
		t.Fatal("Action 0 spend must report IsProved() and IsSigned() == true")
	}
	if p.Actions[2].Spend.IsProved() || p.Actions[2].Spend.IsSigned() {
		t.Fatal("Action 2 spend must remain unsigned")
	}

	// Step 6: Relayer (Prover/Signer) signs ZEC spend (Action 2) -> StateFullySigned.
	proof2, err := eng.GenerateProof(p.Sighash, p.Actions[2])
	if err != nil {
		t.Fatalf("GenerateProof(2): %v", err)
	}
	sig2, err := eng.Sign([]byte("relayer-priv-key"), p.Sighash)
	if err != nil {
		t.Fatalf("Sign(2): %v", err)
	}
	if err := p.AttachSpendAuth(2, proof2, sig2); err != nil {
		t.Fatalf("AttachSpendAuth(2) failed: %v", err)
	}
	if p.State != pczt.StateFullySigned {
		t.Fatalf("got state %s, want %s", p.State, pczt.StateFullySigned)
	}
	if !p.AllSpendsSigned() {
		t.Fatal("AllSpendsSigned() must be true after all spends are signed")
	}

	// Step 7: Combiner attaches binding signature -> StateCombined.
	bindingSig, err := eng.ComputeBindingSig(p)
	if err != nil {
		t.Fatalf("ComputeBindingSig: %v", err)
	}
	if err := p.AttachBindingSig(bindingSig); err != nil {
		t.Fatalf("AttachBindingSig failed: %v", err)
	}
	if p.State != pczt.StateCombined {
		t.Fatalf("got state %s, want %s", p.State, pczt.StateCombined)
	}
	if err := eng.VerifyBindingSig(p); err != nil {
		t.Fatalf("VerifyBindingSig: %v", err)
	}

	// Step 8: Extractor extracts FinalTransaction and marks PCZT StateExtracted.
	finalTx, err := eng.ExtractTransaction(p)
	if err != nil {
		t.Fatalf("ExtractTransaction failed: %v", err)
	}
	if p.State != pczt.StateExtracted {
		t.Fatalf("got state %s, want %s", p.State, pczt.StateExtracted)
	}
	if err := p.ValidateStructure(); err != nil {
		t.Fatalf("Extracted PCZT ValidateStructure failed: %v", err)
	}
	if txID, err := eng.ComputeTxID(finalTx); err != nil || txID == "" {
		t.Fatalf("ComputeTxID failed: txID=%q err=%v", txID, err)
	}

	// Step 9: FinalTransaction.ToPCZT() converts cleanly to a valid StateCombined PCZT.
	asPCZT := finalTx.ToPCZT()
	if asPCZT == nil {
		t.Fatal("FinalTransaction.ToPCZT() returned nil")
	}
	if asPCZT.State != pczt.StateCombined {
		t.Fatalf("ToPCZT().State = %s, want %s", asPCZT.State, pczt.StateCombined)
	}
	if asPCZT.ID != finalTx.TxID {
		t.Fatalf("ToPCZT().ID = %q, want %q", asPCZT.ID, finalTx.TxID)
	}
	if err := asPCZT.ValidateStructure(); err != nil {
		t.Fatalf("ToPCZT().ValidateStructure() failed: %v", err)
	}
	if !asPCZT.StructuralEqual(p) || !p.StructuralEqual(asPCZT) {
		t.Fatal("ToPCZT() must be structurally equal to the extracted PCZT")
	}
	if !asPCZT.AllSpendsSigned() {
		t.Fatal("ToPCZT().AllSpendsSigned() must be true")
	}
	if err := eng.VerifyBindingSig(asPCZT); err != nil {
		t.Fatalf("VerifyBindingSig on ToPCZT() failed: %v", err)
	}
}

// --- 2. State Machine & Role Enforcement (CanTransition) ---

func TestCanTransitionAllValidEdgesAndWrongRoles(t *testing.T) {
	allRoles := []pczt.Role{
		pczt.RoleCreator,
		pczt.RoleConstructor,
		pczt.RoleIOFinalizer,
		pczt.RoleProver,
		pczt.RoleSigner,
		pczt.RoleCombiner,
		pczt.RoleExtractor,
	}

	type edgeSpec struct {
		from    pczt.State
		to      pczt.State
		allowed map[pczt.Role]bool
	}

	validEdges := []edgeSpec{
		{pczt.StateCreated, pczt.StateConstructing, map[pczt.Role]bool{pczt.RoleConstructor: true}},
		{pczt.StateConstructing, pczt.StateConstructing, map[pczt.Role]bool{pczt.RoleConstructor: true}},
		{pczt.StateConstructing, pczt.StateIOFinalized, map[pczt.Role]bool{pczt.RoleIOFinalizer: true}},
		{pczt.StateIOFinalized, pczt.StatePartiallySigned, map[pczt.Role]bool{pczt.RoleProver: true, pczt.RoleSigner: true}},
		{pczt.StateIOFinalized, pczt.StateFullySigned, map[pczt.Role]bool{pczt.RoleProver: true, pczt.RoleSigner: true}},
		{pczt.StatePartiallySigned, pczt.StatePartiallySigned, map[pczt.Role]bool{pczt.RoleProver: true, pczt.RoleSigner: true}},
		{pczt.StatePartiallySigned, pczt.StateFullySigned, map[pczt.Role]bool{pczt.RoleProver: true, pczt.RoleSigner: true}},
		{pczt.StateFullySigned, pczt.StateCombined, map[pczt.Role]bool{pczt.RoleCombiner: true}},
		{pczt.StateCombined, pczt.StateExtracted, map[pczt.Role]bool{pczt.RoleExtractor: true}},
	}

	for _, edge := range validEdges {
		p := &pczt.PCZT{State: edge.from}
		for _, role := range allRoles {
			name := fmt.Sprintf("%s->%s_as_%s", edge.from, edge.to, role)
			t.Run(name, func(t *testing.T) {
				err := p.CanTransition(role, edge.to)
				if edge.allowed[role] {
					if err != nil {
						t.Fatalf("expected transition %s -> %s by %s to succeed, got %v", edge.from, edge.to, role, err)
					}
				} else {
					if !errors.Is(err, pczt.ErrUnauthorizedRole) {
						t.Fatalf("expected ErrUnauthorizedRole for %s -> %s by %s, got %v", edge.from, edge.to, role, err)
					}
				}
			})
		}
	}
}

func TestCanTransitionIllegalEdgesAndInvalidInputs(t *testing.T) {
	allStates := []pczt.State{
		pczt.StateCreated,
		pczt.StateConstructing,
		pczt.StateIOFinalized,
		pczt.StatePartiallySigned,
		pczt.StateFullySigned,
		pczt.StateCombined,
		pczt.StateExtracted,
	}

	allowedPairs := map[[2]pczt.State]bool{
		{pczt.StateCreated, pczt.StateConstructing}:            true,
		{pczt.StateConstructing, pczt.StateConstructing}:       true,
		{pczt.StateConstructing, pczt.StateIOFinalized}:        true,
		{pczt.StateIOFinalized, pczt.StatePartiallySigned}:     true,
		{pczt.StateIOFinalized, pczt.StateFullySigned}:         true,
		{pczt.StatePartiallySigned, pczt.StatePartiallySigned}: true,
		{pczt.StatePartiallySigned, pczt.StateFullySigned}:     true,
		{pczt.StateFullySigned, pczt.StateCombined}:            true,
		{pczt.StateCombined, pczt.StateExtracted}:              true,
	}

	// Exhaustively verify every disallowed (from, to) pair returns ErrInvalidStateTransition.
	for _, from := range allStates {
		for _, to := range allStates {
			if allowedPairs[[2]pczt.State{from, to}] {
				continue
			}
			t.Run(fmt.Sprintf("skip_%s->%s", from, to), func(t *testing.T) {
				p := &pczt.PCZT{State: from}
				err := p.CanTransition(pczt.RoleSigner, to)
				if !errors.Is(err, pczt.ErrInvalidStateTransition) {
					t.Fatalf("expected ErrInvalidStateTransition for %s -> %s, got %v", from, to, err)
				}
			})
		}
	}

	// Unknown/empty states, unknown roles, nil receiver.
	invalidCases := []struct {
		name    string
		p       *pczt.PCZT
		role    pczt.Role
		next    pczt.State
		wantErr error
	}{
		{"nil receiver", nil, pczt.RoleConstructor, pczt.StateConstructing, pczt.ErrInvalidState},
		{"empty current state", &pczt.PCZT{State: ""}, pczt.RoleConstructor, pczt.StateConstructing, pczt.ErrInvalidState},
		{"unknown current state", &pczt.PCZT{State: "BogusState"}, pczt.RoleConstructor, pczt.StateConstructing, pczt.ErrInvalidState},
		{"empty target state", &pczt.PCZT{State: pczt.StateCreated}, pczt.RoleConstructor, "", pczt.ErrInvalidState},
		{"unknown target state", &pczt.PCZT{State: pczt.StateCreated}, pczt.RoleConstructor, "Finalized", pczt.ErrInvalidState},
		{"empty role", &pczt.PCZT{State: pczt.StateCreated}, "", pczt.StateConstructing, pczt.ErrUnauthorizedRole},
		{"unknown role", &pczt.PCZT{State: pczt.StateCreated}, "Admin", pczt.StateConstructing, pczt.ErrUnauthorizedRole},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.p.CanTransition(tc.role, tc.next)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestBasicValidatorsAndHelpers(t *testing.T) {
	if _, err := pczt.NewPCZT("", 100); !errors.Is(err, pczt.ErrEmptyID) {
		t.Fatalf("NewPCZT empty id: got %v, want ErrEmptyID", err)
	}
	if _, err := pczt.NewPCZT("   \t\n ", 100); !errors.Is(err, pczt.ErrEmptyID) {
		t.Fatalf("NewPCZT whitespace id: got %v, want ErrEmptyID", err)
	}

	if err := pczt.AssetID("").Validate(); !errors.Is(err, pczt.ErrInvalidAssetID) {
		t.Fatalf("empty AssetID: got %v, want ErrInvalidAssetID", err)
	}
	if err := pczt.AssetID("   ").Validate(); !errors.Is(err, pczt.ErrInvalidAssetID) {
		t.Fatalf("whitespace AssetID: got %v, want ErrInvalidAssetID", err)
	}
	if err := pczt.AssetZEC.Validate(); err != nil {
		t.Fatalf("AssetZEC.Validate(): unexpected error %v", err)
	}
	if pczt.AssetID("zec").IsNativeZEC() {
		t.Fatal("lowercase 'zec' must not match native ZEC")
	}

	if pczt.Role("Hacker").IsValid() || pczt.Role("").IsValid() {
		t.Fatal("unknown role must not be valid")
	}
	if pczt.State("Unknown").IsValid() || pczt.State("").IsValid() {
		t.Fatal("unknown state must not be valid")
	}
	if pczt.StateCreated.IsIOFrozen() || pczt.StateConstructing.IsIOFrozen() || pczt.State("Unknown").IsIOFrozen() {
		t.Fatal("pre-IOFinalized or unknown states must not report IsIOFrozen")
	}
	for _, frozen := range []pczt.State{
		pczt.StateIOFinalized, pczt.StatePartiallySigned, pczt.StateFullySigned, pczt.StateCombined, pczt.StateExtracted,
	} {
		if !frozen.IsIOFrozen() {
			t.Fatalf("state %s must report IsIOFrozen() == true", frozen)
		}
	}
}

// --- 3. Post-IOFinalized Immutability ---

func TestPostIOFinalizedImmutability(t *testing.T) {
	frozenStates := []pczt.State{
		pczt.StateIOFinalized,
		pczt.StatePartiallySigned,
		pczt.StateFullySigned,
		pczt.StateCombined,
		pczt.StateExtracted,
	}

	for _, st := range frozenStates {
		t.Run("AddAction_rejected_in_"+string(st), func(t *testing.T) {
			p, _ := buildPCZTAtState(t, st)
			before := p.Clone()

			err := p.AddAction(pczt.Action{
				Output: newValidOutput("injected-out", "u1attacker", assetUSDC, 1, nil),
			})
			if !errors.Is(err, pczt.ErrIOAlreadyFinalized) {
				t.Fatalf("AddAction in %s: got %v, want ErrIOAlreadyFinalized", st, err)
			}
			if len(p.Actions) != len(before.Actions) || p.State != before.State || !p.StructuralEqual(before) {
				t.Fatalf("PCZT was mutated after rejected AddAction in %s", st)
			}
		})

		t.Run("FinalizeIO_rejected_in_"+string(st), func(t *testing.T) {
			p, eng := buildPCZTAtState(t, st)
			before := p.Clone()

			err := p.FinalizeIO(999_999, eng)
			if !errors.Is(err, pczt.ErrIOAlreadyFinalized) {
				t.Fatalf("FinalizeIO in %s: got %v, want ErrIOAlreadyFinalized", st, err)
			}
			if !errors.Is(err, pczt.ErrInvalidStateTransition) {
				t.Fatalf("FinalizeIO in %s: got %v, want ErrInvalidStateTransition", st, err)
			}
			if p.Fee != before.Fee || p.State != before.State || !bytes.Equal(p.Sighash, before.Sighash) {
				t.Fatalf("PCZT was mutated after rejected FinalizeIO in %s", st)
			}
		})
	}
}

func TestAddActionValidationAndAntiTamper(t *testing.T) {
	p := buildGaslessConstructingPCZT(t)

	// Nil receiver / invalid state
	var nilPCZT *pczt.PCZT
	if err := nilPCZT.AddAction(pczt.Action{Output: newValidOutput("o", "u1a", assetUSDC, 1, nil)}); !errors.Is(err, pczt.ErrInvalidState) {
		t.Fatalf("nil PCZT AddAction: got %v, want ErrInvalidState", err)
	}
	badState := &pczt.PCZT{ID: "x", Version: pczt.CurrentVersion, State: "Bogus"}
	if err := badState.AddAction(pczt.Action{Output: newValidOutput("o", "u1a", assetUSDC, 1, nil)}); !errors.Is(err, pczt.ErrInvalidState) {
		t.Fatalf("invalid state AddAction: got %v, want ErrInvalidState", err)
	}

	// Empty action (no spend, no output)
	if err := p.AddAction(pczt.Action{}); !errors.Is(err, pczt.ErrInvalidAction) {
		t.Fatalf("empty action: got %v, want ErrInvalidAction", err)
	}

	// Pre-IOFinalized spend with Proof
	withProof := newValidZSASpend("zsa-with-proof", 0x91, 10)
	withProof.Proof = []byte("premature-proof")
	if err := p.AddAction(pczt.Action{Spend: withProof}); !errors.Is(err, pczt.ErrUnexpectedWitness) {
		t.Fatalf("spend with proof before FinalizeIO: got %v, want ErrUnexpectedWitness", err)
	}

	// Pre-IOFinalized spend with Signature
	withSig := newValidZSASpend("zsa-with-sig", 0x92, 10)
	withSig.Signature = []byte("premature-sig")
	if err := p.AddAction(pczt.Action{Spend: withSig}); !errors.Is(err, pczt.ErrUnexpectedWitness) {
		t.Fatalf("spend with sig before FinalizeIO: got %v, want ErrUnexpectedWitness", err)
	}

	// Duplicate nullifier matching Action 0
	dupSpend := newValidZSASpend("dup-note", 0x10, 50)
	if err := p.AddAction(pczt.Action{Spend: dupSpend}); !errors.Is(err, pczt.ErrDuplicateNullifier) {
		t.Fatalf("duplicate nullifier: got %v, want ErrDuplicateNullifier", err)
	}
}

// --- 4. Atomic FinalizeIO Guarantees ---

func TestFinalizeIOAtomicGuarantees(t *testing.T) {
	sentinelErr := errors.New("hsm offline")

	t.Run("nil_engine_leaves_pczt_unmodified", func(t *testing.T) {
		p := buildGaslessConstructingPCZT(t)
		before := p.Clone()

		err := p.FinalizeIO(12_345, nil)
		if !errors.Is(err, pczt.ErrNilEngine) {
			t.Fatalf("got %v, want ErrNilEngine", err)
		}
		assertPCZTUnchanged(t, p, before)
	})

	t.Run("engine_error_leaves_pczt_unmodified", func(t *testing.T) {
		p := buildGaslessConstructingPCZT(t)
		before := p.Clone()
		eng := &stubCryptoEngine{
			computeSighashFn: func(cand *pczt.PCZT) ([]byte, error) {
				// Even if a malicious/buggy engine mutates candidate before failing,
				// the original PCZT must remain completely untouched.
				cand.Fee = 999
				cand.ExpiryHeight = 1
				cand.Actions[0].Spend.Amount = 1
				cand.Actions[0].Spend.Nullifier[0] ^= 0xff
				return nil, sentinelErr
			},
		}

		err := p.FinalizeIO(12_345, eng)
		if !errors.Is(err, sentinelErr) {
			t.Fatalf("got %v, want sentinelErr", err)
		}
		assertPCZTUnchanged(t, p, before)
	})

	wrongLengths := []struct {
		name string
		hash []byte
	}{
		{"nil_sighash", nil},
		{"empty_sighash", []byte{}},
		{"16_byte_sighash", bytes.Repeat([]byte{0xab}, 16)},
		{"31_byte_sighash", bytes.Repeat([]byte{0xab}, 31)},
		{"33_byte_sighash", bytes.Repeat([]byte{0xab}, 33)},
		{"64_byte_sighash", bytes.Repeat([]byte{0xab}, 64)},
	}
	for _, tc := range wrongLengths {
		t.Run("wrong_length_"+tc.name, func(t *testing.T) {
			p := buildGaslessConstructingPCZT(t)
			before := p.Clone()
			eng := &stubCryptoEngine{
				computeSighashFn: func(cand *pczt.PCZT) ([]byte, error) {
					return tc.hash, nil
				},
			}
			err := p.FinalizeIO(10_000, eng)
			if !errors.Is(err, pczt.ErrInvalidSighash) {
				t.Fatalf("got %v, want ErrInvalidSighash", err)
			}
			assertPCZTUnchanged(t, p, before)
		})
	}

	t.Run("candidate_receives_target_fee_and_is_isolated", func(t *testing.T) {
		p := buildGaslessConstructingPCZT(t)
		const targetFee uint64 = 42_000
		var observedFee uint64
		eng := &stubCryptoEngine{
			computeSighashFn: func(cand *pczt.PCZT) ([]byte, error) {
				observedFee = cand.Fee
				// Mutate candidate aggressively to confirm isolation.
				cand.Fee = math.MaxUint64
				cand.Actions[0].Spend.Amount = 777_777
				cand.Actions[0].Spend.Nullifier[0] = 0xff
				return bytes.Repeat([]byte{0x42}, pczt.SighashSize), nil
			},
		}
		if err := p.FinalizeIO(targetFee, eng); err != nil {
			t.Fatalf("FinalizeIO failed: %v", err)
		}
		if observedFee != targetFee {
			t.Fatalf("ComputeSighash received candidate.Fee=%d, want %d (must not be stale 0)", observedFee, targetFee)
		}
		if p.Fee != targetFee {
			t.Fatalf("p.Fee = %d, want %d", p.Fee, targetFee)
		}
		if p.Actions[0].Spend.Amount != 1000 {
			t.Fatalf("candidate mutation leaked into p.Actions[0].Spend.Amount: got %d", p.Actions[0].Spend.Amount)
		}
		if p.Actions[0].Spend.Nullifier[0] != 0x10 {
			t.Fatalf("candidate mutation leaked into p.Actions[0].Spend.Nullifier[0]: got 0x%x", p.Actions[0].Spend.Nullifier[0])
		}
	})

	t.Run("zero_actions_in_StateCreated_rejected", func(t *testing.T) {
		p, eng := buildPCZTAtState(t, pczt.StateCreated)
		err := p.FinalizeIO(10_000, eng)
		if !errors.Is(err, pczt.ErrInvalidStateTransition) {
			t.Fatalf("FinalizeIO in StateCreated: got %v, want ErrInvalidStateTransition", err)
		}
	})

	t.Run("zero_actions_in_StateConstructing_rejected_with_ErrNoActions", func(t *testing.T) {
		p := &pczt.PCZT{
			ID:           "empty-constructing",
			Version:      pczt.CurrentVersion,
			State:        pczt.StateConstructing,
			ExpiryHeight: 100,
			Actions:      []pczt.Action{},
		}
		eng := &stubCryptoEngine{}
		err := p.FinalizeIO(10_000, eng)
		if !errors.Is(err, pczt.ErrNoActions) {
			t.Fatalf("FinalizeIO with 0 actions: got %v, want ErrNoActions", err)
		}
		if p.State != pczt.StateConstructing || p.Fee != 0 || len(p.Sighash) != 0 {
			t.Fatal("PCZT mutated on ErrNoActions")
		}
	})

	t.Run("zero_spends_outputs_only_rejected_with_ErrNoSpends", func(t *testing.T) {
		p, err := pczt.NewPCZT("outputs-only", 100)
		if err != nil {
			t.Fatalf("NewPCZT: %v", err)
		}
		if err := p.AddAction(pczt.Action{
			Output: newValidOutput("o1", "u1alice", assetUSDC, 100, nil),
		}); err != nil {
			t.Fatalf("AddAction: %v", err)
		}
		eng := &stubCryptoEngine{}
		err = p.FinalizeIO(10_000, eng)
		if !errors.Is(err, pczt.ErrNoSpends) {
			t.Fatalf("FinalizeIO with outputs only: got %v, want ErrNoSpends", err)
		}
		if p.State != pczt.StateConstructing || p.Fee != 0 || len(p.Sighash) != 0 {
			t.Fatal("PCZT mutated on ErrNoSpends")
		}
	})

	t.Run("malformed_constructing_pczt_rejected_before_engine_call", func(t *testing.T) {
		p := buildGaslessConstructingPCZT(t)
		p.Version = 99
		called := false
		eng := &stubCryptoEngine{
			computeSighashFn: func(cand *pczt.PCZT) ([]byte, error) {
				called = true
				return bytes.Repeat([]byte{0x01}, pczt.SighashSize), nil
			},
		}
		if err := p.FinalizeIO(10_000, eng); !errors.Is(err, pczt.ErrInvalidVersion) {
			t.Fatalf("got %v, want ErrInvalidVersion", err)
		}
		if called {
			t.Fatal("ComputeSighash must not be invoked on structurally invalid PCZT")
		}
	})

	t.Run("nil_and_invalid_state_receiver", func(t *testing.T) {
		eng := &stubCryptoEngine{}
		var nilP *pczt.PCZT
		if err := nilP.FinalizeIO(100, eng); !errors.Is(err, pczt.ErrInvalidState) {
			t.Fatalf("nil receiver: got %v, want ErrInvalidState", err)
		}
		bad := &pczt.PCZT{State: "Invalid"}
		if err := bad.FinalizeIO(100, eng); !errors.Is(err, pczt.ErrInvalidState) {
			t.Fatalf("invalid state: got %v, want ErrInvalidState", err)
		}
	})
}

func assertPCZTUnchanged(t *testing.T, got, want *pczt.PCZT) {
	t.Helper()
	if got.State != want.State {
		t.Fatalf("State mutated: got %s, want %s", got.State, want.State)
	}
	if got.Fee != want.Fee {
		t.Fatalf("Fee mutated: got %d, want %d", got.Fee, want.Fee)
	}
	if !bytes.Equal(got.Sighash, want.Sighash) {
		t.Fatalf("Sighash mutated: got %x, want %x", got.Sighash, want.Sighash)
	}
	if !got.StructuralEqual(want) {
		t.Fatal("PCZT structure mutated unexpectedly")
	}
}

// --- 5. Untrusted JSON Ingress & ValidateStructure Adversarial Cases ---

func TestJSONRoundTripAllLifecycleStates(t *testing.T) {
	states := []pczt.State{
		pczt.StateCreated,
		pczt.StateConstructing,
		pczt.StateIOFinalized,
		pczt.StatePartiallySigned,
		pczt.StateFullySigned,
		pczt.StateCombined,
		pczt.StateExtracted,
	}

	for _, st := range states {
		t.Run("roundtrip_"+string(st), func(t *testing.T) {
			orig, _ := buildPCZTAtState(t, st)
			raw, err := json.Marshal(orig)
			if err != nil {
				t.Fatalf("json.Marshal failed: %v", err)
			}
			var decoded pczt.PCZT
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatalf("json.Unmarshal failed: %v", err)
			}
			if err := decoded.ValidateStructure(); err != nil {
				t.Fatalf("decoded PCZT in %s failed ValidateStructure: %v", st, err)
			}
			if !orig.StructuralEqual(&decoded) {
				t.Fatalf("decoded PCZT in %s not structurally equal to original", st)
			}
			if decoded.State != orig.State || decoded.ID != orig.ID {
				t.Fatalf("metadata mismatch after round-trip: got (%s,%s), want (%s,%s)",
					decoded.ID, decoded.State, orig.ID, orig.State)
			}
		})
	}
}

func TestUntrustedJSONValidateStructureAdversarial(t *testing.T) {
	mustMarshal := func(t *testing.T, p *pczt.PCZT) []byte {
		t.Helper()
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return b
	}

	tests := []struct {
		name     string
		build    func(t *testing.T) *pczt.PCZT
		wantErrs []error
	}{
		{
			name: "wrong_version_0",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.Version = 0
				return p
			},
			wantErrs: []error{pczt.ErrInvalidVersion},
		},
		{
			name: "wrong_version_2",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.Version = 2
				return p
			},
			wantErrs: []error{pczt.ErrInvalidVersion},
		},
		{
			name: "empty_id",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.ID = ""
				return p
			},
			wantErrs: []error{pczt.ErrEmptyID},
		},
		{
			name: "whitespace_id",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.ID = "  \t "
				return p
			},
			wantErrs: []error{pczt.ErrEmptyID},
		},
		{
			name: "invalid_state",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.State = "Tampered"
				return p
			},
			wantErrs: []error{pczt.ErrInvalidState},
		},
		{
			name: "non_sequential_action_index",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.Actions[1].Index = 5
				return p
			},
			wantErrs: []error{pczt.ErrInvalidAction},
		},
		{
			name: "negative_action_index",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.Actions[0].Index = -1
				return p
			},
			wantErrs: []error{pczt.ErrInvalidAction},
		},
		{
			name: "empty_action_neither_spend_nor_output",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.Actions[1].Spend = nil
				p.Actions[1].Output = nil
				return p
			},
			wantErrs: []error{pczt.ErrInvalidAction},
		},
		{
			name: "spend_zero_amount",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.Actions[0].Spend.Amount = 0
				return p
			},
			wantErrs: []error{pczt.ErrInvalidAction, pczt.ErrInvalidSpend, pczt.ErrInvalidAmount},
		},
		{
			name: "output_zero_amount",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.Actions[0].Output.Amount = 0
				return p
			},
			wantErrs: []error{pczt.ErrInvalidAction, pczt.ErrInvalidOutput, pczt.ErrInvalidAmount},
		},
		{
			name: "spend_empty_asset_id",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.Actions[0].Spend.AssetID = "   "
				return p
			},
			wantErrs: []error{pczt.ErrInvalidAction, pczt.ErrInvalidSpend, pczt.ErrInvalidAssetID},
		},
		{
			name: "output_empty_asset_id",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.Actions[1].Output.AssetID = ""
				return p
			},
			wantErrs: []error{pczt.ErrInvalidAction, pczt.ErrInvalidOutput, pczt.ErrInvalidAssetID},
		},
		{
			name: "spend_empty_note_id",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.Actions[0].Spend.NoteID = " "
				return p
			},
			wantErrs: []error{pczt.ErrInvalidAction, pczt.ErrInvalidSpend},
		},
		{
			name: "spend_empty_nullifier",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.Actions[0].Spend.Nullifier = nil
				return p
			},
			wantErrs: []error{pczt.ErrInvalidAction, pczt.ErrInvalidSpend},
		},
		{
			name: "spend_empty_owner_pub_key",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.Actions[0].Spend.OwnerPubKey = nil
				return p
			},
			wantErrs: []error{pczt.ErrInvalidAction, pczt.ErrInvalidSpend},
		},
		{
			name: "output_empty_recipient_address",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.Actions[1].Output.RecipientAddress = " \t "
				return p
			},
			wantErrs: []error{pczt.ErrInvalidAction, pczt.ErrInvalidOutput},
		},
		{
			name: "duplicate_nullifier",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.Actions[2].Spend.Nullifier = append([]byte(nil), p.Actions[0].Spend.Nullifier...)
				return p
			},
			wantErrs: []error{pczt.ErrDuplicateNullifier},
		},
		{
			name: "pre_iofinalized_sighash",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.Sighash = bytes.Repeat([]byte{0x11}, pczt.SighashSize)
				return p
			},
			wantErrs: []error{pczt.ErrUnexpectedWitness},
		},
		{
			name: "pre_iofinalized_binding_sig",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.BindingSig = []byte("forged-bindsig")
				return p
			},
			wantErrs: []error{pczt.ErrUnexpectedWitness},
		},
		{
			name: "pre_iofinalized_spend_proof",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.Actions[0].Spend.Proof = []byte("forged-proof")
				return p
			},
			wantErrs: []error{pczt.ErrUnexpectedWitness},
		},
		{
			name: "pre_iofinalized_spend_signature",
			build: func(t *testing.T) *pczt.PCZT {
				p := buildGaslessConstructingPCZT(t)
				p.Actions[0].Spend.Signature = []byte("forged-sig")
				return p
			},
			wantErrs: []error{pczt.ErrUnexpectedWitness},
		},
		{
			name: "created_state_with_sighash",
			build: func(t *testing.T) *pczt.PCZT {
				p, _ := buildPCZTAtState(t, pczt.StateCreated)
				p.Sighash = bytes.Repeat([]byte{0x22}, pczt.SighashSize)
				return p
			},
			wantErrs: []error{pczt.ErrUnexpectedWitness},
		},
		{
			name: "iofinalized_no_actions",
			build: func(t *testing.T) *pczt.PCZT {
				p, _ := buildPCZTAtState(t, pczt.StateIOFinalized)
				p.Actions = nil
				return p
			},
			wantErrs: []error{pczt.ErrNoActions},
		},
		{
			name: "iofinalized_no_spends",
			build: func(t *testing.T) *pczt.PCZT {
				p, _ := buildPCZTAtState(t, pczt.StateIOFinalized)
				p.Actions = []pczt.Action{{Index: 0, Output: newValidOutput("o", "u1a", assetUSDC, 10, nil)}}
				return p
			},
			wantErrs: []error{pczt.ErrNoSpends},
		},
		{
			name: "iofinalized_missing_sighash",
			build: func(t *testing.T) *pczt.PCZT {
				p, _ := buildPCZTAtState(t, pczt.StateIOFinalized)
				p.Sighash = nil
				return p
			},
			wantErrs: []error{pczt.ErrInvalidSighash},
		},
		{
			name: "iofinalized_short_sighash",
			build: func(t *testing.T) *pczt.PCZT {
				p, _ := buildPCZTAtState(t, pczt.StateIOFinalized)
				p.Sighash = bytes.Repeat([]byte{0xaa}, 16)
				return p
			},
			wantErrs: []error{pczt.ErrInvalidSighash},
		},
		{
			name: "iofinalized_long_sighash",
			build: func(t *testing.T) *pczt.PCZT {
				p, _ := buildPCZTAtState(t, pczt.StateIOFinalized)
				p.Sighash = bytes.Repeat([]byte{0xaa}, 33)
				return p
			},
			wantErrs: []error{pczt.ErrInvalidSighash},
		},
		{
			name: "fully_signed_with_unsigned_spend",
			build: func(t *testing.T) *pczt.PCZT {
				p, _ := buildPCZTAtState(t, pczt.StateFullySigned)
				p.Actions[2].Spend.Proof = nil
				p.Actions[2].Spend.Signature = nil
				return p
			},
			wantErrs: []error{pczt.ErrIncompleteSignatures},
		},
		{
			name: "fully_signed_with_proof_only_missing_signature",
			build: func(t *testing.T) *pczt.PCZT {
				p, _ := buildPCZTAtState(t, pczt.StateFullySigned)
				p.Actions[2].Spend.Signature = nil
				return p
			},
			wantErrs: []error{pczt.ErrIncompleteSignatures},
		},
		{
			name: "fully_signed_with_sig_only_missing_proof",
			build: func(t *testing.T) *pczt.PCZT {
				p, _ := buildPCZTAtState(t, pczt.StateFullySigned)
				p.Actions[2].Spend.Proof = nil
				return p
			},
			wantErrs: []error{pczt.ErrIncompleteSignatures},
		},
		{
			name: "combined_with_empty_binding_sig",
			build: func(t *testing.T) *pczt.PCZT {
				p, _ := buildPCZTAtState(t, pczt.StateCombined)
				p.BindingSig = nil
				return p
			},
			wantErrs: []error{pczt.ErrInvalidBindingSig},
		},
		{
			name: "extracted_with_empty_binding_sig",
			build: func(t *testing.T) *pczt.PCZT {
				p, _ := buildPCZTAtState(t, pczt.StateExtracted)
				p.BindingSig = nil
				return p
			},
			wantErrs: []error{pczt.ErrInvalidBindingSig},
		},
		{
			name: "extracted_with_unsigned_spend",
			build: func(t *testing.T) *pczt.PCZT {
				p, _ := buildPCZTAtState(t, pczt.StateExtracted)
				p.Actions[0].Spend.Signature = nil
				return p
			},
			wantErrs: []error{pczt.ErrIncompleteSignatures},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := mustMarshal(t, tc.build(t))
			var untrusted pczt.PCZT
			if err := json.Unmarshal(raw, &untrusted); err != nil {
				t.Fatalf("json.Unmarshal failed: %v", err)
			}
			err := untrusted.ValidateStructure()
			if err == nil {
				t.Fatalf("expected validation error %v, got nil", tc.wantErrs)
			}
			for _, want := range tc.wantErrs {
				if !errors.Is(err, want) {
					t.Fatalf("got error %q, expected errors.Is(_, %v)", err, want)
				}
			}
		})
	}
}

func TestLifecycleMethodsRejectMalformedJSONPCZTs(t *testing.T) {
	t.Run("AttachSpendAuth_rejects_malformed_json_pczt", func(t *testing.T) {
		p, _ := buildPCZTAtState(t, pczt.StateIOFinalized)
		p.Sighash = []byte{0x01, 0x02} // corrupt sighash via JSON ingress
		raw, _ := json.Marshal(p)
		var loaded pczt.PCZT
		if err := json.Unmarshal(raw, &loaded); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}

		err := loaded.AttachSpendAuth(0, []byte("proof"), []byte("sig"))
		if !errors.Is(err, pczt.ErrInvalidSighash) {
			t.Fatalf("got %v, want ErrInvalidSighash", err)
		}
		if loaded.Actions[0].Spend.IsProved() || loaded.Actions[0].Spend.IsSigned() {
			t.Fatal("AttachSpendAuth must not mutate spend on validation failure")
		}
	})

	t.Run("AttachBindingSig_rejects_malformed_json_pczt", func(t *testing.T) {
		p, _ := buildPCZTAtState(t, pczt.StateFullySigned)
		p.Actions[2].Spend.Signature = nil // forged FullySigned with unsigned spend
		raw, _ := json.Marshal(p)
		var loaded pczt.PCZT
		if err := json.Unmarshal(raw, &loaded); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}

		err := loaded.AttachBindingSig([]byte("bindsig"))
		if !errors.Is(err, pczt.ErrIncompleteSignatures) {
			t.Fatalf("got %v, want ErrIncompleteSignatures", err)
		}
		if loaded.State != pczt.StateFullySigned || len(loaded.BindingSig) != 0 {
			t.Fatal("AttachBindingSig must not mutate state on validation failure")
		}
	})

	t.Run("MarkExtracted_rejects_malformed_json_pczt", func(t *testing.T) {
		p, _ := buildPCZTAtState(t, pczt.StateCombined)
		p.BindingSig = nil // forged Combined without binding signature
		raw, _ := json.Marshal(p)
		var loaded pczt.PCZT
		if err := json.Unmarshal(raw, &loaded); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}

		err := loaded.MarkExtracted()
		if !errors.Is(err, pczt.ErrInvalidBindingSig) {
			t.Fatalf("got %v, want ErrInvalidBindingSig", err)
		}
		if loaded.State != pczt.StateCombined {
			t.Fatal("MarkExtracted must not mutate state on validation failure")
		}
	})
}

func TestNilReceiversSafe(t *testing.T) {
	var nilP *pczt.PCZT
	var nilS *pczt.Spend
	var nilO *pczt.Output
	var nilTx *pczt.FinalTransaction

	if err := nilP.ValidateStructure(); !errors.Is(err, pczt.ErrInvalidTransaction) || !errors.Is(err, pczt.ErrInvalidState) {
		t.Fatalf("nil PCZT ValidateStructure: got %v", err)
	}
	if err := nilS.ValidateStructure(); !errors.Is(err, pczt.ErrInvalidSpend) {
		t.Fatalf("nil Spend ValidateStructure: got %v", err)
	}
	if err := nilO.ValidateStructure(); !errors.Is(err, pczt.ErrInvalidOutput) {
		t.Fatalf("nil Output ValidateStructure: got %v", err)
	}
	if nilS.IsProved() || nilS.IsSigned() || nilS.Clone() != nil {
		t.Fatal("nil Spend helper returned unexpected non-zero value")
	}
	if nilO.Clone() != nil {
		t.Fatal("nil Output Clone must return nil")
	}
	if nilP.SpendCount() != 0 || nilP.OutputCount() != 0 || nilP.AllSpendsSigned() || nilP.Clone() != nil {
		t.Fatal("nil PCZT helper returned unexpected non-zero value")
	}
	if nilTx.Clone() != nil || nilTx.ToPCZT() != nil {
		t.Fatal("nil FinalTransaction Clone/ToPCZT must return nil")
	}
	if err := nilP.AttachSpendAuth(0, []byte("p"), []byte("s")); !errors.Is(err, pczt.ErrInvalidState) {
		t.Fatalf("nil PCZT AttachSpendAuth: got %v", err)
	}
	if err := nilP.AttachBindingSig([]byte("b")); !errors.Is(err, pczt.ErrInvalidState) {
		t.Fatalf("nil PCZT AttachBindingSig: got %v", err)
	}
	if err := nilP.MarkExtracted(); !errors.Is(err, pczt.ErrInvalidState) {
		t.Fatalf("nil PCZT MarkExtracted: got %v", err)
	}
}

// --- 6. Signing & Anti-Overwrite Checks (AttachSpendAuth) ---

func TestAttachSpendAuthEdgeCasesAndAntiOverwrite(t *testing.T) {
	t.Run("error_cases_on_iofinalized_pczt", func(t *testing.T) {
		p, _ := buildPCZTAtState(t, pczt.StateIOFinalized)

		cases := []struct {
			name    string
			idx     int
			proof   []byte
			sig     []byte
			wantErr error
		}{
			{"negative_index", -1, []byte("p"), []byte("s"), pczt.ErrActionOutOfRange},
			{"index_equal_len", len(p.Actions), []byte("p"), []byte("s"), pczt.ErrActionOutOfRange},
			{"index_far_out_of_range", 99, []byte("p"), []byte("s"), pczt.ErrActionOutOfRange},
			{"output_only_action", 1, []byte("p"), []byte("s"), pczt.ErrNoSpendInAction},
			{"empty_proof", 0, []byte{}, []byte("s"), pczt.ErrInvalidProof},
			{"nil_proof", 0, nil, []byte("s"), pczt.ErrInvalidProof},
			{"empty_signature", 0, []byte("p"), []byte{}, pczt.ErrInvalidSignature},
			{"nil_signature", 0, []byte("p"), nil, pczt.ErrInvalidSignature},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := p.AttachSpendAuth(tc.idx, tc.proof, tc.sig)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("got %v, want %v", err, tc.wantErr)
				}
				if p.State != pczt.StateIOFinalized {
					t.Fatalf("state unexpectedly changed to %s", p.State)
				}
			})
		}
	})

	t.Run("anti_overwrite_already_signed_spend", func(t *testing.T) {
		p, _ := buildPCZTAtState(t, pczt.StatePartiallySigned)
		origProof := append([]byte(nil), p.Actions[0].Spend.Proof...)
		origSig := append([]byte(nil), p.Actions[0].Spend.Signature...)

		err := p.AttachSpendAuth(0, []byte("attacker-proof"), []byte("attacker-sig"))
		if !errors.Is(err, pczt.ErrAlreadySigned) {
			t.Fatalf("re-signing action 0: got %v, want ErrAlreadySigned", err)
		}
		if !bytes.Equal(p.Actions[0].Spend.Proof, origProof) || !bytes.Equal(p.Actions[0].Spend.Signature, origSig) {
			t.Fatal("existing proof or signature was overwritten on ErrAlreadySigned")
		}
	})

	t.Run("anti_overwrite_half_witnessed_spend_from_untrusted_json", func(t *testing.T) {
		for _, field := range []string{"proof_only", "sig_only"} {
			t.Run(field, func(t *testing.T) {
				p, _ := buildPCZTAtState(t, pczt.StatePartiallySigned)
				if field == "proof_only" {
					p.Actions[2].Spend.Proof = []byte("existing-proof")
				} else {
					p.Actions[2].Spend.Signature = []byte("existing-sig")
				}
				err := p.AttachSpendAuth(2, []byte("new-proof"), []byte("new-sig"))
				if !errors.Is(err, pczt.ErrAlreadySigned) {
					t.Fatalf("got %v, want ErrAlreadySigned", err)
				}
			})
		}
	})

	t.Run("single_spend_transitions_directly_to_FullySigned", func(t *testing.T) {
		p, err := pczt.NewPCZT("single-spend", 500)
		if err != nil {
			t.Fatalf("NewPCZT: %v", err)
		}
		if err := p.AddAction(pczt.Action{
			Spend:  newValidZECSpend("s1", 0x55, 50_000),
			Output: newValidOutput("o1", "u1bob", pczt.AssetZEC, 40_000, nil),
		}); err != nil {
			t.Fatalf("AddAction: %v", err)
		}
		eng := &stubCryptoEngine{}
		if err := p.FinalizeIO(10_000, eng); err != nil {
			t.Fatalf("FinalizeIO: %v", err)
		}
		if p.State != pczt.StateIOFinalized {
			t.Fatalf("got %s, want IOFinalized", p.State)
		}
		if err := p.AttachSpendAuth(0, []byte("proof-0"), []byte("sig-0")); err != nil {
			t.Fatalf("AttachSpendAuth: %v", err)
		}
		if p.State != pczt.StateFullySigned {
			t.Fatalf("single-spend PCZT got state %s, want %s", p.State, pczt.StateFullySigned)
		}
		if !p.AllSpendsSigned() {
			t.Fatal("AllSpendsSigned() must be true")
		}
	})

	t.Run("AttachSpendAuth_rejected_in_disallowed_states", func(t *testing.T) {
		for _, st := range []pczt.State{
			pczt.StateCreated, pczt.StateConstructing, pczt.StateFullySigned, pczt.StateCombined, pczt.StateExtracted,
		} {
			p, _ := buildPCZTAtState(t, st)
			if err := p.AttachSpendAuth(0, []byte("p"), []byte("s")); !errors.Is(err, pczt.ErrInvalidStateTransition) {
				t.Fatalf("AttachSpendAuth in %s: got %v, want ErrInvalidStateTransition", st, err)
			}
		}
	})

	t.Run("AttachBindingSig_and_MarkExtracted_error_cases", func(t *testing.T) {
		p, _ := buildPCZTAtState(t, pczt.StateFullySigned)
		if err := p.AttachBindingSig(nil); !errors.Is(err, pczt.ErrInvalidBindingSig) {
			t.Fatalf("AttachBindingSig(nil): got %v, want ErrInvalidBindingSig", err)
		}
		if err := p.AttachBindingSig([]byte{}); !errors.Is(err, pczt.ErrInvalidBindingSig) {
			t.Fatalf("AttachBindingSig(empty): got %v, want ErrInvalidBindingSig", err)
		}
		if err := p.MarkExtracted(); !errors.Is(err, pczt.ErrInvalidStateTransition) {
			t.Fatalf("MarkExtracted in FullySigned: got %v, want ErrInvalidStateTransition", err)
		}

		for _, st := range []pczt.State{
			pczt.StateCreated, pczt.StateConstructing, pczt.StateIOFinalized, pczt.StatePartiallySigned, pczt.StateCombined, pczt.StateExtracted,
		} {
			ps, _ := buildPCZTAtState(t, st)
			if err := ps.AttachBindingSig([]byte("bsig")); !errors.Is(err, pczt.ErrInvalidStateTransition) {
				t.Fatalf("AttachBindingSig in %s: got %v, want ErrInvalidStateTransition", st, err)
			}
		}

		extracted, _ := buildPCZTAtState(t, pczt.StateExtracted)
		if err := extracted.MarkExtracted(); !errors.Is(err, pczt.ErrInvalidStateTransition) {
			t.Fatalf("second MarkExtracted: got %v, want ErrInvalidStateTransition", err)
		}
	})
}

// --- 7. Defensive Deep-Copy & Aliasing Isolation ---

func TestDefensiveDeepCopyAndAliasingIsolation(t *testing.T) {
	t.Run("caller_slice_mutations_do_not_alias_internal_pczt", func(t *testing.T) {
		p, err := pczt.NewPCZT("aliasing-test", 1000)
		if err != nil {
			t.Fatalf("NewPCZT: %v", err)
		}

		nf := []byte{0x01, 0x02, 0x03, 0x04}
		pub := []byte{0xaa, 0xbb, 0xcc, 0xdd}
		memo := []byte("original-memo")

		act := pczt.Action{
			Spend: &pczt.Spend{
				NoteID:      "n1",
				Nullifier:   nf,
				AssetID:     assetUSDC,
				Amount:      100,
				OwnerPubKey: pub,
			},
			Output: &pczt.Output{
				NoteID:           "o1",
				RecipientAddress: "u1bob",
				AssetID:          assetUSDC,
				Amount:           100,
				Memo:             memo,
			},
		}
		if err := p.AddAction(act); err != nil {
			t.Fatalf("AddAction: %v", err)
		}

		// Mutate caller slices & structs after AddAction.
		nf[0] = 0xff
		pub[0] = 0x00
		memo[0] = 'X'
		act.Spend.Amount = 999_999
		act.Output.Amount = 999_999

		if p.Actions[0].Spend.Nullifier[0] != 0x01 {
			t.Fatal("AddAction aliased Nullifier slice")
		}
		if p.Actions[0].Spend.OwnerPubKey[0] != 0xaa {
			t.Fatal("AddAction aliased OwnerPubKey slice")
		}
		if string(p.Actions[0].Output.Memo) != "original-memo" {
			t.Fatal("AddAction aliased Memo slice")
		}
		if p.Actions[0].Spend.Amount != 100 || p.Actions[0].Output.Amount != 100 {
			t.Fatal("AddAction aliased Spend/Output pointer")
		}

		// Mutate Sighash returned by engine after FinalizeIO.
		engHash := bytes.Repeat([]byte{0x5a}, pczt.SighashSize)
		eng := &stubCryptoEngine{
			computeSighashFn: func(cand *pczt.PCZT) ([]byte, error) {
				return engHash, nil
			},
		}
		if err := p.FinalizeIO(1000, eng); err != nil {
			t.Fatalf("FinalizeIO: %v", err)
		}
		engHash[0] = 0x00
		if p.Sighash[0] != 0x5a {
			t.Fatal("FinalizeIO aliased engine-returned Sighash slice")
		}

		// Mutate proof & signature after AttachSpendAuth.
		proof := []byte("proof-bytes")
		sig := []byte("sig-bytes")
		if err := p.AttachSpendAuth(0, proof, sig); err != nil {
			t.Fatalf("AttachSpendAuth: %v", err)
		}
		proof[0] = 'Z'
		sig[0] = 'Z'
		if string(p.Actions[0].Spend.Proof) != "proof-bytes" {
			t.Fatal("AttachSpendAuth aliased Proof slice")
		}
		if string(p.Actions[0].Spend.Signature) != "sig-bytes" {
			t.Fatal("AttachSpendAuth aliased Signature slice")
		}

		// Mutate bindingSig after AttachBindingSig.
		bsig := []byte("binding-sig-bytes")
		if err := p.AttachBindingSig(bsig); err != nil {
			t.Fatalf("AttachBindingSig: %v", err)
		}
		bsig[0] = 'Z'
		if string(p.BindingSig) != "binding-sig-bytes" {
			t.Fatal("AttachBindingSig aliased BindingSig slice")
		}
	})

	t.Run("PCZT_Clone_isolation", func(t *testing.T) {
		orig, _ := buildPCZTAtState(t, pczt.StateCombined)
		snapshot := orig.Clone()
		mut := orig.Clone()

		mut.ID = "mutated"
		mut.Fee = 999_999
		mut.Sighash[0] ^= 0xff
		mut.BindingSig[0] ^= 0xff
		mut.Actions[0].Spend.Nullifier[0] ^= 0xff
		mut.Actions[0].Spend.OwnerPubKey[0] ^= 0xff
		mut.Actions[0].Spend.Proof[0] ^= 0xff
		mut.Actions[0].Spend.Signature[0] ^= 0xff
		mut.Actions[0].Output.Memo[0] ^= 0xff
		mut.Actions = append(mut.Actions, pczt.Action{})

		if !orig.StructuralEqual(snapshot) {
			t.Fatal("mutating PCZT.Clone() corrupted original structure")
		}
		if !bytes.Equal(orig.Sighash, snapshot.Sighash) ||
			!bytes.Equal(orig.BindingSig, snapshot.BindingSig) ||
			!bytes.Equal(orig.Actions[0].Spend.Proof, snapshot.Actions[0].Spend.Proof) ||
			!bytes.Equal(orig.Actions[0].Spend.Signature, snapshot.Actions[0].Spend.Signature) {
			t.Fatal("mutating PCZT.Clone() corrupted original witness bytes")
		}
	})

	t.Run("FinalTransaction_Clone_and_ToPCZT_isolation", func(t *testing.T) {
		p, eng := buildPCZTAtState(t, pczt.StateCombined)
		tx, err := eng.ExtractTransaction(p)
		if err != nil {
			t.Fatalf("ExtractTransaction: %v", err)
		}
		origRaw0 := tx.RawBytes[0]
		origSig0 := tx.Sighash[0]
		origBind0 := tx.BindingSig[0]
		origNF0 := tx.Actions[0].Spend.Nullifier[0]
		origMemo0 := tx.Actions[0].Output.Memo[0]

		txClone := tx.Clone()
		txClone.RawBytes[0] ^= 0xff
		txClone.Sighash[0] ^= 0xff
		txClone.BindingSig[0] ^= 0xff
		txClone.Actions[0].Spend.Nullifier[0] ^= 0xff
		txClone.Actions[0].Output.Memo[0] ^= 0xff

		asPCZT := tx.ToPCZT()
		asPCZT.Sighash[0] ^= 0xff
		asPCZT.BindingSig[0] ^= 0xff
		asPCZT.Actions[0].Spend.Nullifier[0] ^= 0xff
		asPCZT.Actions[0].Output.Memo[0] ^= 0xff

		if tx.RawBytes[0] != origRaw0 ||
			tx.Sighash[0] != origSig0 ||
			tx.BindingSig[0] != origBind0 ||
			tx.Actions[0].Spend.Nullifier[0] != origNF0 ||
			tx.Actions[0].Output.Memo[0] != origMemo0 {
			t.Fatal("mutating FinalTransaction.Clone() or ToPCZT() corrupted original FinalTransaction")
		}
	})

	t.Run("KeyPair_Clone_isolation", func(t *testing.T) {
		kp := pczt.KeyPair{PublicKey: []byte{1, 2, 3}, PrivateKey: []byte{4, 5, 6}}
		cp := kp.Clone()
		cp.PublicKey[0] = 99
		cp.PrivateKey[0] = 99
		if kp.PublicKey[0] != 1 || kp.PrivateKey[0] != 4 {
			t.Fatal("KeyPair.Clone() aliased key bytes")
		}
	})
}

// --- 8. StructuralEqual Sensitivity ---

func TestStructuralEqualSensitivity(t *testing.T) {
	base, _ := buildPCZTAtState(t, pczt.StateCombined)

	// Nil comparisons.
	var nilA, nilB *pczt.PCZT
	if !nilA.StructuralEqual(nilB) {
		t.Fatal("nil.StructuralEqual(nil) must be true")
	}
	if base.StructuralEqual(nil) || nilA.StructuralEqual(base) {
		t.Fatal("non-nil compared with nil must return false")
	}

	// Identical spend-only actions (both Output == nil) must compare equal.
	spendOnlyA, err := pczt.NewPCZT("so-a", 10)
	if err != nil {
		t.Fatalf("NewPCZT: %v", err)
	}
	if err := spendOnlyA.AddAction(pczt.Action{Spend: newValidZSASpend("so-1", 0x77, 10)}); err != nil {
		t.Fatalf("AddAction: %v", err)
	}
	spendOnlyB := spendOnlyA.Clone()
	spendOnlyB.ID = "so-b"
	if !spendOnlyA.StructuralEqual(spendOnlyB) {
		t.Fatal("identical spend-only PCZTs must be structurally equal")
	}

	// Non-structural fields MUST be ignored.
	diffNonStructural := base.Clone()
	diffNonStructural.ID = "completely-different-id"
	diffNonStructural.State = pczt.StateExtracted
	diffNonStructural.Sighash = bytes.Repeat([]byte{0x99}, pczt.SighashSize)
	diffNonStructural.BindingSig = []byte("different-binding-sig")
	diffNonStructural.Actions[0].Spend.Proof = []byte("different-proof")
	diffNonStructural.Actions[0].Spend.Signature = []byte("different-sig")
	if !base.StructuralEqual(diffNonStructural) || !diffNonStructural.StructuralEqual(base) {
		t.Fatal("StructuralEqual must ignore ID, State, Sighash, BindingSig, Proof, and Signature")
	}

	// Every structural mutation MUST cause StructuralEqual to return false.
	mutations := []struct {
		name   string
		mutate func(p *pczt.PCZT)
	}{
		{"Version", func(p *pczt.PCZT) { p.Version++ }},
		{"ExpiryHeight", func(p *pczt.PCZT) { p.ExpiryHeight++ }},
		{"Fee", func(p *pczt.PCZT) { p.Fee++ }},
		{"Actions_len", func(p *pczt.PCZT) { p.Actions = p.Actions[:len(p.Actions)-1] }},
		{"Action_Index", func(p *pczt.PCZT) { p.Actions[1].Index = 99 }},
		{"Spend_nil_vs_nonnil", func(p *pczt.PCZT) { p.Actions[0].Spend = nil }},
		{"Output_nil_vs_nonnil", func(p *pczt.PCZT) { p.Actions[0].Output = nil }},
		{"Spend_NoteID", func(p *pczt.PCZT) { p.Actions[0].Spend.NoteID += "x" }},
		{"Spend_Nullifier_bitflip", func(p *pczt.PCZT) { p.Actions[0].Spend.Nullifier[len(p.Actions[0].Spend.Nullifier)-1] ^= 0x01 }},
		{"Spend_Nullifier_len", func(p *pczt.PCZT) { p.Actions[0].Spend.Nullifier = append(p.Actions[0].Spend.Nullifier, 0x00) }},
		{"Spend_AssetID", func(p *pczt.PCZT) { p.Actions[0].Spend.AssetID = "ZSA:DAI" }},
		{"Spend_Amount", func(p *pczt.PCZT) { p.Actions[0].Spend.Amount++ }},
		{"Spend_OwnerPubKey_bitflip", func(p *pczt.PCZT) { p.Actions[0].Spend.OwnerPubKey[0] ^= 0x01 }},
		{"Spend_OwnerPubKey_len", func(p *pczt.PCZT) { p.Actions[0].Spend.OwnerPubKey = append(p.Actions[0].Spend.OwnerPubKey, 0x00) }},
		{"Output_NoteID", func(p *pczt.PCZT) { p.Actions[0].Output.NoteID += "x" }},
		{"Output_RecipientAddress", func(p *pczt.PCZT) { p.Actions[0].Output.RecipientAddress += "x" }},
		{"Output_AssetID", func(p *pczt.PCZT) { p.Actions[0].Output.AssetID = "ZSA:DAI" }},
		{"Output_Amount", func(p *pczt.PCZT) { p.Actions[0].Output.Amount++ }},
		{"Output_Memo_bitflip", func(p *pczt.PCZT) { p.Actions[0].Output.Memo[0] ^= 0x01 }},
		{"Output_Memo_len", func(p *pczt.PCZT) { p.Actions[0].Output.Memo = append(p.Actions[0].Output.Memo, 0x00) }},
	}

	for _, tc := range mutations {
		t.Run("sensitive_to_"+tc.name, func(t *testing.T) {
			mut := base.Clone()
			tc.mutate(mut)
			if base.StructuralEqual(mut) {
				t.Fatalf("base.StructuralEqual(mut) returned true after mutating %s", tc.name)
			}
			if mut.StructuralEqual(base) {
				t.Fatalf("mut.StructuralEqual(base) returned true after mutating %s", tc.name)
			}
		})
	}
}

// --- 9. Concurrency Safety (-race) ---

func TestConcurrentReadOperationsRaceFree(t *testing.T) {
	shared, _ := buildPCZTAtState(t, pczt.StateCombined)
	peer := shared.Clone()
	peer.ID = "peer-id"

	const (
		goroutines = 32
		iterations = 200
	)

	var wg sync.WaitGroup
	errCh := make(chan error, goroutines)

	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				if err := shared.ValidateStructure(); err != nil {
					errCh <- fmt.Errorf("worker %d ValidateStructure: %w", worker, err)
					return
				}
				if !shared.StructuralEqual(peer) {
					errCh <- fmt.Errorf("worker %d StructuralEqual unexpectedly false", worker)
					return
				}
				if shared.SpendCount() != 2 || shared.OutputCount() != 3 || !shared.AllSpendsSigned() {
					errCh <- fmt.Errorf("worker %d unexpected counts/signed state", worker)
					return
				}
				// Clone and aggressively mutate the clone concurrently to catch any shared-backing-array races.
				cp := shared.Clone()
				cp.Sighash[0] = byte(worker)
				cp.BindingSig[0] = byte(i)
				cp.Actions[0].Spend.Nullifier[0] = byte(worker ^ i)
				cp.Actions[0].Spend.Proof[0] = byte(i)
				cp.Actions[0].Output.Memo[0] = byte(worker)
			}
		}(g)
	}

	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatal(err)
	}
}
