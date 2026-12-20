package mempool_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"zcash-paymaster/internal/mempool"
	"zcash-paymaster/pkg/pczt"
)

const assetUSDC pczt.AssetID = "USDC"

func makeNF(tag byte, seed uint64) []byte {
	nf := make([]byte, 32)
	nf[0] = tag
	binary.BigEndian.PutUint64(nf[1:9], seed)
	copy(nf[9:], []byte("mempool-test-nf"))
	return nf
}

// buildValidGaslessTx builds a cryptographically valid, extracted gasless ZSA
// FinalTransaction with 3 actions (Client ZSA spend+recipient, Relayer ZSA fee,
// Relayer ZEC spend+change).
func buildValidGaslessTx(
	t *testing.T,
	eng pczt.CryptoEngine,
	id string,
	clientNF []byte,
	relayerNF []byte,
	fee uint64,
) *pczt.FinalTransaction {
	t.Helper()

	clientKP, err := eng.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(client): %v", err)
	}
	relayerKP, err := eng.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(relayer): %v", err)
	}

	p, err := pczt.NewPCZT(id, 3_000_000)
	if err != nil {
		t.Fatalf("NewPCZT: %v", err)
	}

	const zecSpend uint64 = 100_000
	if fee >= zecSpend {
		t.Fatalf("test fixture fee %d must be < %d", fee, zecSpend)
	}

	actions := []pczt.Action{
		{
			Spend: &pczt.Spend{
				NoteID:      id + "-client-zsa",
				Nullifier:   clientNF,
				AssetID:     assetUSDC,
				Amount:      100_000_000,
				OwnerPubKey: clientKP.PublicKey,
			},
			Output: &pczt.Output{
				NoteID:           id + "-recipient-zsa",
				RecipientAddress: "u1recipient0001",
				AssetID:          assetUSDC,
				Amount:           99_850_000,
				Memo:             []byte("payment"),
			},
		},
		{
			Output: &pczt.Output{
				NoteID:           id + "-relayer-fee-zsa",
				RecipientAddress: "u1relayer0001",
				AssetID:          assetUSDC,
				Amount:           150_000,
				Memo:             []byte("fee"),
			},
		},
		{
			Spend: &pczt.Spend{
				NoteID:      id + "-relayer-zec",
				Nullifier:   relayerNF,
				AssetID:     pczt.AssetZEC,
				Amount:      zecSpend,
				OwnerPubKey: relayerKP.PublicKey,
			},
			Output: &pczt.Output{
				NoteID:           id + "-relayer-zec-chg",
				RecipientAddress: "u1relayer0001",
				AssetID:          pczt.AssetZEC,
				Amount:           zecSpend - fee,
			},
		},
	}

	for i, act := range actions {
		if err := p.AddAction(act); err != nil {
			t.Fatalf("AddAction(%d): %v", i, err)
		}
	}
	if err := p.FinalizeIO(fee, eng); err != nil {
		t.Fatalf("FinalizeIO: %v", err)
	}

	proof0, err := eng.GenerateProof(p.Sighash, p.Actions[0])
	if err != nil {
		t.Fatalf("GenerateProof(0): %v", err)
	}
	sig0, err := eng.Sign(clientKP.PrivateKey, p.Sighash)
	if err != nil {
		t.Fatalf("Sign(0): %v", err)
	}
	if err := p.AttachSpendAuth(0, proof0, sig0); err != nil {
		t.Fatalf("AttachSpendAuth(0): %v", err)
	}

	proof2, err := eng.GenerateProof(p.Sighash, p.Actions[2])
	if err != nil {
		t.Fatalf("GenerateProof(2): %v", err)
	}
	sig2, err := eng.Sign(relayerKP.PrivateKey, p.Sighash)
	if err != nil {
		t.Fatalf("Sign(2): %v", err)
	}
	if err := p.AttachSpendAuth(2, proof2, sig2); err != nil {
		t.Fatalf("AttachSpendAuth(2): %v", err)
	}

	bsig, err := eng.ComputeBindingSig(p)
	if err != nil {
		t.Fatalf("ComputeBindingSig: %v", err)
	}
	if err := p.AttachBindingSig(bsig); err != nil {
		t.Fatalf("AttachBindingSig: %v", err)
	}

	tx, err := eng.ExtractTransaction(p)
	if err != nil {
		t.Fatalf("ExtractTransaction: %v", err)
	}
	return tx
}

func TestNewSimulatorNilEngine(t *testing.T) {
	if _, err := mempool.NewSimulator(nil); !errors.Is(err, mempool.ErrNilEngine) {
		t.Fatalf("NewSimulator(nil): got %v, want ErrNilEngine", err)
	}
}

func TestSimulatorZeroTrustValidation(t *testing.T) {
	eng := pczt.NewMockEd25519Engine()

	t.Run("accepts_valid_txs_preserves_order_and_isolates_clones", func(t *testing.T) {
		sim, err := mempool.NewSimulator(eng)
		if err != nil {
			t.Fatalf("NewSimulator: %v", err)
		}

		clientNF1, relNF1 := makeNF('C', 1), makeNF('R', 1)
		clientNF2, relNF2 := makeNF('C', 2), makeNF('R', 2)

		tx1 := buildValidGaslessTx(t, eng, "tx-1", clientNF1, relNF1, 15_000)
		tx2 := buildValidGaslessTx(t, eng, "tx-2", clientNF2, relNF2, 20_000)

		if err := sim.Submit(tx1); err != nil {
			t.Fatalf("Submit(tx1): %v", err)
		}
		if err := sim.Submit(tx2); err != nil {
			t.Fatalf("Submit(tx2): %v", err)
		}

		if sim.Count() != 2 {
			t.Fatalf("Count() = %d, want 2", sim.Count())
		}
		for _, nf := range [][]byte{clientNF1, relNF1, clientNF2, relNF2} {
			if !sim.HasNullifier(nf) {
				t.Fatalf("expected HasNullifier(%x) == true", nf[:8])
			}
		}
		if sim.HasNullifier(nil) || sim.HasNullifier([]byte{}) || sim.HasNullifier(makeNF('X', 99)) {
			t.Fatal("HasNullifier returned true for unknown/empty nullifier")
		}

		if _, err := sim.Get("nonexistent"); !errors.Is(err, mempool.ErrTxNotFound) {
			t.Fatalf("Get(nonexistent): got %v, want ErrTxNotFound", err)
		}

		// Verify Get returns deep clone (caller mutation does not affect stored tx).
		got1, err := sim.Get(tx1.TxID)
		if err != nil {
			t.Fatalf("Get(tx1): %v", err)
		}
		origSig0 := got1.Sighash[0]
		got1.Sighash[0] ^= 0xff
		got1.Actions[0].Output.Amount = 1

		got1Again, err := sim.Get(tx1.TxID)
		if err != nil {
			t.Fatalf("Get(tx1) second call: %v", err)
		}
		if got1Again.Sighash[0] != origSig0 || got1Again.Actions[0].Output.Amount != 99_850_000 {
			t.Fatal("Get() returned aliased FinalTransaction instead of deep clone")
		}

		// Verify List preserves insertion order and returns deep clones.
		list := sim.List()
		if len(list) != 2 || list[0].TxID != tx1.TxID || list[1].TxID != tx2.TxID {
			t.Fatalf("List order mismatch: got %v", list)
		}
		list[0].Sighash[0] ^= 0xff
		check, _ := sim.Get(tx1.TxID)
		if check.Sighash[0] != origSig0 {
			t.Fatal("List() returned aliased FinalTransaction")
		}
	})

	t.Run("rejects_all_malformed_tampered_and_underpriced_transactions", func(t *testing.T) {
		baseTx := buildValidGaslessTx(t, eng, "valid-base", makeNF('C', 10), makeNF('R', 10), 15_000)

		recomputeTxID := func(t *testing.T, tx *pczt.FinalTransaction) {
			t.Helper()
			tx.RawBytes = nil
			id, err := eng.ComputeTxID(tx)
			if err != nil {
				t.Fatalf("recompute ComputeTxID: %v", err)
			}
			tx.TxID = id
		}

		cases := []struct {
			name     string
			build    func(t *testing.T) *pczt.FinalTransaction
			wantErrs []error
		}{
			{
				name:     "nil_tx",
				build:    func(t *testing.T) *pczt.FinalTransaction { return nil },
				wantErrs: []error{mempool.ErrInvalidTransaction},
			},
			{
				name: "empty_tx_id",
				build: func(t *testing.T) *pczt.FinalTransaction {
					tx := baseTx.Clone()
					tx.TxID = ""
					return tx
				},
				wantErrs: []error{mempool.ErrInvalidTransaction},
			},
			{
				name: "mismatched_tx_id",
				build: func(t *testing.T) *pczt.FinalTransaction {
					tx := baseTx.Clone()
					tx.TxID = "0000000000000000000000000000000000000000000000000000000000000000"
					return tx
				},
				wantErrs: []error{mempool.ErrInvalidTransaction},
			},
			{
				name: "tampered_raw_bytes",
				build: func(t *testing.T) *pczt.FinalTransaction {
					tx := baseTx.Clone()
					tx.RawBytes[len(tx.RawBytes)-1] ^= 0x01
					return tx
				},
				wantErrs: []error{mempool.ErrInvalidTransaction},
			},
			{
				name: "tampered_sighash_with_recomputed_txid",
				build: func(t *testing.T) *pczt.FinalTransaction {
					tx := baseTx.Clone()
					tx.Sighash[0] ^= 0x01
					recomputeTxID(t, tx)
					return tx
				},
				wantErrs: []error{mempool.ErrInvalidTransaction, pczt.ErrInvalidSighash},
			},
			{
				name: "tampered_output_recipient_with_recomputed_txid",
				build: func(t *testing.T) *pczt.FinalTransaction {
					tx := baseTx.Clone()
					tx.Actions[0].Output.RecipientAddress = "u1attackeraddress"
					recomputeTxID(t, tx)
					return tx
				},
				wantErrs: []error{mempool.ErrInvalidTransaction, pczt.ErrInvalidSighash},
			},
			{
				name: "tampered_output_amount_with_recomputed_txid",
				build: func(t *testing.T) *pczt.FinalTransaction {
					tx := baseTx.Clone()
					tx.Actions[0].Output.Amount += 100
					recomputeTxID(t, tx)
					return tx
				},
				wantErrs: []error{mempool.ErrInvalidTransaction, pczt.ErrInvalidSighash},
			},
			{
				name: "insufficient_ZIP317_fee_validly_signed_3_actions_10000_fee",
				build: func(t *testing.T) *pczt.FinalTransaction {
					// 3 actions require ZIP 317 min fee of 15,000; 10,000 is validly signed but underpriced!
					return buildValidGaslessTx(t, eng, "underpriced", makeNF('C', 11), makeNF('R', 11), 10_000)
				},
				wantErrs: []error{mempool.ErrInvalidTransaction, pczt.ErrInsufficientFee},
			},
			{
				name: "unbalanced_ZSA_with_recomputed_sighash_and_txid",
				build: func(t *testing.T) *pczt.FinalTransaction {
					tx := baseTx.Clone()
					tx.Actions[0].Output.Amount += 1 // inflates USDC by 1
					h, err := eng.ComputeSighash(tx.ToPCZT())
					if err != nil {
						t.Fatalf("ComputeSighash: %v", err)
					}
					tx.Sighash = h
					recomputeTxID(t, tx)
					return tx
				},
				wantErrs: []error{mempool.ErrInvalidTransaction, pczt.ErrBalanceMismatch},
			},
			{
				name: "forged_1bit_flipped_spend_proof",
				build: func(t *testing.T) *pczt.FinalTransaction {
					tx := baseTx.Clone()
					tx.Actions[0].Spend.Proof[0] ^= 0x01
					recomputeTxID(t, tx)
					return tx
				},
				wantErrs: []error{mempool.ErrInvalidTransaction, pczt.ErrInvalidProof},
			},
			{
				name: "forged_1bit_flipped_spend_signature",
				build: func(t *testing.T) *pczt.FinalTransaction {
					tx := baseTx.Clone()
					tx.Actions[0].Spend.Signature[0] ^= 0x01
					recomputeTxID(t, tx)
					return tx
				},
				wantErrs: []error{mempool.ErrInvalidTransaction, pczt.ErrInvalidSignature},
			},
			{
				name: "forged_1bit_flipped_binding_sig_bvk",
				build: func(t *testing.T) *pczt.FinalTransaction {
					tx := baseTx.Clone()
					tx.BindingSig[0] ^= 0x01
					recomputeTxID(t, tx)
					return tx
				},
				wantErrs: []error{mempool.ErrInvalidTransaction, pczt.ErrInvalidBindingSig},
			},
			{
				name: "forged_1bit_flipped_binding_sig_ed25519",
				build: func(t *testing.T) *pczt.FinalTransaction {
					tx := baseTx.Clone()
					tx.BindingSig[len(tx.BindingSig)-1] ^= 0x01
					recomputeTxID(t, tx)
					return tx
				},
				wantErrs: []error{mempool.ErrInvalidTransaction, pczt.ErrInvalidBindingSig},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sim, err := mempool.NewSimulator(eng)
				if err != nil {
					t.Fatalf("NewSimulator: %v", err)
				}
				tx := tc.build(t)
				err = sim.Submit(tx)
				if err == nil {
					t.Fatalf("expected Submit to fail with %v, got nil", tc.wantErrs)
				}
				for _, want := range tc.wantErrs {
					if !errors.Is(err, want) {
						t.Fatalf("got error %q, expected errors.Is(_, %v)", err, want)
					}
				}
				if sim.Count() != 0 {
					t.Fatalf("mempool polluted after rejected tx: Count()=%d", sim.Count())
				}
			})
		}
	})
}

func TestSimulatorDoubleSpendAndDuplicateTxProtection(t *testing.T) {
	eng := pczt.NewMockEd25519Engine()
	sim, err := mempool.NewSimulator(eng)
	if err != nil {
		t.Fatalf("NewSimulator: %v", err)
	}

	clientNF1 := makeNF('C', 100)
	relNF1 := makeNF('R', 100)
	tx1 := buildValidGaslessTx(t, eng, "tx-orig", clientNF1, relNF1, 15_000)

	if err := sim.Submit(tx1); err != nil {
		t.Fatalf("Submit(tx1): %v", err)
	}

	// 1. Exact duplicate transaction -> ErrDuplicateTx.
	if err := sim.Submit(tx1.Clone()); !errors.Is(err, mempool.ErrDuplicateTx) {
		t.Fatalf("duplicate Submit: got %v, want ErrDuplicateTx", err)
	}
	if sim.Count() != 1 {
		t.Fatalf("Count() = %d, want 1", sim.Count())
	}

	// 2. Different valid tx reusing client nullifier -> ErrDoubleSpend, fresh relayer NF NOT recorded.
	freshRelNF := makeNF('R', 101)
	txDupClient := buildValidGaslessTx(t, eng, "tx-dup-client", clientNF1, freshRelNF, 15_000)
	if err := sim.Submit(txDupClient); !errors.Is(err, mempool.ErrDoubleSpend) {
		t.Fatalf("reused client nullifier: got %v, want ErrDoubleSpend", err)
	}
	if sim.Count() != 1 || sim.HasNullifier(freshRelNF) {
		t.Fatal("mempool state corrupted after rejected client double-spend")
	}

	// 3. Different valid tx reusing relayer nullifier -> ErrDoubleSpend, fresh client NF NOT recorded.
	freshClientNF := makeNF('C', 102)
	txDupRelayer := buildValidGaslessTx(t, eng, "tx-dup-relayer", freshClientNF, relNF1, 15_000)
	if err := sim.Submit(txDupRelayer); !errors.Is(err, mempool.ErrDoubleSpend) {
		t.Fatalf("reused relayer nullifier: got %v, want ErrDoubleSpend", err)
	}
	if sim.Count() != 1 || sim.HasNullifier(freshClientNF) {
		t.Fatal("mempool state corrupted after rejected relayer double-spend")
	}

	// 4. Subsequent valid tx using the unspent fresh nullifiers MUST succeed cleanly.
	txClean := buildValidGaslessTx(t, eng, "tx-clean", freshClientNF, freshRelNF, 15_000)
	if err := sim.Submit(txClean); err != nil {
		t.Fatalf("clean tx with unspent nullifiers failed: %v", err)
	}
	if sim.Count() != 2 {
		t.Fatalf("Count() = %d, want 2", sim.Count())
	}
}

func TestSimulatorConcurrencyAndDoubleSpendRace(t *testing.T) {
	eng := pczt.NewMockEd25519Engine()
	sim, err := mempool.NewSimulator(eng)
	if err != nil {
		t.Fatalf("NewSimulator: %v", err)
	}

	const (
		distinctCount = 16
		racerCount    = 16
	)

	// Pre-build transactions before launching goroutines to maximize contention on Submit.
	distinctTxs := make([]*pczt.FinalTransaction, distinctCount)
	for i := 0; i < distinctCount; i++ {
		distinctTxs[i] = buildValidGaslessTx(
			t, eng,
			fmt.Sprintf("distinct-%d", i),
			makeNF('D', uint64(i+1)),
			makeNF('E', uint64(i+1)),
			15_000,
		)
	}

	sharedClientNF := makeNF('S', 999)
	racingTxs := make([]*pczt.FinalTransaction, racerCount)
	for i := 0; i < racerCount; i++ {
		racingTxs[i] = buildValidGaslessTx(
			t, eng,
			fmt.Sprintf("racer-%d", i),
			sharedClientNF,
			makeNF('F', uint64(i+1)),
			15_000,
		)
	}

	start := make(chan struct{})
	var (
		wg          sync.WaitGroup
		racerWins   atomic.Int32
		racerDups   atomic.Int32
		errCh       = make(chan error, distinctCount+racerCount+8)
		stopReaders = make(chan struct{})
	)

	// Concurrent readers.
	for r := 0; r < 8; r++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			for {
				select {
				case <-stopReaders:
					return
				default:
					_ = sim.Count()
					_ = sim.HasNullifier(sharedClientNF)
					_ = sim.List()
					_, _ = sim.Get(distinctTxs[idx%distinctCount].TxID)
				}
			}
		}(r)
	}

	var submitWG sync.WaitGroup
	// Concurrent distinct submissions.
	for i := 0; i < distinctCount; i++ {
		submitWG.Add(1)
		go func(tx *pczt.FinalTransaction) {
			defer submitWG.Done()
			<-start
			if err := sim.Submit(tx); err != nil {
				errCh <- fmt.Errorf("distinct Submit(%s): %w", tx.TxID, err)
			}
		}(distinctTxs[i])
	}

	// Concurrent double-spend racers (all share sharedClientNF).
	for i := 0; i < racerCount; i++ {
		submitWG.Add(1)
		go func(tx *pczt.FinalTransaction) {
			defer submitWG.Done()
			<-start
			err := sim.Submit(tx)
			switch {
			case err == nil:
				racerWins.Add(1)
			case errors.Is(err, mempool.ErrDoubleSpend):
				racerDups.Add(1)
			default:
				errCh <- fmt.Errorf("racer Submit(%s) unexpected err: %w", tx.TxID, err)
			}
		}(racingTxs[i])
	}

	close(start)
	submitWG.Wait()
	close(stopReaders)
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatal(err)
	}

	if racerWins.Load() != 1 {
		t.Fatalf("expected EXACTLY 1 double-spend racer to win, got %d", racerWins.Load())
	}
	if racerDups.Load() != racerCount-1 {
		t.Fatalf("expected %d ErrDoubleSpend rejections, got %d", racerCount-1, racerDups.Load())
	}
	if sim.Count() != distinctCount+1 {
		t.Fatalf("final Count() = %d, want %d", sim.Count(), distinctCount+1)
	}
	if list := sim.List(); len(list) != distinctCount+1 {
		t.Fatalf("List() len = %d, want %d", len(list), distinctCount+1)
	}
}

func TestSimulatorHasNullifierConsistencyWithByteClone(t *testing.T) {
	eng := pczt.NewMockEd25519Engine()
	sim, err := mempool.NewSimulator(eng)
	if err != nil {
		t.Fatalf("NewSimulator: %v", err)
	}
	nf := makeNF('C', 777)
	tx := buildValidGaslessTx(t, eng, "clone-check", nf, makeNF('R', 777), 15_000)
	if err := sim.Submit(tx); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	// Mutating caller's original tx after Submit must not alter mempool state.
	tx.Actions[0].Spend.Nullifier[0] ^= 0xff
	stored, err := sim.Get(tx.TxID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !bytes.Equal(stored.Actions[0].Spend.Nullifier, nf) {
		t.Fatal("Submit aliased caller's FinalTransaction")
	}
}
