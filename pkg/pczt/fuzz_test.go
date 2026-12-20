package pczt_test

import (
	"bytes"
	"encoding/json"
	"math"
	"testing"

	"zcash-paymaster/pkg/pczt"
)

func FuzzPCZTJSONAndValidateStructure(f *testing.F) {
	eng := pczt.NewMockEd25519Engine()

	// Seed with valid JSON PCZTs across lifecycle states, edge cases, and overflow payloads.
	seedPCZT := func(state pczt.State) []byte {
		p, err := pczt.NewPCZT("fuzz-seed-"+string(state), 2_500_000)
		if err != nil {
			f.Fatalf("NewPCZT: %v", err)
		}
		kp, err := eng.GenerateKeyPair()
		if err != nil {
			f.Fatalf("GenerateKeyPair: %v", err)
		}
		if err := p.AddAction(pczt.Action{
			Spend: &pczt.Spend{
				NoteID:      "seed-s1",
				Nullifier:   bytes.Repeat([]byte{0x11}, 32),
				AssetID:     pczt.AssetZEC,
				Amount:      50_000,
				OwnerPubKey: kp.PublicKey,
			},
			Output: &pczt.Output{
				NoteID:           "seed-o1",
				RecipientAddress: "u1seedrecipient",
				AssetID:          pczt.AssetZEC,
				Amount:           40_000,
				Memo:             []byte("seed"),
			},
		}); err != nil {
			f.Fatalf("AddAction: %v", err)
		}
		if state == pczt.StateIOFinalized || state == pczt.StateCombined {
			if err := p.FinalizeIO(10_000, eng); err != nil {
				f.Fatalf("FinalizeIO: %v", err)
			}
		}
		if state == pczt.StateCombined {
			proof, err := eng.GenerateProof(p.Sighash, p.Actions[0])
			if err != nil {
				f.Fatalf("GenerateProof: %v", err)
			}
			sig, err := eng.Sign(kp.PrivateKey, p.Sighash)
			if err != nil {
				f.Fatalf("Sign: %v", err)
			}
			if err := p.AttachSpendAuth(0, proof, sig); err != nil {
				f.Fatalf("AttachSpendAuth: %v", err)
			}
			bsig, err := eng.ComputeBindingSig(p)
			if err != nil {
				f.Fatalf("ComputeBindingSig: %v", err)
			}
			if err := p.AttachBindingSig(bsig); err != nil {
				f.Fatalf("AttachBindingSig: %v", err)
			}
		}
		raw, err := json.Marshal(p)
		if err != nil {
			f.Fatalf("json.Marshal: %v", err)
		}
		return raw
	}

	f.Add(seedPCZT(pczt.StateConstructing))
	f.Add(seedPCZT(pczt.StateIOFinalized))
	f.Add(seedPCZT(pczt.StateCombined))
	f.Add([]byte{})
	f.Add([]byte("null"))
	f.Add([]byte("{malformed"))
	f.Add([]byte(`{"id":"ovf","version":1,"state":"Constructing","actions":[{"index":0,"spend":{"note_id":"a","nullifier":"AQ==","asset_id":"USDC","amount":18446744073709551615,"owner_pub_key":"AQ=="}},{"index":1,"spend":{"note_id":"b","nullifier":"Ag==","asset_id":"USDC","amount":18446744073709551615,"owner_pub_key":"AQ=="}}]}`))

	f.Fuzz(func(t *testing.T, raw []byte) {
		var p pczt.PCZT
		if err := json.Unmarshal(raw, &p); err != nil {
			return
		}

		// Must never panic on any untrusted JSON-decoded structure.
		_ = p.ValidateStructure()

		cp := p.Clone()
		if !cp.StructuralEqual(&p) || !p.StructuralEqual(cp) {
			t.Fatal("Clone() is not StructuralEqual to original")
		}

		_ = pczt.ValidateBalances(&p, pczt.DefaultMinFee)
		_ = pczt.ValidateZSABalances(&p)

		h1, err := eng.ComputeSighash(&p)
		if err == nil {
			if len(h1) != pczt.SighashSize {
				t.Fatalf("ComputeSighash returned len=%d, want %d", len(h1), pczt.SighashSize)
			}
			h2, err2 := eng.ComputeSighash(&p)
			if err2 != nil {
				t.Fatalf("second ComputeSighash failed unexpectedly: %v", err2)
			}
			if !bytes.Equal(h1, h2) {
				t.Fatalf("non-deterministic ComputeSighash: %x != %x", h1, h2)
			}
		}
	})
}

func FuzzSighashCanonicalDeterminism(f *testing.F) {
	eng1 := pczt.NewMockEd25519Engine()
	eng2 := pczt.NewMockEd25519Engine()

	f.Add("note-1", "USDC", "u1alice", uint64(100_000_000), []byte("hello"), uint64(25_000))
	f.Add("ab", "c", "u1bob", uint64(1), []byte{}, uint64(0))
	f.Add("a", "bc", "u1charlie", uint64(math.MaxUint64-1), []byte{0x00, 0xff, 0x01}, uint64(math.MaxUint64))
	f.Add("\x00\xff", "ZSA\x00ID", "addr\n\t", uint64(42), []byte("binary\x00memo"), uint64(15_000))

	f.Fuzz(func(t *testing.T, noteID, assetID, recipient string, amount uint64, memo []byte, fee uint64) {
		// Ensure structurally valid non-empty fields while preserving arbitrary fuzz bytes inside them.
		validNoteID := "n-" + noteID
		validAssetID := pczt.AssetID("ZSA-" + assetID)
		validRecipient := "u1-" + recipient
		if amount == 0 {
			amount = 1
		}

		p := &pczt.PCZT{
			ID:           "fuzz-det",
			Version:      pczt.CurrentVersion,
			State:        pczt.StateConstructing,
			ExpiryHeight: 2_500_000,
			Fee:          fee,
			Actions: []pczt.Action{
				{
					Index: 0,
					Spend: &pczt.Spend{
						NoteID:      validNoteID,
						Nullifier:   bytes.Repeat([]byte{0x01}, 32),
						AssetID:     validAssetID,
						Amount:      amount,
						OwnerPubKey: bytes.Repeat([]byte{0x02}, 32),
					},
				},
				{
					Index: 1,
					Output: &pczt.Output{
						NoteID:           "o-" + noteID,
						RecipientAddress: validRecipient,
						AssetID:          validAssetID,
						Amount:           amount,
						Memo:             memo,
					},
				},
				{
					Index: 2,
					Spend: &pczt.Spend{
						NoteID:      "relayer-zec",
						Nullifier:   bytes.Repeat([]byte{0x03}, 32),
						AssetID:     pczt.AssetZEC,
						Amount:      100_000,
						OwnerPubKey: bytes.Repeat([]byte{0x04}, 32),
					},
				},
			},
		}

		h1, err1 := eng1.ComputeSighash(p)
		if err1 != nil {
			t.Fatalf("eng1.ComputeSighash failed: %v", err1)
		}
		h2, err2 := eng2.ComputeSighash(p)
		if err2 != nil {
			t.Fatalf("eng2.ComputeSighash failed: %v", err2)
		}
		if len(h1) != pczt.SighashSize {
			t.Fatalf("sighash len = %d, want %d", len(h1), pczt.SighashSize)
		}
		if !bytes.Equal(h1, h2) {
			t.Fatalf("cross-engine sighash mismatch: %x != %x", h1, h2)
		}

		// Changing amount by +1 (when no overflow) MUST change sighash!
		if amount < math.MaxUint64 {
			mut := p.Clone()
			mut.Actions[0].Spend.Amount = amount + 1
			h3, err3 := eng1.ComputeSighash(mut)
			if err3 != nil {
				t.Fatalf("ComputeSighash(amount+1) failed: %v", err3)
			}
			if bytes.Equal(h1, h3) {
				t.Fatalf("sighash collision on amount %d vs %d: %x", amount, amount+1, h1)
			}
		}
	})
}
