package pczt_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sync"
	"testing"

	"zcash-paymaster/pkg/pczt"
)

// --- Helpers for MockEd25519Engine E2E & Adversarial Tests ---

type gaslessFixture struct {
	pczt        *pczt.PCZT
	clientKeys  pczt.KeyPair
	relayerKeys pczt.KeyPair
	eng         *pczt.MockEd25519Engine
}

// buildRealGaslessPCZT builds a cryptographically valid gasless ZSA PCZT using
// MockEd25519Engine and advances it to the requested state:
//   - Action 0: Client spends 100.00 USDC (100_000_000 micro-USDC) -> 99.85 USDC (99_850_000) to recipient
//   - Action 1: Output-only relayer fee of 0.15 USDC (150_000) to relayer
//   - Action 2: Relayer spends 50_000 zatoshi ZEC -> 25_000 zatoshi ZEC change (25_000 zatoshi fee)
func buildRealGaslessPCZT(t *testing.T, target pczt.State) *gaslessFixture {
	t.Helper()
	eng := pczt.NewMockEd25519Engine()

	clientKP, err := eng.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(client): %v", err)
	}
	relayerKP, err := eng.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(relayer): %v", err)
	}

	p, err := pczt.NewPCZT("pczt-real-gasless-001", 2_750_000)
	if err != nil {
		t.Fatalf("NewPCZT: %v", err)
	}

	fx := &gaslessFixture{
		pczt:        p,
		clientKeys:  clientKP,
		relayerKeys: relayerKP,
		eng:         eng,
	}
	if target == pczt.StateCreated {
		return fx
	}

	actions := []pczt.Action{
		{
			Spend: &pczt.Spend{
				NoteID:      "client-usdc-note-1",
				Nullifier:   bytes.Repeat([]byte{0x11}, 32),
				AssetID:     assetUSDC,
				Amount:      100_000_000, // 100.00 USDC
				OwnerPubKey: clientKP.PublicKey,
			},
			Output: &pczt.Output{
				NoteID:           "recipient-usdc-out-1",
				RecipientAddress: "u1recipientaddress0001",
				AssetID:          assetUSDC,
				Amount:           99_850_000, // 99.85 USDC
				Memo:             []byte("gasless-zsa-payment"),
			},
		},
		{
			Output: &pczt.Output{
				NoteID:           "relayer-usdc-fee-1",
				RecipientAddress: "u1relayeraddress0001",
				AssetID:          assetUSDC,
				Amount:           150_000, // 0.15 USDC
				Memo:             []byte("relayer-fee"),
			},
		},
		{
			Spend: &pczt.Spend{
				NoteID:      "relayer-zec-note-1",
				Nullifier:   bytes.Repeat([]byte{0x22}, 32),
				AssetID:     pczt.AssetZEC,
				Amount:      50_000,
				OwnerPubKey: relayerKP.PublicKey,
			},
			Output: &pczt.Output{
				NoteID:           "relayer-zec-change-1",
				RecipientAddress: "u1relayerchange0001",
				AssetID:          pczt.AssetZEC,
				Amount:           25_000,
				Memo:             []byte("zec-change"),
			},
		},
	}
	for i, act := range actions {
		if err := p.AddAction(act); err != nil {
			t.Fatalf("AddAction(%d): %v", i, err)
		}
	}
	if target == pczt.StateConstructing {
		return fx
	}

	const fee uint64 = 25_000
	if err := p.FinalizeIO(fee, eng); err != nil {
		t.Fatalf("FinalizeIO: %v", err)
	}
	if target == pczt.StateIOFinalized {
		return fx
	}

	// Client proves & signs Action 0.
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
	if target == pczt.StatePartiallySigned {
		return fx
	}

	// Relayer proves & signs Action 2.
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
	if target == pczt.StateFullySigned {
		return fx
	}

	// Combiner computes & attaches binding signature.
	bsig, err := eng.ComputeBindingSig(p)
	if err != nil {
		t.Fatalf("ComputeBindingSig: %v", err)
	}
	if err := p.AttachBindingSig(bsig); err != nil {
		t.Fatalf("AttachBindingSig: %v", err)
	}
	if target == pczt.StateCombined {
		return fx
	}

	if _, err := eng.ExtractTransaction(p); err != nil {
		t.Fatalf("ExtractTransaction: %v", err)
	}
	if target == pczt.StateExtracted {
		return fx
	}

	t.Fatalf("unsupported target state %q", target)
	return nil
}

// --- 1. Integer Overflow & Balance Validation (validator.go) ---

func TestCalculateZIP317Fee(t *testing.T) {
	tests := []struct {
		name        string
		actionCount int
		want        uint64
	}{
		{"negative_100", -100, 10_000},
		{"negative_1", -1, 10_000},
		{"zero", 0, 10_000},
		{"one_action_grace_floor", 1, 10_000},
		{"two_actions_grace_boundary", 2, 10_000},
		{"three_actions", 3, 15_000},
		{"five_actions", 5, 25_000},
		{"overflow_saturates_max_uint64", math.MaxInt, math.MaxUint64},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := pczt.CalculateZIP317Fee(tc.actionCount)
			if got != tc.want {
				t.Fatalf("CalculateZIP317Fee(%d) = %d, want %d", tc.actionCount, got, tc.want)
			}
		})
	}
}

func TestValidatorOverflowAndBalanceEnforcement(t *testing.T) {
	makePCZT := func(actions []pczt.Action) *pczt.PCZT {
		for i := range actions {
			actions[i].Index = i
		}
		return &pczt.PCZT{
			ID:           "val-test",
			Version:      pczt.CurrentVersion,
			State:        pczt.StateConstructing,
			ExpiryHeight: 1000,
			Actions:      actions,
		}
	}

	t.Run("spend_sum_overflow_ZSA", func(t *testing.T) {
		p := makePCZT([]pczt.Action{
			{Spend: newValidZSASpend("s1", 0x01, math.MaxUint64-5)},
			{Spend: newValidZSASpend("s2", 0x02, 10)},
		})
		if _, err := pczt.ComputeAssetBalances(p); !errors.Is(err, pczt.ErrAmountOverflow) {
			t.Fatalf("ComputeAssetBalances: got %v, want ErrAmountOverflow", err)
		}
		if err := pczt.ValidateBalances(p, 0); !errors.Is(err, pczt.ErrAmountOverflow) {
			t.Fatalf("ValidateBalances: got %v, want ErrAmountOverflow", err)
		}
		if err := pczt.ValidateZSABalances(p); !errors.Is(err, pczt.ErrAmountOverflow) {
			t.Fatalf("ValidateZSABalances: got %v, want ErrAmountOverflow", err)
		}
	})

	t.Run("spend_sum_overflow_ZEC", func(t *testing.T) {
		p := makePCZT([]pczt.Action{
			{Spend: newValidZECSpend("s1", 0x01, math.MaxUint64-5)},
			{Spend: newValidZECSpend("s2", 0x02, 10)},
		})
		if err := pczt.ValidateBalances(p, 0); !errors.Is(err, pczt.ErrAmountOverflow) {
			t.Fatalf("got %v, want ErrAmountOverflow", err)
		}
	})

	t.Run("output_sum_overflow_ZSA", func(t *testing.T) {
		p := makePCZT([]pczt.Action{
			{
				Spend:  newValidZSASpend("s1", 0x01, 100),
				Output: newValidOutput("o1", "u1a", assetUSDC, math.MaxUint64-5, nil),
			},
			{
				Output: newValidOutput("o2", "u1b", assetUSDC, 10, nil),
			},
		})
		if err := pczt.ValidateBalances(p, 0); !errors.Is(err, pczt.ErrAmountOverflow) {
			t.Fatalf("got %v, want ErrAmountOverflow", err)
		}
	})

	t.Run("output_sum_overflow_ZEC", func(t *testing.T) {
		p := makePCZT([]pczt.Action{
			{
				Spend:  newValidZECSpend("s1", 0x01, math.MaxUint64),
				Output: newValidOutput("o1", "u1a", pczt.AssetZEC, math.MaxUint64-5, nil),
			},
			{
				Output: newValidOutput("o2", "u1b", pczt.AssetZEC, 10, nil),
			},
		})
		if err := pczt.ValidateBalances(p, 0); !errors.Is(err, pczt.ErrAmountOverflow) {
			t.Fatalf("got %v, want ErrAmountOverflow", err)
		}
	})

	t.Run("zero_amount_spend_and_output_rejected", func(t *testing.T) {
		zeroSpend := newValidZECSpend("s0", 0x01, 100)
		zeroSpend.Amount = 0
		p1 := makePCZT([]pczt.Action{{Spend: zeroSpend}})
		if err := pczt.ValidateBalances(p1, 0); !errors.Is(err, pczt.ErrInvalidAmount) {
			t.Fatalf("zero spend: got %v, want ErrInvalidAmount", err)
		}

		zeroOut := newValidOutput("o0", "u1a", pczt.AssetZEC, 100, nil)
		zeroOut.Amount = 0
		p2 := makePCZT([]pczt.Action{{Spend: newValidZECSpend("s1", 0x01, 100), Output: zeroOut}})
		if err := pczt.ValidateBalances(p2, 0); !errors.Is(err, pczt.ErrInvalidAmount) {
			t.Fatalf("zero output: got %v, want ErrInvalidAmount", err)
		}
	})

	t.Run("ZSA_imbalance_spends_gt_outputs_and_outputs_gt_spends", func(t *testing.T) {
		// ZSA spends > outputs (value leaked/burned)
		pBurn := makePCZT([]pczt.Action{
			{
				Spend:  newValidZSASpend("s1", 0x01, 1000),
				Output: newValidOutput("o1", "u1a", assetUSDC, 999, nil),
			},
			{Spend: newValidZECSpend("z1", 0x02, 20_000)},
		})
		if err := pczt.ValidateBalances(pBurn, 10_000); !errors.Is(err, pczt.ErrBalanceMismatch) {
			t.Fatalf("ZSA spends > outputs: got %v, want ErrBalanceMismatch", err)
		}

		// ZSA outputs > spends (inflation/mint attack!)
		pMint := makePCZT([]pczt.Action{
			{
				Spend:  newValidZSASpend("s1", 0x01, 1000),
				Output: newValidOutput("o1", "u1a", assetUSDC, 1001, nil),
			},
			{Spend: newValidZECSpend("z1", 0x02, 20_000)},
		})
		if err := pczt.ValidateBalances(pMint, 10_000); !errors.Is(err, pczt.ErrBalanceMismatch) {
			t.Fatalf("ZSA outputs > spends: got %v, want ErrBalanceMismatch", err)
		}
	})

	t.Run("ZEC_outputs_exceed_spends", func(t *testing.T) {
		p := makePCZT([]pczt.Action{
			{
				Spend:  newValidZECSpend("z1", 0x01, 10_000),
				Output: newValidOutput("o1", "u1a", pczt.AssetZEC, 10_001, nil),
			},
		})
		if err := pczt.ValidateBalances(p, 0); !errors.Is(err, pczt.ErrBalanceMismatch) {
			t.Fatalf("ZEC outputs > spends: got %v, want ErrBalanceMismatch", err)
		}
	})

	t.Run("ZEC_net_mismatch_with_declared_fee", func(t *testing.T) {
		// Pre-IOFrozen with explicit p.Fee > 0 that disagrees with net ZEC (20_000 - 5_000 = 15_000 != 10_000).
		pPre := makePCZT([]pczt.Action{
			{
				Spend:  newValidZECSpend("z1", 0x01, 20_000),
				Output: newValidOutput("o1", "u1a", pczt.AssetZEC, 5_000, nil),
			},
		})
		pPre.Fee = 10_000
		if err := pczt.ValidateBalances(pPre, 10_000); !errors.Is(err, pczt.ErrBalanceMismatch) {
			t.Fatalf("pre-IOFrozen declared fee mismatch: got %v, want ErrBalanceMismatch", err)
		}

		// IO-frozen with p.Fee == 0 while net ZEC == 15_000 must still fail!
		pFrozen := pPre.Clone()
		pFrozen.State = pczt.StateIOFinalized
		pFrozen.Fee = 0
		if err := pczt.ValidateBalances(pFrozen, 0); !errors.Is(err, pczt.ErrBalanceMismatch) {
			t.Fatalf("IOFrozen declared fee 0 mismatch: got %v, want ErrBalanceMismatch", err)
		}
	})

	t.Run("ZEC_net_below_minFee", func(t *testing.T) {
		p := makePCZT([]pczt.Action{
			{
				Spend:  newValidZECSpend("z1", 0x01, 20_000),
				Output: newValidOutput("o1", "u1a", pczt.AssetZEC, 15_000, nil),
			},
		})
		if err := pczt.ValidateBalances(p, pczt.DefaultMinFee); !errors.Is(err, pczt.ErrInsufficientFee) {
			t.Fatalf("ZEC net < minFee: got %v, want ErrInsufficientFee", err)
		}
	})

	t.Run("duplicate_nullifiers_rejected", func(t *testing.T) {
		p := makePCZT([]pczt.Action{
			{Spend: newValidZECSpend("z1", 0x44, 15_000)},
			{Spend: newValidZECSpend("z2", 0x44, 15_000)},
		})
		if err := pczt.ValidateBalances(p, 10_000); !errors.Is(err, pczt.ErrDuplicateNullifier) {
			t.Fatalf("duplicate nullifier: got %v, want ErrDuplicateNullifier", err)
		}
	})

	t.Run("nil_empty_no_spends_rejected", func(t *testing.T) {
		if _, err := pczt.ComputeAssetBalances(nil); !errors.Is(err, pczt.ErrInvalidTransaction) {
			t.Fatalf("nil PCZT: got %v, want ErrInvalidTransaction", err)
		}
		if _, err := pczt.ComputeAssetBalances(&pczt.PCZT{}); !errors.Is(err, pczt.ErrNoActions) {
			t.Fatalf("0 actions: got %v, want ErrNoActions", err)
		}
		outOnly := makePCZT([]pczt.Action{{Output: newValidOutput("o1", "u1a", assetUSDC, 10, nil)}})
		if _, err := pczt.ComputeAssetBalances(outOnly); !errors.Is(err, pczt.ErrNoSpends) {
			t.Fatalf("0 spends: got %v, want ErrNoSpends", err)
		}
	})

	t.Run("ValidateZSABalances_pre_sponsor_cases", func(t *testing.T) {
		// Valid pre-sponsor ZSA-only PCZT (0 ZEC, balanced USDC).
		zsaOnly := makePCZT([]pczt.Action{
			{
				Spend:  newValidZSASpend("s1", 0x01, 1000),
				Output: newValidOutput("o1", "u1alice", assetUSDC, 950, nil),
			},
			{
				Output: newValidOutput("o2", "u1relayer", assetUSDC, 50, nil),
			},
		})
		if err := pczt.ValidateZSABalances(zsaOnly); err != nil {
			t.Fatalf("valid ZSA-only PCZT failed ValidateZSABalances: %v", err)
		}

		// Check deterministic alphabetical AssetID sorting in ComputeAssetBalances.
		multi := makePCZT([]pczt.Action{
			{Spend: newValidZECSpend("z1", 0x01, 20_000), Output: newValidOutput("o1", "u1a", pczt.AssetZEC, 10_000, nil)},
			{Spend: newValidZSASpend("s1", 0x02, 500), Output: newValidOutput("o2", "u1a", assetUSDC, 500, nil)},
		})
		bals, err := pczt.ComputeAssetBalances(multi)
		if err != nil {
			t.Fatalf("ComputeAssetBalances: %v", err)
		}
		if len(bals) != 2 || bals[0].AssetID != pczt.AssetZEC || bals[1].AssetID != assetUSDC {
			t.Fatalf("expected sorted [ZEC, ZSA:USDC], got %+v", bals)
		}

		// Unbalanced ZSA fails.
		zsaOnly.Actions[1].Output.Amount = 49
		if err := pczt.ValidateZSABalances(zsaOnly); !errors.Is(err, pczt.ErrBalanceMismatch) {
			t.Fatalf("unbalanced ZSA: got %v, want ErrBalanceMismatch", err)
		}

		// Negative ZEC net fails.
		negZEC := makePCZT([]pczt.Action{
			{Spend: newValidZSASpend("s1", 0x01, 100), Output: newValidOutput("o1", "u1a", assetUSDC, 100, nil)},
			{Spend: newValidZECSpend("z1", 0x02, 1000), Output: newValidOutput("o2", "u1a", pczt.AssetZEC, 1001, nil)},
		})
		if err := pczt.ValidateZSABalances(negZEC); !errors.Is(err, pczt.ErrBalanceMismatch) {
			t.Fatalf("negative ZEC net: got %v, want ErrBalanceMismatch", err)
		}
	})
}

// --- 2. Canonical Sighash & Length-Prefixing Collision Resistance ---

func TestCanonicalSighashDeterminismInvarianceAndCollisionResistance(t *testing.T) {
	eng1 := pczt.NewMockEd25519Engine()
	eng2 := pczt.NewMockEd25519Engine()

	fx := buildRealGaslessPCZT(t, pczt.StateCombined)

	t.Run("determinism_across_calls_and_engines", func(t *testing.T) {
		h1, err := eng1.ComputeSighash(fx.pczt)
		if err != nil {
			t.Fatalf("eng1.ComputeSighash: %v", err)
		}
		h2, err := eng1.ComputeSighash(fx.pczt)
		if err != nil {
			t.Fatalf("eng1.ComputeSighash(2): %v", err)
		}
		h3, err := eng2.ComputeSighash(fx.pczt)
		if err != nil {
			t.Fatalf("eng2.ComputeSighash: %v", err)
		}
		if len(h1) != pczt.SighashSize {
			t.Fatalf("sighash len = %d, want %d", len(h1), pczt.SighashSize)
		}
		if !bytes.Equal(h1, h2) || !bytes.Equal(h1, h3) {
			t.Fatal("ComputeSighash must be deterministic across calls and independent engines")
		}
	})

	t.Run("invariance_to_non_structural_and_witness_fields", func(t *testing.T) {
		baseHash, err := eng1.ComputeSighash(fx.pczt)
		if err != nil {
			t.Fatalf("ComputeSighash: %v", err)
		}

		alt := fx.pczt.Clone()
		alt.ID = "completely-different-id"
		alt.State = pczt.StateConstructing
		alt.Sighash = bytes.Repeat([]byte{0xee}, 32)
		alt.BindingSig = bytes.Repeat([]byte{0xdd}, 96)
		alt.Actions[0].Spend.Proof = bytes.Repeat([]byte{0xcc}, 32)
		alt.Actions[0].Spend.Signature = bytes.Repeat([]byte{0xbb}, 64)

		altHash, err := eng1.ComputeSighash(alt)
		if err != nil {
			t.Fatalf("ComputeSighash(alt): %v", err)
		}
		if !bytes.Equal(baseHash, altHash) {
			t.Fatal("ComputeSighash must be invariant to ID, State, Sighash, BindingSig, Proof, and Signature")
		}
	})

	t.Run("length_prefix_ambiguity_collision_resistance", func(t *testing.T) {
		pairCases := []struct {
			name string
			a    pczt.Action
			b    pczt.Action
		}{
			{
				name: "spend_NoteID_vs_AssetID_boundary",
				a: pczt.Action{Index: 0, Spend: &pczt.Spend{
					NoteID: "ab", Nullifier: []byte{1}, AssetID: "c", Amount: 10, OwnerPubKey: []byte{2},
				}},
				b: pczt.Action{Index: 0, Spend: &pczt.Spend{
					NoteID: "a", Nullifier: []byte{1}, AssetID: "bc", Amount: 10, OwnerPubKey: []byte{2},
				}},
			},
			{
				name: "spend_NoteID_vs_Nullifier_boundary",
				a: pczt.Action{Index: 0, Spend: &pczt.Spend{
					NoteID: "ab", Nullifier: []byte("c"), AssetID: "ZEC", Amount: 10, OwnerPubKey: []byte{2},
				}},
				b: pczt.Action{Index: 0, Spend: &pczt.Spend{
					NoteID: "a", Nullifier: []byte("bc"), AssetID: "ZEC", Amount: 10, OwnerPubKey: []byte{2},
				}},
			},
			{
				name: "output_NoteID_vs_RecipientAddress_boundary",
				a: pczt.Action{Index: 0, Output: &pczt.Output{
					NoteID: "ab", RecipientAddress: "c", AssetID: "ZEC", Amount: 10,
				}},
				b: pczt.Action{Index: 0, Output: &pczt.Output{
					NoteID: "a", RecipientAddress: "bc", AssetID: "ZEC", Amount: 10,
				}},
			},
			{
				name: "output_RecipientAddress_vs_AssetID_boundary",
				a: pczt.Action{Index: 0, Output: &pczt.Output{
					NoteID: "n", RecipientAddress: "ab", AssetID: "c", Amount: 10,
				}},
				b: pczt.Action{Index: 0, Output: &pczt.Output{
					NoteID: "n", RecipientAddress: "a", AssetID: "bc", Amount: 10,
				}},
			},
		}

		for _, tc := range pairCases {
			t.Run(tc.name, func(t *testing.T) {
				pa := &pczt.PCZT{ID: "p", Version: pczt.CurrentVersion, ExpiryHeight: 1, Actions: []pczt.Action{tc.a}}
				pb := &pczt.PCZT{ID: "p", Version: pczt.CurrentVersion, ExpiryHeight: 1, Actions: []pczt.Action{tc.b}}
				ha, err := eng1.ComputeSighash(pa)
				if err != nil {
					t.Fatalf("ComputeSighash(a): %v", err)
				}
				hb, err := eng1.ComputeSighash(pb)
				if err != nil {
					t.Fatalf("ComputeSighash(b): %v", err)
				}
				if bytes.Equal(ha, hb) {
					t.Fatalf("length-prefix collision detected for %s: %x == %x", tc.name, ha, hb)
				}
			})
		}
	})

	t.Run("ComputeSighash_rejects_invalid_inputs", func(t *testing.T) {
		if _, err := eng1.ComputeSighash(nil); !errors.Is(err, pczt.ErrInvalidTransaction) {
			t.Fatalf("nil: got %v, want ErrInvalidTransaction", err)
		}
		badVer := fx.pczt.Clone()
		badVer.Version = 99
		if _, err := eng1.ComputeSighash(badVer); !errors.Is(err, pczt.ErrInvalidVersion) {
			t.Fatalf("bad version: got %v, want ErrInvalidVersion", err)
		}
		noAct := fx.pczt.Clone()
		noAct.Actions = nil
		if _, err := eng1.ComputeSighash(noAct); !errors.Is(err, pczt.ErrNoActions) {
			t.Fatalf("no actions: got %v, want ErrNoActions", err)
		}
		badIdx := fx.pczt.Clone()
		badIdx.Actions[1].Index = 7
		if _, err := eng1.ComputeSighash(badIdx); !errors.Is(err, pczt.ErrInvalidAction) {
			t.Fatalf("bad index: got %v, want ErrInvalidAction", err)
		}
	})
}

func TestInvariant1OneBitStructuralMutationBreaksAllVerifications(t *testing.T) {
	fx := buildRealGaslessPCZT(t, pczt.StateCombined)
	eng := pczt.NewMockEd25519Engine()

	origHash := append([]byte(nil), fx.pczt.Sighash...)
	origAction0 := fx.pczt.Actions[0].Clone()
	origProof0 := append([]byte(nil), fx.pczt.Actions[0].Spend.Proof...)
	origSig0 := append([]byte(nil), fx.pczt.Actions[0].Spend.Signature...)
	origPub0 := append([]byte(nil), fx.pczt.Actions[0].Spend.OwnerPubKey...)

	mutations := []struct {
		name              string
		mutate            func(p *pczt.PCZT)
		expectSighashErr  error
		mutatesAction0    bool
		skipOwnerPubCheck bool
	}{
		{
			name:             "Version",
			mutate:           func(p *pczt.PCZT) { p.Version ^= 0x02 },
			expectSighashErr: pczt.ErrInvalidVersion,
		},
		{
			name:   "ExpiryHeight",
			mutate: func(p *pczt.PCZT) { p.ExpiryHeight ^= 1 },
		},
		{
			name:   "Fee",
			mutate: func(p *pczt.PCZT) { p.Fee ^= 1 },
		},
		{
			name:             "Action_Index",
			mutate:           func(p *pczt.PCZT) { p.Actions[0].Index = 1 },
			expectSighashErr: pczt.ErrInvalidAction,
			mutatesAction0:   true,
		},
		{
			name:           "Spend_NoteID",
			mutate:         func(p *pczt.PCZT) { p.Actions[0].Spend.NoteID = flipLastChar(p.Actions[0].Spend.NoteID) },
			mutatesAction0: true,
		},
		{
			name:           "Spend_Nullifier",
			mutate:         func(p *pczt.PCZT) { p.Actions[0].Spend.Nullifier[0] ^= 0x01 },
			mutatesAction0: true,
		},
		{
			name:           "Spend_AssetID",
			mutate:         func(p *pczt.PCZT) { p.Actions[0].Spend.AssetID = pczt.AssetID(flipLastChar(string(p.Actions[0].Spend.AssetID))) },
			mutatesAction0: true,
		},
		{
			name:           "Spend_Amount",
			mutate:         func(p *pczt.PCZT) { p.Actions[0].Spend.Amount ^= 1 },
			mutatesAction0: true,
		},
		{
			name:              "Spend_OwnerPubKey",
			mutate:            func(p *pczt.PCZT) { p.Actions[0].Spend.OwnerPubKey[0] ^= 0x01 },
			mutatesAction0:    true,
			skipOwnerPubCheck: true,
		},
		{
			name:           "Output_NoteID",
			mutate:         func(p *pczt.PCZT) { p.Actions[0].Output.NoteID = flipLastChar(p.Actions[0].Output.NoteID) },
			mutatesAction0: true,
		},
		{
			name:           "Output_RecipientAddress",
			mutate:         func(p *pczt.PCZT) { p.Actions[0].Output.RecipientAddress = flipLastChar(p.Actions[0].Output.RecipientAddress) },
			mutatesAction0: true,
		},
		{
			name:           "Output_AssetID",
			mutate:         func(p *pczt.PCZT) { p.Actions[0].Output.AssetID = pczt.AssetID(flipLastChar(string(p.Actions[0].Output.AssetID))) },
			mutatesAction0: true,
		},
		{
			name:           "Output_Amount",
			mutate:         func(p *pczt.PCZT) { p.Actions[0].Output.Amount ^= 1 },
			mutatesAction0: true,
		},
		{
			name:           "Output_Memo",
			mutate:         func(p *pczt.PCZT) { p.Actions[0].Output.Memo[0] ^= 0x01 },
			mutatesAction0: true,
		},
	}

	for _, tc := range mutations {
		t.Run("mutate_"+tc.name, func(t *testing.T) {
			mut := fx.pczt.Clone()
			tc.mutate(mut)

			// 1. VerifyBindingSig MUST fail on the mutated PCZT.
			if err := eng.VerifyBindingSig(mut); err == nil {
				t.Fatalf("VerifyBindingSig unexpectedly succeeded after mutating %s", tc.name)
			}

			// 2. ComputeSighash MUST either fail with expected error or produce a different sighash.
			mutHash, err := eng.ComputeSighash(mut)
			if tc.expectSighashErr != nil {
				if !errors.Is(err, tc.expectSighashErr) {
					t.Fatalf("ComputeSighash after mutating %s: got %v, want %v", tc.name, err, tc.expectSighashErr)
				}
			} else {
				if err != nil {
					t.Fatalf("ComputeSighash after mutating %s: unexpected error %v", tc.name, err)
				}
				if bytes.Equal(origHash, mutHash) {
					t.Fatalf("ComputeSighash did NOT change after mutating %s", tc.name)
				}

				// 3. Original proof and signature MUST fail against the mutated sighash.
				if err := eng.VerifyProof(mutHash, origAction0, origProof0); !errors.Is(err, pczt.ErrInvalidProof) {
					t.Fatalf("VerifyProof against mutated sighash (%s): got %v, want ErrInvalidProof", tc.name, err)
				}
				if err := eng.VerifySignature(origPub0, mutHash, origSig0); !errors.Is(err, pczt.ErrInvalidSignature) {
					t.Fatalf("VerifySignature against mutated sighash (%s): got %v, want ErrInvalidSignature", tc.name, err)
				}
			}

			// 4. If Action 0 itself was mutated, VerifyProof against original sighash MUST fail too.
			if tc.mutatesAction0 {
				if err := eng.VerifyProof(origHash, mut.Actions[0], origProof0); !errors.Is(err, pczt.ErrInvalidProof) {
					t.Fatalf("VerifyProof on mutated Action 0 (%s): got %v, want ErrInvalidProof", tc.name, err)
				}
			}
			// 5. If OwnerPubKey was mutated, VerifySignature with mutated pubkey MUST fail.
			if tc.skipOwnerPubCheck {
				if err := eng.VerifySignature(mut.Actions[0].Spend.OwnerPubKey, origHash, origSig0); !errors.Is(err, pczt.ErrInvalidSignature) {
					t.Fatalf("VerifySignature with mutated pubkey: got %v, want ErrInvalidSignature", err)
				}
			}
		})
	}
}

func flipLastChar(s string) string {
	b := []byte(s)
	b[len(b)-1] ^= 0x01
	return string(b)
}

// --- 3. Real Ed25519 Signatures & Action Proofs ---

func TestRealEd25519SignaturesAndActionProofs(t *testing.T) {
	eng := pczt.NewMockEd25519Engine()

	kp1, err := eng.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(1): %v", err)
	}
	kp2, err := eng.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(2): %v", err)
	}
	if len(kp1.PublicKey) != 32 || len(kp1.PrivateKey) != 64 {
		t.Fatalf("unexpected Ed25519 key sizes: pub=%d priv=%d", len(kp1.PublicKey), len(kp1.PrivateKey))
	}
	if bytes.Equal(kp1.PublicKey, kp2.PublicKey) || bytes.Equal(kp1.PrivateKey, kp2.PrivateKey) {
		t.Fatal("two generated key pairs collided")
	}

	sighash := bytes.Repeat([]byte{0x42}, pczt.SighashSize)
	sig, err := eng.Sign(kp1.PrivateKey, sighash)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(sig) != 64 {
		t.Fatalf("signature len = %d, want 64", len(sig))
	}
	if err := eng.VerifySignature(kp1.PublicKey, sighash, sig); err != nil {
		t.Fatalf("VerifySignature valid: %v", err)
	}

	t.Run("signature_adversarial_cases", func(t *testing.T) {
		// Wrong keypair
		if err := eng.VerifySignature(kp2.PublicKey, sighash, sig); !errors.Is(err, pczt.ErrInvalidSignature) {
			t.Fatalf("wrong pubkey: got %v, want ErrInvalidSignature", err)
		}

		// 1-bit flipped signature at start, middle, end
		for _, idx := range []int{0, 31, 63} {
			badSig := append([]byte(nil), sig...)
			badSig[idx] ^= 0x01
			if err := eng.VerifySignature(kp1.PublicKey, sighash, badSig); !errors.Is(err, pczt.ErrInvalidSignature) {
				t.Fatalf("bit-flip sig[%d]: got %v, want ErrInvalidSignature", idx, err)
			}
		}

		// Wrong sighash (1-bit flipped)
		badHash := append([]byte(nil), sighash...)
		badHash[15] ^= 0x80
		if err := eng.VerifySignature(kp1.PublicKey, badHash, sig); !errors.Is(err, pczt.ErrInvalidSignature) {
			t.Fatalf("wrong sighash: got %v, want ErrInvalidSignature", err)
		}

		// Wrong key/sighash/signature lengths
		for _, badPrivLen := range []int{0, 32, 63, 65} {
			if _, err := eng.Sign(make([]byte, badPrivLen), sighash); !errors.Is(err, pczt.ErrInvalidKey) {
				t.Fatalf("Sign privLen=%d: got %v, want ErrInvalidKey", badPrivLen, err)
			}
		}
		for _, badHashLen := range []int{0, 16, 31, 33} {
			if _, err := eng.Sign(kp1.PrivateKey, make([]byte, badHashLen)); !errors.Is(err, pczt.ErrInvalidSighash) {
				t.Fatalf("Sign hashLen=%d: got %v, want ErrInvalidSighash", badHashLen, err)
			}
			if err := eng.VerifySignature(kp1.PublicKey, make([]byte, badHashLen), sig); !errors.Is(err, pczt.ErrInvalidSighash) {
				t.Fatalf("VerifySignature hashLen=%d: got %v, want ErrInvalidSighash", badHashLen, err)
			}
		}
		for _, badPubLen := range []int{0, 31, 33, 64} {
			if err := eng.VerifySignature(make([]byte, badPubLen), sighash, sig); !errors.Is(err, pczt.ErrInvalidKey) {
				t.Fatalf("VerifySignature pubLen=%d: got %v, want ErrInvalidKey", badPubLen, err)
			}
		}
		for _, badSigLen := range []int{0, 32, 63, 65} {
			if err := eng.VerifySignature(kp1.PublicKey, sighash, make([]byte, badSigLen)); !errors.Is(err, pczt.ErrInvalidSignature) {
				t.Fatalf("VerifySignature sigLen=%d: got %v, want ErrInvalidSignature", badSigLen, err)
			}
		}
	})

	t.Run("proof_adversarial_cases", func(t *testing.T) {
		fx := buildRealGaslessPCZT(t, pczt.StateIOFinalized)
		proof0, err := eng.GenerateProof(fx.pczt.Sighash, fx.pczt.Actions[0])
		if err != nil {
			t.Fatalf("GenerateProof(0): %v", err)
		}
		if len(proof0) != 32 {
			t.Fatalf("proof len = %d, want 32", len(proof0))
		}
		if err := eng.VerifyProof(fx.pczt.Sighash, fx.pczt.Actions[0], proof0); err != nil {
			t.Fatalf("VerifyProof valid: %v", err)
		}

		// Proof for Action 0 rejected on Action 2
		if err := eng.VerifyProof(fx.pczt.Sighash, fx.pczt.Actions[2], proof0); !errors.Is(err, pczt.ErrInvalidProof) {
			t.Fatalf("proof0 on action 2: got %v, want ErrInvalidProof", err)
		}

		// 1-bit flipped proof rejected
		badProof := append([]byte(nil), proof0...)
		badProof[0] ^= 0x01
		if err := eng.VerifyProof(fx.pczt.Sighash, fx.pczt.Actions[0], badProof); !errors.Is(err, pczt.ErrInvalidProof) {
			t.Fatalf("flipped proof: got %v, want ErrInvalidProof", err)
		}

		// Wrong proof lengths rejected
		for _, badLen := range []int{0, 16, 31, 33, 64} {
			if err := eng.VerifyProof(fx.pczt.Sighash, fx.pczt.Actions[0], make([]byte, badLen)); !errors.Is(err, pczt.ErrInvalidProof) {
				t.Fatalf("proof len=%d: got %v, want ErrInvalidProof", badLen, err)
			}
		}

		// GenerateProof rejects invalid inputs
		if _, err := eng.GenerateProof(make([]byte, 16), fx.pczt.Actions[0]); !errors.Is(err, pczt.ErrInvalidSighash) {
			t.Fatalf("bad sighash: got %v, want ErrInvalidSighash", err)
		}
		negIdx := fx.pczt.Actions[0].Clone()
		negIdx.Index = -1
		if _, err := eng.GenerateProof(fx.pczt.Sighash, negIdx); !errors.Is(err, pczt.ErrInvalidAction) {
			t.Fatalf("negative index: got %v, want ErrInvalidAction", err)
		}
		if _, err := eng.GenerateProof(fx.pczt.Sighash, fx.pczt.Actions[1]); !errors.Is(err, pczt.ErrNoSpendInAction) {
			t.Fatalf("output-only action: got %v, want ErrNoSpendInAction", err)
		}
		invalidAct := fx.pczt.Actions[0].Clone()
		invalidAct.Spend.Amount = 0
		if _, err := eng.GenerateProof(fx.pczt.Sighash, invalidAct); !errors.Is(err, pczt.ErrInvalidAction) {
			t.Fatalf("invalid action: got %v, want ErrInvalidAction", err)
		}
	})
}

// --- 4. Real Cryptographic BindingSig, ExtractTransaction, & ComputeTxID ---

func TestRealGaslessZSAE2EBindingSigExtractAndTxID(t *testing.T) {
	eng1 := pczt.NewMockEd25519Engine()
	eng2 := pczt.NewMockEd25519Engine()

	// Build up to StateFullySigned, then execute Combiner + Independent Verifier + Extractor.
	fx := buildRealGaslessPCZT(t, pczt.StateFullySigned)
	p := fx.pczt

	// Verify multi-asset balances pass ZIP 317 min fee (3 actions => 15,000 <= 25,000 fee).
	if err := pczt.ValidateBalances(p, pczt.CalculateZIP317Fee(len(p.Actions))); err != nil {
		t.Fatalf("ValidateBalances failed: %v", err)
	}

	bsig, err := eng1.ComputeBindingSig(p)
	if err != nil {
		t.Fatalf("ComputeBindingSig: %v", err)
	}
	if len(bsig) != 96 {
		t.Fatalf("BindingSig len = %d, want 96 (32 bvk + 64 sig)", len(bsig))
	}
	if err := p.AttachBindingSig(bsig); err != nil {
		t.Fatalf("AttachBindingSig: %v", err)
	}

	// Verify with a SECOND independent engine instance!
	if err := eng2.VerifyBindingSig(p); err != nil {
		t.Fatalf("independent eng2.VerifyBindingSig failed: %v", err)
	}

	// Extract with eng2.
	tx, err := eng2.ExtractTransaction(p)
	if err != nil {
		t.Fatalf("ExtractTransaction failed: %v", err)
	}
	if p.State != pczt.StateExtracted {
		t.Fatalf("p.State = %s, want %s", p.State, pczt.StateExtracted)
	}
	if len(tx.RawBytes) == 0 {
		t.Fatal("FinalTransaction.RawBytes must be non-empty")
	}

	// Verify extracted PCZT and tx.ToPCZT() independently.
	if err := eng1.VerifyBindingSig(p); err != nil {
		t.Fatalf("VerifyBindingSig on StateExtracted PCZT failed: %v", err)
	}
	if err := eng1.VerifyBindingSig(tx.ToPCZT()); err != nil {
		t.Fatalf("VerifyBindingSig on tx.ToPCZT() failed: %v", err)
	}

	// ComputeTxID determinism and 64-char lowercase hex format.
	txID1, err := eng1.ComputeTxID(tx)
	if err != nil {
		t.Fatalf("eng1.ComputeTxID: %v", err)
	}
	txID2, err := eng2.ComputeTxID(tx)
	if err != nil {
		t.Fatalf("eng2.ComputeTxID: %v", err)
	}
	if txID1 != tx.TxID || txID1 != txID2 {
		t.Fatalf("TxID mismatch: tx.TxID=%q eng1=%q eng2=%q", tx.TxID, txID1, txID2)
	}
	if len(txID1) != 64 {
		t.Fatalf("TxID len = %d, want 64 hex chars", len(txID1))
	}
	if _, err := hex.DecodeString(txID1); err != nil {
		t.Fatalf("TxID is not valid hex: %v", err)
	}
}

func TestBindingSigAndExtractAdversarialTampering(t *testing.T) {
	eng := pczt.NewMockEd25519Engine()
	fx := buildRealGaslessPCZT(t, pczt.StateCombined)

	t.Run("flip_bit_in_bvk_first_32_bytes", func(t *testing.T) {
		tampered := fx.pczt.Clone()
		tampered.BindingSig[0] ^= 0x01
		if err := eng.VerifyBindingSig(tampered); !errors.Is(err, pczt.ErrInvalidBindingSig) {
			t.Fatalf("flipped bvk[0]: got %v, want ErrInvalidBindingSig", err)
		}
		tampered2 := fx.pczt.Clone()
		tampered2.BindingSig[31] ^= 0x80
		if err := eng.VerifyBindingSig(tampered2); !errors.Is(err, pczt.ErrInvalidBindingSig) {
			t.Fatalf("flipped bvk[31]: got %v, want ErrInvalidBindingSig", err)
		}
	})

	t.Run("flip_bit_in_ed25519_sig_last_64_bytes", func(t *testing.T) {
		for _, idx := range []int{32, 64, 95} {
			tampered := fx.pczt.Clone()
			tampered.BindingSig[idx] ^= 0x01
			if err := eng.VerifyBindingSig(tampered); !errors.Is(err, pczt.ErrInvalidBindingSig) {
				t.Fatalf("flipped sig[%d]: got %v, want ErrInvalidBindingSig", idx, err)
			}
		}
	})

	t.Run("truncated_and_oversized_binding_sig", func(t *testing.T) {
		for _, length := range []int{0, 1, 32, 64, 95, 97, 128} {
			tampered := fx.pczt.Clone()
			tampered.BindingSig = bytes.Repeat([]byte{0xaa}, length)
			if err := eng.VerifyBindingSig(tampered); !errors.Is(err, pczt.ErrInvalidBindingSig) {
				t.Fatalf("BindingSig len=%d: got %v, want ErrInvalidBindingSig", length, err)
			}
		}
	})

	t.Run("post_combination_tampering_caught_by_VerifyBindingSig", func(t *testing.T) {
		cases := []struct {
			name    string
			mutate  func(p *pczt.PCZT)
			wantErr error
		}{
			{
				name:    "output_recipient_tampered",
				mutate:  func(p *pczt.PCZT) { p.Actions[0].Output.RecipientAddress = "u1attackeraddress" },
				wantErr: pczt.ErrInvalidSighash,
			},
			{
				name: "output_recipient_tampered_with_recomputed_sighash",
				mutate: func(p *pczt.PCZT) {
					p.Actions[0].Output.RecipientAddress = "u1attackeraddress"
					h, _ := eng.ComputeSighash(p)
					p.Sighash = h
				},
				wantErr: pczt.ErrInvalidProof,
			},
			{
				name:    "output_amount_tampered",
				mutate:  func(p *pczt.PCZT) { p.Actions[0].Output.Amount += 1 },
				wantErr: pczt.ErrInvalidSighash,
			},
			{
				name:    "fee_tampered",
				mutate:  func(p *pczt.PCZT) { p.Fee -= 1 },
				wantErr: pczt.ErrInvalidSighash,
			},
			{
				name:    "spend_proof_tampered",
				mutate:  func(p *pczt.PCZT) { p.Actions[0].Spend.Proof[0] ^= 0x01 },
				wantErr: pczt.ErrInvalidProof,
			},
			{
				name:    "spend_signature_tampered",
				mutate:  func(p *pczt.PCZT) { p.Actions[0].Spend.Signature[0] ^= 0x01 },
				wantErr: pczt.ErrInvalidSignature,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				tampered := fx.pczt.Clone()
				tc.mutate(tampered)
				err := eng.VerifyBindingSig(tampered)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("got %v, want %v", err, tc.wantErr)
				}
			})
		}
	})

	t.Run("failed_ExtractTransaction_leaves_StateCombined_unchanged", func(t *testing.T) {
		tampered := fx.pczt.Clone()
		tampered.BindingSig[95] ^= 0x01

		tx, err := eng.ExtractTransaction(tampered)
		if !errors.Is(err, pczt.ErrInvalidBindingSig) {
			t.Fatalf("ExtractTransaction with bad binding sig: got %v, want ErrInvalidBindingSig", err)
		}
		if tx != nil {
			t.Fatal("expected nil FinalTransaction on error")
		}
		if tampered.State != pczt.StateCombined {
			t.Fatalf("state mutated to %s on failed ExtractTransaction, want %s", tampered.State, pczt.StateCombined)
		}
	})

	t.Run("ComputeBindingSig_and_VerifyBindingSig_state_enforcement", func(t *testing.T) {
		if _, err := eng.ComputeBindingSig(nil); !errors.Is(err, pczt.ErrInvalidTransaction) {
			t.Fatalf("ComputeBindingSig(nil): got %v", err)
		}
		if err := eng.VerifyBindingSig(nil); !errors.Is(err, pczt.ErrInvalidTransaction) {
			t.Fatalf("VerifyBindingSig(nil): got %v", err)
		}
		if _, err := eng.ComputeBindingSig(fx.pczt); !errors.Is(err, pczt.ErrInvalidStateTransition) {
			t.Fatalf("ComputeBindingSig in Combined: got %v, want ErrInvalidStateTransition", err)
		}
		fullFx := buildRealGaslessPCZT(t, pczt.StateFullySigned)
		if err := eng.VerifyBindingSig(fullFx.pczt); !errors.Is(err, pczt.ErrInvalidStateTransition) {
			t.Fatalf("VerifyBindingSig in FullySigned: got %v, want ErrInvalidStateTransition", err)
		}
	})

	t.Run("ComputeTxID_tampered_RawBytes_and_field_sensitivity", func(t *testing.T) {
		p := fx.pczt.Clone()
		tx, err := eng.ExtractTransaction(p)
		if err != nil {
			t.Fatalf("ExtractTransaction: %v", err)
		}

		// Tampered RawBytes (1-bit flip) -> ErrInvalidTransaction.
		badRaw := tx.Clone()
		badRaw.RawBytes[len(badRaw.RawBytes)-1] ^= 0x01
		if _, err := eng.ComputeTxID(badRaw); !errors.Is(err, pczt.ErrInvalidTransaction) {
			t.Fatalf("tampered RawBytes: got %v, want ErrInvalidTransaction", err)
		}

		// Cleared RawBytes recomputes identical TxID.
		noRaw := tx.Clone()
		noRaw.RawBytes = nil
		recomputedID, err := eng.ComputeTxID(noRaw)
		if err != nil {
			t.Fatalf("ComputeTxID with nil RawBytes: %v", err)
		}
		if recomputedID != tx.TxID {
			t.Fatalf("recomputed TxID %q != original %q", recomputedID, tx.TxID)
		}

		// Invalid FinalTransaction inputs.
		if _, err := eng.ComputeTxID(nil); !errors.Is(err, pczt.ErrInvalidTransaction) {
			t.Fatalf("nil tx: got %v", err)
		}
		badVer := noRaw.Clone()
		badVer.Version = 2
		if _, err := eng.ComputeTxID(badVer); !errors.Is(err, pczt.ErrInvalidVersion) {
			t.Fatalf("bad version: got %v", err)
		}
		noAct := noRaw.Clone()
		noAct.Actions = nil
		if _, err := eng.ComputeTxID(noAct); !errors.Is(err, pczt.ErrNoActions) {
			t.Fatalf("no actions: got %v", err)
		}
		badHash := noRaw.Clone()
		badHash.Sighash = []byte{1, 2, 3}
		if _, err := eng.ComputeTxID(badHash); !errors.Is(err, pczt.ErrInvalidSighash) {
			t.Fatalf("bad sighash: got %v", err)
		}
		noBind := noRaw.Clone()
		noBind.BindingSig = nil
		if _, err := eng.ComputeTxID(noBind); !errors.Is(err, pczt.ErrInvalidBindingSig) {
			t.Fatalf("no binding sig: got %v", err)
		}

		// Mutating ANY field in FinalTransaction (with RawBytes cleared) MUST change TxID.
		txMutations := []struct {
			name   string
			mutate func(ft *pczt.FinalTransaction)
		}{
			{"ExpiryHeight", func(ft *pczt.FinalTransaction) { ft.ExpiryHeight++ }},
			{"Fee", func(ft *pczt.FinalTransaction) { ft.Fee++ }},
			{"Sighash", func(ft *pczt.FinalTransaction) { ft.Sighash[0] ^= 0x01 }},
			{"BindingSig", func(ft *pczt.FinalTransaction) { ft.BindingSig[0] ^= 0x01 }},
			{"Spend_Proof", func(ft *pczt.FinalTransaction) { ft.Actions[0].Spend.Proof[0] ^= 0x01 }},
			{"Spend_Signature", func(ft *pczt.FinalTransaction) { ft.Actions[0].Spend.Signature[0] ^= 0x01 }},
			{"Output_Memo", func(ft *pczt.FinalTransaction) { ft.Actions[0].Output.Memo[0] ^= 0x01 }},
			{"Output_Amount", func(ft *pczt.FinalTransaction) { ft.Actions[0].Output.Amount++ }},
		}

		for _, tc := range txMutations {
			t.Run("txid_changes_on_"+tc.name, func(t *testing.T) {
				m := noRaw.Clone()
				tc.mutate(m)
				newID, err := eng.ComputeTxID(m)
				if err != nil {
					t.Fatalf("ComputeTxID after %s mutation: %v", tc.name, err)
				}
				if newID == tx.TxID {
					t.Fatalf("TxID did NOT change after mutating %s", tc.name)
				}
			})
		}
	})
}

// --- 5. Concurrent Engine Usage (-race) ---

func TestMockEd25519EngineConcurrentUsageRaceFree(t *testing.T) {
	sharedEngine := pczt.NewMockEd25519Engine()
	baseCombined := buildRealGaslessPCZT(t, pczt.StateCombined).pczt

	const (
		goroutines = 24
		iterations = 15
	)

	var wg sync.WaitGroup
	errCh := make(chan error, goroutines)

	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				// 1. Key generation + full sign/verify + proof/verify + binding + extract + txid.
				kp, err := sharedEngine.GenerateKeyPair()
				if err != nil {
					errCh <- fmt.Errorf("w%d GenerateKeyPair: %w", worker, err)
					return
				}

				p, err := pczt.NewPCZT(fmt.Sprintf("conc-%d-%d", worker, i), 3_000_000+uint64(i))
				if err != nil {
					errCh <- err
					return
				}
				nf := make([]byte, 32)
				nf[0] = byte(worker)
				nf[1] = byte(i)
				if err := p.AddAction(pczt.Action{
					Spend: &pczt.Spend{
						NoteID:      fmt.Sprintf("n-%d-%d", worker, i),
						Nullifier:   nf,
						AssetID:     pczt.AssetZEC,
						Amount:      50_000,
						OwnerPubKey: kp.PublicKey,
					},
					Output: &pczt.Output{
						NoteID:           fmt.Sprintf("o-%d-%d", worker, i),
						RecipientAddress: "u1concurrent",
						AssetID:          pczt.AssetZEC,
						Amount:           40_000,
						Memo:             []byte("race-test"),
					},
				}); err != nil {
					errCh <- err
					return
				}
				if err := p.FinalizeIO(10_000, sharedEngine); err != nil {
					errCh <- err
					return
				}
				proof, err := sharedEngine.GenerateProof(p.Sighash, p.Actions[0])
				if err != nil {
					errCh <- err
					return
				}
				if err := sharedEngine.VerifyProof(p.Sighash, p.Actions[0], proof); err != nil {
					errCh <- err
					return
				}
				sig, err := sharedEngine.Sign(kp.PrivateKey, p.Sighash)
				if err != nil {
					errCh <- err
					return
				}
				if err := sharedEngine.VerifySignature(kp.PublicKey, p.Sighash, sig); err != nil {
					errCh <- err
					return
				}
				if err := p.AttachSpendAuth(0, proof, sig); err != nil {
					errCh <- err
					return
				}
				bsig, err := sharedEngine.ComputeBindingSig(p)
				if err != nil {
					errCh <- err
					return
				}
				if err := p.AttachBindingSig(bsig); err != nil {
					errCh <- err
					return
				}
				if err := sharedEngine.VerifyBindingSig(p); err != nil {
					errCh <- err
					return
				}
				tx, err := sharedEngine.ExtractTransaction(p)
				if err != nil {
					errCh <- err
					return
				}
				if id, err := sharedEngine.ComputeTxID(tx); err != nil || id != tx.TxID {
					errCh <- fmt.Errorf("w%d ComputeTxID mismatch: %q vs %q (%v)", worker, id, tx.TxID, err)
					return
				}

				// 2. Also concurrently verify the shared immutable combined PCZT.
				if err := sharedEngine.VerifyBindingSig(baseCombined); err != nil {
					errCh <- fmt.Errorf("w%d VerifyBindingSig(shared): %w", worker, err)
					return
				}
			}
		}(g)
	}

	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatal(err)
	}
}
