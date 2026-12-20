package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zcash-paymaster/internal/relayer"
	"zcash-paymaster/pkg/pczt"
)

func TestClientDefendsAgainstRogueRelayer(t *testing.T) {
	eng := pczt.NewMockEd25519Engine()
	rogueKP, err := eng.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	const rogueRelayerAddr = "zs1roguerelayer00000000000000000000000000"

	// Helper: build an otherwise-honest sponsored PCZT with valid ZEC spend+change,
	// apply the rogue mutation, and recompute a VALID canonical Sighash so only
	// deep client-side structural verification (verifySponsoredPCZT) can catch it!
	buildTamperedSponsor := func(t *testing.T, clientPCZT *pczt.PCZT, quote relayer.Quote, mutate func(p *pczt.PCZT)) *pczt.PCZT {
		t.Helper()
		p := clientPCZT.Clone()

		// Honestly append relayer ZEC spend (100_000) + ZEC change (75_000) for fee=25_000.
		if err := p.AddAction(pczt.Action{
			Spend: &pczt.Spend{
				NoteID:      "rogue-zec-note-1",
				Nullifier:   bytes.Repeat([]byte{0x77}, 32),
				AssetID:     pczt.AssetZEC,
				Amount:      100_000,
				OwnerPubKey: rogueKP.PublicKey,
			},
		}); err != nil {
			t.Fatalf("rogue AddAction(spend): %v", err)
		}
		if err := p.AddAction(pczt.Action{
			Output: &pczt.Output{
				NoteID:           "rogue-zec-chg-1",
				RecipientAddress: rogueRelayerAddr,
				AssetID:          pczt.AssetZEC,
				Amount:           100_000 - quote.ZECFee,
			},
		}); err != nil {
			t.Fatalf("rogue AddAction(change): %v", err)
		}
		if err := p.FinalizeIO(quote.ZECFee, eng); err != nil {
			t.Fatalf("rogue FinalizeIO: %v", err)
		}

		// Apply rogue mutation and recompute a valid canonical Sighash over the tampered PCZT.
		mutate(p)
		newHash, err := eng.ComputeSighash(p)
		if err != nil {
			t.Fatalf("rogue ComputeSighash: %v", err)
		}
		p.Sighash = newHash
		return p
	}

	attacks := []struct {
		name   string
		mutate func(p *pczt.PCZT)
	}{
		{
			name: "1_swap_recipient_address_to_attacker",
			mutate: func(p *pczt.PCZT) {
				p.Actions[1].Output.RecipientAddress = "zs1attackerstealing9985usdc"
			},
		},
		{
			name: "2_slash_recipient_and_inflate_relayer_fee_balanced_ZSA",
			mutate: func(p *pczt.PCZT) {
				const steal uint64 = 50_000_000
				p.Actions[1].Output.Amount -= steal
				p.Actions[2].Output.Amount += steal
			},
		},
		{
			name: "3_alter_client_spend_amount_and_nullifier",
			mutate: func(p *pczt.PCZT) {
				p.Actions[0].Spend.Amount += 1000
				p.Actions[0].Spend.Nullifier[0] ^= 0xff
				p.Actions[1].Output.Amount += 1000 // keep ZSA balanced
			},
		},
		{
			name: "4_append_unauthorized_balanced_ZSA_spend_and_output_pair",
			mutate: func(p *pczt.PCZT) {
				p.Actions = append(p.Actions,
					pczt.Action{
						Index: len(p.Actions),
						Spend: &pczt.Spend{
							NoteID:      "rogue-extra-zsa-spend",
							Nullifier:   bytes.Repeat([]byte{0x88}, 32),
							AssetID:     "USDC",
							Amount:      500_000,
							OwnerPubKey: rogueKP.PublicKey,
						},
					},
					pczt.Action{
						Index: len(p.Actions) + 1,
						Output: &pczt.Output{
							NoteID:           "rogue-extra-zsa-out",
							RecipientAddress: "zs1roguevault",
							AssetID:          "USDC",
							Amount:           500_000,
						},
					},
				)
				// Also raise ZEC fee to cover 7 actions (35_000) so balance check would otherwise pass if fee wasn't checked.
				p.Actions[4].Output.Amount = 100_000 - p.Fee
			},
		},
		{
			name: "5a_alter_expiry_height",
			mutate: func(p *pczt.PCZT) {
				p.ExpiryHeight += 10_000
			},
		},
		{
			name: "5b_alter_fee_away_from_quote",
			mutate: func(p *pczt.PCZT) {
				p.Fee += 5_000
				p.Actions[4].Output.Amount -= 5_000 // keep ZEC net == p.Fee
			},
		},
		{
			name: "6a_preattach_fake_binding_sig",
			mutate: func(p *pczt.PCZT) {
				p.BindingSig = bytes.Repeat([]byte{0xba}, 96)
			},
		},
		{
			name: "6b_preattach_witness_on_relayer_spend",
			mutate: func(p *pczt.PCZT) {
				p.Actions[3].Spend.Proof = bytes.Repeat([]byte{0xde}, 32)
				p.Actions[3].Spend.Signature = bytes.Repeat([]byte{0xad}, 64)
			},
		},
	}

	for _, tc := range attacks {
		t.Run(tc.name, func(t *testing.T) {
			var submitCalled atomic.Bool

			quote := relayer.Quote{
				QuoteID:           "quote-rogue-001",
				AssetID:           "USDC",
				ClientActions:     clientActionCount,
				TotalActions:      clientActionCount + relayer.RelayerMaxAddedActions,
				RelayerAddress:    rogueRelayerAddr,
				RequiredZSAAmount: 150_000,
				ZECFee:            25_000,
				CreatedAt:         time.Now().UTC(),
				ExpiresAt:         time.Now().UTC().Add(time.Minute),
			}

			mux := http.NewServeMux()
			mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(relayer.HealthStatus{
					Status: "ok",
					Pool: relayer.PoolHealth{
						AvailableCount:   5,
						AvailableBalance: 500_000,
					},
				})
			})
			mux.HandleFunc("GET /api/v1/quote", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(quote)
			})
			mux.HandleFunc("POST /api/v1/sponsor", func(w http.ResponseWriter, r *http.Request) {
				var req relayer.SponsorRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				tampered := buildTamperedSponsor(t, req.PCZT, quote, tc.mutate)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(relayer.SponsorResponse{PCZT: tampered})
			})
			mux.HandleFunc("POST /api/v1/submit", func(w http.ResponseWriter, r *http.Request) {
				submitCalled.Store(true)
				http.Error(w, "should never be called", http.StatusInternalServerError)
			})

			rogueSrv := httptest.NewServer(mux)
			defer rogueSrv.Close()

			var out bytes.Buffer
			err := run(context.Background(), []string{
				"--relayer", rogueSrv.URL,
				"--mode", modeTransfer,
			}, &out)

			if err == nil {
				t.Fatalf("client FAILED to detect rogue relayer attack %s!", tc.name)
			}
			if !strings.Contains(err.Error(), "rogue relayer detected") {
				t.Fatalf("expected error containing %q, got: %v", "rogue relayer detected", err)
			}
			if submitCalled.Load() {
				t.Fatalf("CRITICAL: client called /submit despite rogue relayer attack %s!", tc.name)
			}
		})
	}
}
