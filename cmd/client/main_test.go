package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zcash-paymaster/internal/mempool"
	"zcash-paymaster/internal/notepool"
	"zcash-paymaster/internal/relayer"
	"zcash-paymaster/pkg/pczt"
)

type inProcessRelayer struct {
	srv  *httptest.Server
	pool *notepool.Pool
	mp   *mempool.Simulator
}

func startInProcessRelayer(t *testing.T, noteAmounts []uint64) *inProcessRelayer {
	t.Helper()

	eng := pczt.NewMockEd25519Engine()
	relKP, err := eng.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	const relAddr = "zs1testrelayer00000000000000000000000000"
	notes := make([]notepool.Note, len(noteAmounts))
	for i, amt := range noteAmounts {
		nf := make([]byte, 32)
		binary.BigEndian.PutUint64(nf[0:8], uint64(i+1))
		copy(nf[8:], []byte("client-e2e-nf"))
		notes[i] = notepool.Note{
			ID:          fmt.Sprintf("zec-note-%d", i+1),
			Nullifier:   nf,
			AssetID:     pczt.AssetZEC,
			Amount:      amt,
			OwnerPubKey: relKP.PublicKey,
			Address:     relAddr,
		}
	}

	pool, err := notepool.NewPool(notes)
	if err != nil {
		t.Fatalf("notepool.NewPool: %v", err)
	}
	mp, err := mempool.NewSimulator(eng)
	if err != nil {
		t.Fatalf("mempool.NewSimulator: %v", err)
	}
	svc, err := relayer.NewService(relayer.Config{
		RelayerAddress: relAddr,
		RelayerPubKey:  relKP.PublicKey,
		RelayerPrivKey: relKP.PrivateKey,
		QuoteTTL:       60 * time.Second,
		LeaseTTL:       30 * time.Second,
		Rates:          relayer.DefaultRates(),
	}, eng, pool, mp)
	if err != nil {
		t.Fatalf("relayer.NewService: %v", err)
	}

	srv := httptest.NewServer(relayer.NewHandler(svc))
	t.Cleanup(srv.Close)

	return &inProcessRelayer{
		srv:  srv,
		pool: pool,
		mp:   mp,
	}
}

// --- 1. Flag Parsing & Validation ---

func TestParseConfigDefaultsModesAndRejections(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		cfg, err := parseConfig(nil)
		if err != nil {
			t.Fatalf("parseConfig(nil): %v", err)
		}
		if cfg.RelayerURL != defaultRelayerURL ||
			cfg.Asset != pczt.AssetID(defaultAsset) ||
			cfg.Amount != defaultAmount ||
			cfg.Recipient != defaultRecipient ||
			cfg.Mode != defaultMode ||
			cfg.Timeout != defaultTimeout {
			t.Fatalf("unexpected defaults: %+v", cfg)
		}
	})

	t.Run("valid_custom_flags_all_modes", func(t *testing.T) {
		for _, mode := range []string{modeTransfer, modeTamperDemo, modeFullDemo} {
			t.Run("mode_"+mode, func(t *testing.T) {
				cfg, err := parseConfig([]string{
					"--relayer", "https://relayer.example.com/",
					"--asset", "ZSA-USDC",
					"--amount", "5000000",
					"--recipient", "zs1alice",
					"--mode", strings.ToUpper(mode),
					"--timeout", "3s",
				})
				if err != nil {
					t.Fatalf("parseConfig(%s): %v", mode, err)
				}
				if cfg.RelayerURL != "https://relayer.example.com" ||
					cfg.Asset != "ZSA-USDC" ||
					cfg.Amount != 5_000_000 ||
					cfg.Recipient != "zs1alice" ||
					cfg.Mode != mode ||
					cfg.Timeout != 3*time.Second {
					t.Fatalf("unexpected cfg: %+v", cfg)
				}
			})
		}
	})

	t.Run("invalid_flags_rejected", func(t *testing.T) {
		cases := []struct {
			name string
			args []string
		}{
			{"empty_relayer", []string{"--relayer", ""}},
			{"ftp_scheme", []string{"--relayer", "ftp://127.0.0.1:8080"}},
			{"missing_host", []string{"--relayer", "http://"}},
			{"empty_asset", []string{"--asset", "   "}},
			{"native_ZEC_asset", []string{"--asset", "ZEC"}},
			{"zero_amount", []string{"--amount", "0"}},
			{"empty_recipient", []string{"--recipient", "  "}},
			{"invalid_mode", []string{"--mode", "attack"}},
			{"zero_timeout", []string{"--timeout", "0s"}},
			{"negative_timeout", []string{"--timeout", "-1s"}},
			{"unexpected_positional_args", []string{"pos-arg"}},
			{"unknown_flag", []string{"--no-such-flag"}},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := parseConfig(tc.args); err == nil {
					t.Fatalf("expected parseConfig(%s) to fail, got nil", tc.name)
				}
			})
		}
	})
}

// --- 2. In-Process E2E Tests for ALL 3 Modes + Negative Cases ---

func TestClientE2EAllModes(t *testing.T) {
	ctx := context.Background()

	t.Run("mode_transfer_happy_path", func(t *testing.T) {
		env := startInProcessRelayer(t, []uint64{100_000, 100_000})
		initialBal := env.pool.Stats().AvailableBalance

		var out bytes.Buffer
		err := run(ctx, []string{
			"--relayer", env.srv.URL,
			"--mode", modeTransfer,
		}, &out)
		if err != nil {
			t.Fatalf("run(transfer) failed: %v\noutput:\n%s", err, out.String())
		}

		text := out.String()
		for _, want := range []string{"Шаг 0", "Шаг 1", "Шаг 2", "Шаг 3", "Шаг 4", "TxID", "CONFIRMED"} {
			if !strings.Contains(text, want) {
				t.Fatalf("transfer output missing %q:\n%s", want, text)
			}
		}

		if env.mp.Count() != 1 {
			t.Fatalf("mempool Count() = %d, want 1", env.mp.Count())
		}
		st := env.pool.Stats()
		expectedFee := pczt.CalculateZIP317Fee(5) // 3 client + 2 relayer max actions => 25,000
		if st.SpentCount != 1 || st.ReservedCount != 0 || initialBal-st.AvailableBalance != expectedFee {
			t.Fatalf("unexpected post-transfer pool stats: %+v (initialBal=%d expectedFee=%d)", st, initialBal, expectedFee)
		}
	})

	t.Run("mode_tamper_demo_blocks_fraud_and_restores_pool", func(t *testing.T) {
		env := startInProcessRelayer(t, []uint64{100_000})
		before := env.pool.Stats()

		var out bytes.Buffer
		err := run(ctx, []string{
			"--relayer", env.srv.URL,
			"--mode", modeTamperDemo,
		}, &out)
		if err != nil {
			t.Fatalf("run(tamper-demo) failed: %v\noutput:\n%s", err, out.String())
		}

		text := out.String()
		for _, want := range []string{"tampered_pczt", "BLOCKED"} {
			if !strings.Contains(text, want) {
				t.Fatalf("tamper-demo output missing %q:\n%s", want, text)
			}
		}

		after := env.pool.Stats()
		if after.ReservedCount != 0 || after.AvailableCount != before.AvailableCount ||
			after.AvailableBalance != before.AvailableBalance || after.SpentCount != 0 || env.mp.Count() != 0 {
			t.Fatalf("pool/mempool not restored after tamper-demo: before=%+v after=%+v mp=%d", before, after, env.mp.Count())
		}
	})

	t.Run("mode_full_demo_runs_transfer_and_tamper_demo", func(t *testing.T) {
		env := startInProcessRelayer(t, []uint64{100_000, 100_000})

		var out bytes.Buffer
		err := run(ctx, []string{
			"--relayer", env.srv.URL,
			"--mode", modeFullDemo,
		}, &out)
		if err != nil {
			t.Fatalf("run(full-demo) failed: %v\noutput:\n%s", err, out.String())
		}

		text := out.String()
		for _, want := range []string{"Шаг 0", "Шаг 4", "CONFIRMED", "tampered_pczt", "BLOCKED", "FULL DEMO COMPLETE"} {
			if !strings.Contains(text, want) {
				t.Fatalf("full-demo output missing %q:\n%s", want, text)
			}
		}
		if env.mp.Count() != 1 {
			t.Fatalf("mempool Count() = %d, want 1", env.mp.Count())
		}
		st := env.pool.Stats()
		if st.SpentCount != 1 || st.ReservedCount != 0 {
			t.Fatalf("unexpected post-full-demo pool stats: %+v", st)
		}
	})

	t.Run("negative_amount_lte_required_zsa_fee", func(t *testing.T) {
		env := startInProcessRelayer(t, []uint64{100_000})
		for _, amt := range []string{"150000", "100000"} {
			var out bytes.Buffer
			err := run(ctx, []string{
				"--relayer", env.srv.URL,
				"--mode", modeTransfer,
				"--amount", amt,
			}, &out)
			if err == nil || !strings.Contains(err.Error(), "must be strictly greater than required ZSA fee") {
				t.Fatalf("amount=%s: got err=%v, want clear insufficient amount error", amt, err)
			}
		}
	})

	t.Run("negative_pool_exhausted_returns_503_apiError", func(t *testing.T) {
		// Pool only has a 10,000 zatoshi note, smaller than 25,000 ZIP 317 fee -> 503 pool_exhausted.
		env := startInProcessRelayer(t, []uint64{10_000})

		var out bytes.Buffer
		err := run(ctx, []string{
			"--relayer", env.srv.URL,
			"--mode", modeTransfer,
		}, &out)
		if err == nil {
			t.Fatal("expected pool_exhausted error, got nil")
		}
		var apiErr *apiError
		if !errors.As(err, &apiErr) {
			t.Fatalf("expected *apiError, got %T: %v", err, err)
		}
		if apiErr.StatusCode != 503 || apiErr.Code != "pool_exhausted" {
			t.Fatalf("got apiError status=%d code=%q, want 503 pool_exhausted", apiErr.StatusCode, apiErr.Code)
		}
	})

	t.Run("negative_unreachable_relayer_returns_error", func(t *testing.T) {
		// Create and immediately close an httptest.Server to guarantee an unused, refused local port.
		closedSrv := httptest.NewServer(nil)
		closedURL := closedSrv.URL
		closedSrv.Close()

		var out bytes.Buffer
		err := run(ctx, []string{
			"--relayer", closedURL,
			"--mode", modeTransfer,
			"--timeout", "2s",
		}, &out)
		if err == nil {
			t.Fatal("expected connection error for unreachable relayer, got nil")
		}
	})
}
