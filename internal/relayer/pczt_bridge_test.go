package relayer

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zcash-paymaster/internal/mempool"
	"zcash-paymaster/internal/notepool"
	"zcash-paymaster/internal/rustbridge"
	"zcash-paymaster/pkg/pczt"
)

func locateRustBridgeBinary(t *testing.T) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "..", "rust-pczt-bridge", "target", "release", "rust-pczt-bridge"),
	}
	if envPath := os.Getenv("RUST_PCZT_BRIDGE_BIN"); envPath != "" {
		candidates = append([]string{envPath}, candidates...)
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return p
		}
	}
	t.Skip("rust-pczt-bridge release binary not built; run `make build-rust` to execute HTTP PCZT bridge integration tests")
	return ""
}

func TestRealPCZTBridgeNotConfiguredReturns501(t *testing.T) {
	engine := pczt.NewMockEd25519Engine()
	kp, err := engine.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pool, err := notepool.NewPool([]notepool.Note{
		{
			ID:          "note-1",
			Nullifier:   bytes.Repeat([]byte{0x11}, 32),
			AssetID:     pczt.AssetZEC,
			Amount:      100_000,
			OwnerPubKey: kp.PublicKey,
			Address:     "zs1relayer",
		},
	})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	mp, err := mempool.NewSimulator(engine)
	if err != nil {
		t.Fatalf("NewSimulator: %v", err)
	}
	svc, err := NewService(Config{
		RelayerAddress: "zs1relayer",
		RelayerPubKey:  kp.PublicKey,
		RelayerPrivKey: kp.PrivateKey,
	}, engine, pool, mp)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ts := httptest.NewServer(NewHandler(svc))
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/api/v1/pczt/sponsor", "application/json", bytes.NewBufferString(`{"pczt_hex":"aa"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/pczt/sponsor: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("expected HTTP 501 when bridge unconfigured, got %d", resp.StatusCode)
	}
}

func TestRealPCZTBridgeHTTPHappyPathAndTamperRelease(t *testing.T) {
	bin := locateRustBridgeBinary(t)
	bridge, err := rustbridge.NewClient(bin, 60*time.Second)
	if err != nil {
		t.Fatalf("rustbridge.NewClient: %v", err)
	}

	engine := pczt.NewMockEd25519Engine()
	kp, err := engine.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pool, err := notepool.NewPool([]notepool.Note{
		{
			ID:          "note-zec-1",
			Nullifier:   bytes.Repeat([]byte{0x21}, 32),
			AssetID:     pczt.AssetZEC,
			Amount:      100_000,
			OwnerPubKey: kp.PublicKey,
			Address:     "zs1relayer",
		},
		{
			ID:          "note-zec-2",
			Nullifier:   bytes.Repeat([]byte{0x22}, 32),
			AssetID:     pczt.AssetZEC,
			Amount:      100_000,
			OwnerPubKey: kp.PublicKey,
			Address:     "zs1relayer",
		},
	})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	mp, err := mempool.NewSimulator(engine)
	if err != nil {
		t.Fatalf("NewSimulator: %v", err)
	}
	svc, err := NewService(Config{
		RelayerAddress: "zs1relayer",
		RelayerPubKey:  kp.PublicKey,
		RelayerPrivKey: kp.PrivateKey,
		RustBridge:     bridge,
	}, engine, pool, mp)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ts := httptest.NewServer(NewHandler(svc))
	defer ts.Close()
	httpClient := &http.Client{Timeout: 60 * time.Second}
	ctx := context.Background()

	// 1. Happy path over HTTP: init-fixture -> user-create -> POST /api/v1/pczt/sponsor -> user-sign -> POST /api/v1/pczt/submit.
	fixture, err := bridge.InitFixture(ctx, rustbridge.InitFixtureRequest{
		UserNoteValue:    100_000,
		RelayerNoteValue: 500_000,
	})
	if err != nil {
		t.Fatalf("InitFixture: %v", err)
	}

	created, err := bridge.UserCreate(ctx, rustbridge.UserCreateRequest{
		AnchorHex:           fixture.AnchorHex,
		UserFVKHex:          fixture.UserFVKHex,
		UserNote:            fixture.UserNote,
		RecipientAddressHex: fixture.RecipientAddressHex,
		RecipientAmount:     85_000,
		RelayerAddressHex:   fixture.RelayerAddressHex,
		RelayerPayment:      15_000,
	})
	if err != nil {
		t.Fatalf("UserCreate: %v", err)
	}

	sponsorBody, _ := json.Marshal(RealPCZTSponsorRequest{
		PCZTHex:           created.PCZTHex,
		AnchorHex:         fixture.AnchorHex,
		RelayerFVKHex:     fixture.RelayerFVKHex,
		RelayerSKHex:      fixture.RelayerSKHex,
		RelayerAddressHex: fixture.RelayerAddressHex,
		RelayerNote:       fixture.RelayerNote,
		MinRelayerPayment: 15_000,
	})
	resp, err := httpClient.Post(ts.URL+"/api/v1/pczt/sponsor", "application/json", bytes.NewReader(sponsorBody))
	if err != nil {
		t.Fatalf("POST /api/v1/pczt/sponsor: %v", err)
	}
	var sponsorResp RealPCZTSponsorResponse
	if err := json.NewDecoder(resp.Body).Decode(&sponsorResp); err != nil {
		resp.Body.Close()
		t.Fatalf("decode sponsor response: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on sponsor, got %d", resp.StatusCode)
	}

	// Verify 1 note is reserved in notepool right now.
	if stats := pool.Stats(); stats.ReservedCount != 1 {
		t.Fatalf("expected 1 reserved note after sponsor, got %d", stats.ReservedCount)
	}

	signed, err := bridge.UserSign(ctx, rustbridge.UserSignRequest{
		SponsoredPCZTHex:        sponsorResp.PCZTHex,
		OriginalPCZTHex:         created.PCZTHex,
		UserSKHex:               fixture.UserSKHex,
		UserSpendIndex:          sponsorResp.UserSpendIndex,
		ExpectedRecipientHex:    fixture.RecipientAddressHex,
		ExpectedRecipientAmount: 85_000,
		ExpectedRelayerHex:      fixture.RelayerAddressHex,
		ExpectedRelayerPayment:  15_000,
	})
	if err != nil {
		t.Fatalf("UserSign: %v", err)
	}

	submitBody, _ := json.Marshal(RealPCZTSubmitRequest{
		SessionID: sponsorResp.SessionID,
		PCZTHex:   signed.PCZTHex,
	})
	resp2, err := httpClient.Post(ts.URL+"/api/v1/pczt/submit", "application/json", bytes.NewReader(submitBody))
	if err != nil {
		t.Fatalf("POST /api/v1/pczt/submit: %v", err)
	}
	var submitResp RealPCZTSubmitResponse
	if err := json.NewDecoder(resp2.Body).Decode(&submitResp); err != nil {
		resp2.Body.Close()
		t.Fatalf("decode submit response: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !submitResp.Verified || submitResp.TxID == "" {
		t.Fatalf("unexpected submit response (status=%d): %+v", resp2.StatusCode, submitResp)
	}

	// Verify ZEC conservation in notepool: 200,000 - 15,000 fee = 185,000 available, 0 reserved, 1 spent.
	afterStats := pool.Stats()
	if afterStats.ReservedCount != 0 || afterStats.SpentCount != 1 || afterStats.AvailableBalance != 185_000 {
		t.Fatalf("unexpected pool stats after happy path: %+v", afterStats)
	}

	// 2. Tamper attack over HTTP: sponsor a new session, tamper PCZT, submit -> HTTP 400 tampered_pczt + note released!
	resp3, err := httpClient.Post(ts.URL+"/api/v1/pczt/sponsor", "application/json", bytes.NewReader(sponsorBody))
	if err != nil {
		t.Fatalf("second sponsor: %v", err)
	}
	var sponsorResp2 RealPCZTSponsorResponse
	_ = json.NewDecoder(resp3.Body).Decode(&sponsorResp2)
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on second sponsor, got %d", resp3.StatusCode)
	}

	tamper, err := bridge.TamperAttack(ctx, rustbridge.TamperAttackRequest{
		PCZTHex:  sponsorResp2.PCZTHex,
		RawTxHex: submitResp.RawTxHex,
	})
	if err != nil {
		t.Fatalf("TamperAttack: %v", err)
	}
	if tamper.RawTxVerified == nil || *tamper.RawTxVerified {
		t.Fatalf("expected tampered raw V5 tx to fail verification")
	}

	tamperSubmitBody, _ := json.Marshal(RealPCZTSubmitRequest{
		SessionID: sponsorResp2.SessionID,
		PCZTHex:   tamper.TamperedPCZTHex,
	})
	resp4, err := httpClient.Post(ts.URL+"/api/v1/pczt/submit", "application/json", bytes.NewReader(tamperSubmitBody))
	if err != nil {
		t.Fatalf("tamper submit: %v", err)
	}
	var errResp ErrorResponse
	_ = json.NewDecoder(resp4.Body).Decode(&errResp)
	resp4.Body.Close()

	if resp4.StatusCode != http.StatusBadRequest || errResp.Code != "tampered_pczt" {
		t.Fatalf("expected HTTP 400 tampered_pczt, got HTTP %d %+v", resp4.StatusCode, errResp)
	}

	// Note MUST be immediately released back to pool!
	finalStats := pool.Stats()
	if finalStats.ReservedCount != 0 || finalStats.AvailableBalance != 185_000 {
		t.Fatalf("expected note released immediately on tamper rejection, got %+v", finalStats)
	}
}
