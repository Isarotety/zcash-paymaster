package relayer_test

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zcash-paymaster/internal/mempool"
	"zcash-paymaster/internal/notepool"
	"zcash-paymaster/internal/relayer"
	"zcash-paymaster/pkg/pczt"
)

const (
	assetUSDC      pczt.AssetID = "USDC"
	relayerAddress              = "u1paymasterrelayer0001"
)

// fakeClock is a mutex-protected deterministic clock shared across notepool and relayer.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	return c.now
}

func makeNF(tag byte, seed uint64) []byte {
	nf := make([]byte, 32)
	nf[0] = tag
	binary.BigEndian.PutUint64(nf[1:9], seed)
	copy(nf[9:], []byte("relayer-test-nf"))
	return nf
}

type testEnv struct {
	clk        *fakeClock
	eng        *pczt.MockEd25519Engine
	relayerKP  pczt.KeyPair
	pool       *notepool.Pool
	mp         *mempool.Simulator
	svc        *relayer.Service
	srv        *httptest.Server
	httpClient *http.Client
}

func newTestEnv(t *testing.T, noteAmounts []uint64, cfgMutator func(*relayer.Config)) *testEnv {
	t.Helper()

	clk := newFakeClock(time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC))
	eng := pczt.NewMockEd25519Engine()
	relKP, err := eng.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(relayer): %v", err)
	}

	notes := make([]notepool.Note, len(noteAmounts))
	for i, amt := range noteAmounts {
		notes[i] = notepool.Note{
			ID:          fmt.Sprintf("rel-note-%d", i+1),
			Nullifier:   makeNF('R', uint64(i+1)),
			AssetID:     pczt.AssetZEC,
			Amount:      amt,
			OwnerPubKey: relKP.PublicKey,
			Address:     relayerAddress,
		}
	}

	pool, err := notepool.NewPool(notes, notepool.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("notepool.NewPool: %v", err)
	}

	mp, err := mempool.NewSimulator(eng)
	if err != nil {
		t.Fatalf("mempool.NewSimulator: %v", err)
	}

	cfg := relayer.Config{
		RelayerAddress: relayerAddress,
		RelayerPubKey:  relKP.PublicKey,
		RelayerPrivKey: relKP.PrivateKey,
		QuoteTTL:       60 * time.Second,
		LeaseTTL:       30 * time.Second,
		Rates:          relayer.DefaultRates(),
		Clock:          clk.Now,
	}
	if cfgMutator != nil {
		cfgMutator(&cfg)
	}

	svc, err := relayer.NewService(cfg, eng, pool, mp)
	if err != nil {
		t.Fatalf("relayer.NewService: %v", err)
	}

	srv := httptest.NewServer(relayer.NewHandler(svc))
	t.Cleanup(srv.Close)

	return &testEnv{
		clk:        clk,
		eng:        eng,
		relayerKP:  relKP,
		pool:       pool,
		mp:         mp,
		svc:        svc,
		srv:        srv,
		httpClient: srv.Client(),
	}
}

// buildClient3ActionPCZT builds a valid 3-action client PCZT in StateConstructing:
//   - Action 0: ZSA spend (100_000_000 USDC)
//   - Action 1: Recipient output (100_000_000 - relayerFee USDC)
//   - Action 2: Relayer fee output (relayerFee USDC to relayerAddress)
func buildClient3ActionPCZT(
	t *testing.T,
	id string,
	clientKP pczt.KeyPair,
	clientNF []byte,
	relayerFee uint64,
) *pczt.PCZT {
	t.Helper()
	const spendAmt uint64 = 100_000_000
	if relayerFee >= spendAmt {
		t.Fatalf("relayerFee %d >= spendAmt %d", relayerFee, spendAmt)
	}

	p, err := pczt.NewPCZT(id, 3_500_000)
	if err != nil {
		t.Fatalf("NewPCZT: %v", err)
	}
	actions := []pczt.Action{
		{
			Spend: &pczt.Spend{
				NoteID:      id + "-spend-0",
				Nullifier:   clientNF,
				AssetID:     assetUSDC,
				Amount:      spendAmt,
				OwnerPubKey: clientKP.PublicKey,
			},
		},
		{
			Output: &pczt.Output{
				NoteID:           id + "-out-recipient",
				RecipientAddress: "u1recipient0001",
				AssetID:          assetUSDC,
				Amount:           spendAmt - relayerFee,
				Memo:             []byte("gasless-transfer"),
			},
		},
		{
			Output: &pczt.Output{
				NoteID:           id + "-out-relayer",
				RecipientAddress: relayerAddress,
				AssetID:          assetUSDC,
				Amount:           relayerFee,
				Memo:             []byte("paymaster-fee"),
			},
		},
	}
	for i, a := range actions {
		if err := p.AddAction(a); err != nil {
			t.Fatalf("AddAction(%d): %v", i, err)
		}
	}
	return p
}

func signClientAction(t *testing.T, eng pczt.CryptoEngine, p *pczt.PCZT, actionIdx int, clientKP pczt.KeyPair) {
	t.Helper()
	proof, err := eng.GenerateProof(p.Sighash, p.Actions[actionIdx])
	if err != nil {
		t.Fatalf("GenerateProof: %v", err)
	}
	sig, err := eng.Sign(clientKP.PrivateKey, p.Sighash)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := p.AttachSpendAuth(actionIdx, proof, sig); err != nil {
		t.Fatalf("AttachSpendAuth: %v", err)
	}
}

func (e *testEnv) doJSON(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		switch v := body.(type) {
		case []byte:
			reader = bytes.NewReader(v)
		case string:
			reader = strings.NewReader(v)
		default:
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal request: %v", err)
			}
			reader = bytes.NewReader(raw)
		}
	}
	req, err := http.NewRequest(method, e.srv.URL+path, reader)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := e.httpClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP %s %s failed: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return resp.StatusCode, data
}

func (e *testEnv) getQuoteHTTP(t *testing.T, asset string, actions int) relayer.Quote {
	t.Helper()
	status, raw := e.doJSON(t, http.MethodGet, fmt.Sprintf("/api/v1/quote?asset=%s&actions=%d", asset, actions), nil)
	if status != http.StatusOK {
		t.Fatalf("GET /api/v1/quote status=%d body=%s", status, raw)
	}
	var q relayer.Quote
	if err := json.Unmarshal(raw, &q); err != nil {
		t.Fatalf("unmarshal quote: %v", err)
	}
	return q
}

func (e *testEnv) sponsorHTTP(t *testing.T, quoteID string, clientPCZT *pczt.PCZT) *pczt.PCZT {
	t.Helper()
	status, raw := e.doJSON(t, http.MethodPost, "/api/v1/sponsor", relayer.SponsorRequest{
		QuoteID: quoteID,
		PCZT:    clientPCZT,
	})
	if status != http.StatusOK {
		t.Fatalf("POST /api/v1/sponsor status=%d body=%s", status, raw)
	}
	var resp relayer.SponsorResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("unmarshal sponsor resp: %v", err)
	}
	return resp.PCZT
}

func (e *testEnv) getHealthHTTP(t *testing.T) (relayer.HealthStatus, []byte) {
	t.Helper()
	status, raw := e.doJSON(t, http.MethodGet, "/health", nil)
	if status != http.StatusOK {
		t.Fatalf("GET /health status=%d body=%s", status, raw)
	}
	var hs relayer.HealthStatus
	if err := json.Unmarshal(raw, &hs); err != nil {
		t.Fatalf("unmarshal health: %v", err)
	}
	return hs, raw
}

func assertHTTPError(t *testing.T, status int, raw []byte, wantStatus int, wantCode string) relayer.ErrorResponse {
	t.Helper()
	if status != wantStatus {
		t.Fatalf("HTTP status = %d, want %d; body=%s", status, wantStatus, raw)
	}
	var er relayer.ErrorResponse
	if err := json.Unmarshal(raw, &er); err != nil {
		t.Fatalf("unmarshal error response %q: %v", raw, err)
	}
	if er.Code != wantCode {
		t.Fatalf("error code = %q, want %q (body=%s)", er.Code, wantCode, raw)
	}
	if er.Error == "" {
		t.Fatalf("expected non-empty error message in %s", raw)
	}
	return er
}

// --- 1. Full Happy-Path E2E over HTTP (including Change Reuse & Exact-Fee Note) ---

func TestFullHappyPathE2EOverHTTP(t *testing.T) {
	env := newTestEnv(t, []uint64{100_000}, nil)

	// 1. GET /health -> 200 OK with snake_case JSON keys.
	health, rawHealth := env.getHealthHTTP(t)
	for _, key := range []string{`"available_count"`, `"available_balance"`, `"reserved_count"`, `"spent_count"`, `"mempool_tx_count"`} {
		if !bytes.Contains(rawHealth, []byte(key)) {
			t.Fatalf("health JSON missing snake_case key %s: %s", key, rawHealth)
		}
	}
	if health.Status != "ok" || health.Pool.AvailableCount != 1 || health.Pool.AvailableBalance != 100_000 || health.MempoolTxCount != 0 {
		t.Fatalf("unexpected initial health: %+v", health)
	}

	// 2. GET /api/v1/quote?asset=USDC&actions=3 -> total_actions=5, zec_fee=25_000, required_zsa_amount=150_000.
	q := env.getQuoteHTTP(t, "USDC", 3)
	if q.TotalActions != 5 || q.ZECFee != 25_000 || q.RequiredZSAAmount != 150_000 || q.RelayerAddress != relayerAddress {
		t.Fatalf("unexpected quote: %+v", q)
	}

	// 3. Client builds 3-action PCZT and calls POST /api/v1/sponsor.
	clientKP, err := env.eng.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	clientPCZT := buildClient3ActionPCZT(t, "pczt-http-e2e-1", clientKP, makeNF('C', 1), q.RequiredZSAAmount)
	sponsored := env.sponsorHTTP(t, q.QuoteID, clientPCZT)

	if sponsored.State != pczt.StateIOFinalized {
		t.Fatalf("sponsored state = %s, want %s", sponsored.State, pczt.StateIOFinalized)
	}
	if len(sponsored.Sighash) != pczt.SighashSize {
		t.Fatalf("sighash len = %d, want 32", len(sponsored.Sighash))
	}
	if len(sponsored.Actions) != 5 {
		t.Fatalf("sponsored actions = %d, want 5 (3 client + ZEC spend + ZEC change)", len(sponsored.Actions))
	}
	if sponsored.Fee != q.ZECFee {
		t.Fatalf("sponsored fee = %d, want %d", sponsored.Fee, q.ZECFee)
	}

	// 4. Verify GET /health shows reserved_count == 1.
	health, _ = env.getHealthHTTP(t)
	if health.Pool.ReservedCount != 1 || health.Pool.AvailableCount != 0 {
		t.Fatalf("expected 1 reserved / 0 available after /sponsor, got %+v", health.Pool)
	}

	// 5. Client proves & signs its ZSA spend -> POST /api/v1/submit.
	signClientAction(t, env.eng, sponsored, 0, clientKP)
	if sponsored.State != pczt.StatePartiallySigned {
		t.Fatalf("expected StatePartiallySigned after client sign, got %s", sponsored.State)
	}

	status, raw := env.doJSON(t, http.MethodPost, "/api/v1/submit", relayer.SubmitRequest{PCZT: sponsored})
	if status != http.StatusOK {
		t.Fatalf("POST /api/v1/submit status=%d body=%s", status, raw)
	}
	var submitResp relayer.SubmitResponse
	if err := json.Unmarshal(raw, &submitResp); err != nil {
		t.Fatalf("unmarshal submit resp: %v", err)
	}
	if submitResp.TxID == "" || submitResp.Transaction == nil || submitResp.Transaction.TxID != submitResp.TxID {
		t.Fatalf("invalid submit response: %+v", submitResp)
	}

	// 6. Verify tx in mempool, original note spent, ZEC change note back in pool (75_000 zatoshi).
	if env.mp.Count() != 1 {
		t.Fatalf("mempool Count() = %d, want 1", env.mp.Count())
	}
	if _, err := env.mp.Get(submitResp.TxID); err != nil {
		t.Fatalf("mempool.Get(%s) failed: %v", submitResp.TxID, err)
	}

	health, _ = env.getHealthHTTP(t)
	if health.Pool.SpentCount != 1 || health.Pool.ReservedCount != 0 ||
		health.Pool.AvailableCount != 1 || health.Pool.AvailableBalance != 75_000 ||
		health.MempoolTxCount != 1 {
		t.Fatalf("unexpected post-submit health (expected change note 75_000 available): %+v", health)
	}

	// 7. Verify the ZEC change note can immediately sponsor a SECOND transaction!
	q2 := env.getQuoteHTTP(t, "USDC", 3)
	clientPCZT2 := buildClient3ActionPCZT(t, "pczt-http-e2e-2", clientKP, makeNF('C', 2), q2.RequiredZSAAmount)
	sponsored2 := env.sponsorHTTP(t, q2.QuoteID, clientPCZT2)
	signClientAction(t, env.eng, sponsored2, 0, clientKP)
	status2, raw2 := env.doJSON(t, http.MethodPost, "/api/v1/submit", relayer.SubmitRequest{PCZT: sponsored2})
	if status2 != http.StatusOK {
		t.Fatalf("second tx using change note failed: status=%d body=%s", status2, raw2)
	}
	health, _ = env.getHealthHTTP(t)
	if health.Pool.SpentCount != 2 || health.Pool.AvailableCount != 1 || health.Pool.AvailableBalance != 50_000 || health.MempoolTxCount != 2 {
		t.Fatalf("unexpected health after 2nd tx using change note: %+v", health)
	}
}

func TestExactFeeNoteZeroChangeSucceeds(t *testing.T) {
	// Single note with exact amount == 25_000 (ZEC fee for 3 client actions -> total 5 quoted, 4 actual).
	env := newTestEnv(t, []uint64{25_000}, nil)
	clientKP, _ := env.eng.GenerateKeyPair()

	q := env.getQuoteHTTP(t, "USDC", 3)
	clientPCZT := buildClient3ActionPCZT(t, "pczt-exact-fee", clientKP, makeNF('C', 10), q.RequiredZSAAmount)
	sponsored := env.sponsorHTTP(t, q.QuoteID, clientPCZT)

	// Relayer added ONLY 1 ZEC spend action (no change output) -> 4 actions total, fee 25_000 >= ZIP317(4)=20_000.
	if len(sponsored.Actions) != 4 {
		t.Fatalf("expected 4 actions for exact-fee note (no change output), got %d", len(sponsored.Actions))
	}

	signClientAction(t, env.eng, sponsored, 0, clientKP)
	status, raw := env.doJSON(t, http.MethodPost, "/api/v1/submit", relayer.SubmitRequest{PCZT: sponsored})
	if status != http.StatusOK {
		t.Fatalf("exact-fee /submit failed: status=%d body=%s", status, raw)
	}

	health, _ := env.getHealthHTTP(t)
	if health.Pool.AvailableCount != 0 || health.Pool.ReservedCount != 0 || health.Pool.SpentCount != 1 || health.MempoolTxCount != 1 {
		t.Fatalf("unexpected health after exact-fee tx: %+v", health)
	}
}

// --- 2. Tampering & Anti-Fraud Attacks between /sponsor and /submit ---

func TestTamperingAndAntiFraudAttacksReleaseLease(t *testing.T) {
	cases := []struct {
		name       string
		tamper     func(t *testing.T, env *testEnv, sponsored *pczt.PCZT, clientKP pczt.KeyPair)
		wantStatus int
		wantCode   string
	}{
		{
			name: "swap_recipient_address_after_sponsor",
			tamper: func(t *testing.T, env *testEnv, sponsored *pczt.PCZT, clientKP pczt.KeyPair) {
				signClientAction(t, env.eng, sponsored, 0, clientKP)
				sponsored.Actions[1].Output.RecipientAddress = "u1attackeraddress"
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "tampered_pczt",
		},
		{
			name: "reduce_relayer_payment_recompute_sighash_and_resign",
			tamper: func(t *testing.T, env *testEnv, sponsored *pczt.PCZT, clientKP pczt.KeyPair) {
				// Attacker steals 100_000 from relayer fee back to recipient, recomputes sighash, and signs with client key!
				sponsored.Actions[2].Output.Amount -= 100_000
				sponsored.Actions[1].Output.Amount += 100_000
				fakeHash, err := env.eng.ComputeSighash(sponsored)
				if err != nil {
					t.Fatalf("ComputeSighash: %v", err)
				}
				sponsored.Sighash = fakeHash
				signClientAction(t, env.eng, sponsored, 0, clientKP)
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "tampered_pczt",
		},
		{
			name: "submit_unsigned_IOFinalized_pczt",
			tamper: func(t *testing.T, env *testEnv, sponsored *pczt.PCZT, clientKP pczt.KeyPair) {
				// Leave untouched in StateIOFinalized.
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "client_not_signed",
		},
		{
			name: "wrong_key_client_signature",
			tamper: func(t *testing.T, env *testEnv, sponsored *pczt.PCZT, clientKP pczt.KeyPair) {
				wrongKP, _ := env.eng.GenerateKeyPair()
				proof, _ := env.eng.GenerateProof(sponsored.Sighash, sponsored.Actions[0])
				wrongSig, _ := env.eng.Sign(wrongKP.PrivateKey, sponsored.Sighash)
				if err := sponsored.AttachSpendAuth(0, proof, wrongSig); err != nil {
					t.Fatalf("AttachSpendAuth: %v", err)
				}
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "invalid_client_auth",
		},
		{
			name: "forged_client_proof",
			tamper: func(t *testing.T, env *testEnv, sponsored *pczt.PCZT, clientKP pczt.KeyPair) {
				proof, _ := env.eng.GenerateProof(sponsored.Sighash, sponsored.Actions[0])
				proof[0] ^= 0x01
				sig, _ := env.eng.Sign(clientKP.PrivateKey, sponsored.Sighash)
				if err := sponsored.AttachSpendAuth(0, proof, sig); err != nil {
					t.Fatalf("AttachSpendAuth: %v", err)
				}
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "invalid_client_auth",
		},
		{
			name: "client_prepopulates_relayer_spend_witness",
			tamper: func(t *testing.T, env *testEnv, sponsored *pczt.PCZT, clientKP pczt.KeyPair) {
				signClientAction(t, env.eng, sponsored, 0, clientKP)
				// Inject bogus witness onto relayer's spend at Action 3 while forcing PartiallySigned.
				sponsored.Actions[3].Spend.Proof = bytes.Repeat([]byte{0xde}, 32)
				sponsored.Actions[3].Spend.Signature = bytes.Repeat([]byte{0xad}, 64)
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "tampered_pczt",
		},
		{
			name: "client_prepopulates_binding_sig",
			tamper: func(t *testing.T, env *testEnv, sponsored *pczt.PCZT, clientKP pczt.KeyPair) {
				signClientAction(t, env.eng, sponsored, 0, clientKP)
				sponsored.BindingSig = bytes.Repeat([]byte{0xba}, 96)
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "tampered_pczt",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t, []uint64{100_000}, nil)
			clientKP, _ := env.eng.GenerateKeyPair()

			q := env.getQuoteHTTP(t, "USDC", 3)
			clientPCZT := buildClient3ActionPCZT(t, "pczt-tamper-"+tc.name, clientKP, makeNF('C', 20), q.RequiredZSAAmount)
			sponsored := env.sponsorHTTP(t, q.QuoteID, clientPCZT)

			tc.tamper(t, env, sponsored, clientKP)

			status, raw := env.doJSON(t, http.MethodPost, "/api/v1/submit", relayer.SubmitRequest{PCZT: sponsored})
			assertHTTPError(t, status, raw, tc.wantStatus, tc.wantCode)

			// Verify ZEC note lease was released back to available pool and mempool stayed empty!
			health, _ := env.getHealthHTTP(t)
			if health.Pool.ReservedCount != 0 || health.Pool.AvailableCount != 1 || health.Pool.SpentCount != 0 || health.MempoolTxCount != 0 {
				t.Fatalf("lease not cleanly released after %s: health=%+v", tc.name, health)
			}
		})
	}
}

// --- 3. Replay & Concurrency Attacks ---

func TestReplayAndConcurrencyAttacks(t *testing.T) {
	t.Run("quote_reuse_returns_409_quote_used", func(t *testing.T) {
		env := newTestEnv(t, []uint64{100_000, 100_000}, nil)
		clientKP, _ := env.eng.GenerateKeyPair()

		q := env.getQuoteHTTP(t, "USDC", 3)
		p1 := buildClient3ActionPCZT(t, "pczt-qreuse-1", clientKP, makeNF('C', 30), q.RequiredZSAAmount)
		_ = env.sponsorHTTP(t, q.QuoteID, p1)

		p2 := buildClient3ActionPCZT(t, "pczt-qreuse-2", clientKP, makeNF('C', 31), q.RequiredZSAAmount)
		status, raw := env.doJSON(t, http.MethodPost, "/api/v1/sponsor", relayer.SponsorRequest{
			QuoteID: q.QuoteID,
			PCZT:    p2,
		})
		assertHTTPError(t, status, raw, http.StatusConflict, "quote_used")
	})

	t.Run("20_goroutines_racing_same_quote_id_only_1_succeeds", func(t *testing.T) {
		env := newTestEnv(t, []uint64{100_000, 100_000, 100_000, 100_000}, nil)
		clientKP, _ := env.eng.GenerateKeyPair()
		q := env.getQuoteHTTP(t, "USDC", 3)

		const racers = 20
		start := make(chan struct{})
		var (
			wg        sync.WaitGroup
			wins      atomic.Int32
			conflicts atomic.Int32
			errCh     = make(chan error, racers)
		)

		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				p := buildClient3ActionPCZT(t, fmt.Sprintf("pczt-race-q-%d", idx), clientKP, makeNF('C', uint64(40+idx)), q.RequiredZSAAmount)
				<-start
				status, raw := env.doJSON(t, http.MethodPost, "/api/v1/sponsor", relayer.SponsorRequest{
					QuoteID: q.QuoteID,
					PCZT:    p,
				})
				switch status {
				case http.StatusOK:
					wins.Add(1)
				case http.StatusConflict:
					var er relayer.ErrorResponse
					if err := json.Unmarshal(raw, &er); err != nil || er.Code != "quote_used" {
						errCh <- fmt.Errorf("racer %d: expected quote_used, got %s", idx, raw)
						return
					}
					conflicts.Add(1)
				default:
					errCh <- fmt.Errorf("racer %d: unexpected status %d body=%s", idx, status, raw)
				}
			}(i)
		}

		close(start)
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}

		if wins.Load() != 1 || conflicts.Load() != racers-1 {
			t.Fatalf("quote race: wins=%d conflicts=%d, want 1 and %d", wins.Load(), conflicts.Load(), racers-1)
		}
		health, _ := env.getHealthHTTP(t)
		if health.Pool.ReservedCount != 1 {
			t.Fatalf("expected ONLY 1 note reserved, got %d", health.Pool.ReservedCount)
		}
	})

	t.Run("20_goroutines_concurrent_double_submit_and_sequential_replay", func(t *testing.T) {
		env := newTestEnv(t, []uint64{100_000, 100_000}, nil)
		clientKP, _ := env.eng.GenerateKeyPair()

		q := env.getQuoteHTTP(t, "USDC", 3)
		p := buildClient3ActionPCZT(t, "pczt-race-submit", clientKP, makeNF('C', 70), q.RequiredZSAAmount)
		sponsored := env.sponsorHTTP(t, q.QuoteID, p)
		signClientAction(t, env.eng, sponsored, 0, clientKP)

		reqPayload, err := json.Marshal(relayer.SubmitRequest{PCZT: sponsored})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}

		const racers = 20
		start := make(chan struct{})
		var (
			wg        sync.WaitGroup
			wins      atomic.Int32
			conflicts atomic.Int32
			errCh     = make(chan error, racers)
		)

		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				status, raw := env.doJSON(t, http.MethodPost, "/api/v1/submit", reqPayload)
				switch status {
				case http.StatusOK:
					wins.Add(1)
				case http.StatusConflict:
					var er relayer.ErrorResponse
					if err := json.Unmarshal(raw, &er); err != nil ||
						(er.Code != "session_in_flight" && er.Code != "session_already_submitted") {
						errCh <- fmt.Errorf("racer %d: unexpected 409 payload %s", idx, raw)
						return
					}
					conflicts.Add(1)
				default:
					errCh <- fmt.Errorf("racer %d: unexpected status %d body=%s", idx, status, raw)
				}
			}(i)
		}

		close(start)
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}

		if wins.Load() != 1 || conflicts.Load() != racers-1 {
			t.Fatalf("submit race: wins=%d conflicts=%d, want 1 and %d", wins.Load(), conflicts.Load(), racers-1)
		}
		if env.mp.Count() != 1 {
			t.Fatalf("mempool Count() = %d, want 1", env.mp.Count())
		}
		health, _ := env.getHealthHTTP(t)
		if health.Pool.SpentCount != 1 || health.Pool.ReservedCount != 0 {
			t.Fatalf("expected exactly 1 committed spend, got %+v", health.Pool)
		}

		// Sequential replay after success -> 409 session_already_submitted.
		status, raw := env.doJSON(t, http.MethodPost, "/api/v1/submit", reqPayload)
		assertHTTPError(t, status, raw, http.StatusConflict, "session_already_submitted")
	})
}

// --- 4. Griefing Attack & Deterministic TTL Expiry (ZERO time.Sleep) ---

func TestGriefingAttackAndDeterministicTTLExpiry(t *testing.T) {
	t.Run("griefer_A_expires_client_B_succeeds_waking_A_gets_410", func(t *testing.T) {
		// Single-note pool (100_000 zatoshi).
		env := newTestEnv(t, []uint64{100_000}, nil)
		kpA, _ := env.eng.GenerateKeyPair()
		kpB, _ := env.eng.GenerateKeyPair()

		// Client A reserves the only ZEC note and disappears.
		qA := env.getQuoteHTTP(t, "USDC", 3)
		pA := buildClient3ActionPCZT(t, "pczt-griefer-A", kpA, makeNF('A', 1), qA.RequiredZSAAmount)
		sponsoredA := env.sponsorHTTP(t, qA.QuoteID, pA)

		// At t0 + 29s: Client B gets 503 pool_exhausted.
		env.clk.Advance(29 * time.Second)
		qB := env.getQuoteHTTP(t, "USDC", 3)
		pB := buildClient3ActionPCZT(t, "pczt-honest-B", kpB, makeNF('B', 1), qB.RequiredZSAAmount)
		status, raw := env.doJSON(t, http.MethodPost, "/api/v1/sponsor", relayer.SponsorRequest{
			QuoteID: qB.QuoteID,
			PCZT:    pB,
		})
		assertHTTPError(t, status, raw, http.StatusServiceUnavailable, "pool_exhausted")

		// At exact t0 + 30s: TTL elapsed -> Client B can reuse its unreleased quote qB (or get sponsored) and succeeds!
		env.clk.Advance(1 * time.Second)
		sponsoredB := env.sponsorHTTP(t, qB.QuoteID, pB)
		signClientAction(t, env.eng, sponsoredB, 0, kpB)
		status, raw = env.doJSON(t, http.MethodPost, "/api/v1/submit", relayer.SubmitRequest{PCZT: sponsoredB})
		if status != http.StatusOK {
			t.Fatalf("Client B /submit failed: status=%d body=%s", status, raw)
		}

		// Waking Client A signs its stale PCZT and tries /submit -> 410 session_expired!
		signClientAction(t, env.eng, sponsoredA, 0, kpA)
		status, raw = env.doJSON(t, http.MethodPost, "/api/v1/submit", relayer.SubmitRequest{PCZT: sponsoredA})
		assertHTTPError(t, status, raw, http.StatusGone, "session_expired")

		// Client B's tx and pool state must remain completely intact!
		health, _ := env.getHealthHTTP(t)
		if health.MempoolTxCount != 1 || health.Pool.SpentCount != 1 || health.Pool.AvailableCount != 1 || health.Pool.AvailableBalance != 75_000 {
			t.Fatalf("waking Client A disturbed Client B / pool state: %+v", health)
		}
	})

	t.Run("waking_client_A_before_any_client_B_reserves_still_gets_410", func(t *testing.T) {
		env := newTestEnv(t, []uint64{100_000}, nil)
		kpA, _ := env.eng.GenerateKeyPair()

		qA := env.getQuoteHTTP(t, "USDC", 3)
		pA := buildClient3ActionPCZT(t, "pczt-late-A-solo", kpA, makeNF('A', 2), qA.RequiredZSAAmount)
		sponsoredA := env.sponsorHTTP(t, qA.QuoteID, pA)
		signClientAction(t, env.eng, sponsoredA, 0, kpA)

		// Advance past 30s TTL without any Client B reserving.
		env.clk.Advance(30 * time.Second)

		status, raw := env.doJSON(t, http.MethodPost, "/api/v1/submit", relayer.SubmitRequest{PCZT: sponsoredA})
		assertHTTPError(t, status, raw, http.StatusGone, "session_expired")

		// Pool note must be available again and unspent!
		health, _ := env.getHealthHTTP(t)
		if health.Pool.AvailableCount != 1 || health.Pool.ReservedCount != 0 || health.Pool.SpentCount != 0 || health.MempoolTxCount != 0 {
			t.Fatalf("unexpected health after solo expired submit: %+v", health)
		}
	})
}

// --- 5. Double-Spend Attack (Mempool Rejection + Clean Lease Release) ---

func TestDoubleSpendMempoolRejectionReleasesLease(t *testing.T) {
	env := newTestEnv(t, []uint64{100_000, 100_000}, nil)
	clientKP, _ := env.eng.GenerateKeyPair()
	sharedClientNF := makeNF('D', 1)

	// First tx succeeds and spends sharedClientNF.
	q1 := env.getQuoteHTTP(t, "USDC", 3)
	p1 := buildClient3ActionPCZT(t, "pczt-ds-1", clientKP, sharedClientNF, q1.RequiredZSAAmount)
	sp1 := env.sponsorHTTP(t, q1.QuoteID, p1)
	signClientAction(t, env.eng, sp1, 0, clientKP)
	status, raw := env.doJSON(t, http.MethodPost, "/api/v1/submit", relayer.SubmitRequest{PCZT: sp1})
	if status != http.StatusOK {
		t.Fatalf("1st tx failed: status=%d body=%s", status, raw)
	}

	preAttackHealth, _ := env.getHealthHTTP(t)

	// Second tx (fresh quote, fresh PCZT ID) reuses sharedClientNF.
	q2 := env.getQuoteHTTP(t, "USDC", 3)
	p2 := buildClient3ActionPCZT(t, "pczt-ds-2", clientKP, sharedClientNF, q2.RequiredZSAAmount)
	sp2 := env.sponsorHTTP(t, q2.QuoteID, p2)
	signClientAction(t, env.eng, sp2, 0, clientKP)

	status, raw = env.doJSON(t, http.MethodPost, "/api/v1/submit", relayer.SubmitRequest{PCZT: sp2})
	assertHTTPError(t, status, raw, http.StatusConflict, "double_spend")

	// Relayer's ZEC note MUST be released back to available pool (reserved_count == 0, spent_count unchanged).
	postAttackHealth, _ := env.getHealthHTTP(t)
	if postAttackHealth.Pool.ReservedCount != 0 ||
		postAttackHealth.Pool.SpentCount != preAttackHealth.Pool.SpentCount ||
		postAttackHealth.Pool.AvailableCount != preAttackHealth.Pool.AvailableCount ||
		postAttackHealth.Pool.AvailableBalance != preAttackHealth.Pool.AvailableBalance ||
		postAttackHealth.MempoolTxCount != 1 {
		t.Fatalf("pool/mempool mutated after double-spend rejection: before=%+v after=%+v", preAttackHealth, postAttackHealth)
	}
}

// --- 6. Quote, Payment, & Unit Config Validation Edge Cases ---

func TestQuoteAndPaymentValidationEdgeCases(t *testing.T) {
	env := newTestEnv(t, []uint64{100_000}, nil)
	clientKP, _ := env.eng.GenerateKeyPair()

	t.Run("quote_endpoint_invalid_params", func(t *testing.T) {
		cases := []struct {
			name       string
			query      string
			wantStatus int
			wantCode   string
		}{
			{"missing_asset", "?actions=3", http.StatusBadRequest, "invalid_request"},
			{"missing_actions", "?asset=USDC", http.StatusBadRequest, "invalid_request"},
			{"non_int_actions", "?asset=USDC&actions=abc", http.StatusBadRequest, "invalid_actions"},
			{"zero_actions", "?asset=USDC&actions=0", http.StatusBadRequest, "invalid_actions"},
			{"negative_actions", "?asset=USDC&actions=-2", http.StatusBadRequest, "invalid_actions"},
			{"excessive_actions", "?asset=USDC&actions=101", http.StatusBadRequest, "invalid_actions"},
			{"unsupported_asset", "?asset=DOGE&actions=3", http.StatusBadRequest, "unsupported_asset"},
			{"native_ZEC_rejected", "?asset=ZEC&actions=3", http.StatusBadRequest, "unsupported_asset"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				status, raw := env.doJSON(t, http.MethodGet, "/api/v1/quote"+tc.query, nil)
				assertHTTPError(t, status, raw, tc.wantStatus, tc.wantCode)
			})
		}
	})

	t.Run("expired_and_unknown_quote", func(t *testing.T) {
		p := buildClient3ActionPCZT(t, "pczt-q-unknown", clientKP, makeNF('Q', 1), 150_000)
		status, raw := env.doJSON(t, http.MethodPost, "/api/v1/sponsor", relayer.SponsorRequest{
			QuoteID: "quote-does-not-exist",
			PCZT:    p,
		})
		assertHTTPError(t, status, raw, http.StatusNotFound, "quote_not_found")

		q := env.getQuoteHTTP(t, "USDC", 3)
		env.clk.Advance(60 * time.Second) // exact QuoteTTL boundary
		status, raw = env.doJSON(t, http.MethodPost, "/api/v1/sponsor", relayer.SponsorRequest{
			QuoteID: q.QuoteID,
			PCZT:    p,
		})
		assertHTTPError(t, status, raw, http.StatusGone, "quote_expired")
	})

	t.Run("action_count_mismatch", func(t *testing.T) {
		q := env.getQuoteHTTP(t, "USDC", 2) // quoted 2 actions
		p := buildClient3ActionPCZT(t, "pczt-mismatch", clientKP, makeNF('Q', 2), 150_000) // has 3 actions
		status, raw := env.doJSON(t, http.MethodPost, "/api/v1/sponsor", relayer.SponsorRequest{
			QuoteID: q.QuoteID,
			PCZT:    p,
		})
		assertHTTPError(t, status, raw, http.StatusBadRequest, "quote_mismatch")
	})

	t.Run("insufficient_ZSA_payment_to_relayer", func(t *testing.T) {
		q := env.getQuoteHTTP(t, "USDC", 3)
		p := buildClient3ActionPCZT(t, "pczt-underpay", clientKP, makeNF('Q', 3), q.RequiredZSAAmount-1)
		status, raw := env.doJSON(t, http.MethodPost, "/api/v1/sponsor", relayer.SponsorRequest{
			QuoteID: q.QuoteID,
			PCZT:    p,
		})
		assertHTTPError(t, status, raw, http.StatusBadRequest, "insufficient_payment")
	})

	t.Run("unbalanced_ZSA_native_ZEC_sneak_and_relayer_pubkey_spoof", func(t *testing.T) {
		// 1. Unbalanced ZSA PCZT.
		q1 := env.getQuoteHTTP(t, "USDC", 3)
		unbal := buildClient3ActionPCZT(t, "pczt-unbal", clientKP, makeNF('Q', 4), q1.RequiredZSAAmount)
		unbal.Actions[1].Output.Amount += 10
		status, raw := env.doJSON(t, http.MethodPost, "/api/v1/sponsor", relayer.SponsorRequest{QuoteID: q1.QuoteID, PCZT: unbal})
		assertHTTPError(t, status, raw, http.StatusBadRequest, "invalid_pczt")

		// 2. Client sneaking native ZEC output.
		q2 := env.getQuoteHTTP(t, "USDC", 3)
		sneakZECOut := buildClient3ActionPCZT(t, "pczt-sneak-zec-out", clientKP, makeNF('Q', 5), q2.RequiredZSAAmount)
		sneakZECOut.Actions[1].Output.AssetID = pczt.AssetZEC
		status, raw = env.doJSON(t, http.MethodPost, "/api/v1/sponsor", relayer.SponsorRequest{QuoteID: q2.QuoteID, PCZT: sneakZECOut})
		assertHTTPError(t, status, raw, http.StatusBadRequest, "invalid_pczt")

		// 3. Client sneaking native ZEC spend.
		q3 := env.getQuoteHTTP(t, "USDC", 3)
		sneakZECSpend := buildClient3ActionPCZT(t, "pczt-sneak-zec-spend", clientKP, makeNF('Q', 6), q3.RequiredZSAAmount)
		sneakZECSpend.Actions[0].Spend.AssetID = pczt.AssetZEC
		status, raw = env.doJSON(t, http.MethodPost, "/api/v1/sponsor", relayer.SponsorRequest{QuoteID: q3.QuoteID, PCZT: sneakZECSpend})
		assertHTTPError(t, status, raw, http.StatusBadRequest, "invalid_pczt")

		// 4. Client referencing relayer's public key in its spend!
		q4 := env.getQuoteHTTP(t, "USDC", 3)
		spoofPub := buildClient3ActionPCZT(t, "pczt-spoof-relpub", clientKP, makeNF('Q', 7), q4.RequiredZSAAmount)
		spoofPub.Actions[0].Spend.OwnerPubKey = append([]byte(nil), env.relayerKP.PublicKey...)
		status, raw = env.doJSON(t, http.MethodPost, "/api/v1/sponsor", relayer.SponsorRequest{QuoteID: q4.QuoteID, PCZT: spoofPub})
		assertHTTPError(t, status, raw, http.StatusBadRequest, "invalid_pczt")
	})

	t.Run("Rate_ConvertCeil_and_QuoteManager_unit_checks", func(t *testing.T) {
		// Exact ceiling rounding: 10 * 1 / 3 = 3.33... -> 4.
		r := relayer.Rate{Numerator: 1, Denominator: 3}
		got, err := r.ConvertCeil(10)
		if err != nil || got != 4 {
			t.Fatalf("ConvertCeil(10 * 1/3) = (%d, %v), want (4, nil)", got, err)
		}
		// Exact divisibility: 9 * 1 / 3 = 3 (no extra +1).
		got, err = r.ConvertCeil(9)
		if err != nil || got != 3 {
			t.Fatalf("ConvertCeil(9 * 1/3) = (%d, %v), want (3, nil)", got, err)
		}
		// Overflow detection (hi >= Denominator).
		bigRate := relayer.Rate{Numerator: 2, Denominator: 1}
		if _, err := bigRate.ConvertCeil(math.MaxUint64); !errors.Is(err, pczt.ErrAmountOverflow) {
			t.Fatalf("ConvertCeil overflow: got %v, want ErrAmountOverflow", err)
		}
		// Zero numerator/denominator rejected.
		if _, err := (relayer.Rate{Numerator: 0, Denominator: 1}).ConvertCeil(100); !errors.Is(err, relayer.ErrInvalidConfig) {
			t.Fatalf("zero numerator: got %v, want ErrInvalidConfig", err)
		}
		if _, err := (relayer.Rate{Numerator: 1, Denominator: 0}).ConvertCeil(100); !errors.Is(err, relayer.ErrInvalidConfig) {
			t.Fatalf("zero denominator: got %v, want ErrInvalidConfig", err)
		}

		// QuoteManager rejects native ZEC in rates config.
		if _, err := relayer.NewQuoteManager(relayerAddress, map[pczt.AssetID]relayer.Rate{
			pczt.AssetZEC: {Numerator: 1, Denominator: 1},
		}, time.Minute, 10, nil); !errors.Is(err, relayer.ErrInvalidConfig) {
			t.Fatalf("NewQuoteManager with ZEC rate: got %v, want ErrInvalidConfig", err)
		}
	})
}

// --- 7. HTTP Hygiene, Oversized Bodies, & Internal Error Sanitization ---

func TestHTTPHygieneAndInternalErrorSanitization(t *testing.T) {
	t.Run("oversized_payload_returns_413_payload_too_large", func(t *testing.T) {
		env := newTestEnv(t, []uint64{100_000}, nil)
		huge := `{"quote_id":"` + strings.Repeat("a", (1<<20)+1024) + `"}`
		status, raw := env.doJSON(t, http.MethodPost, "/api/v1/sponsor", huge)
		assertHTTPError(t, status, raw, http.StatusRequestEntityTooLarge, "payload_too_large")
	})

	t.Run("unknown_fields_trailing_json_empty_body_return_400_invalid_json", func(t *testing.T) {
		env := newTestEnv(t, []uint64{100_000}, nil)
		badPayloads := []struct {
			name    string
			path    string
			payload string
		}{
			{"unknown_field_sponsor", "/api/v1/sponsor", `{"quote_id":"q1","pczt":null,"evil_field":true}`},
			{"trailing_json_sponsor", "/api/v1/sponsor", `{"quote_id":"q1","pczt":null}{"extra":1}`},
			{"empty_body_sponsor", "/api/v1/sponsor", ``},
			{"malformed_json_submit", "/api/v1/submit", `{not-valid-json`},
			{"unknown_field_submit", "/api/v1/submit", `{"pczt":null,"injected":123}`},
		}
		for _, tc := range badPayloads {
			t.Run(tc.name, func(t *testing.T) {
				status, raw := env.doJSON(t, http.MethodPost, tc.path, tc.payload)
				assertHTTPError(t, status, raw, http.StatusBadRequest, "invalid_json")
			})
		}
	})

	t.Run("misconfigured_relayer_privkey_returns_500_without_leaking_internals_and_releases_lease", func(t *testing.T) {
		// Deliberately misconfigure RelayerPrivKey with wrong byte length (triggers pczt.ErrInvalidKey on Sign).
		env := newTestEnv(t, []uint64{100_000}, func(cfg *relayer.Config) {
			cfg.RelayerPrivKey = []byte("short-bad-privkey")
		})
		clientKP, _ := env.eng.GenerateKeyPair()

		q := env.getQuoteHTTP(t, "USDC", 3)
		p := buildClient3ActionPCZT(t, "pczt-bad-relkey", clientKP, makeNF('K', 1), q.RequiredZSAAmount)
		sponsored := env.sponsorHTTP(t, q.QuoteID, p)
		signClientAction(t, env.eng, sponsored, 0, clientKP)

		status, raw := env.doJSON(t, http.MethodPost, "/api/v1/submit", relayer.SubmitRequest{PCZT: sponsored})
		er := assertHTTPError(t, status, raw, http.StatusInternalServerError, "internal_error")

		if er.Error != "internal server error" {
			t.Fatalf("unexpected 500 error message %q, want exact %q", er.Error, "internal server error")
		}
		lower := strings.ToLower(string(raw))
		for _, forbidden := range []string{"pczt:", "invalid key", "64-byte", "private key", "short-bad"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("500 response leaked internal detail %q: %s", forbidden, raw)
			}
		}

		// Lease MUST be released even after internal signing error!
		health, _ := env.getHealthHTTP(t)
		if health.Pool.ReservedCount != 0 || health.Pool.AvailableCount != 1 || health.Pool.SpentCount != 0 {
			t.Fatalf("lease leaked after internal 500 signing failure: %+v", health.Pool)
		}
	})

	t.Run("nil_service_handler_returns_503", func(t *testing.T) {
		srv := httptest.NewServer(relayer.NewHandler(nil))
		defer srv.Close()

		for _, ep := range []struct{ method, path string }{
			{http.MethodGet, "/health"},
			{http.MethodGet, "/api/v1/quote?asset=USDC&actions=3"},
			{http.MethodPost, "/api/v1/sponsor"},
			{http.MethodPost, "/api/v1/submit"},
		} {
			req, _ := http.NewRequest(ep.method, srv.URL+ep.path, nil)
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatalf("%s %s: %v", ep.method, ep.path, err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			assertHTTPError(t, resp.StatusCode, body, http.StatusServiceUnavailable, "service_unavailable")
		}
	})
}
