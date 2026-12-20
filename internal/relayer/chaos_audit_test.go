package relayer_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zcash-paymaster/internal/relayer"
	"zcash-paymaster/pkg/pczt"
)

// --- 1. Chaos E2E Mixed Traffic & Strict ZEC Conservation ---

func TestE2EChaosMixedTrafficAndZECConservation(t *testing.T) {
	const (
		noteCount          = 12
		noteAmount  uint64 = 100_000
		initialBal         = uint64(noteCount) * noteAmount // 1,200,000 zatoshi
		waves              = 3
		goroutines         = 48 // 8 workers per each of the 6 traffic profiles
		clientCount        = 3
	)

	amounts := make([]uint64, noteCount)
	for i := range amounts {
		amounts[i] = noteAmount
	}
	env := newTestEnv(t, amounts, nil)

	var (
		nfCounter      atomic.Uint64
		http500Count   atomic.Int64
		honestSuccess  atomic.Int64
		tamperRejected atomic.Int64
		replayBlocked  atomic.Int64
		dsBlocked      atomic.Int64
	)

	// doRaw executes an HTTP request and records any unexpected 500 status without failing mid-goroutine.
	doRaw := func(method, path string, body any) (int, []byte, error) {
		var reader io.Reader
		if body != nil {
			raw, err := json.Marshal(body)
			if err != nil {
				return 0, nil, err
			}
			reader = bytes.NewReader(raw)
		}
		req, err := http.NewRequest(method, env.srv.URL+path, reader)
		if err != nil {
			return 0, nil, err
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := env.httpClient.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			return 0, nil, err
		}
		if resp.StatusCode >= 500 && resp.StatusCode != http.StatusServiceUnavailable {
			http500Count.Add(1)
		}
		return resp.StatusCode, data, nil
	}

	getQuote := func() (relayer.Quote, int, error) {
		st, raw, err := doRaw(http.MethodGet, fmt.Sprintf("/api/v1/quote?asset=USDC&actions=%d", clientCount), nil)
		if err != nil || st != http.StatusOK {
			return relayer.Quote{}, st, err
		}
		var q relayer.Quote
		if err := json.Unmarshal(raw, &q); err != nil {
			return relayer.Quote{}, st, err
		}
		return q, st, nil
	}

	sponsor := func(quoteID string, p *pczt.PCZT) (*pczt.PCZT, int, string, error) {
		st, raw, err := doRaw(http.MethodPost, "/api/v1/sponsor", relayer.SponsorRequest{
			QuoteID: quoteID,
			PCZT:    p,
		})
		if err != nil {
			return nil, st, "", err
		}
		if st != http.StatusOK {
			var er relayer.ErrorResponse
			_ = json.Unmarshal(raw, &er)
			return nil, st, er.Code, nil
		}
		var sr relayer.SponsorResponse
		if err := json.Unmarshal(raw, &sr); err != nil {
			return nil, st, "", err
		}
		return sr.PCZT, st, "", nil
	}

	submit := func(p *pczt.PCZT) (int, string, error) {
		st, raw, err := doRaw(http.MethodPost, "/api/v1/submit", relayer.SubmitRequest{PCZT: p})
		if err != nil {
			return st, "", err
		}
		if st != http.StatusOK {
			var er relayer.ErrorResponse
			_ = json.Unmarshal(raw, &er)
			return st, er.Code, nil
		}
		return st, "", nil
	}

	for wave := 0; wave < waves; wave++ {
		// Pre-issue 2 shared quotes for quote-ID replay attackers in this wave.
		sharedQuotes := make([]relayer.Quote, 2)
		for i := range sharedQuotes {
			q, st, err := getQuote()
			if err != nil || st != http.StatusOK {
				t.Fatalf("wave %d pre-quote %d failed: st=%d err=%v", wave, i, st, err)
			}
			sharedQuotes[i] = q
		}

		// Pre-generate shared nullifiers for client-nullifier double-spender pairs.
		dsNullifiers := make([][]byte, 4)
		for i := range dsNullifiers {
			dsNullifiers[i] = makeNF('X', nfCounter.Add(1))
		}

		start := make(chan struct{})
		var (
			wg    sync.WaitGroup
			errCh = make(chan error, goroutines)
		)

		for g := 0; g < goroutines; g++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				profile := id % 6
				kp, err := env.eng.GenerateKeyPair()
				if err != nil {
					errCh <- err
					return
				}

				<-start

				switch profile {
				case 0:
					// Profile 1: Honest client (/quote -> /sponsor -> sign -> /submit).
					q, st, err := getQuote()
					if err != nil {
						errCh <- err
						return
					}
					if st != http.StatusOK {
						return
					}
					nf := makeNF('H', nfCounter.Add(1))
					p := buildClient3ActionPCZT(t, fmt.Sprintf("w%d-honest-%d", wave, id), kp, nf, q.RequiredZSAAmount)
					sp, st, _, err := sponsor(q.QuoteID, p)
					if err != nil {
						errCh <- err
						return
					}
					if st != http.StatusOK {
						return // 503 pool_exhausted under heavy contention is expected
					}
					signClientAction(t, env.eng, sp, 0, kp)
					st, code, err := submit(sp)
					if err != nil {
						errCh <- err
						return
					}
					if st == http.StatusOK {
						honestSuccess.Add(1)
					} else {
						errCh <- fmt.Errorf("honest client w%d-%d submit failed unexpectedly: st=%d code=%s", wave, id, st, code)
					}

				case 1:
					// Profile 2: Griefer (/quote -> /sponsor -> abandon without /submit).
					q, st, err := getQuote()
					if err != nil || st != http.StatusOK {
						return
					}
					nf := makeNF('G', nfCounter.Add(1))
					p := buildClient3ActionPCZT(t, fmt.Sprintf("w%d-grief-%d", wave, id), kp, nf, q.RequiredZSAAmount)
					_, _, _, err = sponsor(q.QuoteID, p)
					if err != nil {
						errCh <- err
					}

				case 2:
					// Profile 3: Tamperer (/quote -> /sponsor -> slash relayer fee + recompute sighash -> /submit).
					q, st, err := getQuote()
					if err != nil || st != http.StatusOK {
						return
					}
					nf := makeNF('T', nfCounter.Add(1))
					p := buildClient3ActionPCZT(t, fmt.Sprintf("w%d-tamper-%d", wave, id), kp, nf, q.RequiredZSAAmount)
					sp, st, _, err := sponsor(q.QuoteID, p)
					if err != nil {
						errCh <- err
						return
					}
					if st != http.StatusOK {
						return
					}
					sp.Actions[2].Output.Amount -= 50_000
					sp.Actions[1].Output.Amount += 50_000
					fakeHash, err := env.eng.ComputeSighash(sp)
					if err != nil {
						errCh <- err
						return
					}
					sp.Sighash = fakeHash
					signClientAction(t, env.eng, sp, 0, kp)
					st, code, err := submit(sp)
					if err != nil {
						errCh <- err
						return
					}
					if st == http.StatusBadRequest && code == "tampered_pczt" {
						tamperRejected.Add(1)
					} else {
						errCh <- fmt.Errorf("tamperer expected 400 tampered_pczt, got %d %s", st, code)
					}

				case 3:
					// Profile 4: Quote-ID replay attacker (4 goroutines racing each shared quote).
					sq := sharedQuotes[(id/6)%len(sharedQuotes)]
					nf := makeNF('Q', nfCounter.Add(1))
					p := buildClient3ActionPCZT(t, fmt.Sprintf("w%d-qreplay-%d", wave, id), kp, nf, sq.RequiredZSAAmount)
					sp, st, code, err := sponsor(sq.QuoteID, p)
					if err != nil {
						errCh <- err
						return
					}
					switch st {
					case http.StatusOK:
						signClientAction(t, env.eng, sp, 0, kp)
						_, _, err = submit(sp)
						if err != nil {
							errCh <- err
						}
					case http.StatusConflict:
						if code == "quote_used" {
							replayBlocked.Add(1)
						}
					case http.StatusServiceUnavailable:
						// pool_exhausted is valid under chaos
					default:
						errCh <- fmt.Errorf("quote-replay unexpected status %d code=%s", st, code)
					}

				case 4:
					// Profile 5: Concurrent double-/submit racer (2 goroutines submitting exact same signed PCZT).
					q, st, err := getQuote()
					if err != nil || st != http.StatusOK {
						return
					}
					nf := makeNF('D', nfCounter.Add(1))
					p := buildClient3ActionPCZT(t, fmt.Sprintf("w%d-dblsub-%d", wave, id), kp, nf, q.RequiredZSAAmount)
					sp, st, _, err := sponsor(q.QuoteID, p)
					if err != nil || st != http.StatusOK {
						return
					}
					signClientAction(t, env.eng, sp, 0, kp)

					var subWG sync.WaitGroup
					var wins atomic.Int32
					subStart := make(chan struct{})
					for r := 0; r < 2; r++ {
						subWG.Add(1)
						go func(clone *pczt.PCZT) {
							defer subWG.Done()
							<-subStart
							st, code, err := submit(clone)
							if err != nil {
								errCh <- err
								return
							}
							if st == http.StatusOK {
								wins.Add(1)
							} else if st != http.StatusConflict || (code != "session_in_flight" && code != "session_already_submitted") {
								errCh <- fmt.Errorf("double-submit unexpected status %d code=%s", st, code)
							}
						}(sp.Clone())
					}
					close(subStart)
					subWG.Wait()
					if wins.Load() != 1 {
						errCh <- fmt.Errorf("double-submit expected exactly 1 winner, got %d", wins.Load())
					}

				case 5:
					// Profile 6: Client-nullifier double-spender (2 goroutines share one client nullifier).
					sharedNF := dsNullifiers[(id/6)%len(dsNullifiers)]
					q, st, err := getQuote()
					if err != nil || st != http.StatusOK {
						return
					}
					p := buildClient3ActionPCZT(t, fmt.Sprintf("w%d-ds-%d", wave, id), kp, sharedNF, q.RequiredZSAAmount)
					sp, st, _, err := sponsor(q.QuoteID, p)
					if err != nil || st != http.StatusOK {
						return
					}
					signClientAction(t, env.eng, sp, 0, kp)
					st, code, err := submit(sp)
					if err != nil {
						errCh <- err
						return
					}
					if st == http.StatusConflict && code == "double_spend" {
						dsBlocked.Add(1)
					} else if st != http.StatusOK {
						errCh <- fmt.Errorf("double-spend racer unexpected status %d code=%s", st, code)
					}
				}
			}(g)
		}

		close(start)
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("wave %d chaos error: %v", wave, err)
		}

		// Advance fake clock past LeaseTTL (30s) between waves so griefed notes recycle into circulation!
		env.clk.Advance(31 * time.Second)
	}

	// Advance fake clock past max(QuoteTTL, LeaseTTL) + 1s and prune everything.
	env.clk.Advance(65 * time.Second)
	env.svc.PruneExpired()

	if http500Count.Load() != 0 {
		t.Fatalf("detected %d HTTP 500 responses under chaos (must be 0)", http500Count.Load())
	}
	if env.mp.Count() == 0 || honestSuccess.Load() == 0 {
		t.Fatalf("expected honest transactions to succeed under chaos: mp.Count()=%d honestSuccess=%d",
			env.mp.Count(), honestSuccess.Load())
	}

	var totalMempoolFees uint64
	for _, tx := range env.mp.List() {
		totalMempoolFees += tx.Fee
	}

	finalHealth, _ := env.getHealthHTTP(t)

	// STRICT ZEC CONSERVATION: initial == available + totalMempoolFees.
	if finalHealth.Pool.AvailableBalance+totalMempoolFees != initialBal {
		t.Fatalf("ZEC CONSERVATION VIOLATED: available (%d) + mempoolFees (%d) = %d != initial (%d)",
			finalHealth.Pool.AvailableBalance, totalMempoolFees,
			finalHealth.Pool.AvailableBalance+totalMempoolFees, initialBal)
	}
	if finalHealth.Pool.ReservedCount != 0 {
		t.Fatalf("leaked reserved notes after TTL expiry: reserved_count=%d", finalHealth.Pool.ReservedCount)
	}
	if env.svc.ActiveQuoteCount() != 0 {
		t.Fatalf("leaked active quotes after PruneExpired: ActiveQuoteCount=%d", env.svc.ActiveQuoteCount())
	}
	if env.svc.ActiveSessionCount() != 0 {
		t.Fatalf("leaked active sessions after PruneExpired: ActiveSessionCount=%d", env.svc.ActiveSessionCount())
	}
	t.Logf("Chaos audit summary: mp_txs=%d honest=%d tamper_blocked=%d replay_blocked=%d ds_blocked=%d avail=%d fees=%d",
		env.mp.Count(), honestSuccess.Load(), tamperRejected.Load(), replayBlocked.Load(), dsBlocked.Load(),
		finalHealth.Pool.AvailableBalance, totalMempoolFees)
}

// --- 2. DoS, Garbage & Extreme Inputs: Zero Panics, Zero HTTP 500 ---

func TestDoSGarbageAndExtremeInputsZero500ZeroPanics(t *testing.T) {
	env := newTestEnv(t, []uint64{100_000}, nil)
	validQuote := env.getQuoteHTTP(t, "USDC", 3)

	// Crafted PCZT JSON with MaxUint64 amounts causing uint64 overflow in balance validation.
	maxUint64PCZT := fmt.Sprintf(`{
		"quote_id": %q,
		"pczt": {
			"id": "overflow-dos-1",
			"version": 1,
			"state": "Constructing",
			"expiry_height": 3000000,
			"actions": [
				{
					"index": 0,
					"spend": {
						"note_id": "s1",
						"nullifier": "AQIDBA==",
						"asset_id": "USDC",
						"amount": 18446744073709551615,
						"owner_pub_key": "AQIDBA=="
					}
				},
				{
					"index": 1,
					"spend": {
						"note_id": "s2",
						"nullifier": "BQYHCA==",
						"asset_id": "USDC",
						"amount": 18446744073709551615,
						"owner_pub_key": "AQIDBA=="
					}
				},
				{
					"index": 2,
					"output": {
						"note_id": "o1",
						"recipient_address": %q,
						"asset_id": "USDC",
						"amount": 18446744073709551615
					}
				}
			]
		}
	}`, validQuote.QuoteID, relayerAddress)

	hugePayload := `{"quote_id":"` + strings.Repeat("A", (1<<20)+512) + `"}`

	type reqCase struct {
		name        string
		method      string
		path        string
		contentType string
		body        string
		wantStatus  int // if >0, assert exact status; always assert in {400,404,409,410,413}
	}

	cases := []reqCase{
		// GET /api/v1/quote extremes
		{"quote_actions_0", http.MethodGet, "/api/v1/quote?asset=USDC&actions=0", "", "", http.StatusBadRequest},
		{"quote_actions_neg", http.MethodGet, "/api/v1/quote?asset=USDC&actions=-1", "", "", http.StatusBadRequest},
		{"quote_actions_huge", http.MethodGet, "/api/v1/quote?asset=USDC&actions=999999999", "", "", http.StatusBadRequest},
		{"quote_actions_nan", http.MethodGet, "/api/v1/quote?asset=USDC&actions=notanumber", "", "", http.StatusBadRequest},
		{"quote_missing_asset", http.MethodGet, "/api/v1/quote?actions=3", "", "", http.StatusBadRequest},
		{"quote_empty_asset", http.MethodGet, "/api/v1/quote?asset=&actions=3", "", "", http.StatusBadRequest},
		{"quote_native_ZEC", http.MethodGet, "/api/v1/quote?asset=ZEC&actions=3", "", "", http.StatusBadRequest},
		{"quote_unknown_asset", http.MethodGet, "/api/v1/quote?asset=UNKNOWN&actions=3", "", "", http.StatusBadRequest},

		// POST /api/v1/sponsor garbage & extremes
		{"sponsor_text_plain_garbage", http.MethodPost, "/api/v1/sponsor", "text/plain", "not json at all!!!", http.StatusBadRequest},
		{"sponsor_empty_body", http.MethodPost, "/api/v1/sponsor", "application/json", "", http.StatusBadRequest},
		{"sponsor_literal_null", http.MethodPost, "/api/v1/sponsor", "application/json", "null", http.StatusBadRequest},
		{"sponsor_json_array", http.MethodPost, "/api/v1/sponsor", "application/json", "[]", http.StatusBadRequest},
		{"sponsor_empty_object", http.MethodPost, "/api/v1/sponsor", "application/json", "{}", http.StatusNotFound},
		{"sponsor_unknown_field", http.MethodPost, "/api/v1/sponsor", "application/json", `{"quote_id":"q1","pczt":null,"extra":1}`, http.StatusBadRequest},
		{"sponsor_trailing_json", http.MethodPost, "/api/v1/sponsor", "application/json", `{"quote_id":"q1","pczt":null}{"x":1}`, http.StatusBadRequest},
		{"sponsor_oversized_1MiB", http.MethodPost, "/api/v1/sponsor", "application/json", hugePayload, http.StatusRequestEntityTooLarge},
		{"sponsor_maxuint64_overflow", http.MethodPost, "/api/v1/sponsor", "application/json", maxUint64PCZT, http.StatusBadRequest},

		// POST /api/v1/submit garbage & extremes
		{"submit_text_plain_garbage", http.MethodPost, "/api/v1/submit", "text/plain", "<<<garbage>>>", http.StatusBadRequest},
		{"submit_empty_body", http.MethodPost, "/api/v1/submit", "application/json", "", http.StatusBadRequest},
		{"submit_literal_null", http.MethodPost, "/api/v1/submit", "application/json", "null", http.StatusBadRequest},
		{"submit_json_array", http.MethodPost, "/api/v1/submit", "application/json", "[]", http.StatusBadRequest},
		{"submit_empty_object", http.MethodPost, "/api/v1/submit", "application/json", "{}", http.StatusBadRequest},
		{"submit_unknown_field", http.MethodPost, "/api/v1/submit", "application/json", `{"pczt":null,"evil":true}`, http.StatusBadRequest},
		{"submit_trailing_json", http.MethodPost, "/api/v1/submit", "application/json", `{"pczt":null}{}`, http.StatusBadRequest},
		{"submit_oversized_1MiB", http.MethodPost, "/api/v1/submit", "application/json", hugePayload, http.StatusRequestEntityTooLarge},
	}

	allowed := map[int]bool{
		http.StatusBadRequest:            true,
		http.StatusNotFound:              true,
		http.StatusConflict:              true,
		http.StatusGone:                  true,
		http.StatusRequestEntityTooLarge: true,
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var bodyReader io.Reader
			if tc.method == http.MethodPost {
				bodyReader = strings.NewReader(tc.body)
			}
			req, err := http.NewRequest(tc.method, env.srv.URL+tc.path, bodyReader)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}
			resp, err := env.httpClient.Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()

			if resp.StatusCode >= 500 {
				t.Fatalf("UNACCEPTABLE 5xx status=%d body=%s", resp.StatusCode, raw)
			}
			if !allowed[resp.StatusCode] {
				t.Fatalf("unexpected status=%d (allowed 400/404/409/410/413) body=%s", resp.StatusCode, raw)
			}
			if tc.wantStatus != 0 && resp.StatusCode != tc.wantStatus {
				t.Fatalf("got status=%d, want %d; body=%s", resp.StatusCode, tc.wantStatus, raw)
			}
		})
	}
}

// --- 3. Memory Eviction After TTL for Quotes & Sessions ---

func TestMemoryEvictionAfterTTLQuotesAndSessions(t *testing.T) {
	const poolSize = 20
	amounts := make([]uint64, poolSize)
	for i := range amounts {
		amounts[i] = 100_000
	}
	env := newTestEnv(t, amounts, nil)
	clientKP, _ := env.eng.GenerateKeyPair()

	// 1. Flood 300 /quote requests.
	quotes := make([]relayer.Quote, 300)
	for i := 0; i < 300; i++ {
		quotes[i] = env.getQuoteHTTP(t, "USDC", 3)
	}
	if env.svc.ActiveQuoteCount() != 300 {
		t.Fatalf("ActiveQuoteCount = %d, want 300", env.svc.ActiveQuoteCount())
	}

	// 2. Create 20 abandoned /sponsor sessions (using quotes[0..19]).
	abandoned := make([]*pczt.PCZT, poolSize)
	for i := 0; i < poolSize; i++ {
		p := buildClient3ActionPCZT(t, fmt.Sprintf("evict-sess-%d", i), clientKP, makeNF('E', uint64(i+1)), quotes[i].RequiredZSAAmount)
		abandoned[i] = env.sponsorHTTP(t, quotes[i].QuoteID, p)
	}
	if env.svc.ActiveSessionCount() != poolSize {
		t.Fatalf("ActiveSessionCount = %d, want %d", env.svc.ActiveSessionCount(), poolSize)
	}
	if env.svc.ActiveQuoteCount() != 280 {
		t.Fatalf("ActiveQuoteCount after 20 used = %d, want 280", env.svc.ActiveQuoteCount())
	}

	// 3. Advance fake clock past both LeaseTTL (30s) and QuoteTTL (60s) and prune.
	env.clk.Advance(61 * time.Second)
	qPruned, sPruned := env.svc.PruneExpired()
	if qPruned != 280 || sPruned != poolSize {
		t.Fatalf("PruneExpired() = (%d, %d), want (280, %d)", qPruned, sPruned, poolSize)
	}

	if env.svc.ActiveQuoteCount() != 0 {
		t.Fatalf("ActiveQuoteCount after prune = %d, want 0", env.svc.ActiveQuoteCount())
	}
	if env.svc.ActiveSessionCount() != 0 {
		t.Fatalf("ActiveSessionCount after prune = %d, want 0", env.svc.ActiveSessionCount())
	}

	health, _ := env.getHealthHTTP(t)
	if health.Pool.ReservedCount != 0 || health.Pool.AvailableCount != poolSize {
		t.Fatalf("pool not restored after TTL: %+v", health.Pool)
	}

	// 4. Attempting /sponsor with an expired quote MUST still return 410 quote_expired (tracked in bounded ring!).
	probePCZT := buildClient3ActionPCZT(t, "evict-probe-q", clientKP, makeNF('E', 999), quotes[50].RequiredZSAAmount)
	status, raw := env.doJSON(t, http.MethodPost, "/api/v1/sponsor", relayer.SponsorRequest{
		QuoteID: quotes[50].QuoteID,
		PCZT:    probePCZT,
	})
	assertHTTPError(t, status, raw, http.StatusGone, "quote_expired")

	// 5. Attempting /submit with an expired abandoned session MUST still return 410 session_expired!
	signClientAction(t, env.eng, abandoned[0], 0, clientKP)
	status, raw = env.doJSON(t, http.MethodPost, "/api/v1/submit", relayer.SubmitRequest{
		PCZT: abandoned[0],
	})
	assertHTTPError(t, status, raw, http.StatusGone, "session_expired")
}
