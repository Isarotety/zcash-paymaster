package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"zcash-paymaster/internal/relayer"
	"zcash-paymaster/pkg/pczt"
)

const (
	defaultRelayerURL   = "http://127.0.0.1:8080"
	defaultAsset        = "USDC"
	defaultAmount       = uint64(100_000_000) // 100.000000 USDC
	defaultRecipient    = "zs1recipient000000000000000000000000000000"
	defaultMode         = modeFullDemo
	defaultTimeout      = 10 * time.Second
	defaultExpiryHeight = uint64(2_500_000)

	modeTransfer   = "transfer"
	modeTamperDemo = "tamper-demo"
	modeFullDemo   = "full-demo"
	modeRealPCZT   = "real-pczt"

	defaultRustBridgePath = "./rust-pczt-bridge/target/release/rust-pczt-bridge"

	clientActionCount    = 3
	maxResponseBodyBytes = 2 << 20 // 2 MiB
	zatoshiPerZEC        = uint64(100_000_000)
	baseUnitsPerZSA      = uint64(1_000_000)
)

type clientConfig struct {
	RelayerURL     string
	Asset          pczt.AssetID
	Amount         uint64
	Recipient      string
	Mode           string
	Timeout        time.Duration
	RustBridgePath string
}

type apiError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *apiError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("relayer API error (HTTP %d, code=%s): %s", e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("relayer API error (HTTP %d): %s", e.StatusCode, e.Message)
}

type relayerClient struct {
	baseURL    string
	httpClient *http.Client
}

func newRelayerClient(baseURL string, timeout time.Duration) *relayerClient {
	return &relayerClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{
			Timeout: timeout,
		},
	}
}

func (c *relayerClient) getHealth(ctx context.Context) (relayer.HealthStatus, error) {
	var out relayer.HealthStatus
	if err := c.doJSON(ctx, http.MethodGet, "/health", nil, &out); err != nil {
		return relayer.HealthStatus{}, err
	}
	return out, nil
}

func (c *relayerClient) getQuote(ctx context.Context, asset pczt.AssetID, actions int) (relayer.Quote, error) {
	params := url.Values{}
	params.Set("asset", string(asset))
	params.Set("actions", strconv.Itoa(actions))

	var out relayer.Quote
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/quote?"+params.Encode(), nil, &out); err != nil {
		return relayer.Quote{}, err
	}
	return out, nil
}

func (c *relayerClient) postSponsor(ctx context.Context, req relayer.SponsorRequest) (relayer.SponsorResponse, error) {
	var out relayer.SponsorResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/sponsor", req, &out); err != nil {
		return relayer.SponsorResponse{}, err
	}
	return out, nil
}

func (c *relayerClient) postSubmit(ctx context.Context, req relayer.SubmitRequest) (relayer.SubmitResponse, error) {
	var out relayer.SubmitResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/submit", req, &out); err != nil {
		return relayer.SubmitResponse{}, err
	}
	return out, nil
}

func (c *relayerClient) doJSON(ctx context.Context, method, path string, reqBody any, respOut any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request %s %s: %w", method, path, err)
		}
		bodyReader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("create request %s %s: %w", method, path, err)
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("execute %s %s: %w", method, path, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return fmt.Errorf("read response %s %s: %w", method, path, err)
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		var errResp relayer.ErrorResponse
		if jsonErr := json.Unmarshal(data, &errResp); jsonErr == nil && (errResp.Code != "" || errResp.Error != "") {
			return &apiError{
				StatusCode: resp.StatusCode,
				Code:       errResp.Code,
				Message:    errResp.Error,
			}
		}
		return &apiError{
			StatusCode: resp.StatusCode,
			Message:    strings.TrimSpace(string(data)),
		}
	}

	if respOut != nil {
		if err := json.Unmarshal(data, respOut); err != nil {
			return fmt.Errorf("decode response %s %s: %w", method, path, err)
		}
	}
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "client error: %v\n", err)
		os.Exit(1)
	}
}

func parseConfig(args []string) (clientConfig, error) {
	var (
		cfg      clientConfig
		assetRaw string
	)

	fs := flag.NewFlagSet("client", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&cfg.RelayerURL, "relayer", defaultRelayerURL, "Relayer base URL")
	fs.StringVar(&assetRaw, "asset", defaultAsset, "ZSA asset ID used to pay gas fee")
	fs.Uint64Var(&cfg.Amount, "amount", defaultAmount, "Total client ZSA spend amount in base units")
	fs.StringVar(&cfg.Recipient, "recipient", defaultRecipient, "Recipient shielded address")
	fs.StringVar(&cfg.Mode, "mode", defaultMode, "Execution mode: transfer, tamper-demo, full-demo, or real-pczt")
	fs.DurationVar(&cfg.Timeout, "timeout", defaultTimeout, "HTTP client request timeout")
	fs.StringVar(&cfg.RustBridgePath, "rust-bridge", defaultRustBridgePath, "Path to rust-pczt-bridge binary (used with --mode real-pczt)")

	if err := fs.Parse(args); err != nil {
		return clientConfig{}, fmt.Errorf("parse flags: %w", err)
	}
	if fs.NArg() > 0 {
		return clientConfig{}, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	cfg.RelayerURL = strings.TrimRight(strings.TrimSpace(cfg.RelayerURL), "/")
	if cfg.RelayerURL == "" {
		return clientConfig{}, errors.New("invalid --relayer: must not be empty")
	}
	parsedURL, err := url.Parse(cfg.RelayerURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return clientConfig{}, fmt.Errorf("invalid --relayer %q: must be a valid http(s) URL", cfg.RelayerURL)
	}

	cfg.Asset = pczt.AssetID(strings.TrimSpace(assetRaw))
	if err := cfg.Asset.Validate(); err != nil || cfg.Asset.IsNativeZEC() {
		return clientConfig{}, fmt.Errorf("invalid --asset %q: must be a non-empty ZSA asset ID", assetRaw)
	}

	if cfg.Amount == 0 {
		return clientConfig{}, errors.New("invalid --amount: must be > 0")
	}

	cfg.Recipient = strings.TrimSpace(cfg.Recipient)
	if cfg.Recipient == "" {
		return clientConfig{}, errors.New("invalid --recipient: must not be empty")
	}

	cfg.Mode = strings.ToLower(strings.TrimSpace(cfg.Mode))
	switch cfg.Mode {
	case modeTransfer, modeTamperDemo, modeFullDemo, modeRealPCZT:
	default:
		return clientConfig{}, fmt.Errorf("invalid --mode %q: must be one of %s, %s, %s, %s", cfg.Mode, modeTransfer, modeTamperDemo, modeFullDemo, modeRealPCZT)
	}
	cfg.RustBridgePath = strings.TrimSpace(cfg.RustBridgePath)

	if cfg.Timeout <= 0 {
		return clientConfig{}, fmt.Errorf("invalid --timeout: must be > 0, got %s", cfg.Timeout)
	}

	return cfg, nil
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}

	cfg, err := parseConfig(args)
	if err != nil {
		return err
	}

	var engine pczt.CryptoEngine = pczt.NewMockEd25519Engine()
	client := newRelayerClient(cfg.RelayerURL, cfg.Timeout)

	switch cfg.Mode {
	case modeTransfer:
		return runTransfer(ctx, cfg, engine, client, out)
	case modeTamperDemo:
		return runTamperDemo(ctx, cfg, engine, client, out)
	case modeFullDemo:
		if err := runTransfer(ctx, cfg, engine, client, out); err != nil {
			return err
		}
		fmt.Fprintln(out)
		if err := runTamperDemo(ctx, cfg, engine, client, out); err != nil {
			return err
		}
		printFullDemoSummary(out)
		return nil
	case modeRealPCZT:
		return runRealPCZTDemo(ctx, cfg, client, out)
	default:
		return fmt.Errorf("unsupported mode %q", cfg.Mode)
	}
}

func runTransfer(
	ctx context.Context,
	cfg clientConfig,
	engine pczt.CryptoEngine,
	client *relayerClient,
	out io.Writer,
) error {
	printBanner(out, "ZCASH PRIVATE PAYMASTER — GASLESS ZSA TRANSFER (ZIP 374 PCZT)")

	// Шаг 0 — Начальное состояние
	fmt.Fprintln(out, "[Шаг 0] Начальное состояние (Client & Relayer NotePool)")
	fmt.Fprintf(out, "  Client Balance : %s | %s\n", formatZEC(0), formatZSA(cfg.Amount, cfg.Asset))
	fmt.Fprintf(out, "  Recipient      : %s\n", cfg.Recipient)
	fmt.Fprintf(out, "  Relayer URL    : %s\n", cfg.RelayerURL)

	beforeHealth, err := client.getHealth(ctx)
	if err != nil {
		return fmt.Errorf("step 0 (GET /health): %w", err)
	}
	printHealthSnapshot(out, "Relayer Pool (Before)", beforeHealth)
	fmt.Fprintln(out)

	// Шаг 1 — Котировка (GET /api/v1/quote)
	fmt.Fprintln(out, "[Шаг 1] Запрос котировки (GET /api/v1/quote)")
	quote, err := client.getQuote(ctx, cfg.Asset, clientActionCount)
	if err != nil {
		return fmt.Errorf("step 1 (GET /api/v1/quote): %w", err)
	}
	fmt.Fprintf(out, "  Quote ID           : %s\n", quote.QuoteID)
	fmt.Fprintf(out, "  Relayer Address    : %s\n", quote.RelayerAddress)
	fmt.Fprintf(out, "  Total Actions      : %d (client=%d + relayer<=%d)\n", quote.TotalActions, quote.ClientActions, relayer.RelayerMaxAddedActions)
	fmt.Fprintf(out, "  ZIP 317 ZEC Fee    : %s\n", formatZEC(quote.ZECFee))
	fmt.Fprintf(out, "  Required ZSA Fee   : %s\n", formatZSA(quote.RequiredZSAAmount, quote.AssetID))
	fmt.Fprintf(out, "  Expires At         : %s\n", quote.ExpiresAt.UTC().Format(time.RFC3339))

	if cfg.Amount <= quote.RequiredZSAAmount {
		return fmt.Errorf("client amount (%d) must be strictly greater than required ZSA fee (%d %s)", cfg.Amount, quote.RequiredZSAAmount, quote.AssetID)
	}
	recipientAmount := cfg.Amount - quote.RequiredZSAAmount
	fmt.Fprintf(out, "  Recipient Receives : %s\n\n", formatZSA(recipientAmount, cfg.Asset))

	// Шаг 2 — Сборка и спонсирование (Creator + Constructor -> POST /api/v1/sponsor)
	fmt.Fprintln(out, "[Шаг 2] Сборка и спонсирование (Creator + Constructor -> POST /api/v1/sponsor)")
	clientKP, clientPCZT, err := buildClientPCZT(engine, cfg, quote)
	if err != nil {
		return fmt.Errorf("step 2 (build client PCZT): %w", err)
	}

	sponsorResp, err := client.postSponsor(ctx, relayer.SponsorRequest{
		QuoteID: quote.QuoteID,
		PCZT:    clientPCZT,
	})
	if err != nil {
		return fmt.Errorf("step 2 (POST /api/v1/sponsor): %w", err)
	}
	sponsored := sponsorResp.PCZT
	if err := verifySponsoredPCZT(engine, clientPCZT, quote, sponsored); err != nil {
		return fmt.Errorf("step 2 (verify sponsored PCZT): %w", err)
	}

	fmt.Fprintf(out, "  PCZT ID            : %s\n", sponsored.ID)
	fmt.Fprintf(out, "  Lifecycle State    : %s (IO frozen, relayer ZEC spend + change injected)\n", sponsored.State)
	fmt.Fprintf(out, "  Actions Count      : %d\n", len(sponsored.Actions))
	fmt.Fprintf(out, "  ZEC Fee            : %s\n", formatZEC(sponsored.Fee))
	fmt.Fprintf(out, "  Sighash (verified) : %s (client actions preserved, ZEC-only relayer actions)\n\n", hex.EncodeToString(sponsored.Sighash))

	// Шаг 3 — Пруф, подпись и финализация (Prover + Signer -> POST /api/v1/submit)
	fmt.Fprintln(out, "[Шаг 3] Пруф, подпись и финализация (Prover + Signer -> POST /api/v1/submit)")
	proof, err := engine.GenerateProof(sponsored.Sighash, sponsored.Actions[0])
	if err != nil {
		return fmt.Errorf("step 3 (client GenerateProof): %w", err)
	}
	sig, err := engine.Sign(clientKP.PrivateKey, sponsored.Sighash)
	if err != nil {
		return fmt.Errorf("step 3 (client Sign): %w", err)
	}
	if err := sponsored.AttachSpendAuth(0, proof, sig); err != nil {
		return fmt.Errorf("step 3 (AttachSpendAuth): %w", err)
	}
	fmt.Fprintf(out, "  Client Spend [0]   : proved (%d B) + signed (%d B) FIRST (Anti-Griefing Invariant #2)\n", len(proof), len(sig))
	fmt.Fprintf(out, "  Lifecycle State    : %s -> submitting to Relayer for co-signing, BindingSig & extraction\n", sponsored.State)

	submitResp, err := client.postSubmit(ctx, relayer.SubmitRequest{PCZT: sponsored})
	if err != nil {
		return fmt.Errorf("step 3 (POST /api/v1/submit): %w", err)
	}
	if submitResp.TxID == "" || submitResp.Transaction == nil {
		return errors.New("step 3: relayer returned incomplete SubmitResponse")
	}
	fmt.Fprintln(out)

	// Шаг 4 — Подтверждение и состояние пула (GET /health)
	fmt.Fprintln(out, "[Шаг 4] Подтверждение транзакции и состояние NotePool (GET /health)")
	fmt.Fprintf(out, "  TxID               : %s\n", submitResp.TxID)
	fmt.Fprintf(out, "  BindingSig Size    : %d bytes\n", len(submitResp.Transaction.BindingSig))
	fmt.Fprintf(out, "  Final Actions      : %d\n", len(submitResp.Transaction.Actions))

	afterHealth, err := client.getHealth(ctx)
	if err != nil {
		return fmt.Errorf("step 4 (GET /health): %w", err)
	}

	if afterHealth.MempoolTxCount != beforeHealth.MempoolTxCount+1 {
		return fmt.Errorf("step 4: expected mempool_tx_count %d -> %d, got %d", beforeHealth.MempoolTxCount, beforeHealth.MempoolTxCount+1, afterHealth.MempoolTxCount)
	}
	if afterHealth.Pool.SpentCount != beforeHealth.Pool.SpentCount+1 {
		return fmt.Errorf("step 4: expected spent_count %d -> %d, got %d", beforeHealth.Pool.SpentCount, beforeHealth.Pool.SpentCount+1, afterHealth.Pool.SpentCount)
	}
	if beforeHealth.Pool.AvailableBalance < afterHealth.Pool.AvailableBalance {
		return fmt.Errorf("step 4: unexpected pool balance increase (%d -> %d)", beforeHealth.Pool.AvailableBalance, afterHealth.Pool.AvailableBalance)
	}
	balanceDelta := beforeHealth.Pool.AvailableBalance - afterHealth.Pool.AvailableBalance
	if balanceDelta != quote.ZECFee {
		return fmt.Errorf("step 4: expected available_balance drop of exact zec_fee (%d), got %d", quote.ZECFee, balanceDelta)
	}

	fmt.Fprintln(out, "  Before -> After Summary:")
	fmt.Fprintf(out, "    mempool_tx_count  : %d -> %d (+1 accepted)\n", beforeHealth.MempoolTxCount, afterHealth.MempoolTxCount)
	fmt.Fprintf(out, "    spent_count       : %d -> %d (+1 ZEC fee note spent)\n", beforeHealth.Pool.SpentCount, afterHealth.Pool.SpentCount)
	fmt.Fprintf(out, "    reserved_count    : %d -> %d\n", beforeHealth.Pool.ReservedCount, afterHealth.Pool.ReservedCount)
	fmt.Fprintf(out, "    available_count   : %d -> %d (change note returned to pool)\n", beforeHealth.Pool.AvailableCount, afterHealth.Pool.AvailableCount)
	fmt.Fprintf(out, "    available_balance : %s -> %s (delta = exact ZIP 317 fee: %s)\n",
		formatZEC(beforeHealth.Pool.AvailableBalance),
		formatZEC(afterHealth.Pool.AvailableBalance),
		formatZEC(balanceDelta),
	)
	fmt.Fprintln(out, "  RESULT: Gasless ZSA transfer CONFIRMED — client paid 0 ZEC, relayer paid ZIP 317 fee and reclaimed ZEC change.")
	return nil
}

func runTamperDemo(
	ctx context.Context,
	cfg clientConfig,
	engine pczt.CryptoEngine,
	client *relayerClient,
	out io.Writer,
) error {
	printBanner(out, "ADVERSARIAL TAMPER DEMO — INVARIANT #1 (SIGHASH ATOMICITY & ANTI-FRAUD)")

	baselineHealth, err := client.getHealth(ctx)
	if err != nil {
		return fmt.Errorf("tamper-demo baseline (GET /health): %w", err)
	}
	fmt.Fprintln(out, "[Tamper Step 1] Baseline Relayer NotePool state")
	printHealthSnapshot(out, "Baseline Pool", baselineHealth)
	fmt.Fprintln(out)

	fmt.Fprintln(out, "[Tamper Step 2] Honest quote & sponsorship (locks 1 ZEC fee note)")
	quote, err := client.getQuote(ctx, cfg.Asset, clientActionCount)
	if err != nil {
		return fmt.Errorf("tamper-demo quote: %w", err)
	}
	if cfg.Amount <= quote.RequiredZSAAmount {
		return fmt.Errorf("tamper-demo: client amount (%d) must be greater than required ZSA fee (%d %s)", cfg.Amount, quote.RequiredZSAAmount, quote.AssetID)
	}

	clientKP, clientPCZT, err := buildClientPCZT(engine, cfg, quote)
	if err != nil {
		return fmt.Errorf("tamper-demo build PCZT: %w", err)
	}

	sponsorResp, err := client.postSponsor(ctx, relayer.SponsorRequest{
		QuoteID: quote.QuoteID,
		PCZT:    clientPCZT,
	})
	if err != nil {
		return fmt.Errorf("tamper-demo sponsor: %w", err)
	}
	sponsored := sponsorResp.PCZT
	if err := verifySponsoredPCZT(engine, clientPCZT, quote, sponsored); err != nil {
		return fmt.Errorf("tamper-demo verify sponsored PCZT: %w", err)
	}

	duringHealth, err := client.getHealth(ctx)
	if err != nil {
		return fmt.Errorf("tamper-demo mid-session (GET /health): %w", err)
	}
	fmt.Fprintf(out, "  Sponsored PCZT ID  : %s (state=%s, sighash=%s)\n",
		sponsored.ID, sponsored.State, hex.EncodeToString(sponsored.Sighash))
	fmt.Fprintf(out, "  Reserved Notes     : %d -> %d (+1 ZEC fee note locked for session)\n\n",
		baselineHealth.Pool.ReservedCount, duringHealth.Pool.ReservedCount)
	if duringHealth.Pool.ReservedCount != baselineHealth.Pool.ReservedCount+1 {
		return fmt.Errorf("tamper-demo: expected reserved_count to increase from %d to %d, got %d",
			baselineHealth.Pool.ReservedCount, baselineHealth.Pool.ReservedCount+1, duringHealth.Pool.ReservedCount)
	}

	fmt.Fprintln(out, "[Tamper Step 3] Adversarial mutation before /submit (slashing relayer ZSA fee)")
	tampered := sponsored.Clone()
	origRelayerFee := tampered.Actions[2].Output.Amount
	origRecipientAmt := tampered.Actions[1].Output.Amount

	if origRelayerFee >= 2 {
		slash := origRelayerFee / 2
		tampered.Actions[2].Output.Amount -= slash
		tampered.Actions[1].Output.Amount += slash
		fmt.Fprintf(out, "  Mutated Action [2] : Relayer ZSA fee slashed %s -> %s\n",
			formatZSA(origRelayerFee, cfg.Asset), formatZSA(tampered.Actions[2].Output.Amount, cfg.Asset))
		fmt.Fprintf(out, "  Mutated Action [1] : Redirected +%s to recipient (%s -> %s; ZSA still sums to 0)\n",
			formatZSA(slash, cfg.Asset),
			formatZSA(origRecipientAmt, cfg.Asset),
			formatZSA(tampered.Actions[1].Output.Amount, cfg.Asset),
		)
	} else {
		tampered.Actions[2].Output.RecipientAddress = cfg.Recipient
		fmt.Fprintf(out, "  Mutated Action [2] : Redirected relayer ZSA fee recipient to %s (ZSA still sums to 0)\n", cfg.Recipient)
	}

	forgedSighash, err := engine.ComputeSighash(tampered)
	if err != nil {
		return fmt.Errorf("tamper-demo compute forged sighash: %w", err)
	}
	tampered.Sighash = forgedSighash

	proof, err := engine.GenerateProof(tampered.Sighash, tampered.Actions[0])
	if err != nil {
		return fmt.Errorf("tamper-demo GenerateProof: %w", err)
	}
	sig, err := engine.Sign(clientKP.PrivateKey, tampered.Sighash)
	if err != nil {
		return fmt.Errorf("tamper-demo Sign: %w", err)
	}
	if err := tampered.AttachSpendAuth(0, proof, sig); err != nil {
		return fmt.Errorf("tamper-demo AttachSpendAuth: %w", err)
	}
	fmt.Fprintf(out, "  Forged Sighash     : %s\n", hex.EncodeToString(tampered.Sighash))
	fmt.Fprintln(out, "  Submitting tampered PCZT to POST /api/v1/submit ...")

	_, submitErr := client.postSubmit(ctx, relayer.SubmitRequest{PCZT: tampered})
	if submitErr == nil {
		return errors.New("tamper-demo FAILED: relayer unexpectedly accepted tampered PCZT")
	}

	var apiErr *apiError
	if !errors.As(submitErr, &apiErr) {
		return fmt.Errorf("tamper-demo FAILED: expected HTTP API error, got: %w", submitErr)
	}
	if apiErr.StatusCode != http.StatusBadRequest || apiErr.Code != "tampered_pczt" {
		return fmt.Errorf("tamper-demo FAILED: expected HTTP 400 code=tampered_pczt, got HTTP %d code=%q (%s)",
			apiErr.StatusCode, apiErr.Code, apiErr.Message)
	}
	fmt.Fprintf(out, "  Relayer Response   : HTTP %d Bad Request | code=%q | error=%q (REJECTED!)\n\n",
		apiErr.StatusCode, apiErr.Code, apiErr.Message)

	fmt.Fprintln(out, "[Tamper Step 4] Verifying immediate NotePool lease release (GET /health)")
	afterHealth, err := client.getHealth(ctx)
	if err != nil {
		return fmt.Errorf("tamper-demo post-rejection (GET /health): %w", err)
	}

	if afterHealth.Pool.ReservedCount != baselineHealth.Pool.ReservedCount ||
		afterHealth.Pool.AvailableCount != baselineHealth.Pool.AvailableCount ||
		afterHealth.Pool.AvailableBalance != baselineHealth.Pool.AvailableBalance {
		return fmt.Errorf("tamper-demo FAILED: note lease not restored (baseline avail=%d/%d reserved=%d; after avail=%d/%d reserved=%d)",
			baselineHealth.Pool.AvailableCount, baselineHealth.Pool.AvailableBalance, baselineHealth.Pool.ReservedCount,
			afterHealth.Pool.AvailableCount, afterHealth.Pool.AvailableBalance, afterHealth.Pool.ReservedCount)
	}

	fmt.Fprintf(out, "  reserved_count     : %d -> %d -> %d (restored)\n",
		baselineHealth.Pool.ReservedCount, duringHealth.Pool.ReservedCount, afterHealth.Pool.ReservedCount)
	fmt.Fprintf(out, "  available_count    : %d -> %d -> %d (restored)\n",
		baselineHealth.Pool.AvailableCount, duringHealth.Pool.AvailableCount, afterHealth.Pool.AvailableCount)
	fmt.Fprintf(out, "  available_balance  : %s (100%% restored)\n",
		formatZEC(afterHealth.Pool.AvailableBalance))
	fmt.Fprintln(out, "  RESULT: Fraud attempt BLOCKED (400 tampered_pczt) — relayer NEVER co-signed and immediately released the ZEC note.")
	return nil
}

func buildClientPCZT(engine pczt.CryptoEngine, cfg clientConfig, quote relayer.Quote) (pczt.KeyPair, *pczt.PCZT, error) {
	kp, err := engine.GenerateKeyPair()
	if err != nil {
		return pczt.KeyPair{}, nil, fmt.Errorf("generate client keypair: %w", err)
	}

	pcztID, err := randomPrefixedID("pczt-", 12)
	if err != nil {
		return pczt.KeyPair{}, nil, fmt.Errorf("generate PCZT ID: %w", err)
	}
	noteID, err := randomPrefixedID("note-zsa-", 8)
	if err != nil {
		return pczt.KeyPair{}, nil, fmt.Errorf("generate client note ID: %w", err)
	}
	nullifier := make([]byte, 32)
	if _, err := rand.Read(nullifier); err != nil {
		return pczt.KeyPair{}, nil, fmt.Errorf("generate client nullifier: %w", err)
	}

	p, err := pczt.NewPCZT(pcztID, defaultExpiryHeight)
	if err != nil {
		return pczt.KeyPair{}, nil, fmt.Errorf("create PCZT: %w", err)
	}

	recipientAmount := cfg.Amount - quote.RequiredZSAAmount

	// Action 0: Client spends shielded ZSA note.
	if err := p.AddAction(pczt.Action{
		Spend: &pczt.Spend{
			NoteID:      noteID,
			Nullifier:   nullifier,
			AssetID:     cfg.Asset,
			Amount:      cfg.Amount,
			OwnerPubKey: kp.PublicKey,
		},
	}); err != nil {
		return pczt.KeyPair{}, nil, fmt.Errorf("add client spend action: %w", err)
	}

	// Action 1: Output to recipient (amount - relayer ZSA fee).
	if err := p.AddAction(pczt.Action{
		Output: &pczt.Output{
			RecipientAddress: cfg.Recipient,
			AssetID:          cfg.Asset,
			Amount:           recipientAmount,
		},
	}); err != nil {
		return pczt.KeyPair{}, nil, fmt.Errorf("add recipient output action: %w", err)
	}

	// Action 2: ZSA fee payment output to relayer.
	if err := p.AddAction(pczt.Action{
		Output: &pczt.Output{
			RecipientAddress: quote.RelayerAddress,
			AssetID:          cfg.Asset,
			Amount:           quote.RequiredZSAAmount,
		},
	}); err != nil {
		return pczt.KeyPair{}, nil, fmt.Errorf("add relayer fee output action: %w", err)
	}

	return kp, p, nil
}

// verifySponsoredPCZT defends the client against a rogue relayer by verifying
// that the sponsored PCZT preserves every original client action byte-for-byte,
// restricts relayer-appended actions strictly to native ZEC with empty witnesses,
// satisfies ZIP 317 consensus balances, and carries a matching canonical sighash.
func verifySponsoredPCZT(
	engine pczt.CryptoEngine,
	origClientPCZT *pczt.PCZT,
	quote relayer.Quote,
	sponsored *pczt.PCZT,
) error {
	if engine == nil {
		return errors.New("rogue relayer detected: nil crypto engine")
	}
	if origClientPCZT == nil {
		return errors.New("rogue relayer detected: nil original client PCZT")
	}
	if sponsored == nil {
		return errors.New("rogue relayer detected: relayer returned nil PCZT")
	}
	if err := sponsored.ValidateStructure(); err != nil {
		return fmt.Errorf("rogue relayer detected: invalid sponsored PCZT structure: %w", err)
	}

	if sponsored.State != pczt.StateIOFinalized {
		return fmt.Errorf("rogue relayer detected: expected state %s, got %s", pczt.StateIOFinalized, sponsored.State)
	}
	if sponsored.ID != origClientPCZT.ID {
		return fmt.Errorf("rogue relayer detected: PCZT ID mismatch (want %q, got %q)", origClientPCZT.ID, sponsored.ID)
	}
	if sponsored.Version != origClientPCZT.Version {
		return fmt.Errorf("rogue relayer detected: version mismatch (want %d, got %d)", origClientPCZT.Version, sponsored.Version)
	}
	if sponsored.ExpiryHeight != origClientPCZT.ExpiryHeight {
		return fmt.Errorf("rogue relayer detected: expiry_height mismatch (want %d, got %d)", origClientPCZT.ExpiryHeight, sponsored.ExpiryHeight)
	}
	if len(sponsored.BindingSig) > 0 {
		return errors.New("rogue relayer detected: unexpected binding_sig present before client signing")
	}

	if sponsored.Fee != quote.ZECFee {
		return fmt.Errorf("rogue relayer detected: fee mismatch (want %d, got %d)", quote.ZECFee, sponsored.Fee)
	}

	origCount := len(origClientPCZT.Actions)
	if len(sponsored.Actions) < origCount {
		return fmt.Errorf("rogue relayer detected: sponsored PCZT truncated client actions (want >= %d, got %d)", origCount, len(sponsored.Actions))
	}

	// Strict client-action preservation.
	for i := 0; i < origCount; i++ {
		origAct := origClientPCZT.Actions[i]
		gotAct := sponsored.Actions[i]

		if gotAct.Index != origAct.Index {
			return fmt.Errorf("rogue relayer detected: client action %d index mismatch (want %d, got %d)", i, origAct.Index, gotAct.Index)
		}
		if err := verifyClientSpendPreserved(i, origAct.Spend, gotAct.Spend); err != nil {
			return err
		}
		if err := verifyClientOutputPreserved(i, origAct.Output, gotAct.Output); err != nil {
			return err
		}
	}

	// Strict relayer-action boundary: added actions must be native ZEC only with empty witnesses.
	for i := origCount; i < len(sponsored.Actions); i++ {
		act := sponsored.Actions[i]
		if act.Spend != nil {
			if !act.Spend.AssetID.IsNativeZEC() {
				return fmt.Errorf("rogue relayer detected: relayer action %d injects non-ZEC spend (%s)", i, act.Spend.AssetID)
			}
			if act.Spend.IsProved() || act.Spend.IsSigned() {
				return fmt.Errorf("rogue relayer detected: relayer action %d contains unexpected witness data", i)
			}
		}
		if act.Output != nil && !act.Output.AssetID.IsNativeZEC() {
			return fmt.Errorf("rogue relayer detected: relayer action %d injects non-ZEC output (%s)", i, act.Output.AssetID)
		}
	}

	// Consensus balance check with ZIP 317 minimum fee.
	minFee := pczt.CalculateZIP317Fee(len(sponsored.Actions))
	if err := pczt.ValidateBalances(sponsored, minFee); err != nil {
		return fmt.Errorf("rogue relayer detected: consensus balance validation failed: %w", err)
	}

	// Sighash integrity check.
	recomputed, err := engine.ComputeSighash(sponsored)
	if err != nil {
		return fmt.Errorf("rogue relayer detected: compute sighash failed: %w", err)
	}
	if !bytes.Equal(recomputed, sponsored.Sighash) {
		return errors.New("rogue relayer detected: sighash does not match sponsored PCZT structure")
	}

	return nil
}

func verifyClientSpendPreserved(idx int, orig, got *pczt.Spend) error {
	if orig == nil && got == nil {
		return nil
	}
	if orig == nil || got == nil {
		return fmt.Errorf("rogue relayer detected: client action %d spend presence altered", idx)
	}
	if got.NoteID != orig.NoteID ||
		!bytes.Equal(got.Nullifier, orig.Nullifier) ||
		got.AssetID != orig.AssetID ||
		got.Amount != orig.Amount ||
		!bytes.Equal(got.OwnerPubKey, orig.OwnerPubKey) {
		return fmt.Errorf("rogue relayer detected: client action %d spend modified", idx)
	}
	if got.IsProved() || got.IsSigned() {
		return fmt.Errorf("rogue relayer detected: client action %d spend has unexpected witness data", idx)
	}
	return nil
}

func verifyClientOutputPreserved(idx int, orig, got *pczt.Output) error {
	if orig == nil && got == nil {
		return nil
	}
	if orig == nil || got == nil {
		return fmt.Errorf("rogue relayer detected: client action %d output presence altered", idx)
	}
	if got.NoteID != orig.NoteID ||
		got.RecipientAddress != orig.RecipientAddress ||
		got.AssetID != orig.AssetID ||
		got.Amount != orig.Amount ||
		!bytes.Equal(got.Memo, orig.Memo) {
		return fmt.Errorf("rogue relayer detected: client action %d output modified", idx)
	}
	return nil
}

func randomPrefixedID(prefix string, numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(buf), nil
}

func formatZEC(zatoshi uint64) string {
	whole := zatoshi / zatoshiPerZEC
	frac := zatoshi % zatoshiPerZEC
	return fmt.Sprintf("%d zatoshi (%d.%08d ZEC)", zatoshi, whole, frac)
}

func formatZSA(units uint64, asset pczt.AssetID) string {
	whole := units / baseUnitsPerZSA
	frac := units % baseUnitsPerZSA
	return fmt.Sprintf("%d base units (%d.%06d %s)", units, whole, frac, asset)
}

func printBanner(out io.Writer, title string) {
	line := strings.Repeat("=", 78)
	fmt.Fprintln(out, line)
	fmt.Fprintf(out, "  %s\n", title)
	fmt.Fprintln(out, line)
}

func printHealthSnapshot(out io.Writer, label string, h relayer.HealthStatus) {
	fmt.Fprintf(out, "  %s:\n", label)
	fmt.Fprintf(out, "    available_count   : %d\n", h.Pool.AvailableCount)
	fmt.Fprintf(out, "    available_balance : %s\n", formatZEC(h.Pool.AvailableBalance))
	fmt.Fprintf(out, "    reserved_count    : %d\n", h.Pool.ReservedCount)
	fmt.Fprintf(out, "    spent_count       : %d\n", h.Pool.SpentCount)
	fmt.Fprintf(out, "    mempool_tx_count  : %d\n", h.MempoolTxCount)
}

func printFullDemoSummary(out io.Writer) {
	fmt.Fprintln(out)
	printBanner(out, "FULL DEMO COMPLETE — ALL ZIP 374 & PAYMASTER INVARIANTS VERIFIED")
	fmt.Fprintln(out, "  [PASS] Gasless ZSA Transfer : Client spent 0 ZEC; ZIP 317 fee paid by Relayer; change returned.")
	fmt.Fprintln(out, "  [PASS] Anti-Griefing (#2)   : Client proved & signed first; Relayer co-signed only after verification.")
	fmt.Fprintln(out, "  [PASS] Anti-Fraud (#1)      : Tampered PCZT rejected with HTTP 400 (tampered_pczt); lease released.")
}
