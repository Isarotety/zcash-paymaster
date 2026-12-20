package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"zcash-paymaster/internal/mempool"
	"zcash-paymaster/internal/notepool"
	"zcash-paymaster/internal/relayer"
	"zcash-paymaster/internal/rustbridge"
	"zcash-paymaster/pkg/pczt"
)

const (
	defaultAddr           = ":8080"
	defaultNoteCount      = 5
	defaultNoteAmount     = uint64(100000)
	defaultQuoteTTL       = 60 * time.Second
	defaultLeaseTTL       = 30 * time.Second
	defaultRateNum        = uint64(6)
	defaultRateDen        = uint64(1)
	defaultRelayerAddress = "zs1relayerpaymaster000000000000000000000000"
	defaultLogLevel       = "info"

	nullifierByteLen        = 32
	httpReadHeaderTimeout   = 5 * time.Second
	httpReadTimeout         = 15 * time.Second
	httpWriteTimeout        = 15 * time.Second
	httpBridgeReadTimeout   = 90 * time.Second
	httpBridgeWriteTimeout  = 90 * time.Second
	httpIdleTimeout         = 60 * time.Second
	gracefulShutdownWindow  = 5 * time.Second
	minReaperInterval       = 200 * time.Millisecond
	maxReaperInterval       = 5 * time.Second
)

type serverConfig struct {
	Addr           string
	NoteCount      int
	NoteAmount     uint64
	QuoteTTL       time.Duration
	LeaseTTL       time.Duration
	RateNum        uint64
	RateDen        uint64
	RelayerAddress string
	RustBridgePath string
	LogLevel       slog.Level
}

type builtServer struct {
	server           *http.Server
	pool             *notepool.Pool
	service          *relayer.Service
	pubKeyLen        int
	totalPoolBalance uint64
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Getenv, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "relayer error: %v\n", err)
		os.Exit(1)
	}
}

func parseConfig(args []string, getenv func(string) string) (serverConfig, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}

	addrDefault := envString(getenv, "RELAYER_ADDR", defaultAddr)
	noteCountDefault, err := envInt(getenv, "RELAYER_NOTE_COUNT", defaultNoteCount)
	if err != nil {
		return serverConfig{}, err
	}
	noteAmountDefault, err := envUint64(getenv, "RELAYER_NOTE_AMOUNT", defaultNoteAmount)
	if err != nil {
		return serverConfig{}, err
	}
	quoteTTLDefault, err := envDuration(getenv, "RELAYER_QUOTE_TTL", defaultQuoteTTL)
	if err != nil {
		return serverConfig{}, err
	}
	leaseTTLDefault, err := envDuration(getenv, "RELAYER_LEASE_TTL", defaultLeaseTTL)
	if err != nil {
		return serverConfig{}, err
	}
	rateNumDefault, err := envUint64(getenv, "RELAYER_RATE_NUM", defaultRateNum)
	if err != nil {
		return serverConfig{}, err
	}
	rateDenDefault, err := envUint64(getenv, "RELAYER_RATE_DEN", defaultRateDen)
	if err != nil {
		return serverConfig{}, err
	}
	relayerAddrDefault := envString(getenv, "RELAYER_ADDRESS", defaultRelayerAddress)
	rustBridgeDefault := envString(getenv, "RELAYER_RUST_BRIDGE", "")
	logLevelDefault := envString(getenv, "RELAYER_LOG_LEVEL", defaultLogLevel)

	var (
		cfg         serverConfig
		logLevelStr string
	)

	fs := flag.NewFlagSet("relayer", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&cfg.Addr, "addr", addrDefault, "HTTP listen address")
	fs.IntVar(&cfg.NoteCount, "notes", noteCountDefault, "Number of initial ZEC fee notes in the pool")
	fs.Uint64Var(&cfg.NoteAmount, "note-amount", noteAmountDefault, "Amount per initial ZEC note in zatoshi")
	fs.DurationVar(&cfg.QuoteTTL, "quote-ttl", quoteTTLDefault, "Sponsorship quote validity duration")
	fs.DurationVar(&cfg.LeaseTTL, "lease-ttl", leaseTTLDefault, "Note reservation lease duration")
	fs.Uint64Var(&cfg.RateNum, "rate-num", rateNumDefault, "ZSA/ZEC exchange rate numerator")
	fs.Uint64Var(&cfg.RateDen, "rate-den", rateDenDefault, "ZSA/ZEC exchange rate denominator")
	fs.StringVar(&cfg.RelayerAddress, "relayer-address", relayerAddrDefault, "Relayer shielded address")
	fs.StringVar(&cfg.RustBridgePath, "rust-bridge", rustBridgeDefault, "Optional path to rust-pczt-bridge sidecar binary")
	fs.StringVar(&logLevelStr, "log-level", logLevelDefault, "Log level (debug, info, warn, error)")

	if err := fs.Parse(args); err != nil {
		return serverConfig{}, fmt.Errorf("parse flags: %w", err)
	}
	if fs.NArg() > 0 {
		return serverConfig{}, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	cfg.Addr = strings.TrimSpace(cfg.Addr)
	cfg.RelayerAddress = strings.TrimSpace(cfg.RelayerAddress)
	cfg.RustBridgePath = strings.TrimSpace(cfg.RustBridgePath)

	if cfg.Addr == "" {
		return serverConfig{}, errors.New("invalid --addr: must not be empty")
	}
	if cfg.NoteCount <= 0 {
		return serverConfig{}, fmt.Errorf("invalid --notes: must be > 0, got %d", cfg.NoteCount)
	}
	if cfg.NoteAmount == 0 {
		return serverConfig{}, errors.New("invalid --note-amount: must be > 0")
	}
	if cfg.QuoteTTL <= 0 {
		return serverConfig{}, fmt.Errorf("invalid --quote-ttl: must be > 0, got %s", cfg.QuoteTTL)
	}
	if cfg.LeaseTTL <= 0 {
		return serverConfig{}, fmt.Errorf("invalid --lease-ttl: must be > 0, got %s", cfg.LeaseTTL)
	}
	if cfg.RateNum == 0 {
		return serverConfig{}, errors.New("invalid --rate-num: must be > 0")
	}
	if cfg.RateDen == 0 {
		return serverConfig{}, errors.New("invalid --rate-den: must be > 0")
	}
	if cfg.RelayerAddress == "" {
		return serverConfig{}, errors.New("invalid --relayer-address: must not be empty")
	}

	level, err := parseLogLevel(logLevelStr)
	if err != nil {
		return serverConfig{}, err
	}
	cfg.LogLevel = level

	return cfg, nil
}

func buildServer(cfg serverConfig, logger *slog.Logger) (*builtServer, error) {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	var engine pczt.CryptoEngine = pczt.NewMockEd25519Engine()

	kp, err := engine.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("generate relayer keypair: %w", err)
	}

	notes := make([]notepool.Note, 0, cfg.NoteCount)
	for i := 0; i < cfg.NoteCount; i++ {
		nullifier := make([]byte, nullifierByteLen)
		if _, err := rand.Read(nullifier); err != nil {
			return nil, fmt.Errorf("generate note %d nullifier: %w", i+1, err)
		}
		notes = append(notes, notepool.Note{
			ID:          fmt.Sprintf("note-zec-%03d", i+1),
			Nullifier:   nullifier,
			AssetID:     pczt.AssetZEC,
			Amount:      cfg.NoteAmount,
			OwnerPubKey: kp.PublicKey,
			Address:     cfg.RelayerAddress,
		})
	}

	pool, err := notepool.NewPool(notes)
	if err != nil {
		return nil, fmt.Errorf("initialize note pool: %w", err)
	}

	mp, err := mempool.NewSimulator(engine)
	if err != nil {
		return nil, fmt.Errorf("initialize mempool simulator: %w", err)
	}

	rate := relayer.Rate{
		Numerator:   cfg.RateNum,
		Denominator: cfg.RateDen,
	}
	rates := map[pczt.AssetID]relayer.Rate{
		pczt.AssetID("USDC"):     rate,
		pczt.AssetID("ZSA-USDC"): rate,
	}

	var bridge *rustbridge.Client
	readTimeout := httpReadTimeout
	writeTimeout := httpWriteTimeout
	if cfg.RustBridgePath != "" {
		bridge, err = rustbridge.NewClient(cfg.RustBridgePath, rustbridge.DefaultTimeout)
		if err != nil {
			return nil, fmt.Errorf("initialize rust-pczt-bridge: %w", err)
		}
		readTimeout = httpBridgeReadTimeout
		writeTimeout = httpBridgeWriteTimeout
	}

	svc, err := relayer.NewService(relayer.Config{
		RelayerAddress: cfg.RelayerAddress,
		RelayerPubKey:  kp.PublicKey,
		RelayerPrivKey: kp.PrivateKey,
		QuoteTTL:       cfg.QuoteTTL,
		LeaseTTL:       cfg.LeaseTTL,
		Rates:          rates,
		RustBridge:     bridge,
	}, engine, pool, mp)
	if err != nil {
		return nil, fmt.Errorf("initialize relayer service: %w", err)
	}

	handler := loggingMiddleware(logger, relayer.NewHandler(svc))
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       httpIdleTimeout,
	}

	return &builtServer{
		server:           srv,
		pool:             pool,
		service:          svc,
		pubKeyLen:        len(kp.PublicKey),
		totalPoolBalance: pool.Stats().AvailableBalance,
	}, nil
}

func run(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) error {
	if stderr == nil {
		stderr = io.Discard
	}

	cfg, err := parseConfig(args, getenv)
	if err != nil {
		return err
	}

	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{
		Level: cfg.LogLevel,
	}))

	built, err := buildServer(cfg, logger)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.Addr, err)
	}

	reaperCtx, cancelReaper := context.WithCancel(ctx)
	defer cancelReaper()
	built.pool.StartReaper(reaperCtx, computeReaperInterval(cfg.LeaseTTL))

	logger.Info("relayer server listening",
		"addr", ln.Addr().String(),
		"relayer_address", cfg.RelayerAddress,
		"pubkey_len", built.pubKeyLen,
		"note_count", cfg.NoteCount,
		"note_amount", cfg.NoteAmount,
		"total_pool_balance", built.totalPoolBalance,
		"quote_ttl", cfg.QuoteTTL,
		"lease_ttl", cfg.LeaseTTL,
		"rate_num", cfg.RateNum,
		"rate_den", cfg.RateDen,
		"rust_bridge_enabled", cfg.RustBridgePath != "",
	)

	errCh := make(chan error, 1)
	go func() {
		if err := built.server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case serveErr := <-errCh:
		cancelReaper()
		if serveErr != nil {
			return fmt.Errorf("serve HTTP: %w", serveErr)
		}
		return nil
	case <-ctx.Done():
		logger.Info("shutting down relayer server")
		shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), gracefulShutdownWindow)
		defer cancelShutdown()

		shutdownErr := built.server.Shutdown(shutdownCtx)
		cancelReaper()
		serveErr := <-errCh

		if shutdownErr != nil {
			return fmt.Errorf("shutdown relayer server: %w", shutdownErr)
		}
		if serveErr != nil {
			return fmt.Errorf("serve HTTP during shutdown: %w", serveErr)
		}
		logger.Info("relayer server stopped cleanly")
		return nil
	}
}

func computeReaperInterval(leaseTTL time.Duration) time.Duration {
	interval := leaseTTL / 2
	if interval > maxReaperInterval {
		interval = maxReaperInterval
	}
	if interval < minReaperInterval {
		interval = minReaperInterval
	}
	return interval
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	bytes       int
	wroteHeader bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.wroteHeader {
		r.status = code
		r.wroteHeader = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if !r.wroteHeader {
		r.status = http.StatusOK
		r.wroteHeader = true
	}
	n, err := r.ResponseWriter.Write(p)
	r.bytes += n
	return n, err
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func loggingMiddleware(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{
			ResponseWriter: w,
			status:         http.StatusOK,
		}
		next.ServeHTTP(rec, r)
		logger.Info("http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"bytes", rec.bytes,
			"duration", time.Since(start),
			"remote_addr", r.RemoteAddr,
		)
	})
}

func parseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid --log-level %q: must be one of debug, info, warn, error", raw)
	}
}

func envString(getenv func(string) string, key, fallback string) string {
	if v := strings.TrimSpace(getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(getenv func(string) string, key string, fallback int) (int, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid env %s=%q: %w", key, raw, err)
	}
	return v, nil
}

func envUint64(getenv func(string) string, key string, fallback uint64) (uint64, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid env %s=%q: %w", key, raw, err)
	}
	return v, nil
}

func envDuration(getenv func(string) string, key string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid env %s=%q: %w", key, raw, err)
	}
	return v, nil
}
