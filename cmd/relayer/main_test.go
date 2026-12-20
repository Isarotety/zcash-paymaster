package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"zcash-paymaster/internal/relayer"
)

// syncLogBuffer is a race-free io.Writer for capturing slog output from concurrent
// server goroutines and deterministically notifying when a target substring appears.
type syncLogBuffer struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	watch   string
	notify  chan struct{}
	notSeed bool
}

func newSyncLogBuffer(watchSubstring string) *syncLogBuffer {
	return &syncLogBuffer{
		watch:  watchSubstring,
		notify: make(chan struct{}),
	}
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.buf.Write(p)
	if !b.notSeed && b.watch != "" && strings.Contains(b.buf.String(), b.watch) {
		b.notSeed = true
		close(b.notify)
	}
	return n, err
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// --- 1. Config Parsing & Validation ---

func TestParseConfigDefaultsEnvAndCLIOverride(t *testing.T) {
	t.Run("defaults_applied_when_no_args_or_env", func(t *testing.T) {
		cfg, err := parseConfig(nil, nil)
		if err != nil {
			t.Fatalf("parseConfig defaults: %v", err)
		}
		if cfg.Addr != defaultAddr ||
			cfg.NoteCount != defaultNoteCount ||
			cfg.NoteAmount != defaultNoteAmount ||
			cfg.QuoteTTL != defaultQuoteTTL ||
			cfg.LeaseTTL != defaultLeaseTTL ||
			cfg.RateNum != defaultRateNum ||
			cfg.RateDen != defaultRateDen ||
			cfg.RelayerAddress != defaultRelayerAddress ||
			cfg.LogLevel != slog.LevelInfo {
			t.Fatalf("unexpected default config: %+v", cfg)
		}
	})

	t.Run("env_vars_respected_and_cli_flags_override_env", func(t *testing.T) {
		envMap := map[string]string{
			"RELAYER_ADDR":        "127.0.0.1:9090",
			"RELAYER_NOTE_COUNT":  "7",
			"RELAYER_NOTE_AMOUNT": "250000",
			"RELAYER_QUOTE_TTL":   "90s",
			"RELAYER_LEASE_TTL":   "45s",
			"RELAYER_RATE_NUM":    "12",
			"RELAYER_RATE_DEN":    "5",
			"RELAYER_ADDRESS":     "zs1envrelayeraddress",
			"RELAYER_LOG_LEVEL":   "debug",
		}
		getenv := func(k string) string { return envMap[k] }

		cfgEnv, err := parseConfig(nil, getenv)
		if err != nil {
			t.Fatalf("parseConfig(env): %v", err)
		}
		if cfgEnv.Addr != "127.0.0.1:9090" ||
			cfgEnv.NoteCount != 7 ||
			cfgEnv.NoteAmount != 250_000 ||
			cfgEnv.QuoteTTL != 90*time.Second ||
			cfgEnv.LeaseTTL != 45*time.Second ||
			cfgEnv.RateNum != 12 ||
			cfgEnv.RateDen != 5 ||
			cfgEnv.RelayerAddress != "zs1envrelayeraddress" ||
			cfgEnv.LogLevel != slog.LevelDebug {
			t.Fatalf("env values not applied accurately: %+v", cfgEnv)
		}

		// CLI flags MUST override env vars.
		cliArgs := []string{
			"--addr", "127.0.0.1:7070",
			"--notes", "10",
			"--note-amount", "500000",
			"--quote-ttl", "2m",
			"--lease-ttl", "15s",
			"--rate-num", "8",
			"--rate-den", "2",
			"--relayer-address", "zs1clirelayeraddress",
			"--log-level", "warn",
		}
		cfgCLI, err := parseConfig(cliArgs, getenv)
		if err != nil {
			t.Fatalf("parseConfig(cli override): %v", err)
		}
		if cfgCLI.Addr != "127.0.0.1:7070" ||
			cfgCLI.NoteCount != 10 ||
			cfgCLI.NoteAmount != 500_000 ||
			cfgCLI.QuoteTTL != 2*time.Minute ||
			cfgCLI.LeaseTTL != 15*time.Second ||
			cfgCLI.RateNum != 8 ||
			cfgCLI.RateDen != 2 ||
			cfgCLI.RelayerAddress != "zs1clirelayeraddress" ||
			cfgCLI.LogLevel != slog.LevelWarn {
			t.Fatalf("CLI flags did not override env: %+v", cfgCLI)
		}
	})

	t.Run("invalid_configs_rejected", func(t *testing.T) {
		cases := []struct {
			name string
			args []string
			env  map[string]string
		}{
			{"empty_addr", []string{"--addr", "   "}, nil},
			{"zero_notes", []string{"--notes", "0"}, nil},
			{"negative_notes", []string{"--notes", "-1"}, nil},
			{"zero_note_amount", []string{"--note-amount", "0"}, nil},
			{"zero_quote_ttl", []string{"--quote-ttl", "0s"}, nil},
			{"negative_quote_ttl", []string{"--quote-ttl", "-5s"}, nil},
			{"zero_lease_ttl", []string{"--lease-ttl", "0s"}, nil},
			{"negative_lease_ttl", []string{"--lease-ttl", "-1s"}, nil},
			{"zero_rate_num", []string{"--rate-num", "0"}, nil},
			{"zero_rate_den", []string{"--rate-den", "0"}, nil},
			{"empty_relayer_address", []string{"--relayer-address", "  "}, nil},
			{"invalid_log_level", []string{"--log-level", "verbose"}, nil},
			{"unexpected_positional_args", []string{"extra-arg"}, nil},
			{"unknown_flag", []string{"--unknown-flag"}, nil},
			{"invalid_env_note_count", nil, map[string]string{"RELAYER_NOTE_COUNT": "not-an-int"}},
			{"invalid_env_note_amount", nil, map[string]string{"RELAYER_NOTE_AMOUNT": "-5"}},
			{"invalid_env_quote_ttl", nil, map[string]string{"RELAYER_QUOTE_TTL": "forever"}},
			{"invalid_env_lease_ttl", nil, map[string]string{"RELAYER_LEASE_TTL": "bad"}},
			{"invalid_env_rate_num", nil, map[string]string{"RELAYER_RATE_NUM": "abc"}},
			{"invalid_env_rate_den", nil, map[string]string{"RELAYER_RATE_DEN": "xyz"}},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var getenv func(string) string
				if tc.env != nil {
					getenv = func(k string) string { return tc.env[k] }
				}
				if _, err := parseConfig(tc.args, getenv); err == nil {
					t.Fatalf("expected parseConfig(%q) to fail, got nil", tc.name)
				}
			})
		}
	})
}

// --- 2. Server Construction, Timeouts, Live /health, Request Logging & Graceful Shutdown ---

func TestBuildServerTimeoutsAndMiddleware(t *testing.T) {
	cfg, err := parseConfig([]string{"--notes", "3", "--note-amount", "100000"}, nil)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}

	logBuf := newSyncLogBuffer("")
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	built, err := buildServer(cfg, logger)
	if err != nil {
		t.Fatalf("buildServer: %v", err)
	}

	if built.server.ReadHeaderTimeout <= 0 ||
		built.server.ReadTimeout <= 0 ||
		built.server.WriteTimeout <= 0 ||
		built.server.IdleTimeout <= 0 {
		t.Fatalf("expected all HTTP server timeouts > 0: %+v", built.server)
	}
	if built.pubKeyLen != 32 || built.totalPoolBalance != 300_000 {
		t.Fatalf("unexpected built server metadata: pubKeyLen=%d balance=%d", built.pubKeyLen, built.totalPoolBalance)
	}

	// Verify computeReaperInterval bounds.
	if got := computeReaperInterval(100 * time.Millisecond); got != minReaperInterval {
		t.Fatalf("min reaper interval = %s, want %s", got, minReaperInterval)
	}
	if got := computeReaperInterval(60 * time.Second); got != maxReaperInterval {
		t.Fatalf("max reaper interval = %s, want %s", got, maxReaperInterval)
	}
	if got := computeReaperInterval(4 * time.Second); got != 2*time.Second {
		t.Fatalf("mid reaper interval = %s, want 2s", got)
	}

	// Hit /health via httptest.NewServer wrapping built.server.Handler.
	ts := httptest.NewServer(built.server.Handler)
	defer ts.Close()

	resp, err := ts.Client().Get(ts.URL + "/health")
	if err != nil {
		t.Fatalf("GET /health: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /health status = %d, want 200", resp.StatusCode)
	}
	logs := logBuf.String()
	for _, want := range []string{"http request", "method=GET", "path=/health", "status=200"} {
		if !strings.Contains(logs, want) {
			t.Fatalf("middleware logs missing %q:\n%s", want, logs)
		}
	}
}

func TestRunLifecycleLiveHealthLoggingNoPrivateKeyLeakageAndCleanShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	logBuf := newSyncLogBuffer("relayer server listening")
	runErrCh := make(chan error, 1)

	go func() {
		runErrCh <- run(ctx, []string{
			"--addr", "127.0.0.1:0",
			"--notes", "3",
			"--note-amount", "100000",
		}, nil, logBuf)
	}()

	// Wait deterministically for the startup log line (no time.Sleep).
	select {
	case <-logBuf.notify:
	case err := <-runErrCh:
		t.Fatalf("run exited prematurely before listening: %v\nlogs:\n%s", err, logBuf.String())
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for relayer startup log:\n%s", logBuf.String())
	}

	startupLogs := logBuf.String()

	// Extract dynamically assigned addr=... from structured slog output.
	reAddr := regexp.MustCompile(`addr=([^\s"]+)`)
	m := reAddr.FindStringSubmatch(startupLogs)
	if len(m) != 2 {
		t.Fatalf("failed to parse bound addr from startup log:\n%s", startupLogs)
	}
	boundAddr := m[1]

	// Hit live GET /health on the bound listener.
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + boundAddr + "/health")
	if err != nil {
		t.Fatalf("GET http://%s/health failed: %v", boundAddr, err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read /health body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /health status = %d, want 200; body=%s", resp.StatusCode, body)
	}
	var health relayer.HealthStatus
	if err := json.Unmarshal(body, &health); err != nil {
		t.Fatalf("unmarshal health: %v", err)
	}
	if health.Pool.AvailableCount != 3 || health.Pool.AvailableBalance != 300_000 {
		t.Fatalf("unexpected live /health response: %+v", health)
	}

	// Cancel context and verify graceful shutdown returns nil.
	cancel()
	select {
	case err := <-runErrCh:
		if err != nil {
			t.Fatalf("run returned non-nil error on graceful shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for relayer graceful shutdown")
	}

	fullLogs := logBuf.String()
	for _, want := range []string{
		"relayer server listening",
		"method=GET",
		"path=/health",
		"status=200",
		"shutting down relayer server",
		"relayer server stopped cleanly",
	} {
		if !strings.Contains(fullLogs, want) {
			t.Fatalf("logs missing expected entry %q:\n%s", want, fullLogs)
		}
	}

	// Security assertion: NO private key field names or 128-hex-char Ed25519 private keys in logs!
	lowerLogs := strings.ToLower(fullLogs)
	for _, forbidden := range []string{"private_key", "priv_key", "privkey", "priv="} {
		if strings.Contains(lowerLogs, forbidden) {
			t.Fatalf("startup/runtime logs leaked forbidden key marker %q:\n%s", forbidden, fullLogs)
		}
	}
	reHexPriv := regexp.MustCompile(`[0-9a-fA-F]{128}`)
	if reHexPriv.MatchString(fullLogs) {
		t.Fatalf("logs contain 128-char hex string resembling Ed25519 private key:\n%s", fullLogs)
	}
}
