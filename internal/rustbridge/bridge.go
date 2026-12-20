// Package rustbridge provides a pure Go standard-library IPC client for the
// isolated librustzcash PCZT + Orchard Halo 2 sidecar binary (rust-pczt-bridge).
// Communication uses exec.CommandContext with JSON over stdin/stdout (no CGo).
package rustbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	// DefaultTimeout is the default per-command execution timeout for the Rust
	// sidecar, sized generously for cold-start Halo 2 proving/verifying keys.
	DefaultTimeout = 60 * time.Second

	maxStdoutBytes = 8 << 20 // 8 MiB
	maxStderrBytes = 1 << 20 // 1 MiB
)

// Sentinel errors mapped from structured rust-pczt-bridge JSON responses.
var (
	ErrBridgeUnavailable = errors.New("rustbridge: sidecar binary unavailable")
	ErrInvalidRequest    = errors.New("rustbridge: invalid request")
	ErrTamperedPCZT      = errors.New("rustbridge: tampered PCZT")
	ErrRogueRelayer      = errors.New("rustbridge: rogue relayer tampering detected")
	ErrCryptoError       = errors.New("rustbridge: cryptographic operation failed")
)

// BridgeError represents a structured error emitted on stdout by rust-pczt-bridge.
type BridgeError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *BridgeError) Error() string {
	if e == nil {
		return ""
	}
	if e.Code != "" {
		return fmt.Sprintf("rustbridge (%s): %s", e.Code, e.Message)
	}
	return fmt.Sprintf("rustbridge: %s", e.Message)
}

func (e *BridgeError) Unwrap() error {
	if e == nil {
		return nil
	}
	switch e.Code {
	case "tampered_pczt":
		return ErrTamperedPCZT
	case "rogue_relayer":
		return ErrRogueRelayer
	case "invalid_request":
		return ErrInvalidRequest
	case "crypto_error":
		return ErrCryptoError
	default:
		return ErrCryptoError
	}
}

// NoteFixture holds an Orchard note and its 32-level Merkle witness.
type NoteFixture struct {
	RecipientHex string   `json:"recipient_hex"`
	Value        uint64   `json:"value"`
	RhoHex       string   `json:"rho_hex"`
	RseedHex     string   `json:"rseed_hex"`
	CmxHex       string   `json:"cmx_hex"`
	Position     uint32   `json:"position"`
	AuthPathHex  []string `json:"auth_path_hex"`
}

// InitFixtureRequest configures the local Orchard fixture note amounts.
type InitFixtureRequest struct {
	UserNoteValue    uint64 `json:"user_note_value,omitempty"`
	RelayerNoteValue uint64 `json:"relayer_note_value,omitempty"`
}

// InitFixtureResponse contains generated Orchard keys, notes, Merkle paths, and shared anchor.
type InitFixtureResponse struct {
	AnchorHex           string      `json:"anchor_hex"`
	UserSKHex           string      `json:"user_sk_hex"`
	UserFVKHex          string      `json:"user_fvk_hex"`
	UserAddressHex      string      `json:"user_address_hex"`
	UserNote            NoteFixture `json:"user_note"`
	RelayerSKHex        string      `json:"relayer_sk_hex"`
	RelayerFVKHex       string      `json:"relayer_fvk_hex"`
	RelayerAddressHex   string      `json:"relayer_address_hex"`
	RelayerNote         NoteFixture `json:"relayer_note"`
	RecipientAddressHex string      `json:"recipient_address_hex"`
}

// UserCreateRequest builds the initial client Orchard v5 PCZT (Creator + Constructor).
type UserCreateRequest struct {
	AnchorHex           string      `json:"anchor_hex"`
	UserFVKHex          string      `json:"user_fvk_hex"`
	UserNote            NoteFixture `json:"user_note"`
	RecipientAddressHex string      `json:"recipient_address_hex"`
	RecipientAmount     uint64      `json:"recipient_amount"`
	RelayerAddressHex   string      `json:"relayer_address_hex"`
	RelayerPayment      uint64      `json:"relayer_payment"`
}

// UserCreateResponse carries the serialized official librustzcash PCZT bytes in hex.
type UserCreateResponse struct {
	PCZTHex        string `json:"pczt_hex"`
	PCZTBytes      int    `json:"pczt_bytes"`
	ActionCount    int    `json:"action_count"`
	UserSpendIndex int    `json:"user_spend_index"`
}

// RelayerSponsorRequest asks the sidecar to verify relayer payment, inject the relayer
// ZEC fee spend + change output, and execute ZIP 374 IoFinalizer.
type RelayerSponsorRequest struct {
	PCZTHex           string      `json:"pczt_hex"`
	AnchorHex         string      `json:"anchor_hex"`
	RelayerFVKHex     string      `json:"relayer_fvk_hex"`
	RelayerAddressHex string      `json:"relayer_address_hex"`
	RelayerNote       NoteFixture `json:"relayer_note"`
	MinRelayerPayment uint64      `json:"min_relayer_payment"`
}

// RelayerSponsorResponse returns the IO-finalized PCZT, snapshot, and ZIP 244 sighash.
type RelayerSponsorResponse struct {
	PCZTHex           string `json:"pczt_hex"`
	SnapshotPCZTHex   string `json:"snapshot_pczt_hex"`
	PCZTBytes         int    `json:"pczt_bytes"`
	SighashHex        string `json:"sighash_hex"`
	TotalActions      int    `json:"total_actions"`
	ZIP317Fee         uint64 `json:"zip317_fee"`
	RelayerChange     uint64 `json:"relayer_change"`
	UserSpendIndex    int    `json:"user_spend_index"`
	RelayerSpendIndex int    `json:"relayer_spend_index"`
}

// UserSignRequest verifies Rogue Relayer invariants, generates a Halo 2 proof,
// and signs the client's Orchard spend first using RedPallas.
type UserSignRequest struct {
	SponsoredPCZTHex        string `json:"sponsored_pczt_hex"`
	OriginalPCZTHex         string `json:"original_pczt_hex"`
	UserSKHex               string `json:"user_sk_hex"`
	UserSpendIndex          int    `json:"user_spend_index"`
	ExpectedRecipientHex    string `json:"expected_recipient_hex"`
	ExpectedRecipientAmount uint64 `json:"expected_recipient_amount"`
	ExpectedRelayerHex      string `json:"expected_relayer_hex"`
	ExpectedRelayerPayment  uint64 `json:"expected_relayer_payment"`
}

// UserSignResponse carries the proved, client-signed PCZT and proving timing.
type UserSignResponse struct {
	PCZTHex        string `json:"pczt_hex"`
	PCZTBytes      int    `json:"pczt_bytes"`
	SighashHex     string `json:"sighash_hex"`
	ProofBytes     int    `json:"proof_bytes"`
	ProveMS        uint64 `json:"prove_ms"`
	UserSpendIndex int    `json:"user_spend_index"`
	UserSigned     bool   `json:"user_signed"`
}

// RelayerFinalizeRequest verifies structural integrity against the IoFinalizer snapshot,
// co-signs the relayer spend, extracts a consensus Zcash v5 transaction with bindingSig,
// and independently verifies Halo 2 + RedPallas signatures via BatchValidator.
type RelayerFinalizeRequest struct {
	PCZTHex           string `json:"pczt_hex"`
	SnapshotPCZTHex   string `json:"snapshot_pczt_hex"`
	RelayerSKHex      string `json:"relayer_sk_hex"`
	UserSpendIndex    int    `json:"user_spend_index"`
	RelayerSpendIndex int    `json:"relayer_spend_index"`
}

// RelayerFinalizeResponse contains the extracted consensus Zcash v5 transaction and
// independent verification metrics.
type RelayerFinalizeResponse struct {
	TxID          string `json:"txid"`
	RawTxHex      string `json:"raw_tx_hex"`
	RawTxBytes    int    `json:"raw_tx_bytes"`
	PCZTBytes     int    `json:"pczt_bytes"`
	ProofBytes    int    `json:"proof_bytes"`
	BindingSigHex string `json:"binding_sig_hex"`
	SighashHex    string `json:"sighash_hex"`
	ActionCount   int    `json:"action_count"`
	ValueBalance  int64  `json:"value_balance"`
	Verified      bool   `json:"verified"`
	VerifyMS      uint64 `json:"verify_ms"`
	FinalizeMS    uint64 `json:"finalize_ms"`
}

// TamperAttackRequest mutates an IO-finalized PCZT and optionally bit-flips a finalized V5 tx.
type TamperAttackRequest struct {
	PCZTHex  string `json:"pczt_hex"`
	RawTxHex string `json:"raw_tx_hex,omitempty"`
}

// TamperAttackResponse reports the mutated PCZT and independent V5 tamper verification result.
type TamperAttackResponse struct {
	TamperedPCZTHex      string  `json:"tampered_pczt_hex"`
	PCZTMutation         string  `json:"pczt_mutation"`
	RawTxTampered        bool    `json:"raw_tx_tampered"`
	RawTxVerified        *bool   `json:"raw_tx_verified,omitempty"`
	RawTxRejectionReason *string `json:"raw_tx_rejection_reason,omitempty"`
}

// Client invokes the isolated rust-pczt-bridge binary via exec.CommandContext.
type Client struct {
	binaryPath string
	timeout    time.Duration
}

// NewClient validates that binaryPath exists and is an executable regular file.
func NewClient(binaryPath string, timeout time.Duration) (*Client, error) {
	cleaned := strings.TrimSpace(binaryPath)
	if cleaned == "" {
		return nil, fmt.Errorf("%w: empty binary path", ErrBridgeUnavailable)
	}
	info, err := os.Stat(cleaned)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBridgeUnavailable, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%w: path %q is a directory", ErrBridgeUnavailable, cleaned)
	}
	if info.Mode()&0o111 == 0 {
		return nil, fmt.Errorf("%w: path %q is not executable", ErrBridgeUnavailable, cleaned)
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &Client{
		binaryPath: cleaned,
		timeout:    timeout,
	}, nil
}

// BinaryPath returns the configured path to the sidecar executable.
func (c *Client) BinaryPath() string {
	if c == nil {
		return ""
	}
	return c.binaryPath
}

func (c *Client) InitFixture(ctx context.Context, req InitFixtureRequest) (InitFixtureResponse, error) {
	var resp InitFixtureResponse
	if err := c.call(ctx, "init-fixture", req, &resp); err != nil {
		return InitFixtureResponse{}, err
	}
	return resp, nil
}

func (c *Client) UserCreate(ctx context.Context, req UserCreateRequest) (UserCreateResponse, error) {
	var resp UserCreateResponse
	if err := c.call(ctx, "user-create", req, &resp); err != nil {
		return UserCreateResponse{}, err
	}
	return resp, nil
}

func (c *Client) RelayerSponsor(ctx context.Context, req RelayerSponsorRequest) (RelayerSponsorResponse, error) {
	var resp RelayerSponsorResponse
	if err := c.call(ctx, "relayer-sponsor", req, &resp); err != nil {
		return RelayerSponsorResponse{}, err
	}
	return resp, nil
}

func (c *Client) UserSign(ctx context.Context, req UserSignRequest) (UserSignResponse, error) {
	var resp UserSignResponse
	if err := c.call(ctx, "user-sign", req, &resp); err != nil {
		return UserSignResponse{}, err
	}
	return resp, nil
}

func (c *Client) RelayerFinalize(ctx context.Context, req RelayerFinalizeRequest) (RelayerFinalizeResponse, error) {
	var resp RelayerFinalizeResponse
	if err := c.call(ctx, "relayer-finalize", req, &resp); err != nil {
		return RelayerFinalizeResponse{}, err
	}
	return resp, nil
}

func (c *Client) TamperAttack(ctx context.Context, req TamperAttackRequest) (TamperAttackResponse, error) {
	var resp TamperAttackResponse
	if err := c.call(ctx, "tamper-attack", req, &resp); err != nil {
		return TamperAttackResponse{}, err
	}
	return resp, nil
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len() < l.limit {
		remaining := l.limit - l.buf.Len()
		if len(p) > remaining {
			_, _ = l.buf.Write(p[:remaining])
		} else {
			_, _ = l.buf.Write(p)
		}
	}
	return len(p), nil
}

func (c *Client) call(ctx context.Context, subcommand string, req any, respOut any) error {
	if c == nil || c.binaryPath == "" {
		return ErrBridgeUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		runCtx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
	}

	inputBytes, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("rustbridge: marshal %s request: %w", subcommand, err)
	}

	cmd := exec.CommandContext(runCtx, c.binaryPath, subcommand)
	cmd.Stdin = bytes.NewReader(inputBytes)
	stdout := &limitedBuffer{limit: maxStdoutBytes}
	stderr := &limitedBuffer{limit: maxStderrBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	runErr := cmd.Run()
	rawOut := bytes.TrimSpace(stdout.buf.Bytes())

	if runErr != nil {
		var bridgeErr BridgeError
		if len(rawOut) > 0 && json.Unmarshal(rawOut, &bridgeErr) == nil && bridgeErr.Code != "" {
			return &bridgeErr
		}
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("%w: %s timed out", ErrCryptoError, subcommand)
		}
		errMsg := strings.TrimSpace(stderr.buf.String())
		if errMsg == "" {
			errMsg = runErr.Error()
		}
		return fmt.Errorf("%w: %s failed: %s", ErrCryptoError, subcommand, errMsg)
	}

	if respOut != nil {
		if err := json.Unmarshal(rawOut, respOut); err != nil {
			return fmt.Errorf("%w: decode %s response: %v", ErrCryptoError, subcommand, err)
		}
	}
	return nil
}
