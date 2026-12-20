package relayer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"zcash-paymaster/internal/notepool"
	"zcash-paymaster/internal/rustbridge"
	"zcash-paymaster/pkg/pczt"
)

const (
	realSessionIDRandomBytes = 12
	realSessionIDPrefix      = "pczt-sess-"
	minRealZIP317Reserve     = uint64(15_000) // ZIP 317 fee for 3 Orchard actions
)

// ErrBridgeNotConfigured is returned when /api/v1/pczt/* is called on a relayer
// started without --rust-bridge.
var ErrBridgeNotConfigured = errors.New("relayer: rust PCZT bridge is not configured")

// RealPCZTSponsorRequest is the JSON payload for POST /api/v1/pczt/sponsor.
type RealPCZTSponsorRequest struct {
	PCZTHex           string                 `json:"pczt_hex"`
	AnchorHex         string                 `json:"anchor_hex"`
	RelayerFVKHex     string                 `json:"relayer_fvk_hex"`
	RelayerSKHex      string                 `json:"relayer_sk_hex"`
	RelayerAddressHex string                 `json:"relayer_address_hex"`
	RelayerNote       rustbridge.NoteFixture `json:"relayer_note"`
	MinRelayerPayment uint64                 `json:"min_relayer_payment"`
}

// RealPCZTSponsorResponse is the JSON response from POST /api/v1/pczt/sponsor.
type RealPCZTSponsorResponse struct {
	SessionID         string    `json:"session_id"`
	PCZTHex           string    `json:"pczt_hex"`
	PCZTBytes         int       `json:"pczt_bytes"`
	SighashHex        string    `json:"sighash_hex"`
	TotalActions      int       `json:"total_actions"`
	ZIP317Fee         uint64    `json:"zip317_fee"`
	RelayerChange     uint64    `json:"relayer_change"`
	UserSpendIndex    int       `json:"user_spend_index"`
	RelayerSpendIndex int       `json:"relayer_spend_index"`
	ExpiresAt         time.Time `json:"expires_at"`
}

// RealPCZTSubmitRequest is the JSON payload for POST /api/v1/pczt/submit.
type RealPCZTSubmitRequest struct {
	SessionID string `json:"session_id"`
	PCZTHex   string `json:"pczt_hex"`
}

// RealPCZTSubmitResponse is the JSON response from POST /api/v1/pczt/submit.
type RealPCZTSubmitResponse struct {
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

type realPCZTSession struct {
	snapshotPCZTHex   string
	sighashHex        string
	relayerSKHex      string
	userSpendIndex    int
	relayerSpendIndex int
	zip317Fee         uint64
	leaseID           string
	reservedNote      notepool.Note
	expiresAt         time.Time

	inFlight  bool
	expired   bool
	submitted bool
	txID      string
}

func generateRealSessionID() (string, error) {
	buf := make([]byte, realSessionIDRandomBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("%w: generate real session ID: %w", ErrInternal, err)
	}
	return realSessionIDPrefix + hex.EncodeToString(buf), nil
}

// SponsorRealPCZT sponsors an official librustzcash v5 Orchard PCZT via the
// isolated rust-pczt-bridge sidecar while managing ZEC fee liquidity through
// the relayer's concurrency-safe notepool.
func (s *Service) SponsorRealPCZT(ctx context.Context, req RealPCZTSponsorRequest) (RealPCZTSponsorResponse, error) {
	if s.rustBridge == nil {
		return RealPCZTSponsorResponse{}, ErrBridgeNotConfigured
	}
	if strings.TrimSpace(req.PCZTHex) == "" ||
		strings.TrimSpace(req.AnchorHex) == "" ||
		strings.TrimSpace(req.RelayerFVKHex) == "" ||
		strings.TrimSpace(req.RelayerSKHex) == "" ||
		strings.TrimSpace(req.RelayerAddressHex) == "" {
		return RealPCZTSponsorResponse{}, fmt.Errorf("%w: missing required real PCZT sponsor fields", ErrInvalidPCZT)
	}

	// Reserve a shielded ZEC fee note from notepool before invoking the Rust sidecar.
	reservedNote, leaseID, err := s.pool.Reserve(minRealZIP317Reserve, s.leaseTTL)
	if err != nil {
		return RealPCZTSponsorResponse{}, err
	}
	leaseExpiresAt := s.now().Add(s.leaseTTL)

	releaseOnErr := func() {
		_ = s.pool.Release(leaseID)
	}

	bridgeResp, err := s.rustBridge.RelayerSponsor(ctx, rustbridge.RelayerSponsorRequest{
		PCZTHex:           req.PCZTHex,
		AnchorHex:         req.AnchorHex,
		RelayerFVKHex:     req.RelayerFVKHex,
		RelayerAddressHex: req.RelayerAddressHex,
		RelayerNote:       req.RelayerNote,
		MinRelayerPayment: req.MinRelayerPayment,
	})
	if err != nil {
		releaseOnErr()
		return RealPCZTSponsorResponse{}, mapBridgeError(err)
	}

	if reservedNote.Amount < bridgeResp.ZIP317Fee {
		releaseOnErr()
		return RealPCZTSponsorResponse{}, fmt.Errorf("%w: reserved note smaller than ZIP 317 fee", ErrInternal)
	}

	sessionID, err := generateRealSessionID()
	if err != nil {
		releaseOnErr()
		return RealPCZTSponsorResponse{}, err
	}

	s.mu.Lock()
	s.evictExpiredRealSessionsLocked(s.now())
	if s.realSessions == nil {
		s.realSessions = make(map[string]*realPCZTSession)
	}
	s.realSessions[sessionID] = &realPCZTSession{
		snapshotPCZTHex:   bridgeResp.SnapshotPCZTHex,
		sighashHex:        bridgeResp.SighashHex,
		relayerSKHex:      req.RelayerSKHex,
		userSpendIndex:    bridgeResp.UserSpendIndex,
		relayerSpendIndex: bridgeResp.RelayerSpendIndex,
		zip317Fee:         bridgeResp.ZIP317Fee,
		leaseID:           leaseID,
		reservedNote:      reservedNote,
		expiresAt:         leaseExpiresAt,
	}
	s.mu.Unlock()

	return RealPCZTSponsorResponse{
		SessionID:         sessionID,
		PCZTHex:           bridgeResp.PCZTHex,
		PCZTBytes:         bridgeResp.PCZTBytes,
		SighashHex:        bridgeResp.SighashHex,
		TotalActions:      bridgeResp.TotalActions,
		ZIP317Fee:         bridgeResp.ZIP317Fee,
		RelayerChange:     bridgeResp.RelayerChange,
		UserSpendIndex:    bridgeResp.UserSpendIndex,
		RelayerSpendIndex: bridgeResp.RelayerSpendIndex,
		ExpiresAt:         leaseExpiresAt,
	}, nil
}

// SubmitRealPCZT verifies structural integrity and client signature via the
// rust-pczt-bridge sidecar, co-signs the relayer spend, extracts and
// independently verifies the consensus Zcash v5 transaction (Halo 2 + RedPallas
// + bindingSig), and commits or releases the leased ZEC fee note accordingly.
func (s *Service) SubmitRealPCZT(ctx context.Context, req RealPCZTSubmitRequest) (RealPCZTSubmitResponse, error) {
	if s.rustBridge == nil {
		return RealPCZTSubmitResponse{}, ErrBridgeNotConfigured
	}
	sessionID := strings.TrimSpace(req.SessionID)
	if sessionID == "" {
		return RealPCZTSubmitResponse{}, fmt.Errorf("%w: empty session_id", ErrSessionNotFound)
	}
	if strings.TrimSpace(req.PCZTHex) == "" {
		return RealPCZTSubmitResponse{}, fmt.Errorf("%w: empty pczt_hex", ErrInvalidPCZT)
	}

	now := s.now()
	s.mu.Lock()
	s.evictExpiredRealSessionsLocked(now)
	sess, ok := s.realSessions[sessionID]
	if !ok {
		if s.realSubmittedSessions.contains(sessionID) {
			s.mu.Unlock()
			return RealPCZTSubmitResponse{}, ErrSessionAlreadySubmitted
		}
		if s.realExpiredSessions.contains(sessionID) {
			s.mu.Unlock()
			return RealPCZTSubmitResponse{}, ErrSessionExpired
		}
		s.mu.Unlock()
		return RealPCZTSubmitResponse{}, ErrSessionNotFound
	}
	if sess.submitted {
		s.mu.Unlock()
		return RealPCZTSubmitResponse{}, ErrSessionAlreadySubmitted
	}
	if sess.expired || !now.Before(sess.expiresAt) {
		sess.expired = true
		leaseID := sess.leaseID
		delete(s.realSessions, sessionID)
		s.realExpiredSessions.add(sessionID)
		s.mu.Unlock()
		_ = s.pool.Release(leaseID)
		return RealPCZTSubmitResponse{}, ErrSessionExpired
	}
	if sess.inFlight {
		s.mu.Unlock()
		return RealPCZTSubmitResponse{}, ErrSessionInFlight
	}
	sess.inFlight = true
	snapshotHex := sess.snapshotPCZTHex
	relayerSKHex := sess.relayerSKHex
	userSpendIdx := sess.userSpendIndex
	relayerSpendIdx := sess.relayerSpendIndex
	leaseID := sess.leaseID
	reservedNote := sess.reservedNote
	zip317Fee := sess.zip317Fee
	s.mu.Unlock()

	releaseSession := func() {
		_ = s.pool.Release(leaseID)
		s.mu.Lock()
		delete(s.realSessions, sessionID)
		s.mu.Unlock()
	}

	finalResp, err := s.rustBridge.RelayerFinalize(ctx, rustbridge.RelayerFinalizeRequest{
		PCZTHex:           req.PCZTHex,
		SnapshotPCZTHex:   snapshotHex,
		RelayerSKHex:      relayerSKHex,
		UserSpendIndex:    userSpendIdx,
		RelayerSpendIndex: relayerSpendIdx,
	})
	if err != nil {
		releaseSession()
		return RealPCZTSubmitResponse{}, mapBridgeError(err)
	}
	if !finalResp.Verified {
		releaseSession()
		return RealPCZTSubmitResponse{}, ErrTamperedPCZT
	}

	// Build change note for the spent ZEC note in notepool.
	var changeNote *notepool.Note
	if reservedNote.Amount > zip317Fee {
		changeAmount := reservedNote.Amount - zip317Fee
		noteID, err := randomPrefixedHex(changeNoteIDPrefix, changeNoteIDRandomBytes)
		if err != nil {
			releaseSession()
			return RealPCZTSubmitResponse{}, fmt.Errorf("%w: %w", ErrInternal, err)
		}
		nf, err := randomBytes(changeNullifierBytes)
		if err != nil {
			releaseSession()
			return RealPCZTSubmitResponse{}, fmt.Errorf("%w: %w", ErrInternal, err)
		}
		changeNote = &notepool.Note{
			ID:          noteID,
			Nullifier:   nf,
			AssetID:     pczt.AssetZEC,
			Amount:      changeAmount,
			OwnerPubKey: cloneBytes(s.relayerPubKey),
			Address:     s.relayerAddress,
		}
	}

	if err := s.pool.CommitSpend(leaseID, changeNote); err != nil {
		releaseSession()
		return RealPCZTSubmitResponse{}, err
	}

	s.mu.Lock()
	sess.inFlight = false
	sess.submitted = true
	sess.txID = finalResp.TxID
	delete(s.realSessions, sessionID)
	s.realSubmittedSessions.add(sessionID)
	s.realVerifiedTxCount++
	s.mu.Unlock()

	return RealPCZTSubmitResponse{
		TxID:          finalResp.TxID,
		RawTxHex:      finalResp.RawTxHex,
		RawTxBytes:    finalResp.RawTxBytes,
		PCZTBytes:     finalResp.PCZTBytes,
		ProofBytes:    finalResp.ProofBytes,
		BindingSigHex: finalResp.BindingSigHex,
		SighashHex:    finalResp.SighashHex,
		ActionCount:   finalResp.ActionCount,
		ValueBalance:  finalResp.ValueBalance,
		Verified:      finalResp.Verified,
		VerifyMS:      finalResp.VerifyMS,
		FinalizeMS:    finalResp.FinalizeMS,
	}, nil
}

func (s *Service) evictExpiredRealSessionsLocked(now time.Time) {
	for id, sess := range s.realSessions {
		if sess.inFlight || sess.submitted {
			continue
		}
		if sess.expired || !now.Before(sess.expiresAt) {
			delete(s.realSessions, id)
			s.realExpiredSessions.add(id)
		}
	}
}

func mapBridgeError(err error) error {
	switch {
	case errors.Is(err, rustbridge.ErrTamperedPCZT):
		return ErrTamperedPCZT
	case errors.Is(err, rustbridge.ErrInvalidRequest):
		return ErrInvalidPCZT
	case errors.Is(err, rustbridge.ErrRogueRelayer):
		return ErrTamperedPCZT
	default:
		return fmt.Errorf("%w: %v", ErrInternal, err)
	}
}
