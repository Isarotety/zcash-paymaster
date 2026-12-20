package relayer

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"strings"
	"sync"
	"time"

	"zcash-paymaster/internal/mempool"
	"zcash-paymaster/internal/notepool"
	"zcash-paymaster/internal/rustbridge"
	"zcash-paymaster/pkg/pczt"
)

const (
	// DefaultLeaseTTL is the default ZEC fee-note reservation lease duration.
	DefaultLeaseTTL = 30 * time.Second

	changeNoteIDRandomBytes = 12
	changeNullifierBytes    = 32
	changeNoteIDPrefix      = "note-chg-"
)

// Sentinel errors returned by Service operations.
var (
	ErrInternal                = errors.New("relayer: internal error")
	ErrInvalidConfig           = errors.New("relayer: invalid configuration")
	ErrInvalidPCZT             = errors.New("relayer: invalid PCZT")
	ErrInsufficientPayment     = errors.New("relayer: insufficient ZSA payment to relayer")
	ErrDuplicateSession        = errors.New("relayer: duplicate sponsorship session")
	ErrSessionNotFound         = errors.New("relayer: sponsorship session not found")
	ErrSessionExpired          = errors.New("relayer: sponsorship session expired")
	ErrSessionInFlight         = errors.New("relayer: sponsorship session already in flight")
	ErrSessionAlreadySubmitted = errors.New("relayer: sponsorship session already submitted")
	ErrTamperedPCZT            = errors.New("relayer: tampered PCZT")
	ErrClientNotSigned         = errors.New("relayer: client spends are not proved and signed")
	ErrInvalidClientAuth       = errors.New("relayer: invalid client proof or signature")
)

// Config holds configuration parameters for the relayer Service.
// Cryptographic keys are strictly opaque byte slices.
type Config struct {
	RelayerAddress string
	RelayerPubKey  []byte
	RelayerPrivKey []byte
	QuoteTTL       time.Duration
	LeaseTTL       time.Duration
	Rates          map[pczt.AssetID]Rate
	Clock          func() time.Time
	RustBridge     *rustbridge.Client
}

// PoolHealth is the snake_case JSON representation of note pool statistics.
type PoolHealth struct {
	AvailableCount   int    `json:"available_count"`
	ReservedCount    int    `json:"reserved_count"`
	SpentCount       int    `json:"spent_count"`
	AvailableBalance uint64 `json:"available_balance"`
	ReservedBalance  uint64 `json:"reserved_balance"`
}

// HealthStatus summarizes the relayer's operational health, note pool state,
// and mempool activity.
type HealthStatus struct {
	Status         string     `json:"status"`
	Pool           PoolHealth `json:"pool"`
	MempoolTxCount int        `json:"mempool_tx_count"`
}

type sponsorSession struct {
	snapshot           *pczt.PCZT
	expectedSighash    []byte
	leaseID            string
	reservedNote       notepool.Note
	changeNote         *notepool.Note
	clientSpendIndices []int
	relayerSpendIndex  int
	expiresAt          time.Time

	inFlight  bool
	expired   bool
	submitted bool
	txID      string
}

// Service orchestrates the Zcash Private Paymaster sponsorship protocol:
// quoting ZSA fees, sponsoring client PCZTs with leased ZEC notes, enforcing
// anti-griefing client proof/signature verification, finalizing and broadcasting
// to the mempool, and committing spent notes with change.
type Service struct {
	relayerAddress string
	relayerPubKey  []byte
	relayerPrivKey []byte
	leaseTTL       time.Duration
	now            func() time.Time

	engine     pczt.CryptoEngine
	pool       *notepool.Pool
	mempool    *mempool.Simulator
	quotes     *QuoteManager
	rustBridge *rustbridge.Client

	mu                    sync.Mutex
	sessions              map[string]*sponsorSession
	expiredSessions       boundedIDRing
	submittedSessions     boundedIDRing
	realSessions          map[string]*realPCZTSession
	realExpiredSessions   boundedIDRing
	realSubmittedSessions boundedIDRing
	realVerifiedTxCount   int
}

// NewService validates cfg and dependencies and constructs a ready-to-use Service.
func NewService(cfg Config, engine pczt.CryptoEngine, pool *notepool.Pool, mp *mempool.Simulator) (*Service, error) {
	if engine == nil {
		return nil, fmt.Errorf("%w: crypto engine is nil", ErrInvalidConfig)
	}
	if pool == nil {
		return nil, fmt.Errorf("%w: note pool is nil", ErrInvalidConfig)
	}
	if mp == nil {
		return nil, fmt.Errorf("%w: mempool simulator is nil", ErrInvalidConfig)
	}
	if strings.TrimSpace(cfg.RelayerAddress) == "" {
		return nil, fmt.Errorf("%w: relayer address is empty", ErrInvalidConfig)
	}
	if len(cfg.RelayerPubKey) == 0 {
		return nil, fmt.Errorf("%w: relayer public key is empty", ErrInvalidConfig)
	}
	if len(cfg.RelayerPrivKey) == 0 {
		return nil, fmt.Errorf("%w: relayer private key is empty", ErrInvalidConfig)
	}

	quoteTTL := cfg.QuoteTTL
	if quoteTTL == 0 {
		quoteTTL = DefaultQuoteTTL
	}
	if quoteTTL < 0 {
		return nil, fmt.Errorf("%w: quote TTL must be positive", ErrInvalidConfig)
	}

	leaseTTL := cfg.LeaseTTL
	if leaseTTL == 0 {
		leaseTTL = DefaultLeaseTTL
	}
	if leaseTTL < 0 {
		return nil, fmt.Errorf("%w: lease TTL must be positive", ErrInvalidConfig)
	}

	rates := cfg.Rates
	if rates == nil {
		rates = DefaultRates()
	}

	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}

	qm, err := NewQuoteManager(cfg.RelayerAddress, rates, quoteTTL, DefaultMaxClientActions, clock)
	if err != nil {
		return nil, err
	}

	return &Service{
		relayerAddress:        cfg.RelayerAddress,
		relayerPubKey:         cloneBytes(cfg.RelayerPubKey),
		relayerPrivKey:        cloneBytes(cfg.RelayerPrivKey),
		leaseTTL:              leaseTTL,
		now:                   clock,
		engine:                engine,
		pool:                  pool,
		mempool:               mp,
		quotes:                qm,
		rustBridge:            cfg.RustBridge,
		sessions:              make(map[string]*sponsorSession),
		expiredSessions:       newBoundedIDRing(defaultBoundedRingCapacity),
		submittedSessions:     newBoundedIDRing(defaultBoundedRingCapacity),
		realSessions:          make(map[string]*realPCZTSession),
		realExpiredSessions:   newBoundedIDRing(defaultBoundedRingCapacity),
		realSubmittedSessions: newBoundedIDRing(defaultBoundedRingCapacity),
	}, nil
}

// GetQuote issues a deterministic, one-time fee sponsorship quote for assetID
// and clientActions.
func (s *Service) GetQuote(assetID pczt.AssetID, clientActions int) (Quote, error) {
	return s.quotes.Create(assetID, clientActions)
}

// Sponsor validates clientPCZT against quoteID, reserves a shielded ZEC fee note,
// injects the relayer's ZEC spend and optional ZEC change output, finalizes IO
// (computing the canonical sighash), and returns the sponsored PCZT in
// StateIOFinalized for client proving and signing.
func (s *Service) Sponsor(quoteID string, clientPCZT *pczt.PCZT) (*pczt.PCZT, error) {
	if strings.TrimSpace(quoteID) == "" {
		return nil, fmt.Errorf("%w: empty quote_id", ErrQuoteNotFound)
	}
	if clientPCZT == nil {
		return nil, fmt.Errorf("%w: pczt is nil", ErrInvalidPCZT)
	}

	p := clientPCZT.Clone()
	if err := p.ValidateStructure(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPCZT, err)
	}
	if p.State != pczt.StateConstructing {
		return nil, fmt.Errorf("%w: expected state %s, got %s", ErrInvalidPCZT, pczt.StateConstructing, p.State)
	}
	if p.SpendCount() == 0 {
		return nil, fmt.Errorf("%w: client PCZT contains no spends", ErrInvalidPCZT)
	}

	q, err := s.quotes.Claim(quoteID, len(p.Actions))
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			s.quotes.ReleaseClaim(quoteID)
		}
	}()

	for i, a := range p.Actions {
		if a.Spend != nil {
			if a.Spend.AssetID.IsNativeZEC() {
				return nil, fmt.Errorf("%w: client action %d contains native ZEC spend", ErrInvalidPCZT, i)
			}
			if bytes.Equal(a.Spend.OwnerPubKey, s.relayerPubKey) {
				return nil, fmt.Errorf("%w: client action %d references relayer public key", ErrInvalidPCZT, i)
			}
		}
		if a.Output != nil && a.Output.AssetID.IsNativeZEC() {
			return nil, fmt.Errorf("%w: client action %d contains native ZEC output", ErrInvalidPCZT, i)
		}
	}

	if err := pczt.ValidateZSABalances(p); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPCZT, err)
	}

	var (
		hasQuotedAssetSpend bool
		paidToRelayer       uint64
	)
	for _, a := range p.Actions {
		if a.Spend != nil && a.Spend.AssetID == q.AssetID {
			hasQuotedAssetSpend = true
		}
		if a.Output != nil && a.Output.AssetID == q.AssetID && a.Output.RecipientAddress == q.RelayerAddress {
			sum, carry := bits.Add64(paidToRelayer, a.Output.Amount, 0)
			if carry != 0 {
				return nil, fmt.Errorf("%w: %w: relayer payment sum overflow", ErrInvalidPCZT, pczt.ErrAmountOverflow)
			}
			paidToRelayer = sum
		}
	}
	if !hasQuotedAssetSpend {
		return nil, fmt.Errorf("%w: no client spend of quoted asset %s", ErrInsufficientPayment, q.AssetID)
	}
	if paidToRelayer < q.RequiredZSAAmount {
		return nil, fmt.Errorf("%w: paid %d < required %d %s", ErrInsufficientPayment, paidToRelayer, q.RequiredZSAAmount, q.AssetID)
	}

	placeholder := &sponsorSession{inFlight: true}
	s.mu.Lock()
	s.pruneExpiredLocked(s.now())
	if s.submittedSessions.contains(p.ID) {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: session %q already submitted", ErrDuplicateSession, p.ID)
	}
	if _, exists := s.sessions[p.ID]; exists {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: session %q already exists", ErrDuplicateSession, p.ID)
	}
	s.sessions[p.ID] = placeholder
	s.mu.Unlock()

	defer func() {
		if !committed {
			s.mu.Lock()
			if cur, ok := s.sessions[p.ID]; ok && cur == placeholder {
				delete(s.sessions, p.ID)
			}
			s.mu.Unlock()
		}
	}()

	clientSpendIndices := make([]int, 0, p.SpendCount())
	for i, a := range p.Actions {
		if a.Spend != nil {
			clientSpendIndices = append(clientSpendIndices, i)
		}
	}

	reserveStart := s.now()
	note, leaseID, err := s.pool.Reserve(q.ZECFee, s.leaseTTL)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !committed {
			_ = s.pool.Release(leaseID)
		}
	}()

	if !bytes.Equal(note.OwnerPubKey, s.relayerPubKey) {
		return nil, fmt.Errorf("%w: %w: reserved note owner public key does not match relayer public key", ErrInternal, ErrInvalidConfig)
	}

	relayerSpendIndex := len(p.Actions)
	if err := p.AddAction(pczt.Action{
		Spend: &pczt.Spend{
			NoteID:      note.ID,
			Nullifier:   cloneBytes(note.Nullifier),
			AssetID:     pczt.AssetZEC,
			Amount:      note.Amount,
			OwnerPubKey: cloneBytes(note.OwnerPubKey),
		},
	}); err != nil {
		return nil, fmt.Errorf("%w: add relayer ZEC spend: %w", ErrInvalidPCZT, err)
	}

	var changeNote *notepool.Note
	changeAmount := note.Amount - q.ZECFee
	if changeAmount > 0 {
		changeID, err := randomPrefixedHex(changeNoteIDPrefix, changeNoteIDRandomBytes)
		if err != nil {
			return nil, fmt.Errorf("%w: generate change note ID: %w", ErrInternal, err)
		}
		changeNullifier, err := randomBytes(changeNullifierBytes)
		if err != nil {
			return nil, fmt.Errorf("%w: generate change note nullifier: %w", ErrInternal, err)
		}

		changeNote = &notepool.Note{
			ID:          changeID,
			Nullifier:   changeNullifier,
			AssetID:     pczt.AssetZEC,
			Amount:      changeAmount,
			OwnerPubKey: cloneBytes(note.OwnerPubKey),
			Address:     note.Address,
		}

		if err := p.AddAction(pczt.Action{
			Output: &pczt.Output{
				NoteID:           changeID,
				RecipientAddress: note.Address,
				AssetID:          pczt.AssetZEC,
				Amount:           changeAmount,
			},
		}); err != nil {
			return nil, fmt.Errorf("%w: add relayer ZEC change output: %w", ErrInternal, err)
		}
	}

	minFee := pczt.CalculateZIP317Fee(len(p.Actions))
	if q.ZECFee < minFee {
		return nil, fmt.Errorf("%w: quoted ZEC fee %d < ZIP 317 minimum %d", pczt.ErrInsufficientFee, q.ZECFee, minFee)
	}
	if err := pczt.ValidateBalances(p, minFee); err != nil {
		return nil, err
	}

	if err := p.FinalizeIO(q.ZECFee, s.engine); err != nil {
		return nil, fmt.Errorf("%w: finalize IO: %w", ErrInternal, err)
	}

	sess := &sponsorSession{
		snapshot:           p.Clone(),
		expectedSighash:    cloneBytes(p.Sighash),
		leaseID:            leaseID,
		reservedNote:       note.Clone(),
		changeNote:         changeNote,
		clientSpendIndices: clientSpendIndices,
		relayerSpendIndex:  relayerSpendIndex,
		expiresAt:          reserveStart.Add(s.leaseTTL),
	}

	s.mu.Lock()
	s.sessions[p.ID] = sess
	s.mu.Unlock()

	s.quotes.MarkUsed(quoteID)
	committed = true

	return p.Clone(), nil
}

// Submit verifies that signedPCZT matches the sponsored session snapshot,
// enforces anti-griefing verification of every client spend proof and signature
// before the relayer signs its own ZEC spend, combines and extracts the final
// transaction, broadcasts it to the mempool, and commits the note spend only
// after mempool acceptance.
func (s *Service) Submit(signedPCZT *pczt.PCZT) (*pczt.FinalTransaction, error) {
	if signedPCZT == nil || strings.TrimSpace(signedPCZT.ID) == "" {
		return nil, fmt.Errorf("%w: missing PCZT or ID", ErrInvalidPCZT)
	}

	incoming := signedPCZT.Clone()

	s.mu.Lock()
	now := s.now()
	s.pruneExpiredLocked(now)
	sess, ok := s.sessions[incoming.ID]
	if !ok {
		if s.submittedSessions.contains(incoming.ID) {
			s.mu.Unlock()
			return nil, fmt.Errorf("%w: %s", ErrSessionAlreadySubmitted, incoming.ID)
		}
		if s.expiredSessions.contains(incoming.ID) {
			s.mu.Unlock()
			return nil, fmt.Errorf("%w: %s", ErrSessionExpired, incoming.ID)
		}
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrSessionNotFound, incoming.ID)
	}
	if sess.submitted {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrSessionAlreadySubmitted, incoming.ID)
	}
	if sess.inFlight {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrSessionInFlight, incoming.ID)
	}
	if sess.expired || !now.Before(sess.expiresAt) {
		delete(s.sessions, incoming.ID)
		s.expiredSessions.add(incoming.ID)
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrSessionExpired, incoming.ID)
	}
	sess.inFlight = true
	s.mu.Unlock()

	failSession := func() {
		_ = s.pool.Release(sess.leaseID)
		s.mu.Lock()
		if cur, exists := s.sessions[incoming.ID]; exists && cur == sess {
			delete(s.sessions, incoming.ID)
		}
		s.mu.Unlock()
	}

	expireSession := func() {
		_ = s.pool.Release(sess.leaseID)
		s.mu.Lock()
		if cur, exists := s.sessions[incoming.ID]; exists && cur == sess {
			delete(s.sessions, incoming.ID)
		}
		s.expiredSessions.add(incoming.ID)
		s.mu.Unlock()
	}

	handled := false
	defer func() {
		if !handled {
			failSession()
		}
	}()

	if err := incoming.ValidateStructure(); err != nil {
		handled = true
		failSession()
		return nil, fmt.Errorf("%w: %w", ErrTamperedPCZT, err)
	}

	if incoming.State == pczt.StateIOFinalized {
		handled = true
		failSession()
		return nil, fmt.Errorf("%w: PCZT remains in %s state", ErrClientNotSigned, incoming.State)
	}
	if incoming.State != pczt.StatePartiallySigned {
		handled = true
		failSession()
		return nil, fmt.Errorf("%w: expected state %s, got %s", ErrTamperedPCZT, pczt.StatePartiallySigned, incoming.State)
	}
	if len(incoming.BindingSig) > 0 {
		handled = true
		failSession()
		return nil, fmt.Errorf("%w: unexpected binding signature before relayer signing", ErrTamperedPCZT)
	}

	if !sess.snapshot.StructuralEqual(incoming) {
		handled = true
		failSession()
		return nil, fmt.Errorf("%w: PCZT structure differs from sponsored snapshot", ErrTamperedPCZT)
	}

	recomputed, err := s.engine.ComputeSighash(incoming)
	if err != nil {
		handled = true
		failSession()
		return nil, fmt.Errorf("%w: recompute sighash: %w", ErrTamperedPCZT, err)
	}
	if !bytes.Equal(recomputed, sess.expectedSighash) || !bytes.Equal(incoming.Sighash, sess.expectedSighash) {
		handled = true
		failSession()
		return nil, fmt.Errorf("%w: sighash mismatch", ErrTamperedPCZT)
	}

	// Anti-griefing check (Invariant #2): verify ALL client spend proofs and
	// signatures BEFORE the relayer ever signs its own ZEC fee spend.
	for _, idx := range sess.clientSpendIndices {
		action := incoming.Actions[idx]
		if action.Spend == nil {
			handled = true
			failSession()
			return nil, fmt.Errorf("%w: client spend missing at action %d", ErrTamperedPCZT, idx)
		}
		if !action.Spend.IsProved() || !action.Spend.IsSigned() {
			handled = true
			failSession()
			return nil, fmt.Errorf("%w: client action %d missing proof or signature", ErrClientNotSigned, idx)
		}
		if err := s.engine.VerifyProof(sess.expectedSighash, action, action.Spend.Proof); err != nil {
			handled = true
			failSession()
			return nil, fmt.Errorf("%w: client action %d proof: %w", ErrInvalidClientAuth, idx, err)
		}
		if err := s.engine.VerifySignature(action.Spend.OwnerPubKey, sess.expectedSighash, action.Spend.Signature); err != nil {
			handled = true
			failSession()
			return nil, fmt.Errorf("%w: client action %d signature: %w", ErrInvalidClientAuth, idx, err)
		}
	}

	relAction := incoming.Actions[sess.relayerSpendIndex]
	if relAction.Spend == nil || relAction.Spend.IsProved() || relAction.Spend.IsSigned() {
		handled = true
		failSession()
		return nil, fmt.Errorf("%w: relayer spend at action %d has unexpected witness data", ErrTamperedPCZT, sess.relayerSpendIndex)
	}

	if !s.now().Before(sess.expiresAt) {
		handled = true
		expireSession()
		return nil, fmt.Errorf("%w: %s", ErrSessionExpired, incoming.ID)
	}

	relProof, err := s.engine.GenerateProof(sess.expectedSighash, relAction)
	if err != nil {
		handled = true
		failSession()
		return nil, fmt.Errorf("%w: generate spend proof: %w", ErrInternal, err)
	}
	relSig, err := s.engine.Sign(s.relayerPrivKey, sess.expectedSighash)
	if err != nil {
		handled = true
		failSession()
		return nil, fmt.Errorf("%w: sign spend: %w", ErrInternal, err)
	}
	if err := incoming.AttachSpendAuth(sess.relayerSpendIndex, relProof, relSig); err != nil {
		handled = true
		failSession()
		return nil, fmt.Errorf("%w: attach spend auth: %w", ErrInternal, err)
	}

	bindingSig, err := s.engine.ComputeBindingSig(incoming)
	if err != nil {
		handled = true
		failSession()
		return nil, fmt.Errorf("%w: compute binding signature: %w", ErrInternal, err)
	}
	if err := incoming.AttachBindingSig(bindingSig); err != nil {
		handled = true
		failSession()
		return nil, fmt.Errorf("%w: attach binding signature: %w", ErrInternal, err)
	}

	finalTx, err := s.engine.ExtractTransaction(incoming)
	if err != nil {
		handled = true
		failSession()
		return nil, fmt.Errorf("%w: extract transaction: %w", ErrInternal, err)
	}

	if err := s.mempool.Submit(finalTx); err != nil {
		handled = true
		failSession()
		return nil, err
	}

	var changeCopy *notepool.Note
	if sess.changeNote != nil {
		c := sess.changeNote.Clone()
		changeCopy = &c
	}
	if err := s.pool.CommitSpend(sess.leaseID, changeCopy); err != nil {
		handled = true
		s.mu.Lock()
		if cur, exists := s.sessions[incoming.ID]; exists && cur == sess {
			delete(s.sessions, incoming.ID)
		}
		s.expiredSessions.add(incoming.ID)
		s.mu.Unlock()
		return nil, err
	}

	handled = true
	s.mu.Lock()
	if cur, exists := s.sessions[incoming.ID]; exists && cur == sess {
		delete(s.sessions, incoming.ID)
	}
	s.submittedSessions.add(incoming.ID)
	s.mu.Unlock()

	return finalTx.Clone(), nil
}

// PruneExpired evicts all expired non-in-flight quotes and sessions into their
// bounded history ring buffers and returns the counts evicted.
func (s *Service) PruneExpired() (quotesPruned int, sessionsPruned int) {
	quotesPruned = s.quotes.PruneExpired()

	s.mu.Lock()
	sessionsPruned = s.pruneExpiredLocked(s.now())
	s.mu.Unlock()

	return quotesPruned, sessionsPruned
}

// ActiveQuoteCount prunes expired quotes and returns the active quote count.
func (s *Service) ActiveQuoteCount() int {
	return s.quotes.Len()
}

// ActiveSessionCount prunes expired sessions and returns the active session count.
func (s *Service) ActiveSessionCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneExpiredLocked(s.now())
	return len(s.sessions)
}

func (s *Service) pruneExpiredLocked(now time.Time) int {
	if len(s.sessions) == 0 {
		return 0
	}

	var toEvict []string
	for id, sess := range s.sessions {
		if sess.inFlight {
			continue
		}
		if sess.submitted || sess.expired || !now.Before(sess.expiresAt) {
			toEvict = append(toEvict, id)
		}
	}
	if len(toEvict) == 0 {
		return 0
	}
	if len(toEvict) > 1 {
		sort.Strings(toEvict)
	}

	for _, id := range toEvict {
		sess := s.sessions[id]
		delete(s.sessions, id)
		if sess.submitted {
			s.submittedSessions.add(id)
		} else {
			s.expiredSessions.add(id)
		}
	}
	return len(toEvict)
}

// Health returns a point-in-time operational summary of the relayer.
func (s *Service) Health() HealthStatus {
	stats := s.pool.Stats()
	return HealthStatus{
		Status: "ok",
		Pool: PoolHealth{
			AvailableCount:   stats.AvailableCount,
			ReservedCount:    stats.ReservedCount,
			SpentCount:       stats.SpentCount,
			AvailableBalance: stats.AvailableBalance,
			ReservedBalance:  stats.ReservedBalance,
		},
		MempoolTxCount: s.mempool.Count(),
	}
}

func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func randomBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func randomPrefixedHex(prefix string, n int) (string, error) {
	buf, err := randomBytes(n)
	if err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(buf), nil
}
