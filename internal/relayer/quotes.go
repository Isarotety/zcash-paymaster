// Package relayer implements the Zcash Private Paymaster sponsorship service,
// quote pricing, two-phase PCZT orchestration, and HTTP API handler.
package relayer

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"sort"
	"strings"
	"sync"
	"time"

	"zcash-paymaster/pkg/pczt"
)

const (
	// RelayerMaxAddedActions is the maximum number of actions the relayer appends
	// when sponsoring a PCZT (1 ZEC fee spend + up to 1 ZEC change output).
	RelayerMaxAddedActions = 2

	// DefaultQuoteTTL is the default validity window of an issued sponsorship quote.
	DefaultQuoteTTL = 60 * time.Second

	// DefaultMaxClientActions is the upper bound on client actions accepted in a quote.
	DefaultMaxClientActions = 100

	defaultMaxActiveQuotes     = 10_000
	defaultBoundedRingCapacity = 4096

	quoteIDRandomBytes = 16
	quoteIDPrefix      = "quote-"
)

// Sentinel errors returned by QuoteManager operations.
var (
	ErrUnsupportedAsset = errors.New("relayer: unsupported payment asset")
	ErrInvalidActions   = errors.New("relayer: invalid client action count")
	ErrQuoteNotFound    = errors.New("relayer: quote not found")
	ErrQuoteExpired     = errors.New("relayer: quote expired")
	ErrQuoteUsed        = errors.New("relayer: quote already used")
	ErrQuoteMismatch    = errors.New("relayer: quote parameters mismatch")
	ErrTooManyQuotes    = errors.New("relayer: too many active quotes")
)

// Rate defines a rational conversion factor Numerator/Denominator from ZEC
// zatoshi to target ZSA base units. Both Numerator and Denominator must be > 0.
type Rate struct {
	Numerator   uint64
	Denominator uint64
}

// Validate checks that the conversion rate is strictly positive and well-formed.
func (r Rate) Validate() error {
	if r.Numerator == 0 || r.Denominator == 0 {
		return fmt.Errorf("%w: rate numerator (%d) and denominator (%d) must be positive", ErrInvalidConfig, r.Numerator, r.Denominator)
	}
	return nil
}

// ConvertCeil computes ceil(zecFee * Numerator / Denominator) using exact
// 128-bit intermediate arithmetic without overflow or panics.
func (r Rate) ConvertCeil(zecFee uint64) (uint64, error) {
	if err := r.Validate(); err != nil {
		return 0, err
	}
	hi, lo := bits.Mul64(zecFee, r.Numerator)
	if hi >= r.Denominator {
		return 0, fmt.Errorf("%w: quote conversion overflow", pczt.ErrAmountOverflow)
	}
	q, rem := bits.Div64(hi, lo, r.Denominator)
	if rem > 0 {
		if q == math.MaxUint64 {
			return 0, fmt.Errorf("%w: quote ceiling overflow", pczt.ErrAmountOverflow)
		}
		q++
	}
	return q, nil
}

// DefaultRates returns the default ZSA fee pricing table.
// At 6/1, a 3-action client tx (5 total actions -> 25,000 zatoshi ZIP 317 fee)
// quotes 150,000 micro-USDC (0.15 USDC).
func DefaultRates() map[pczt.AssetID]Rate {
	return map[pczt.AssetID]Rate{
		pczt.AssetID("USDC"):     {Numerator: 6, Denominator: 1},
		pczt.AssetID("ZSA-USDC"): {Numerator: 6, Denominator: 1},
	}
}

// Quote captures a one-time fee sponsorship commitment issued by the relayer.
type Quote struct {
	QuoteID           string       `json:"quote_id"`
	AssetID           pczt.AssetID `json:"asset_id"`
	ClientActions     int          `json:"client_actions"`
	TotalActions      int          `json:"total_actions"`
	RelayerAddress    string       `json:"relayer_address"`
	RequiredZSAAmount uint64       `json:"required_zsa_amount"`
	ZECFee            uint64       `json:"zec_fee"`
	CreatedAt         time.Time    `json:"created_at"`
	ExpiresAt         time.Time    `json:"expires_at"`
}

// boundedIDRing tracks recently expired or completed identifiers in a bounded
// FIFO ring buffer with O(1) membership lookups and O(1) bounded memory usage.
type boundedIDRing struct {
	cap   int
	ring  []string
	index map[string]struct{}
	pos   int
}

func newBoundedIDRing(capacity int) boundedIDRing {
	return boundedIDRing{
		cap:   capacity,
		index: make(map[string]struct{}),
	}
}

func (r *boundedIDRing) add(id string) {
	if r.cap <= 0 || id == "" {
		return
	}
	if _, exists := r.index[id]; exists {
		return
	}
	if len(r.ring) < r.cap {
		r.ring = append(r.ring, id)
		r.index[id] = struct{}{}
		return
	}
	evicted := r.ring[r.pos]
	delete(r.index, evicted)
	r.ring[r.pos] = id
	r.index[id] = struct{}{}
	r.pos = (r.pos + 1) % r.cap
}

func (r *boundedIDRing) contains(id string) bool {
	_, ok := r.index[id]
	return ok
}

type quoteRecord struct {
	quote    Quote
	used     bool
	inFlight bool
}

// QuoteManager issues deterministic ZIP 317 sponsorship quotes and enforces
// one-time atomic claim semantics with an injectable clock and bounded memory.
type QuoteManager struct {
	relayerAddress   string
	rates            map[pczt.AssetID]Rate
	ttl              time.Duration
	maxClientActions int
	maxQuotes        int
	now              func() time.Time

	mu            sync.Mutex
	quotes        map[string]*quoteRecord
	expiredQuotes boundedIDRing
	usedQuotes    boundedIDRing
}

// NewQuoteManager constructs a validated QuoteManager.
// If maxClientActions is 0, DefaultMaxClientActions is used; if clock is nil,
// time.Now is used.
func NewQuoteManager(
	relayerAddress string,
	rates map[pczt.AssetID]Rate,
	ttl time.Duration,
	maxClientActions int,
	clock func() time.Time,
) (*QuoteManager, error) {
	if strings.TrimSpace(relayerAddress) == "" {
		return nil, fmt.Errorf("%w: empty relayer address", ErrInvalidConfig)
	}
	if ttl <= 0 {
		return nil, fmt.Errorf("%w: quote TTL must be positive", ErrInvalidConfig)
	}
	if maxClientActions < 0 {
		return nil, fmt.Errorf("%w: max client actions cannot be negative", ErrInvalidConfig)
	}
	if maxClientActions == 0 {
		maxClientActions = DefaultMaxClientActions
	}
	if len(rates) == 0 {
		return nil, fmt.Errorf("%w: rates map cannot be empty", ErrInvalidConfig)
	}

	clonedRates := make(map[pczt.AssetID]Rate, len(rates))
	for assetID, rate := range rates {
		if err := assetID.Validate(); err != nil {
			return nil, fmt.Errorf("%w: invalid asset ID %q", ErrInvalidConfig, assetID)
		}
		if assetID.IsNativeZEC() {
			return nil, fmt.Errorf("%w: native ZEC cannot be configured as a ZSA payment rate", ErrInvalidConfig)
		}
		if err := rate.Validate(); err != nil {
			return nil, fmt.Errorf("%w: asset %s: %w", ErrInvalidConfig, assetID, err)
		}
		clonedRates[assetID] = rate
	}

	if clock == nil {
		clock = time.Now
	}

	return &QuoteManager{
		relayerAddress:   relayerAddress,
		rates:            clonedRates,
		ttl:              ttl,
		maxClientActions: maxClientActions,
		maxQuotes:        defaultMaxActiveQuotes,
		now:              clock,
		quotes:           make(map[string]*quoteRecord),
		expiredQuotes:    newBoundedIDRing(defaultBoundedRingCapacity),
		usedQuotes:       newBoundedIDRing(defaultBoundedRingCapacity),
	}, nil
}

// Create generates and stores a fresh one-time sponsorship quote for assetID
// and clientActions. Expired quotes are pruned first, and ErrTooManyQuotes is
// returned if active quotes remain at capacity.
func (m *QuoteManager) Create(assetID pczt.AssetID, clientActions int) (Quote, error) {
	if err := assetID.Validate(); err != nil || assetID.IsNativeZEC() {
		return Quote{}, fmt.Errorf("%w: %q", ErrUnsupportedAsset, assetID)
	}
	rate, ok := m.rates[assetID]
	if !ok {
		return Quote{}, fmt.Errorf("%w: %q", ErrUnsupportedAsset, assetID)
	}
	if clientActions <= 0 || clientActions > m.maxClientActions {
		return Quote{}, fmt.Errorf("%w: got %d, allowed [1, %d]", ErrInvalidActions, clientActions, m.maxClientActions)
	}

	totalActions := clientActions + RelayerMaxAddedActions
	zecFee := pczt.CalculateZIP317Fee(totalActions)
	requiredZSA, err := rate.ConvertCeil(zecFee)
	if err != nil {
		return Quote{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	m.pruneExpiredLocked(now)
	if len(m.quotes) >= m.maxQuotes {
		return Quote{}, fmt.Errorf("%w: active quote limit %d reached", ErrTooManyQuotes, m.maxQuotes)
	}

	quoteID, err := m.generateQuoteIDLocked()
	if err != nil {
		return Quote{}, err
	}

	q := Quote{
		QuoteID:           quoteID,
		AssetID:           assetID,
		ClientActions:     clientActions,
		TotalActions:      totalActions,
		RelayerAddress:    m.relayerAddress,
		RequiredZSAAmount: requiredZSA,
		ZECFee:            zecFee,
		CreatedAt:         now,
		ExpiresAt:         now.Add(m.ttl),
	}
	m.quotes[quoteID] = &quoteRecord{quote: q}
	return q, nil
}

// Claim atomically validates and marks a quote as in-flight so concurrent
// sponsorship attempts with the same quoteID cannot both proceed.
func (m *QuoteManager) Claim(quoteID string, clientActions int) (Quote, error) {
	if strings.TrimSpace(quoteID) == "" {
		return Quote{}, fmt.Errorf("%w: empty quote ID", ErrQuoteNotFound)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	m.pruneExpiredLocked(now)

	if m.usedQuotes.contains(quoteID) {
		return Quote{}, fmt.Errorf("%w: %s", ErrQuoteUsed, quoteID)
	}
	if m.expiredQuotes.contains(quoteID) {
		return Quote{}, fmt.Errorf("%w: %s", ErrQuoteExpired, quoteID)
	}

	rec, ok := m.quotes[quoteID]
	if !ok {
		return Quote{}, fmt.Errorf("%w: %s", ErrQuoteNotFound, quoteID)
	}
	if rec.used || rec.inFlight {
		return Quote{}, fmt.Errorf("%w: %s", ErrQuoteUsed, quoteID)
	}
	if !now.Before(rec.quote.ExpiresAt) {
		delete(m.quotes, quoteID)
		m.expiredQuotes.add(quoteID)
		return Quote{}, fmt.Errorf("%w: %s", ErrQuoteExpired, quoteID)
	}
	if clientActions != rec.quote.ClientActions {
		return Quote{}, fmt.Errorf("%w: expected %d client actions, got %d", ErrQuoteMismatch, rec.quote.ClientActions, clientActions)
	}

	rec.inFlight = true
	return rec.quote, nil
}

// MarkUsed permanently consumes a previously claimed quote after sponsorship
// succeeds, evicting it from the active map into the bounded used-quote ring.
func (m *QuoteManager) MarkUsed(quoteID string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.quotes[quoteID]; ok {
		delete(m.quotes, quoteID)
		m.usedQuotes.add(quoteID)
	}
}

// ReleaseClaim clears the in-flight flag if sponsorship fails before completion
// and the quote has not already been permanently consumed.
func (m *QuoteManager) ReleaseClaim(quoteID string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if rec, ok := m.quotes[quoteID]; ok && !rec.used {
		rec.inFlight = false
		if !m.now().Before(rec.quote.ExpiresAt) {
			delete(m.quotes, quoteID)
			m.expiredQuotes.add(quoteID)
		}
	}
}

// PruneExpired evicts all expired non-in-flight quotes from the active map into
// the bounded expired/used ring buffers and returns the count evicted.
func (m *QuoteManager) PruneExpired() int {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.pruneExpiredLocked(m.now())
}

// Len prunes expired quotes and returns the number of currently active quotes.
func (m *QuoteManager) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.pruneExpiredLocked(m.now())
	return len(m.quotes)
}

func (m *QuoteManager) pruneExpiredLocked(now time.Time) int {
	if len(m.quotes) == 0 {
		return 0
	}

	var toEvict []string
	for id, rec := range m.quotes {
		if rec.inFlight {
			continue
		}
		if rec.used || !now.Before(rec.quote.ExpiresAt) {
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
		rec := m.quotes[id]
		delete(m.quotes, id)
		if rec.used {
			m.usedQuotes.add(id)
		} else {
			m.expiredQuotes.add(id)
		}
	}
	return len(toEvict)
}

func (m *QuoteManager) generateQuoteIDLocked() (string, error) {
	var raw [quoteIDRandomBytes]byte
	for attempts := 0; attempts < 5; attempts++ {
		if _, err := rand.Read(raw[:]); err != nil {
			return "", fmt.Errorf("relayer: generate quote ID: %w", err)
		}
		id := quoteIDPrefix + hex.EncodeToString(raw[:])
		if _, exists := m.quotes[id]; !exists && !m.usedQuotes.contains(id) && !m.expiredQuotes.contains(id) {
			return id, nil
		}
	}
	return "", errors.New("relayer: failed to generate unique quote ID")
}
