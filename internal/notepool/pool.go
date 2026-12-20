// Package notepool manages the paymaster's shielded ZEC fee-funding notes
// with thread-safe lease reservation, deterministic TTL expiration, best-fit
// selection, and atomic spend+change commits.
package notepool

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"strings"
	"sync"
	"time"

	"zcash-paymaster/pkg/pczt"
)

const (
	// defaultExpiredLeaseCapacity bounds the number of expired lease IDs tracked
	// for late-client ErrLeaseExpired detection so memory remains O(1).
	defaultExpiredLeaseCapacity = 4096

	leaseIDRandomBytes = 16
	leaseIDPrefix      = "lease-"
)

// Sentinel errors returned by Pool and Note operations.
var (
	ErrInvalidNote   = errors.New("notepool: invalid note")
	ErrDuplicateNote = errors.New("notepool: duplicate note")
	ErrInvalidAmount = errors.New("notepool: invalid amount")
	ErrInvalidTTL    = errors.New("notepool: invalid lease TTL")
	ErrPoolExhausted = errors.New("notepool: pool exhausted")
	ErrInvalidLease  = errors.New("notepool: invalid lease")
	ErrLeaseExpired  = errors.New("notepool: lease expired")
)

// Note represents a shielded ZEC fee-funding note owned by the paymaster.
// Keys and nullifiers are treated strictly as opaque byte slices.
type Note struct {
	ID          string       `json:"id"`
	Nullifier   []byte       `json:"nullifier"`
	AssetID     pczt.AssetID `json:"asset_id"`
	Amount      uint64       `json:"amount"`
	OwnerPubKey []byte       `json:"owner_pub_key"`
	Address     string       `json:"address"`
}

// Clone returns a deep copy of the note with independent byte slices.
func (n Note) Clone() Note {
	return Note{
		ID:          n.ID,
		Nullifier:   cloneBytes(n.Nullifier),
		AssetID:     n.AssetID,
		Amount:      n.Amount,
		OwnerPubKey: cloneBytes(n.OwnerPubKey),
		Address:     n.Address,
	}
}

// Validate checks that the note is a well-formed positive-value native ZEC note.
func (n Note) Validate() error {
	if strings.TrimSpace(n.ID) == "" {
		return fmt.Errorf("%w: empty note ID", ErrInvalidNote)
	}
	if len(n.Nullifier) == 0 {
		return fmt.Errorf("%w: empty nullifier", ErrInvalidNote)
	}
	if n.AssetID != pczt.AssetZEC {
		return fmt.Errorf("%w: asset must be %s, got %q", ErrInvalidNote, pczt.AssetZEC, n.AssetID)
	}
	if n.Amount == 0 {
		return fmt.Errorf("%w: amount must be greater than zero", ErrInvalidNote)
	}
	if len(n.OwnerPubKey) == 0 {
		return fmt.Errorf("%w: empty owner public key", ErrInvalidNote)
	}
	if strings.TrimSpace(n.Address) == "" {
		return fmt.Errorf("%w: empty address", ErrInvalidNote)
	}
	return nil
}

// PoolStats captures a point-in-time snapshot of note counts and balances.
type PoolStats struct {
	AvailableCount   int
	ReservedCount    int
	SpentCount       int
	AvailableBalance uint64
	ReservedBalance  uint64
}

// Option configures optional Pool behavior.
type Option func(*Pool)

// WithClock overrides the pool's time source for deterministic TTL handling.
// If now is nil, the default time.Now clock is retained.
func WithClock(now func() time.Time) Option {
	return func(p *Pool) {
		if now != nil {
			p.now = now
		}
	}
}

type leaseRecord struct {
	leaseID   string
	note      Note
	expiresAt time.Time
}

// expiredLeaseRing tracks recently expired lease IDs in a bounded FIFO ring
// buffer with O(1) membership lookups and O(1) bounded memory usage.
type expiredLeaseRing struct {
	cap   int
	ring  []string
	index map[string]struct{}
	pos   int
}

func newExpiredLeaseRing(capacity int) expiredLeaseRing {
	return expiredLeaseRing{
		cap:   capacity,
		index: make(map[string]struct{}),
	}
}

func (r *expiredLeaseRing) add(leaseID string) {
	if r.cap <= 0 {
		return
	}
	if _, exists := r.index[leaseID]; exists {
		return
	}
	if len(r.ring) < r.cap {
		r.ring = append(r.ring, leaseID)
		r.index[leaseID] = struct{}{}
		return
	}
	evicted := r.ring[r.pos]
	delete(r.index, evicted)
	r.ring[r.pos] = leaseID
	r.index[leaseID] = struct{}{}
	r.pos = (r.pos + 1) % r.cap
}

func (r *expiredLeaseRing) contains(leaseID string) bool {
	_, ok := r.index[leaseID]
	return ok
}

// Pool is a concurrency-safe pool of ZEC fee notes supporting lease-based
// reservation, deterministic TTL auto-release, and atomic spend+change commits.
type Pool struct {
	mu             sync.Mutex
	now            func() time.Time
	available      map[string]Note
	leases         map[string]*leaseRecord
	seenIDs        map[string]struct{}
	seenNullifiers map[string]struct{}
	expiredLeases  expiredLeaseRing
	spentCount     int
}

// NewPool creates a new Pool populated atomically with initialNotes.
// If any note is invalid or duplicates an ID or nullifier, NewPool returns an error.
func NewPool(initialNotes []Note, opts ...Option) (*Pool, error) {
	p := &Pool{
		now:            time.Now,
		available:      make(map[string]Note, len(initialNotes)),
		leases:         make(map[string]*leaseRecord),
		seenIDs:        make(map[string]struct{}, len(initialNotes)),
		seenNullifiers: make(map[string]struct{}, len(initialNotes)),
		expiredLeases:  newExpiredLeaseRing(defaultExpiredLeaseCapacity),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	for i, note := range initialNotes {
		if err := p.addNoteLocked(note); err != nil {
			return nil, fmt.Errorf("initial note %d: %w", i, err)
		}
	}
	return p, nil
}

// AddNote validates and inserts a note into the pool as available.
// Duplicate IDs or nullifiers across available, reserved, and spent notes are rejected.
func (p *Pool) AddNote(note Note) error {
	cloned := note.Clone()
	if err := cloned.Validate(); err != nil {
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	return p.addNoteValidatedLocked(cloned)
}

func (p *Pool) addNoteLocked(note Note) error {
	cloned := note.Clone()
	if err := cloned.Validate(); err != nil {
		return err
	}
	return p.addNoteValidatedLocked(cloned)
}

func (p *Pool) addNoteValidatedLocked(cloned Note) error {
	if _, exists := p.seenIDs[cloned.ID]; exists {
		return fmt.Errorf("%w: note ID %q already exists", ErrDuplicateNote, cloned.ID)
	}
	nfKey := string(cloned.Nullifier)
	if _, exists := p.seenNullifiers[nfKey]; exists {
		return fmt.Errorf("%w: nullifier already exists", ErrDuplicateNote)
	}

	p.available[cloned.ID] = cloned
	p.seenIDs[cloned.ID] = struct{}{}
	p.seenNullifiers[nfKey] = struct{}{}
	return nil
}

// Reserve reaps expired leases, selects the best-fit available note with
// Amount >= minAmount (smallest Amount, tie-broken by ID ascending), marks it
// reserved until now+ttl, and returns a deep copy of the note with its lease ID.
func (p *Pool) Reserve(minAmount uint64, ttl time.Duration) (Note, string, error) {
	if minAmount == 0 {
		return Note{}, "", fmt.Errorf("%w: minAmount must be greater than zero", ErrInvalidAmount)
	}
	if ttl <= 0 {
		return Note{}, "", fmt.Errorf("%w: ttl must be positive, got %s", ErrInvalidTTL, ttl)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.now()
	p.reapExpiredLocked(now)

	var (
		selected Note
		found    bool
	)
	for _, candidate := range p.available {
		if candidate.Amount < minAmount {
			continue
		}
		if !found || candidate.Amount < selected.Amount || (candidate.Amount == selected.Amount && candidate.ID < selected.ID) {
			selected = candidate
			found = true
		}
	}
	if !found {
		return Note{}, "", fmt.Errorf("%w: no available note with amount >= %d", ErrPoolExhausted, minAmount)
	}

	leaseID, err := p.generateLeaseIDLocked()
	if err != nil {
		return Note{}, "", err
	}

	delete(p.available, selected.ID)
	p.leases[leaseID] = &leaseRecord{
		leaseID:   leaseID,
		note:      selected,
		expiresAt: now.Add(ttl),
	}

	return selected.Clone(), leaseID, nil
}

// Release returns a reserved note back to the available pool if its lease is
// still active. Expired leases return ErrLeaseExpired without disturbing any
// subsequent reservation of the same note.
func (p *Pool) Release(leaseID string) error {
	if strings.TrimSpace(leaseID) == "" {
		return fmt.Errorf("%w: empty lease ID", ErrInvalidLease)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	p.reapExpiredLocked(p.now())

	if p.expiredLeases.contains(leaseID) {
		return fmt.Errorf("%w: %s", ErrLeaseExpired, leaseID)
	}

	rec, ok := p.leases[leaseID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrInvalidLease, leaseID)
	}

	delete(p.leases, leaseID)
	p.available[rec.note.ID] = rec.note
	return nil
}

// CommitSpend atomically marks the leased note as permanently spent and, if
// changeNote is non-nil, inserts the validated change note as available.
// All validation checks run before any state is mutated.
func (p *Pool) CommitSpend(leaseID string, changeNote *Note) error {
	if strings.TrimSpace(leaseID) == "" {
		return fmt.Errorf("%w: empty lease ID", ErrInvalidLease)
	}

	var change Note
	hasChange := changeNote != nil
	if hasChange {
		change = changeNote.Clone()
		if err := change.Validate(); err != nil {
			return err
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	p.reapExpiredLocked(p.now())

	if p.expiredLeases.contains(leaseID) {
		return fmt.Errorf("%w: %s", ErrLeaseExpired, leaseID)
	}

	rec, ok := p.leases[leaseID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrInvalidLease, leaseID)
	}

	if hasChange {
		if change.Amount >= rec.note.Amount {
			return fmt.Errorf("%w: change amount %d must be less than spent note amount %d", ErrInvalidNote, change.Amount, rec.note.Amount)
		}
		if _, exists := p.seenIDs[change.ID]; exists {
			return fmt.Errorf("%w: change note ID %q already exists", ErrDuplicateNote, change.ID)
		}
		if _, exists := p.seenNullifiers[string(change.Nullifier)]; exists {
			return fmt.Errorf("%w: change note nullifier already exists", ErrDuplicateNote)
		}
	}

	delete(p.leases, leaseID)
	p.spentCount++

	if hasChange {
		p.available[change.ID] = change
		p.seenIDs[change.ID] = struct{}{}
		p.seenNullifiers[string(change.Nullifier)] = struct{}{}
	}

	return nil
}

// ReapExpired transitions all expired leases back to available and returns the
// number of leases reaped.
func (p *Pool) ReapExpired() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.reapExpiredLocked(p.now())
}

func (p *Pool) reapExpiredLocked(now time.Time) int {
	if len(p.leases) == 0 {
		return 0
	}

	var expired []*leaseRecord
	for _, rec := range p.leases {
		if !now.Before(rec.expiresAt) {
			expired = append(expired, rec)
		}
	}
	if len(expired) == 0 {
		return 0
	}

	if len(expired) > 1 {
		sort.Slice(expired, func(i, j int) bool {
			if !expired[i].expiresAt.Equal(expired[j].expiresAt) {
				return expired[i].expiresAt.Before(expired[j].expiresAt)
			}
			return expired[i].leaseID < expired[j].leaseID
		})
	}

	for _, rec := range expired {
		delete(p.leases, rec.leaseID)
		p.available[rec.note.ID] = rec.note
		p.expiredLeases.add(rec.leaseID)
	}

	return len(expired)
}

// Stats reaps expired leases and returns a consistent snapshot of pool counts
// and balances. Balance sums saturate at MaxUint64 on overflow.
func (p *Pool) Stats() PoolStats {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.reapExpiredLocked(p.now())

	var stats PoolStats
	stats.AvailableCount = len(p.available)
	stats.ReservedCount = len(p.leases)
	stats.SpentCount = p.spentCount

	for _, note := range p.available {
		stats.AvailableBalance = saturatingAddUint64(stats.AvailableBalance, note.Amount)
	}
	for _, rec := range p.leases {
		stats.ReservedBalance = saturatingAddUint64(stats.ReservedBalance, rec.note.Amount)
	}

	return stats
}

// StartReaper spawns a background goroutine that periodically calls ReapExpired
// until ctx is cancelled. It is a no-op if ctx is nil, already done, or
// interval <= 0. Core pool correctness does not depend on StartReaper.
func (p *Pool) StartReaper(ctx context.Context, interval time.Duration) {
	if ctx == nil || interval <= 0 || ctx.Err() != nil {
		return
	}

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				p.ReapExpired()
			}
		}
	}()
}

func (p *Pool) generateLeaseIDLocked() (string, error) {
	var raw [leaseIDRandomBytes]byte
	for attempts := 0; attempts < 5; attempts++ {
		if _, err := rand.Read(raw[:]); err != nil {
			return "", fmt.Errorf("notepool: generate lease ID: %w", err)
		}
		id := leaseIDPrefix + hex.EncodeToString(raw[:])
		if _, active := p.leases[id]; !active && !p.expiredLeases.contains(id) {
			return id, nil
		}
	}
	return "", errors.New("notepool: failed to generate unique lease ID")
}

func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func saturatingAddUint64(a, b uint64) uint64 {
	sum, carry := bits.Add64(a, b, 0)
	if carry != 0 {
		return ^uint64(0)
	}
	return sum
}
