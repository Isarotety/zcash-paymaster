// Package mempool provides an independent zero-trust mempool simulator that
// validates extracted Zcash transactions, verifies all cryptographic proofs
// and signatures via pczt.CryptoEngine, and enforces global nullifier uniqueness.
package mempool

import (
	"bytes"
	"errors"
	"fmt"
	"sync"

	"zcash-paymaster/pkg/pczt"
)

// Sentinel errors returned by Simulator operations.
var (
	ErrNilEngine          = errors.New("mempool: nil crypto engine")
	ErrInvalidTransaction = errors.New("mempool: invalid transaction")
	ErrDoubleSpend        = errors.New("mempool: double spend detected")
	ErrDuplicateTx        = errors.New("mempool: duplicate transaction")
	ErrTxNotFound         = errors.New("mempool: transaction not found")
)

// Simulator is a thread-safe, zero-trust in-memory mempool that independently
// verifies every submitted FinalTransaction before accepting it and tracking
// its spent nullifiers.
type Simulator struct {
	engine pczt.CryptoEngine

	mu              sync.RWMutex
	txs             map[string]*pczt.FinalTransaction
	order           []string
	spentNullifiers map[string]string
}

// NewSimulator constructs a new Simulator backed by engine.
func NewSimulator(engine pczt.CryptoEngine) (*Simulator, error) {
	if engine == nil {
		return nil, ErrNilEngine
	}
	return &Simulator{
		engine:          engine,
		txs:             make(map[string]*pczt.FinalTransaction),
		order:           make([]string, 0),
		spentNullifiers: make(map[string]string),
	}, nil
}

// Submit independently validates tx (TxID, structure, sighash, ZIP 317 fee and
// multi-asset balances, every spend proof and authorization signature, and the
// transaction-wide binding signature) before atomically checking duplicate TxIDs
// and double-spent nullifiers and admitting tx into the mempool.
func (s *Simulator) Submit(tx *pczt.FinalTransaction) error {
	if tx == nil {
		return fmt.Errorf("%w: transaction is nil", ErrInvalidTransaction)
	}

	cloned := tx.Clone()

	computedID, err := s.engine.ComputeTxID(cloned)
	if err != nil {
		return fmt.Errorf("%w: compute tx_id: %w", ErrInvalidTransaction, err)
	}
	if cloned.TxID == "" || cloned.TxID != computedID {
		return fmt.Errorf("%w: tx_id mismatch: got %q, computed %q", ErrInvalidTransaction, cloned.TxID, computedID)
	}

	p := cloned.ToPCZT()
	if err := p.ValidateStructure(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidTransaction, err)
	}

	expectedSighash, err := s.engine.ComputeSighash(p)
	if err != nil {
		return fmt.Errorf("%w: compute sighash: %w", ErrInvalidTransaction, err)
	}
	if !bytes.Equal(expectedSighash, cloned.Sighash) {
		return fmt.Errorf("%w: %w: sighash mismatch", ErrInvalidTransaction, pczt.ErrInvalidSighash)
	}

	minFee := pczt.CalculateZIP317Fee(len(cloned.Actions))
	if err := pczt.ValidateBalances(p, minFee); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidTransaction, err)
	}

	for i, action := range p.Actions {
		if action.Spend == nil {
			continue
		}
		if err := s.engine.VerifyProof(cloned.Sighash, action, action.Spend.Proof); err != nil {
			return fmt.Errorf("%w: action %d proof: %w", ErrInvalidTransaction, i, err)
		}
		if err := s.engine.VerifySignature(action.Spend.OwnerPubKey, cloned.Sighash, action.Spend.Signature); err != nil {
			return fmt.Errorf("%w: action %d signature: %w", ErrInvalidTransaction, i, err)
		}
	}

	if err := s.engine.VerifyBindingSig(p); err != nil {
		return fmt.Errorf("%w: binding signature: %w", ErrInvalidTransaction, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.txs[cloned.TxID]; exists {
		return fmt.Errorf("%w: tx %s already accepted", ErrDuplicateTx, cloned.TxID)
	}

	for i, action := range cloned.Actions {
		if action.Spend == nil {
			continue
		}
		nfKey := string(action.Spend.Nullifier)
		if existingTxID, spent := s.spentNullifiers[nfKey]; spent {
			return fmt.Errorf("%w: action %d nullifier already spent by tx %s", ErrDoubleSpend, i, existingTxID)
		}
	}

	s.txs[cloned.TxID] = cloned
	s.order = append(s.order, cloned.TxID)
	for _, action := range cloned.Actions {
		if action.Spend == nil {
			continue
		}
		s.spentNullifiers[string(action.Spend.Nullifier)] = cloned.TxID
	}

	return nil
}

// Get returns a deep copy of the accepted transaction with the given txID, or
// ErrTxNotFound if it is not present in the mempool.
func (s *Simulator) Get(txID string) (*pczt.FinalTransaction, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	tx, ok := s.txs[txID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrTxNotFound, txID)
	}
	return tx.Clone(), nil
}

// HasNullifier reports whether nullifier has already been spent by an accepted
// transaction in the mempool.
func (s *Simulator) HasNullifier(nullifier []byte) bool {
	if len(nullifier) == 0 {
		return false
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	_, exists := s.spentNullifiers[string(nullifier)]
	return exists
}

// Count returns the total number of accepted transactions in the mempool.
func (s *Simulator) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return len(s.order)
}

// List returns deep copies of all accepted transactions in insertion order.
func (s *Simulator) List() []*pczt.FinalTransaction {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]*pczt.FinalTransaction, 0, len(s.order))
	for _, txID := range s.order {
		if tx, ok := s.txs[txID]; ok {
			out = append(out, tx.Clone())
		}
	}
	return out
}
