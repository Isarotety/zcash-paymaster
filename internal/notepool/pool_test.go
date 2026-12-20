package notepool_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zcash-paymaster/internal/notepool"
	"zcash-paymaster/pkg/pczt"
)

// fakeClock provides a thread-safe deterministic clock for zero-sleep TTL tests.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	return c.now
}

func makeZECNote(id string, nfSeed uint64, amount uint64) notepool.Note {
	nf := make([]byte, 32)
	binary.BigEndian.PutUint64(nf[0:8], nfSeed)
	copy(nf[8:], []byte("notepool-nf"))
	return notepool.Note{
		ID:          id,
		Nullifier:   nf,
		AssetID:     pczt.AssetZEC,
		Amount:      amount,
		OwnerPubKey: bytes.Repeat([]byte{0xab}, 32),
		Address:     "u1paymasterrelayer0001",
	}
}

// --- 1. Deterministic TTL Auto-Release ---

func TestDeterministicTTLAutoRelease(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	clk := newFakeClock(t0)

	pool, err := notepool.NewPool([]notepool.Note{
		makeZECNote("note-1", 1, 50_000),
	}, notepool.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}

	// Reserve at t0 with TTL = 30s.
	note, lease1, err := pool.Reserve(10_000, 30*time.Second)
	if err != nil {
		t.Fatalf("Reserve(1): %v", err)
	}
	if note.ID != "note-1" || lease1 == "" {
		t.Fatalf("unexpected reserve result: note=%+v lease=%q", note, lease1)
	}

	// At t0 + 29s: still reserved -> pool exhausted, ReapExpired == 0.
	clk.Advance(29 * time.Second)
	if reaped := pool.ReapExpired(); reaped != 0 {
		t.Fatalf("ReapExpired at t0+29s = %d, want 0", reaped)
	}
	if _, _, err := pool.Reserve(10_000, 30*time.Second); !errors.Is(err, notepool.ErrPoolExhausted) {
		t.Fatalf("Reserve at t0+29s: got %v, want ErrPoolExhausted", err)
	}
	st := pool.Stats()
	if st.AvailableCount != 0 || st.ReservedCount != 1 || st.SpentCount != 0 ||
		st.AvailableBalance != 0 || st.ReservedBalance != 50_000 {
		t.Fatalf("unexpected Stats at t0+29s: %+v", st)
	}

	// At exact t0 + 30s: auto-releases on Reserve without manual ReapExpired!
	clk.Advance(1 * time.Second)
	note2, lease2, err := pool.Reserve(10_000, 30*time.Second)
	if err != nil {
		t.Fatalf("Reserve at exact t0+30s failed: %v", err)
	}
	if note2.ID != "note-1" || lease2 == lease1 {
		t.Fatalf("expected re-reserved note-1 with new leaseID: note=%s lease1=%s lease2=%s", note2.ID, lease1, lease2)
	}

	// Verify explicit ReapExpired returns exact expired count across multiple TTLs.
	pool2, err := notepool.NewPool([]notepool.Note{
		makeZECNote("n1", 10, 10_000),
		makeZECNote("n2", 20, 20_000),
		makeZECNote("n3", 30, 30_000),
	}, notepool.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("NewPool(2): %v", err)
	}
	if _, _, err := pool2.Reserve(10_000, 10*time.Second); err != nil {
		t.Fatalf("Reserve n1: %v", err)
	}
	if _, _, err := pool2.Reserve(20_000, 20*time.Second); err != nil {
		t.Fatalf("Reserve n2: %v", err)
	}
	if _, _, err := pool2.Reserve(30_000, 60*time.Second); err != nil {
		t.Fatalf("Reserve n3: %v", err)
	}

	clk.Advance(20 * time.Second)
	if reaped := pool2.ReapExpired(); reaped != 2 {
		t.Fatalf("ReapExpired = %d, want 2", reaped)
	}
	st2 := pool2.Stats()
	if st2.AvailableCount != 2 || st2.ReservedCount != 1 || st2.AvailableBalance != 30_000 || st2.ReservedBalance != 30_000 {
		t.Fatalf("unexpected pool2 Stats after reap: %+v", st2)
	}
}

// --- 2. Stale / Waking Client (leaseID Protection — Griefing & Late-Client Attack) ---

func TestStaleAndWakingClientLeaseProtection(t *testing.T) {
	t0 := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)

	t.Run("late_client_A_cannot_release_or_spend_client_B_active_lease", func(t *testing.T) {
		clk := newFakeClock(t0)
		pool, err := notepool.NewPool([]notepool.Note{
			makeZECNote("note-1", 100, 50_000),
		}, notepool.WithClock(clk.Now))
		if err != nil {
			t.Fatalf("NewPool: %v", err)
		}

		// Client A reserves note-1 (TTL 30s).
		noteA, leaseA, err := pool.Reserve(10_000, 30*time.Second)
		if err != nil {
			t.Fatalf("Client A Reserve: %v", err)
		}
		if noteA.ID != "note-1" {
			t.Fatalf("Client A got %s, want note-1", noteA.ID)
		}

		// Advance clock by +31s so leaseA expires.
		clk.Advance(31 * time.Second)

		// Client B reserves note-1 and receives a distinct leaseB.
		noteB, leaseB, err := pool.Reserve(10_000, 30*time.Second)
		if err != nil {
			t.Fatalf("Client B Reserve: %v", err)
		}
		if noteB.ID != "note-1" {
			t.Fatalf("Client B got %s, want note-1", noteB.ID)
		}
		if leaseB == leaseA {
			t.Fatalf("leaseB must differ from expired leaseA (%s)", leaseA)
		}

		// Client A wakes up and tries Release(leaseA) -> MUST fail with ErrLeaseExpired and leave Client B undisturbed.
		if err := pool.Release(leaseA); !errors.Is(err, notepool.ErrLeaseExpired) {
			t.Fatalf("stale Client A Release(leaseA): got %v, want ErrLeaseExpired", err)
		}
		st := pool.Stats()
		if st.AvailableCount != 0 || st.ReservedCount != 1 {
			t.Fatalf("stale Release corrupted Client B's active lease: %+v", st)
		}

		// Client A tries CommitSpend(leaseA, changeA) -> MUST fail with ErrLeaseExpired, NOT spend note-1, NOT insert changeA.
		changeA := makeZECNote("change-from-A", 101, 40_000)
		if err := pool.CommitSpend(leaseA, &changeA); !errors.Is(err, notepool.ErrLeaseExpired) {
			t.Fatalf("stale Client A CommitSpend(leaseA): got %v, want ErrLeaseExpired", err)
		}
		st = pool.Stats()
		if st.AvailableCount != 0 || st.ReservedCount != 1 || st.SpentCount != 0 {
			t.Fatalf("stale CommitSpend mutated pool state: %+v", st)
		}

		// Client B's subsequent CommitSpend(leaseB, changeB) MUST succeed cleanly!
		changeB := makeZECNote("change-from-B", 102, 35_000)
		if err := pool.CommitSpend(leaseB, &changeB); err != nil {
			t.Fatalf("Client B CommitSpend(leaseB) failed: %v", err)
		}
		st = pool.Stats()
		if st.AvailableCount != 1 || st.ReservedCount != 0 || st.SpentCount != 1 || st.AvailableBalance != 35_000 {
			t.Fatalf("unexpected Stats after Client B commit: %+v", st)
		}
	})

	t.Run("late_client_A_waking_before_any_client_B_reserves", func(t *testing.T) {
		clk := newFakeClock(t0)
		pool, err := notepool.NewPool([]notepool.Note{
			makeZECNote("note-1", 200, 50_000),
		}, notepool.WithClock(clk.Now))
		if err != nil {
			t.Fatalf("NewPool: %v", err)
		}

		_, leaseA, err := pool.Reserve(10_000, 30*time.Second)
		if err != nil {
			t.Fatalf("Reserve: %v", err)
		}

		// Expire leaseA without calling Reserve or ReapExpired first.
		clk.Advance(30 * time.Second)

		changeA := makeZECNote("change-stale", 201, 40_000)
		if err := pool.CommitSpend(leaseA, &changeA); !errors.Is(err, notepool.ErrLeaseExpired) {
			t.Fatalf("CommitSpend on expired unreaped lease: got %v, want ErrLeaseExpired", err)
		}

		// note-1 MUST have returned to available, NOT spent, and changeA MUST NOT be present.
		st := pool.Stats()
		if st.AvailableCount != 1 || st.ReservedCount != 0 || st.SpentCount != 0 || st.AvailableBalance != 50_000 {
			t.Fatalf("unexpected Stats after expired CommitSpend: %+v", st)
		}
		n, _, err := pool.Reserve(50_000, 10*time.Second)
		if err != nil || n.ID != "note-1" {
			t.Fatalf("expected note-1 available again, got note=%+v err=%v", n, err)
		}
	})

	t.Run("double_release_release_after_commit_and_invalid_lease_ids", func(t *testing.T) {
		clk := newFakeClock(t0)
		pool, err := notepool.NewPool([]notepool.Note{
			makeZECNote("note-1", 300, 50_000),
		}, notepool.WithClock(clk.Now))
		if err != nil {
			t.Fatalf("NewPool: %v", err)
		}

		// Empty / whitespace / unknown lease IDs.
		for _, badID := range []string{"", "   ", "lease-does-not-exist"} {
			if err := pool.Release(badID); !errors.Is(err, notepool.ErrInvalidLease) {
				t.Fatalf("Release(%q): got %v, want ErrInvalidLease", badID, err)
			}
			if err := pool.CommitSpend(badID, nil); !errors.Is(err, notepool.ErrInvalidLease) {
				t.Fatalf("CommitSpend(%q): got %v, want ErrInvalidLease", badID, err)
			}
		}

		// Double release.
		_, lease1, err := pool.Reserve(10_000, 30*time.Second)
		if err != nil {
			t.Fatalf("Reserve(1): %v", err)
		}
		if err := pool.Release(lease1); err != nil {
			t.Fatalf("Release(1): %v", err)
		}
		if err := pool.Release(lease1); !errors.Is(err, notepool.ErrInvalidLease) {
			t.Fatalf("double Release: got %v, want ErrInvalidLease", err)
		}

		// Release after CommitSpend.
		_, lease2, err := pool.Reserve(10_000, 30*time.Second)
		if err != nil {
			t.Fatalf("Reserve(2): %v", err)
		}
		if err := pool.CommitSpend(lease2, nil); err != nil {
			t.Fatalf("CommitSpend: %v", err)
		}
		if err := pool.Release(lease2); !errors.Is(err, notepool.ErrInvalidLease) {
			t.Fatalf("Release after CommitSpend: got %v, want ErrInvalidLease", err)
		}
		if err := pool.CommitSpend(lease2, nil); !errors.Is(err, notepool.ErrInvalidLease) {
			t.Fatalf("double CommitSpend: got %v, want ErrInvalidLease", err)
		}
	})
}

// --- 3. Best-Fit Selection, Pool Exhaustion, Atomic CommitSpend, & Defensive Isolation ---

func TestBestFitSelectionExhaustionAndAtomicCommitSpend(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC))

	t.Run("best_fit_and_tie_break_by_ID_ascending", func(t *testing.T) {
		pool, err := notepool.NewPool([]notepool.Note{
			makeZECNote("note-large", 1, 100_000),
			makeZECNote("note-tie-b", 2, 25_000),
			makeZECNote("note-small", 3, 10_000),
			makeZECNote("note-tie-a", 4, 25_000),
		}, notepool.WithClock(clk.Now))
		if err != nil {
			t.Fatalf("NewPool: %v", err)
		}

		// Invalid Reserve arguments.
		if _, _, err := pool.Reserve(0, 10*time.Second); !errors.Is(err, notepool.ErrInvalidAmount) {
			t.Fatalf("minAmount=0: got %v, want ErrInvalidAmount", err)
		}
		if _, _, err := pool.Reserve(10_000, 0); !errors.Is(err, notepool.ErrInvalidTTL) {
			t.Fatalf("ttl=0: got %v, want ErrInvalidTTL", err)
		}
		if _, _, err := pool.Reserve(10_000, -5*time.Second); !errors.Is(err, notepool.ErrInvalidTTL) {
			t.Fatalf("ttl<0: got %v, want ErrInvalidTTL", err)
		}
		if _, _, err := pool.Reserve(100_001, 10*time.Second); !errors.Is(err, notepool.ErrPoolExhausted) {
			t.Fatalf("minAmount>max: got %v, want ErrPoolExhausted", err)
		}

		// Request 20_000 -> must skip 10_000, pick 25_000 with smallest ID ("note-tie-a").
		n1, _, err := pool.Reserve(20_000, 30*time.Second)
		if err != nil || n1.ID != "note-tie-a" {
			t.Fatalf("1st best-fit: got (%s, %v), want note-tie-a", n1.ID, err)
		}
		// Next request 20_000 -> picks "note-tie-b".
		n2, _, err := pool.Reserve(20_000, 30*time.Second)
		if err != nil || n2.ID != "note-tie-b" {
			t.Fatalf("2nd best-fit: got (%s, %v), want note-tie-b", n2.ID, err)
		}
		// Next request 20_000 -> picks "note-large".
		n3, _, err := pool.Reserve(20_000, 30*time.Second)
		if err != nil || n3.ID != "note-large" {
			t.Fatalf("3rd best-fit: got (%s, %v), want note-large", n3.ID, err)
		}
		// Next request 20_000 -> exhausted (only 10_000 left).
		if _, _, err := pool.Reserve(20_000, 30*time.Second); !errors.Is(err, notepool.ErrPoolExhausted) {
			t.Fatalf("4th request: got %v, want ErrPoolExhausted", err)
		}
		// Request 10_000 -> picks "note-small".
		n4, _, err := pool.Reserve(10_000, 30*time.Second)
		if err != nil || n4.ID != "note-small" {
			t.Fatalf("5th best-fit: got (%s, %v), want note-small", n4.ID, err)
		}
	})

	t.Run("atomic_rollback_on_invalid_CommitSpend_and_anti_double_spend", func(t *testing.T) {
		pool, err := notepool.NewPool([]notepool.Note{
			makeZECNote("note-avail", 10, 20_000),
			makeZECNote("note-spend", 11, 50_000),
		}, notepool.WithClock(clk.Now))
		if err != nil {
			t.Fatalf("NewPool: %v", err)
		}

		spentNote, leaseID, err := pool.Reserve(50_000, 30*time.Second)
		if err != nil || spentNote.ID != "note-spend" {
			t.Fatalf("Reserve: got (%s, %v)", spentNote.ID, err)
		}

		// Prepare invalid change notes that MUST fail atomically without disturbing the active lease.
		nonZEC := makeZECNote("chg-zsa", 50, 10_000)
		nonZEC.AssetID = "ZSA:USDC"

		zeroAmt := makeZECNote("chg-zero", 51, 10_000)
		zeroAmt.Amount = 0

		emptyAddr := makeZECNote("chg-addr", 52, 10_000)
		emptyAddr.Address = "   "

		emptyPub := makeZECNote("chg-pub", 53, 10_000)
		emptyPub.OwnerPubKey = nil

		emptyNF := makeZECNote("chg-nf", 54, 10_000)
		emptyNF.Nullifier = nil

		emptyID := makeZECNote("", 55, 10_000)

		equalAmt := makeZECNote("chg-eq", 56, 50_000)
		greaterAmt := makeZECNote("chg-gt", 57, 60_000)

		dupID := makeZECNote("note-avail", 58, 10_000)
		dupSelfID := makeZECNote("note-spend", 59, 10_000)
		dupNF := makeZECNote("chg-dupnf", 10, 10_000)     // matches note-avail nullifier
		dupSelfNF := makeZECNote("chg-selfnf", 11, 10_000) // matches note-spend nullifier

		badChanges := []struct {
			name    string
			change  notepool.Note
			wantErr error
		}{
			{"non_ZEC_asset", nonZEC, notepool.ErrInvalidNote},
			{"zero_amount", zeroAmt, notepool.ErrInvalidNote},
			{"empty_address", emptyAddr, notepool.ErrInvalidNote},
			{"empty_pubkey", emptyPub, notepool.ErrInvalidNote},
			{"empty_nullifier", emptyNF, notepool.ErrInvalidNote},
			{"empty_id", emptyID, notepool.ErrInvalidNote},
			{"change_eq_spent", equalAmt, notepool.ErrInvalidNote},
			{"change_gt_spent", greaterAmt, notepool.ErrInvalidNote},
			{"dup_available_id", dupID, notepool.ErrDuplicateNote},
			{"dup_reserved_id", dupSelfID, notepool.ErrDuplicateNote},
			{"dup_available_nullifier", dupNF, notepool.ErrDuplicateNote},
			{"dup_reserved_nullifier", dupSelfNF, notepool.ErrDuplicateNote},
		}

		for _, tc := range badChanges {
			t.Run("rollback_"+tc.name, func(t *testing.T) {
				chg := tc.change
				err := pool.CommitSpend(leaseID, &chg)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("got %v, want %v", err, tc.wantErr)
				}
				st := pool.Stats()
				if st.AvailableCount != 1 || st.ReservedCount != 1 || st.SpentCount != 0 {
					t.Fatalf("pool mutated after failed CommitSpend (%s): %+v", tc.name, st)
				}
			})
		}

		// Original lease MUST still be active -> valid CommitSpend with change succeeds!
		validChange := makeZECNote("note-change-1", 60, 35_000)
		if err := pool.CommitSpend(leaseID, &validChange); err != nil {
			t.Fatalf("valid CommitSpend after rollbacks failed: %v", err)
		}
		st := pool.Stats()
		if st.AvailableCount != 2 || st.ReservedCount != 0 || st.SpentCount != 1 || st.AvailableBalance != 55_000 {
			t.Fatalf("unexpected Stats after valid CommitSpend: %+v", st)
		}

		// Change note must be immediately reservable.
		gotChg, chgLease, err := pool.Reserve(35_000, 30*time.Second)
		if err != nil || gotChg.ID != "note-change-1" {
			t.Fatalf("expected immediate reservation of change note, got (%+v, %v)", gotChg, err)
		}
		// CommitSpend with nil changeNote marks spent without inserting change.
		if err := pool.CommitSpend(chgLease, nil); err != nil {
			t.Fatalf("CommitSpend(nil change): %v", err)
		}
		st = pool.Stats()
		if st.AvailableCount != 1 || st.ReservedCount != 0 || st.SpentCount != 2 {
			t.Fatalf("unexpected Stats after nil-change commit: %+v", st)
		}

		// Anti-double-spend: AddNote with previously spent ID or nullifier MUST fail with ErrDuplicateNote.
		if err := pool.AddNote(makeZECNote("note-spend", 999, 10_000)); !errors.Is(err, notepool.ErrDuplicateNote) {
			t.Fatalf("re-adding spent note ID: got %v, want ErrDuplicateNote", err)
		}
		if err := pool.AddNote(makeZECNote("fresh-id", 11, 10_000)); !errors.Is(err, notepool.ErrDuplicateNote) {
			t.Fatalf("re-adding spent nullifier: got %v, want ErrDuplicateNote", err)
		}
	})

	t.Run("NewPool_validation_and_Stats_saturating_overflow", func(t *testing.T) {
		// Invalid initial note fails NewPool.
		bad := makeZECNote("", 1, 100)
		if _, err := notepool.NewPool([]notepool.Note{bad}); !errors.Is(err, notepool.ErrInvalidNote) {
			t.Fatalf("NewPool invalid note: got %v, want ErrInvalidNote", err)
		}
		// Duplicate initial note fails NewPool.
		if _, err := notepool.NewPool([]notepool.Note{
			makeZECNote("dup", 1, 100),
			makeZECNote("dup", 2, 100),
		}); !errors.Is(err, notepool.ErrDuplicateNote) {
			t.Fatalf("NewPool dup ID: got %v, want ErrDuplicateNote", err)
		}
		if _, err := notepool.NewPool([]notepool.Note{
			makeZECNote("a", 1, 100),
			makeZECNote("b", 1, 100),
		}); !errors.Is(err, notepool.ErrDuplicateNote) {
			t.Fatalf("NewPool dup nullifier: got %v, want ErrDuplicateNote", err)
		}

		// Saturating balance overflow in Stats().
		pool, err := notepool.NewPool([]notepool.Note{
			makeZECNote("big-1", 1, math.MaxUint64-5),
			makeZECNote("big-2", 2, 10),
		}, nil, notepool.WithClock(nil)) // nil option & nil clock safely ignored
		if err != nil {
			t.Fatalf("NewPool big: %v", err)
		}
		if st := pool.Stats(); st.AvailableBalance != math.MaxUint64 {
			t.Fatalf("Stats AvailableBalance overflow = %d, want MaxUint64", st.AvailableBalance)
		}

		// StartReaper safe no-ops on nil ctx, cancelled ctx, or non-positive interval.
		pool.StartReaper(nil, time.Second)
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		pool.StartReaper(cancelled, time.Second)
		pool.StartReaper(context.Background(), 0)
		pool.StartReaper(context.Background(), -time.Second)
	})

	t.Run("defensive_slice_cloning_isolation", func(t *testing.T) {
		pool, err := notepool.NewPool(nil, notepool.WithClock(clk.Now))
		if err != nil {
			t.Fatalf("NewPool: %v", err)
		}

		// Mutate caller slices after AddNote.
		n := makeZECNote("iso-1", 700, 50_000)
		origNF0 := n.Nullifier[0]
		origPub0 := n.OwnerPubKey[0]
		if err := pool.AddNote(n); err != nil {
			t.Fatalf("AddNote: %v", err)
		}
		n.Nullifier[0] ^= 0xff
		n.OwnerPubKey[0] ^= 0xff

		// Reserve returns independent deep copy.
		got, leaseID, err := pool.Reserve(10_000, 30*time.Second)
		if err != nil {
			t.Fatalf("Reserve: %v", err)
		}
		if got.Nullifier[0] != origNF0 || got.OwnerPubKey[0] != origPub0 {
			t.Fatal("AddNote aliased caller byte slices")
		}
		got.Nullifier[0] ^= 0xff
		got.OwnerPubKey[0] ^= 0xff

		// Release and re-reserve: internal note must be untouched.
		if err := pool.Release(leaseID); err != nil {
			t.Fatalf("Release: %v", err)
		}
		got2, leaseID2, err := pool.Reserve(10_000, 30*time.Second)
		if err != nil {
			t.Fatalf("Reserve(2): %v", err)
		}
		if got2.Nullifier[0] != origNF0 || got2.OwnerPubKey[0] != origPub0 {
			t.Fatal("Reserve aliased internal byte slices")
		}

		// Mutate changeNote slices after CommitSpend.
		chg := makeZECNote("iso-chg", 701, 40_000)
		origChgNF0 := chg.Nullifier[0]
		origChgPub0 := chg.OwnerPubKey[0]
		if err := pool.CommitSpend(leaseID2, &chg); err != nil {
			t.Fatalf("CommitSpend: %v", err)
		}
		chg.Nullifier[0] ^= 0xff
		chg.OwnerPubKey[0] ^= 0xff

		gotChg, _, err := pool.Reserve(10_000, 30*time.Second)
		if err != nil {
			t.Fatalf("Reserve(change): %v", err)
		}
		if gotChg.Nullifier[0] != origChgNF0 || gotChg.OwnerPubKey[0] != origChgPub0 {
			t.Fatal("CommitSpend aliased changeNote byte slices")
		}
	})
}

// --- 4. High-Concurrency Race Stress Tests (-race) ---

func TestHighConcurrencyNoDoubleAllocationAndNoDoubleSpend(t *testing.T) {
	t.Run("64_goroutines_strict_zero_double_allocation_and_zero_spent_reuse", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC))

		const initialNotes = 8
		notes := make([]notepool.Note, initialNotes)
		for i := 0; i < initialNotes; i++ {
			notes[i] = makeZECNote(fmt.Sprintf("init-%d", i), uint64(i+1), 100_000)
		}
		pool, err := notepool.NewPool(notes, notepool.WithClock(clk.Now))
		if err != nil {
			t.Fatalf("NewPool: %v", err)
		}

		// Synchronized shadow ledger to mathematically verify mutual exclusion of every
		// active Note.ID and Nullifier and permanent immutability of spent notes.
		var (
			ledgerMu        sync.Mutex
			activeIDs       = make(map[string]int)
			activeNFs       = make(map[string]int)
			spentIDs        = make(map[string]struct{})
			spentNFs        = make(map[string]struct{})
			changeSeq       atomic.Uint64
			totalCommitted  atomic.Int64
			totalChangeMint atomic.Int64
		)

		const (
			workers    = 64
			iterations = 40
		)

		var wg sync.WaitGroup
		errCh := make(chan error, workers)

		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				for iter := 0; iter < iterations; iter++ {
					// Mix Stats and ReapExpired calls concurrently.
					if iter%7 == 0 {
						_ = pool.Stats()
						_ = pool.ReapExpired()
					}

					note, leaseID, err := pool.Reserve(10_000, 60*time.Second)
					if errors.Is(err, notepool.ErrPoolExhausted) {
						continue
					}
					if err != nil {
						errCh <- fmt.Errorf("w%d Reserve: %w", worker, err)
						return
					}

					nfKey := string(note.Nullifier)
					ledgerMu.Lock()
					if prev, held := activeIDs[note.ID]; held {
						ledgerMu.Unlock()
						errCh <- fmt.Errorf("DOUBLE ALLOCATION of note ID %s: held by w%d and w%d", note.ID, prev, worker)
						return
					}
					if prev, held := activeNFs[nfKey]; held {
						ledgerMu.Unlock()
						errCh <- fmt.Errorf("DOUBLE ALLOCATION of nullifier for %s: held by w%d and w%d", note.ID, prev, worker)
						return
					}
					if _, spent := spentIDs[note.ID]; spent {
						ledgerMu.Unlock()
						errCh <- fmt.Errorf("SPENT NOTE RE-RESERVED: %s", note.ID)
						return
					}
					if _, spent := spentNFs[nfKey]; spent {
						ledgerMu.Unlock()
						errCh <- fmt.Errorf("SPENT NULLIFIER RE-RESERVED for %s", note.ID)
						return
					}
					activeIDs[note.ID] = worker
					activeNFs[nfKey] = worker
					ledgerMu.Unlock()

					// Decide deterministically whether to Release or CommitSpend.
					if (worker+iter)%3 == 0 && note.Amount > 10_000 {
						// CommitSpend with a fresh unique change note.
						seq := changeSeq.Add(1)
						chg := makeZECNote(
							fmt.Sprintf("chg-%d", seq),
							1_000_000+seq,
							note.Amount-10_000,
						)
						ledgerMu.Lock()
						delete(activeIDs, note.ID)
						delete(activeNFs, nfKey)
						spentIDs[note.ID] = struct{}{}
						spentNFs[nfKey] = struct{}{}
						ledgerMu.Unlock()

						if err := pool.CommitSpend(leaseID, &chg); err != nil {
							errCh <- fmt.Errorf("w%d CommitSpend(%s): %w", worker, note.ID, err)
							return
						}
						totalCommitted.Add(1)
						totalChangeMint.Add(1)
					} else {
						ledgerMu.Lock()
						delete(activeIDs, note.ID)
						delete(activeNFs, nfKey)
						ledgerMu.Unlock()

						if err := pool.Release(leaseID); err != nil {
							errCh <- fmt.Errorf("w%d Release(%s): %w", worker, note.ID, err)
							return
						}
					}
				}
			}(w)
		}

		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}

		st := pool.Stats()
		expectedCreated := initialNotes + int(totalChangeMint.Load())
		if st.ReservedCount != 0 {
			t.Fatalf("expected 0 active leases after completion, got %d", st.ReservedCount)
		}
		if st.SpentCount != int(totalCommitted.Load()) {
			t.Fatalf("SpentCount = %d, want %d", st.SpentCount, totalCommitted.Load())
		}
		if st.AvailableCount+st.SpentCount != expectedCreated {
			t.Fatalf("note conservation violated: avail=%d + spent=%d != created=%d",
				st.AvailableCount, st.SpentCount, expectedCreated)
		}
	})

	t.Run("64_goroutines_concurrent_TTL_expiration_clock_advancement_no_double_spend", func(t *testing.T) {
		clk := newFakeClock(time.Date(2026, 4, 2, 0, 0, 0, 0, time.UTC))

		const initialNotes = 8
		notes := make([]notepool.Note, initialNotes)
		for i := 0; i < initialNotes; i++ {
			notes[i] = makeZECNote(fmt.Sprintf("ttl-init-%d", i), uint64(i+1), 200_000)
		}
		pool, err := notepool.NewPool(notes, notepool.WithClock(clk.Now))
		if err != nil {
			t.Fatalf("NewPool: %v", err)
		}

		var (
			spentMu         sync.Mutex
			committedIDs    = make(map[string]struct{})
			committedNFs    = make(map[string]struct{})
			changeSeq       atomic.Uint64
			totalChangeMint atomic.Int64
		)

		const (
			workers    = 64
			iterations = 35
		)

		var wg sync.WaitGroup
		errCh := make(chan error, workers)

		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				for iter := 0; iter < iterations; iter++ {
					// Periodically advance fake clock to trigger concurrent TTL expirations.
					if (worker+iter)%11 == 0 {
						clk.Advance(5 * time.Second)
					}
					if iter%5 == 0 {
						_ = pool.ReapExpired()
						_ = pool.Stats()
					}

					note, leaseID, err := pool.Reserve(10_000, 10*time.Second)
					if errors.Is(err, notepool.ErrPoolExhausted) {
						continue
					}
					if err != nil {
						errCh <- fmt.Errorf("w%d Reserve: %w", worker, err)
						return
					}

					// Advance clock mid-hold on some workers to force genuine late-client races.
					if (worker+iter)%4 == 0 {
						clk.Advance(12 * time.Second)
					}

					if (worker+iter)%2 == 0 {
						var chgPtr *notepool.Note
						if note.Amount > 10_000 {
							seq := changeSeq.Add(1)
							chg := makeZECNote(
								fmt.Sprintf("ttl-chg-%d", seq),
								2_000_000+seq,
								note.Amount-10_000,
							)
							chgPtr = &chg
						}
						err := pool.CommitSpend(leaseID, chgPtr)
						if err == nil {
							if chgPtr != nil {
								totalChangeMint.Add(1)
							}
							nfKey := string(note.Nullifier)
							spentMu.Lock()
							if _, dup := committedIDs[note.ID]; dup {
								spentMu.Unlock()
								errCh <- fmt.Errorf("DOUBLE SPEND of note ID %s", note.ID)
								return
							}
							if _, dup := committedNFs[nfKey]; dup {
								spentMu.Unlock()
								errCh <- fmt.Errorf("DOUBLE SPEND of nullifier for %s", note.ID)
								return
							}
							committedIDs[note.ID] = struct{}{}
							committedNFs[nfKey] = struct{}{}
							spentMu.Unlock()
						} else if !errors.Is(err, notepool.ErrLeaseExpired) {
							errCh <- fmt.Errorf("w%d unexpected CommitSpend error: %w", worker, err)
							return
						}
					} else {
						err := pool.Release(leaseID)
						if err != nil && !errors.Is(err, notepool.ErrLeaseExpired) {
							errCh <- fmt.Errorf("w%d unexpected Release error: %w", worker, err)
							return
						}
					}
				}
			}(w)
		}

		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}

		// Expire any remaining leases and verify full note conservation.
		clk.Advance(1 * time.Hour)
		_ = pool.ReapExpired()
		st := pool.Stats()
		expectedCreated := initialNotes + int(totalChangeMint.Load())
		if st.ReservedCount != 0 {
			t.Fatalf("expected 0 reserved notes after advancing clock, got %d", st.ReservedCount)
		}
		if st.SpentCount != len(committedIDs) {
			t.Fatalf("SpentCount = %d, want %d", st.SpentCount, len(committedIDs))
		}
		if st.AvailableCount+st.SpentCount != expectedCreated {
			t.Fatalf("note conservation violated: avail=%d + spent=%d != created=%d",
				st.AvailableCount, st.SpentCount, expectedCreated)
		}
	})
}
