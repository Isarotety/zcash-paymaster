package pczt

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"sort"
)

const (
	// ZIP317MarginalFee is the per-logical-action fee in zatoshi defined by ZIP 317.
	ZIP317MarginalFee uint64 = 5_000

	// ZIP317GraceActions is the minimum billable logical action count defined by ZIP 317.
	ZIP317GraceActions = 2

	// DefaultMinFee is the default minimum ZEC transaction fee (2 * 5,000 zatoshi).
	DefaultMinFee uint64 = 10_000
)

// ErrAmountOverflow is returned when summing spend or output amounts overflows uint64.
var ErrAmountOverflow = errors.New("pczt: amount arithmetic overflow")

// AssetBalance aggregates the total spend and output amounts for a single AssetID.
type AssetBalance struct {
	AssetID      AssetID
	TotalSpends  uint64
	TotalOutputs uint64
}

// CalculateZIP317Fee computes the ZIP 317 minimum fee in zatoshi for actionCount
// logical actions: max(ZIP317GraceActions, actionCount) * ZIP317MarginalFee.
// On uint64 multiplication overflow, it saturates at math.MaxUint64.
func CalculateZIP317Fee(actionCount int) uint64 {
	effective := ZIP317GraceActions
	if actionCount > effective {
		effective = actionCount
	}
	hi, lo := bits.Mul64(uint64(effective), ZIP317MarginalFee)
	if hi != 0 {
		return math.MaxUint64
	}
	return lo
}

// ComputeAssetBalances validates structural spend/output integrity and unique nullifiers,
// then computes overflow-safe total spends and outputs per AssetID.
// The returned slice is deterministically sorted by AssetID ascending.
func ComputeAssetBalances(p *PCZT) ([]AssetBalance, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: pczt is nil", ErrInvalidTransaction)
	}
	if len(p.Actions) == 0 {
		return nil, ErrNoActions
	}
	if p.SpendCount() == 0 {
		return nil, ErrNoSpends
	}

	seenNullifiers := make(map[string]struct{})
	byAsset := make(map[AssetID]AssetBalance)

	for i, a := range p.Actions {
		if err := a.ValidateStructure(); err != nil {
			return nil, fmt.Errorf("action %d: %w", i, err)
		}
		if a.Spend != nil {
			nfKey := string(a.Spend.Nullifier)
			if _, exists := seenNullifiers[nfKey]; exists {
				return nil, fmt.Errorf("%w: duplicate nullifier in action %d", ErrDuplicateNullifier, i)
			}
			seenNullifiers[nfKey] = struct{}{}

			bal := byAsset[a.Spend.AssetID]
			bal.AssetID = a.Spend.AssetID
			sum, carry := bits.Add64(bal.TotalSpends, a.Spend.Amount, 0)
			if carry != 0 {
				return nil, fmt.Errorf("%w: spend sum overflow for asset %s", ErrAmountOverflow, a.Spend.AssetID)
			}
			bal.TotalSpends = sum
			byAsset[a.Spend.AssetID] = bal
		}
		if a.Output != nil {
			bal := byAsset[a.Output.AssetID]
			bal.AssetID = a.Output.AssetID
			sum, carry := bits.Add64(bal.TotalOutputs, a.Output.Amount, 0)
			if carry != 0 {
				return nil, fmt.Errorf("%w: output sum overflow for asset %s", ErrAmountOverflow, a.Output.AssetID)
			}
			bal.TotalOutputs = sum
			byAsset[a.Output.AssetID] = bal
		}
	}

	result := make([]AssetBalance, 0, len(byAsset))
	for _, bal := range byAsset {
		result = append(result, bal)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].AssetID < result[j].AssetID
	})
	return result, nil
}

// ValidateBalances verifies complete multi-asset value balance for a PCZT:
//   - Every non-ZEC asset (ZSA) must satisfy TotalSpends == TotalOutputs.
//   - Native ZEC must satisfy TotalSpends >= TotalOutputs, with actualFee = TotalSpends - TotalOutputs.
//   - When IO is frozen or p.Fee > 0, actualFee must strictly equal p.Fee.
//   - actualFee must be >= minFee.
func ValidateBalances(p *PCZT, minFee uint64) error {
	balances, err := ComputeAssetBalances(p)
	if err != nil {
		return err
	}

	var zecSpends, zecOutputs uint64
	for _, bal := range balances {
		if !bal.AssetID.IsNativeZEC() {
			if bal.TotalSpends != bal.TotalOutputs {
				return fmt.Errorf(
					"%w: asset %s spends (%d) != outputs (%d)",
					ErrBalanceMismatch,
					bal.AssetID,
					bal.TotalSpends,
					bal.TotalOutputs,
				)
			}
			continue
		}
		zecSpends = bal.TotalSpends
		zecOutputs = bal.TotalOutputs
	}

	actualFee, borrow := bits.Sub64(zecSpends, zecOutputs, 0)
	if borrow != 0 {
		return fmt.Errorf(
			"%w: ZEC outputs (%d) exceed spends (%d)",
			ErrBalanceMismatch,
			zecOutputs,
			zecSpends,
		)
	}

	if p.State.IsIOFrozen() || p.Fee > 0 {
		if actualFee != p.Fee {
			return fmt.Errorf(
				"%w: ZEC net value (%d) != declared fee (%d)",
				ErrBalanceMismatch,
				actualFee,
				p.Fee,
			)
		}
	}

	if actualFee < minFee {
		return fmt.Errorf(
			"%w: actual ZEC fee (%d) < minimum required (%d)",
			ErrInsufficientFee,
			actualFee,
			minFee,
		)
	}

	return nil
}

// ValidateZSABalances validates pre-sponsor PCZT asset balances:
//   - All actions must be structurally valid with unique nullifiers and overflow-safe sums.
//   - Every non-ZEC asset (ZSA) must satisfy TotalSpends == TotalOutputs.
//   - If native ZEC actions are present, TotalOutputs must not exceed TotalSpends.
func ValidateZSABalances(p *PCZT) error {
	balances, err := ComputeAssetBalances(p)
	if err != nil {
		return err
	}

	for _, bal := range balances {
		if !bal.AssetID.IsNativeZEC() {
			if bal.TotalSpends != bal.TotalOutputs {
				return fmt.Errorf(
					"%w: asset %s spends (%d) != outputs (%d)",
					ErrBalanceMismatch,
					bal.AssetID,
					bal.TotalSpends,
					bal.TotalOutputs,
				)
			}
			continue
		}
		if _, borrow := bits.Sub64(bal.TotalSpends, bal.TotalOutputs, 0); borrow != 0 {
			return fmt.Errorf(
				"%w: ZEC outputs (%d) exceed spends (%d)",
				ErrBalanceMismatch,
				bal.TotalOutputs,
				bal.TotalSpends,
			)
		}
	}

	return nil
}
