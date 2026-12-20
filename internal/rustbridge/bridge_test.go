package rustbridge

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func locateReleaseBinary(t *testing.T) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "..", "rust-pczt-bridge", "target", "release", "rust-pczt-bridge"),
	}
	if envPath := os.Getenv("RUST_PCZT_BRIDGE_BIN"); envPath != "" {
		candidates = append([]string{envPath}, candidates...)
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return p
		}
	}
	t.Skip("rust-pczt-bridge release binary not built; run `make build-rust` to execute Rust bridge tests")
	return ""
}

func TestNewClientValidation(t *testing.T) {
	if _, err := NewClient("", time.Second); !errors.Is(err, ErrBridgeUnavailable) {
		t.Fatalf("expected ErrBridgeUnavailable for empty path, got %v", err)
	}
	if _, err := NewClient("/nonexistent/path/rust-pczt-bridge", time.Second); !errors.Is(err, ErrBridgeUnavailable) {
		t.Fatalf("expected ErrBridgeUnavailable for missing binary, got %v", err)
	}
}

func TestEndToEndRealLibrustzcashBridge(t *testing.T) {
	bin := locateReleaseBinary(t)
	client, err := NewClient(bin, 60*time.Second)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	ctx := context.Background()

	fixture, err := client.InitFixture(ctx, InitFixtureRequest{
		UserNoteValue:    100_000,
		RelayerNoteValue: 500_000,
	})
	if err != nil {
		t.Fatalf("InitFixture failed: %v", err)
	}

	created, err := client.UserCreate(ctx, UserCreateRequest{
		AnchorHex:           fixture.AnchorHex,
		UserFVKHex:          fixture.UserFVKHex,
		UserNote:            fixture.UserNote,
		RecipientAddressHex: fixture.RecipientAddressHex,
		RecipientAmount:     85_000,
		RelayerAddressHex:   fixture.RelayerAddressHex,
		RelayerPayment:      15_000,
	})
	if err != nil {
		t.Fatalf("UserCreate failed: %v", err)
	}
	if created.PCZTBytes == 0 {
		t.Fatalf("expected non-empty PCZT")
	}

	sponsored, err := client.RelayerSponsor(ctx, RelayerSponsorRequest{
		PCZTHex:           created.PCZTHex,
		AnchorHex:         fixture.AnchorHex,
		RelayerFVKHex:     fixture.RelayerFVKHex,
		RelayerAddressHex: fixture.RelayerAddressHex,
		RelayerNote:       fixture.RelayerNote,
		MinRelayerPayment: 15_000,
	})
	if err != nil {
		t.Fatalf("RelayerSponsor failed: %v", err)
	}
	if sponsored.ZIP317Fee != 15_000 || sponsored.RelayerChange != 485_000 {
		t.Fatalf("unexpected sponsorship economics: fee=%d change=%d", sponsored.ZIP317Fee, sponsored.RelayerChange)
	}

	signed, err := client.UserSign(ctx, UserSignRequest{
		SponsoredPCZTHex:        sponsored.PCZTHex,
		OriginalPCZTHex:         created.PCZTHex,
		UserSKHex:               fixture.UserSKHex,
		UserSpendIndex:          sponsored.UserSpendIndex,
		ExpectedRecipientHex:    fixture.RecipientAddressHex,
		ExpectedRecipientAmount: 85_000,
		ExpectedRelayerHex:      fixture.RelayerAddressHex,
		ExpectedRelayerPayment:  15_000,
	})
	if err != nil {
		t.Fatalf("UserSign failed: %v", err)
	}
	if !signed.UserSigned || signed.ProofBytes == 0 {
		t.Fatalf("expected user signed with non-zero Halo 2 proof, got %+v", signed)
	}

	finalized, err := client.RelayerFinalize(ctx, RelayerFinalizeRequest{
		PCZTHex:           signed.PCZTHex,
		SnapshotPCZTHex:   sponsored.SnapshotPCZTHex,
		RelayerSKHex:      fixture.RelayerSKHex,
		UserSpendIndex:    sponsored.UserSpendIndex,
		RelayerSpendIndex: sponsored.RelayerSpendIndex,
	})
	if err != nil {
		t.Fatalf("RelayerFinalize failed: %v", err)
	}
	if !finalized.Verified || finalized.TxID == "" || finalized.RawTxBytes < 1000 {
		t.Fatalf("unexpected finalized result: %+v", finalized)
	}

	tamper, err := client.TamperAttack(ctx, TamperAttackRequest{
		PCZTHex:  signed.PCZTHex,
		RawTxHex: finalized.RawTxHex,
	})
	if err != nil {
		t.Fatalf("TamperAttack failed: %v", err)
	}
	if !tamper.RawTxTampered || tamper.RawTxVerified == nil || *tamper.RawTxVerified {
		t.Fatalf("expected raw V5 tx tamper verification to return false, got %+v", tamper)
	}

	_, err = client.RelayerFinalize(ctx, RelayerFinalizeRequest{
		PCZTHex:           tamper.TamperedPCZTHex,
		SnapshotPCZTHex:   sponsored.SnapshotPCZTHex,
		RelayerSKHex:      fixture.RelayerSKHex,
		UserSpendIndex:    sponsored.UserSpendIndex,
		RelayerSpendIndex: sponsored.RelayerSpendIndex,
	})
	if !errors.Is(err, ErrTamperedPCZT) {
		t.Fatalf("expected ErrTamperedPCZT for tampered PCZT, got %v", err)
	}
}
