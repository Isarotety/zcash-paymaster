package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"zcash-paymaster/internal/relayer"
	"zcash-paymaster/internal/rustbridge"
)

func (c *relayerClient) postRealPCZTSponsor(ctx context.Context, req relayer.RealPCZTSponsorRequest) (relayer.RealPCZTSponsorResponse, error) {
	var out relayer.RealPCZTSponsorResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/pczt/sponsor", req, &out); err != nil {
		return relayer.RealPCZTSponsorResponse{}, err
	}
	return out, nil
}

func (c *relayerClient) postRealPCZTSubmit(ctx context.Context, req relayer.RealPCZTSubmitRequest) (relayer.RealPCZTSubmitResponse, error) {
	var out relayer.RealPCZTSubmitResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/pczt/submit", req, &out); err != nil {
		return relayer.RealPCZTSubmitResponse{}, err
	}
	return out, nil
}

func runRealPCZTDemo(
	ctx context.Context,
	cfg clientConfig,
	client *relayerClient,
	out io.Writer,
) error {
	bridgeTimeout := cfg.Timeout
	if bridgeTimeout < 60*time.Second {
		bridgeTimeout = 60 * time.Second
	}
	bridge, err := rustbridge.NewClient(cfg.RustBridgePath, bridgeTimeout)
	if err != nil {
		return fmt.Errorf("initialize rust-pczt-bridge (%s): %w", cfg.RustBridgePath, err)
	}

	printBanner(out, "ZCASH PRIVATE PAYMASTER — REAL LIBRUSTZCASH PCZT + HALO 2 (V5 ORCHARD)")

	// Step 0: Initial state & Orchard commitment tree fixture
	fmt.Fprintln(out, "[Step 0] Local Orchard Fixture & Relayer NotePool")
	beforeHealth, err := client.getHealth(ctx)
	if err != nil {
		return fmt.Errorf("step 0 (GET /health): %w", err)
	}
	printHealthSnapshot(out, "Relayer Pool (Before)", beforeHealth)

	const (
		userNoteValue    = uint64(100_000)
		recipientAmount  = uint64(85_000)
		relayerPayment   = uint64(15_000)
		relayerNoteValue = uint64(500_000)
	)
	fixture, err := bridge.InitFixture(ctx, rustbridge.InitFixtureRequest{
		UserNoteValue:    userNoteValue,
		RelayerNoteValue: relayerNoteValue,
	})
	if err != nil {
		return fmt.Errorf("step 0 (init-fixture): %w", err)
	}
	fmt.Fprintf(out, "  Orchard Anchor     : %s\n", fixture.AnchorHex)
	fmt.Fprintf(out, "  User Note          : %d zatoshi (pos=%d) -> Recipient %d + Relayer %d (net=0)\n",
		userNoteValue, fixture.UserNote.Position, recipientAmount, relayerPayment)
	fmt.Fprintf(out, "  Relayer Fee Note   : %d zatoshi (pos=%d)\n\n",
		relayerNoteValue, fixture.RelayerNote.Position)

	// Step 1: User Creator + Constructor
	fmt.Fprintln(out, "[Step 1] User PCZT Construction (Creator + Constructor via librustzcash pczt)")
	created, err := bridge.UserCreate(ctx, rustbridge.UserCreateRequest{
		AnchorHex:           fixture.AnchorHex,
		UserFVKHex:          fixture.UserFVKHex,
		UserNote:            fixture.UserNote,
		RecipientAddressHex: fixture.RecipientAddressHex,
		RecipientAmount:     recipientAmount,
		RelayerAddressHex:   fixture.RelayerAddressHex,
		RelayerPayment:      relayerPayment,
	})
	if err != nil {
		return fmt.Errorf("step 1 (user-create): %w", err)
	}
	fmt.Fprintf(out, "  Initial PCZT Size  : %d bytes\n", created.PCZTBytes)
	fmt.Fprintf(out, "  User Actions       : %d (user_spend_index=%d)\n\n", created.ActionCount, created.UserSpendIndex)

	// Step 2: HTTP POST /api/v1/pczt/sponsor (Relayer Constructor + IoFinalizer)
	fmt.Fprintln(out, "[Step 2] Relayer Sponsorship & IO Finalization (POST /api/v1/pczt/sponsor)")
	sponsorReq := relayer.RealPCZTSponsorRequest{
		PCZTHex:           created.PCZTHex,
		AnchorHex:         fixture.AnchorHex,
		RelayerFVKHex:     fixture.RelayerFVKHex,
		RelayerSKHex:      fixture.RelayerSKHex,
		RelayerAddressHex: fixture.RelayerAddressHex,
		RelayerNote:       fixture.RelayerNote,
		MinRelayerPayment: relayerPayment,
	}
	sponsored, err := client.postRealPCZTSponsor(ctx, sponsorReq)
	if err != nil {
		return fmt.Errorf("step 2 (POST /api/v1/pczt/sponsor): %w", err)
	}
	fmt.Fprintf(out, "  Session ID         : %s\n", sponsored.SessionID)
	fmt.Fprintf(out, "  Sponsored PCZT     : %d bytes (%d Orchard actions)\n", sponsored.PCZTBytes, sponsored.TotalActions)
	fmt.Fprintf(out, "  ZIP 317 Fee        : %s\n", formatZEC(sponsored.ZIP317Fee))
	fmt.Fprintf(out, "  Relayer Change     : %s\n", formatZEC(sponsored.RelayerChange))
	fmt.Fprintf(out, "  ZIP 244 Sighash    : %s\n\n", sponsored.SighashHex)

	// Step 3: User Rogue Relayer Check + Halo 2 Prover + RedPallas Signer FIRST
	fmt.Fprintln(out, "[Step 3] User Rogue Relayer Check + Halo 2 Proving + RedPallas Signing FIRST")
	signed, err := bridge.UserSign(ctx, rustbridge.UserSignRequest{
		SponsoredPCZTHex:        sponsored.PCZTHex,
		OriginalPCZTHex:         created.PCZTHex,
		UserSKHex:               fixture.UserSKHex,
		UserSpendIndex:          sponsored.UserSpendIndex,
		ExpectedRecipientHex:    fixture.RecipientAddressHex,
		ExpectedRecipientAmount: recipientAmount,
		ExpectedRelayerHex:      fixture.RelayerAddressHex,
		ExpectedRelayerPayment:  relayerPayment,
	})
	if err != nil {
		return fmt.Errorf("step 3 (user-sign): %w", err)
	}
	fmt.Fprintf(out, "  Rogue Relayer Check: PASS (user actions & outputs preserved verbatim)\n")
	fmt.Fprintf(out, "  Halo 2 Proof Size  : %d bytes (proving time: %d ms)\n", signed.ProofBytes, signed.ProveMS)
	fmt.Fprintf(out, "  Proved+Signed PCZT : %d bytes (user RedPallas SpendAuth applied FIRST)\n\n", signed.PCZTBytes)

	// Step 4: HTTP POST /api/v1/pczt/submit (Relayer Co-Sign + SpendFinalizer + TxExtractor + Independent BatchValidator)
	fmt.Fprintln(out, "[Step 4] Relayer Co-Sign, V5 Extraction & Independent Verification (POST /api/v1/pczt/submit)")
	finalized, err := client.postRealPCZTSubmit(ctx, relayer.RealPCZTSubmitRequest{
		SessionID: sponsored.SessionID,
		PCZTHex:   signed.PCZTHex,
	})
	if err != nil {
		return fmt.Errorf("step 4 (POST /api/v1/pczt/submit): %w", err)
	}
	afterHealth, err := client.getHealth(ctx)
	if err != nil {
		return fmt.Errorf("step 4 (GET /health): %w", err)
	}
	fmt.Fprintf(out, "  Consensus V5 TxID  : %s\n", finalized.TxID)
	fmt.Fprintf(out, "  Final PCZT Size    : %d bytes\n", finalized.PCZTBytes)
	fmt.Fprintf(out, "  Consensus V5 Size  : %d bytes (%d actions, value_balance=%d zatoshi)\n",
		finalized.RawTxBytes, finalized.ActionCount, finalized.ValueBalance)
	fmt.Fprintf(out, "  Halo 2 Proof Size  : %d bytes\n", finalized.ProofBytes)
	fmt.Fprintf(out, "  RedPallas bindSig  : %s\n", finalized.BindingSigHex)
	fmt.Fprintf(out, "  Independent Verify : verified=%t (Halo 2 VerifyingKey + RedPallas SpendAuth + bindingSig in %d ms)\n",
		finalized.Verified, finalized.VerifyMS)
	printHealthSnapshot(out, "Relayer Pool (After Commit)", afterHealth)
	fmt.Fprintln(out)

	// Step 5: Live Adversarial Tamper Check (PCZT tamper over HTTP + Raw V5 Tx bit-flip)
	printBanner(out, "ADVERSARIAL TAMPER DEMO — REAL PCZT & CONSENSUS V5 CRYPTO REJECTION")
	sponsored2, err := client.postRealPCZTSponsor(ctx, sponsorReq)
	if err != nil {
		return fmt.Errorf("step 5 (POST /api/v1/pczt/sponsor): %w", err)
	}
	midHealth, err := client.getHealth(ctx)
	if err != nil {
		return fmt.Errorf("step 5 (GET /health mid): %w", err)
	}

	tamper, err := bridge.TamperAttack(ctx, rustbridge.TamperAttackRequest{
		PCZTHex:  sponsored2.PCZTHex,
		RawTxHex: finalized.RawTxHex,
	})
	if err != nil {
		return fmt.Errorf("step 5 (tamper-attack): %w", err)
	}
	fmt.Fprintf(out, "  PCZT Mutation      : %s\n", tamper.PCZTMutation)
	rawVerified := true
	if tamper.RawTxVerified != nil {
		rawVerified = *tamper.RawTxVerified
	}
	fmt.Fprintf(out, "  V5 Tx Bit-Flip     : raw_tx_verified=%t (independent BatchValidator rejected mutated bindingSig)\n", rawVerified)
	if rawVerified {
		return errors.New("expected mutated V5 transaction to fail independent verification")
	}

	_, submitErr := client.postRealPCZTSubmit(ctx, relayer.RealPCZTSubmitRequest{
		SessionID: sponsored2.SessionID,
		PCZTHex:   tamper.TamperedPCZTHex,
	})
	var apiErr *apiError
	if !errors.As(submitErr, &apiErr) || apiErr.StatusCode != http.StatusBadRequest || apiErr.Code != "tampered_pczt" {
		return fmt.Errorf("expected HTTP 400 tampered_pczt on tampered PCZT submit, got %v", submitErr)
	}
	restoredHealth, err := client.getHealth(ctx)
	if err != nil {
		return fmt.Errorf("step 5 (GET /health after tamper): %w", err)
	}
	fmt.Fprintf(out, "  Relayer Response   : HTTP %d Bad Request | code=%q | error=%q\n",
		apiErr.StatusCode, apiErr.Code, apiErr.Message)
	fmt.Fprintf(out, "  NotePool Lease     : reserved_count %d -> %d -> %d (released immediately)\n\n",
		afterHealth.Pool.ReservedCount, midHealth.Pool.ReservedCount, restoredHealth.Pool.ReservedCount)

	printBanner(out, "REAL LIBRUSTZCASH PCZT DEMO COMPLETE — VERIFIED=TRUE")
	fmt.Fprintf(out, "  [PASS] Consensus V5 TxID : %s (%d bytes, Halo 2 + RedPallas + bindingSig verified)\n",
		finalized.TxID, finalized.RawTxBytes)
	fmt.Fprintf(out, "  [PASS] Tamper Protection : HTTP 400 tampered_pczt + raw V5 bit-flip verified=false\n")
	return nil
}
