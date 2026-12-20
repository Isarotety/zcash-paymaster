# Security Model & Threat Analysis

This document specifies the threat model, trust boundaries, data visibility, and known limitations of `zcash-paymaster`. Every mitigation listed below is backed by automated tests in this repository.

## 1. Threat Model & Verified Mitigations

| Threat / Attack Vector | Protocol Defense | Verifying Test |
|---|---|---|
| Post-`IOFinalized` structural tampering (client mutates recipient address, fee split, amounts, or `expiry_height` after `/sponsor`) | `PCZT` forbids structural changes once in `StateIOFinalized` (`ErrIOAlreadyFinalized`). On `/submit`, the relayer checks `snapshot.StructuralEqual(incoming)`, rejects any mismatch with `HTTP 400 tampered_pczt`, and immediately releases the leased ZEC note. Canonical binary `ComputeSighash` (domain tag `ZCASH-PAYMASTER-SIGHASH-V1`, `uint32` length-prefixing) invalidates proofs, signatures, and `BindingSig` on any 1-bit change. | `TestPostIOFinalizedImmutability` (`pkg/pczt`), `TestInvariant1OneBitStructuralMutationBreaksAllVerifications` (`pkg/pczt`), `TestTamperingAndAntiFraudAttacksReleaseLease` (`internal/relayer`) |
| Forged `sighash` or pre-populated `BindingSig` / relayer witness in `/submit` JSON | The relayer never trusts the JSON `sighash` field. It independently recomputes `engine.ComputeSighash(incoming)` and compares against `session.expectedSighash`. Pre-attached `BindingSig` or witness bytes on relayer spends fail with `HTTP 400 tampered_pczt`, and `ExtractTransaction` re-verifies all proofs, signatures, and `BindingSig`. | `TestTamperingAndAntiFraudAttacksReleaseLease` (`internal/relayer`), `TestBindingSigAndExtractAdversarialTampering` (`pkg/pczt`) |
| Rogue relayer tampering during `/sponsor` (8 vectors: recipient swap, balanced recipient-to-relayer fee theft, client spend/nullifier mutation, injected ZSA spend/output pair, altered `expiry_height`, altered `fee`, pre-attached `BindingSig`, pre-attached relayer witness) | Before running `Prover` or `Signer`, the client executes `verifySponsoredPCZT`: verifies every original client action byte-for-byte, restricts relayer-appended actions strictly to native `ZEC` with empty witnesses, checks `Fee == quote.ZECFee`, validates ZIP 317 balances, and recomputes canonical `Sighash`. On any mismatch, the client aborts without calling `/submit`. | `TestClientDefendsAgainstRogueRelayer` (`cmd/client`) |
| Griefing via abandoned `/sponsor` sessions to drain the relayer ZEC note pool | Anti-griefing signature ordering forces the client to prove and sign first (`StatePartiallySigned`); unsigned submissions return `HTTP 400 client_not_signed` and release the lease. Abandoned reservations expire deterministically after `--lease-ttl` (default `30s`) via lazy expiry and a background reaper. | `TestGriefingAttackAndDeterministicTTLExpiry` (`internal/relayer`), `TestDeterministicTTLAutoRelease` (`internal/notepool`) |
| Stale or waking client submitting after TTL expiration to corrupt or spend a re-leased ZEC note | Every reservation carries a unique random `leaseID`. After TTL expiry, the note is re-leased under a new `leaseID`; late callers receive `ErrLeaseExpired` / `HTTP 410 session_expired` without affecting the active borrower or committed change note. | `TestStaleAndWakingClientLeaseProtection` (`internal/notepool`), `TestGriefingAttackAndDeterministicTTLExpiry` (`internal/relayer`) |
| Concurrent note pool races & duplicate `/sponsor` / `/submit` requests | `notepool.Pool` serializes best-fit note selection and atomic `CommitSpend` under a mutex; `/submit` enforces single-flight session locks (`409 session_in_flight`, `409 session_already_submitted`). A 48-goroutine mixed traffic chaos test verifies exact ZEC conservation (`1,200,000 == 550,000 + 650,000` zatoshi, `reserved_count == 0`). | `TestHighConcurrencyNoDoubleAllocationAndNoDoubleSpend` (`internal/notepool`), `TestReplayAndConcurrencyAttacks` (`internal/relayer`), `TestE2EChaosMixedTrafficAndZECConservation` (`internal/relayer`) |
| Client or relayer nullifier double-spend | The independent zero-trust `mempool.Simulator` tracks all spent nullifiers globally and rejects duplicates (`HTTP 409 double_spend`) including under concurrent races. The relayer calls `notepool.CommitSpend` only after mempool acceptance and releases the ZEC lease on rejection. | `TestDoubleSpendMempoolRejectionReleasesLease` (`internal/relayer`), `TestSimulatorDoubleSpendAndDuplicateTxProtection` (`internal/mempool`), `TestSimulatorConcurrencyAndDoubleSpendRace` (`internal/mempool`) |
| Single-use `quote_id` replay & concurrent quote racing | `QuoteManager` enforces a two-phase `inFlight -> used` atomic lock per `quote_id` and records consumed IDs in a bounded ring. Racing 20 goroutines against a single `quote_id` permits 1 sponsorship and rejects 19 with `HTTP 409 quote_used`. | `TestReplayAndConcurrencyAttacks` (`internal/relayer`), `TestQuoteAndPaymentValidationEdgeCases` (`internal/relayer`) |
| `uint64` balance wraparound, ZIP 317 fee underpayment, and quote rate overflow | `pkg/pczt/validator.go` uses `math/bits.Add64` and `bits.Sub64` (`ErrAmountOverflow`) to enforce `sum(Spends) == sum(Outputs)` for every non-ZEC asset and `sum(ZEC Spends) - sum(ZEC Outputs) == fee >= CalculateZIP317Fee(actions)`. `Rate.ConvertCeil` uses exact 128-bit `bits.Mul64` / `bits.Div64` ceiling arithmetic. | `TestValidatorOverflowAndBalanceEnforcement` (`pkg/pczt`), `TestCalculateZIP317Fee` (`pkg/pczt`), `TestQuoteAndPaymentValidationEdgeCases` (`internal/relayer`) |
| Memory exhaustion (OOM) on quotes/sessions, oversized bodies (`> 1 MiB`), and `null` / malformed JSON | Active quotes are capped at `10,000` (`HTTP 429 too_many_quotes`); expired and used quotes/sessions evict into O(1) bounded rings (`4,096` entries). HTTP handlers cap request bodies at `1 MiB` (`http.MaxBytesReader` -> `413`), reject `null`, unknown fields, and trailing tokens with zero `500` responses or panics. | `TestMemoryEvictionAfterTTLQuotesAndSessions` (`internal/relayer`), `TestDoSGarbageAndExtremeInputsZero500ZeroPanics` (`internal/relayer`), `TestHTTPHygieneAndInternalErrorSanitization` (`internal/relayer`), `TestUntrustedJSONValidateStructureAdversarial` (`pkg/pczt`) |
| Untrusted PCZT parsing crashes & sighash serialization collisions | `ValidateStructure` validates all untrusted JSON-decoded PCZTs; length-prefixed binary `ComputeSighash` eliminates delimiter collisions and JSON key-order variance. Verified across `~900,000` Go fuzz executions with `0` panics or determinism failures. | `FuzzPCZTJSONAndValidateStructure` (`pkg/pczt`), `FuzzSighashCanonicalDeterminism` (`pkg/pczt`), `TestCanonicalSighashDeterminismInvarianceAndCollisionResistance` (`pkg/pczt`) |
| Zero-trust mempool bypass (forged proofs, wrong keys, invalid `BindingSig`) | `mempool.Simulator` never trusts the relayer; it independently validates structure, ZIP 317 fee, multi-asset balances, canonical sighash, every spend proof and Ed25519 signature, and the 96-byte `BindingSig` before accepting a `FinalTransaction`. | `TestSimulatorZeroTrustValidation` (`internal/mempool`), `TestRealEd25519SignaturesAndActionProofs` (`pkg/pczt`) |
| Private key exposure in logs or raw internal error leaks over HTTP | `cmd/relayer` logs only public metadata (`pubkey_len`, `relayer_address`, pool counters) and never logs `RelayerPrivKey`. `internal/relayer/handler.go` maps errors to static messages and stable error codes without exposing raw `err.Error()`. Zero `crypto/ed25519` imports exist outside `pkg/pczt`. | `TestRunLifecycleLiveHealthLoggingNoPrivateKeyLeakageAndCleanShutdown` (`cmd/relayer`), `TestHTTPHygieneAndInternalErrorSanitization` (`internal/relayer`) |

---

## 2. Trust Boundaries & Privacy Model

### What Zcash Protocol Rules Define

- **ZIP 374 (PCZT):** Multi-party transaction construction split into seven roles (`Creator`, `Constructor`, `IOFinalizer`, `Prover`, `Signer`, `Combiner`, `Extractor`), allowing separate parties to supply inputs, fees, proofs, and signatures for one atomic transaction.
- **ZIP 226 / ZIP 227 (Zcash Shielded Assets):** Native multi-asset shielded notes and per-asset zero-sum value balance rules alongside native ZEC.
- **ZIP 317 (Proportional Transfer Fee Mechanism):** Deterministic minimum network fee in native ZEC equal to `max(2, logical_actions) * 5,000 zatoshi`.
- **Consensus Atomicity:** A single transaction sighash commits to all spends, outputs, fees, and expiry height; nullifiers are globally single-use on-chain.

### What `zcash-paymaster` Enforces

- Forward-only 7-state PCZT lifecycle and post-`IOFinalized` structural immutability (`pkg/pczt/types.go`).
- Overflow-safe multi-asset balance validation and ZIP 317 fee checks (`pkg/pczt/validator.go`).
- Deterministic canonical binary sighash computation and cryptographic verification of all spend proofs, signatures, and `BindingSig` (`pkg/pczt/engine.go`).
- Two-way anti-fraud: server-side `StructuralEqual` snapshot checks against client tampering, and client-side `verifySponsoredPCZT` against rogue relayers.
- Anti-griefing signature ordering (client proves and signs first; relayer signs last and broadcasts).
- Concurrency-safe ZEC note leasing with deterministic TTL recovery and `leaseID` isolation (`internal/notepool`).
- Bounded memory for quotes/sessions, strict 1 MiB JSON decoding, and opaque `[]byte` cryptographic isolation across package boundaries.

### What Depends on the Relayer Operator

- **Liveness and Censorship:** A relayer may refuse to issue quotes, refuse to sponsor, or drop a `/submit` request. This can delay execution (bounded by the transaction `expiry_height`), but cannot steal client ZSA funds because the client verifies all actions before signing.
- **Pricing:** The ZSA/ZEC fee exchange rate (`--rate-num` / `--rate-den`) is chosen by the operator and disclosed upfront in `/api/v1/quote`.
- **Inventory Management:** Maintaining sufficient split shielded ZEC notes in `notepool` to serve concurrent traffic without `503 pool_exhausted`.
- **Network Metadata Hygiene:** Avoiding IP address logging on the HTTP endpoint unless clients connect over Tor or Nym.

### What Is Locally Simulated in This Prototype

- **ZSA v6 Activation:** ZIP 226/227 is not yet live on public Zcash testnet or mainnet; no live Zcash network RPC is called.
- **Cryptographic Backend (`MockEd25519Engine`):** Uses real `crypto/ed25519` spend authorization signatures, domain-separated SHA-256 action proofs, length-prefixed canonical binary sighash, and a verifiable 96-byte Ed25519 `BindingSig` behind `pczt.CryptoEngine`. It does not execute Halo 2 zk-SNARK proving, Orchard commitments, ZIP 244 digests, or RedPallas signatures.
- **Mempool & Nullifier Set:** `internal/mempool.Simulator` is an in-memory zero-trust transaction validator standing in for `zebrad` / `zcashd`.
- **Shielded Note Inventory:** `cmd/relayer` generates an ephemeral keypair and in-memory ZEC notes at startup.

### Data Visibility Matrix

| Data Element | On-Chain / Mempool (ZSA v6 Target) | Relayer (Current MVP) | Relayer (Production: Split-`rcv` + Tor/Nym) | Client |
|---|---|---|---|---|
| Client ZSA spending private key | Never exposed | Never exposed | Never exposed | Local only |
| Client ZSA spend nullifier | Public on-chain when spent | Visible in PCZT JSON | Visible in PCZT action | Visible |
| Recipient shielded address & ZSA amount | Shielded (encrypted note) | Visible in plaintext PCZT JSON (MVP limit) | Hidden (encrypted note; balance proven via split-`rcv` `bindingSig`) | Visible |
| Relayer ZSA fee output (address & amount) | Shielded (decryptable by relayer IVK) | Visible in PCZT JSON | Visible to relayer via Incoming Viewing Key (IVK) | Visible |
| Relayer ZEC fee spend & change output | Shielded (total ZEC fee public per ZIP 317) | Owned and visible | Owned and visible | Visible in ZEC actions (no relayer private key) |
| Client IP address & HTTP metadata | Not recorded on-chain | Visible to relayer HTTP server | Hidden when routed over Tor Onion Service or Nym mixnet | Local |

---

## 3. Known Limitations & Production Hardening

1. **ZSA (v6) Network Status:** Because ZIP 226/227 is not yet active on public Zcash testnet/mainnet, all end-to-end execution uses the local `mempool.Simulator`.
2. **Replacing `MockEd25519Engine` with `librustzcash`:** `pkg/pczt.CryptoEngine` exposes an opaque `[]byte` boundary with zero `crypto/ed25519` imports in `internal/*` or `cmd/*`. Production deployment requires implementing a CGo/FFI adapter wrapping the Rust `pczt` crate (Orchard + ZSA, Halo 2 proofs, ZIP 244 sighash, RedPallas signatures) behind `pczt.CryptoEngine`.
3. **Amount & Recipient Privacy Toward the Relayer:** In this prototype, the relayer inspects plaintext `Output.RecipientAddress` and `Output.Amount` in the PCZT JSON. Production hardening requires Orchard/ZSA encrypted outputs combined with additive value-commitment randomness (`rcv = rcv_client + rcv_relayer`) so the relayer verifies only its own ZSA fee output via its IVK and contributes its `rcv_relayer` share to `bindingSig` without observing the recipient or transfer amount.
4. **Transport Privacy:** The relayer serves plain HTTP (`net/http`). Production deployments should expose the relayer over a Tor Onion Service or Nym mixnet (and enforce TLS on any clearnet endpoint) to prevent IP-to-nullifier correlation.
5. **Durable State & Full-Node Connectivity:** `notepool.Pool`, `QuoteManager`, and `mempool.Simulator` store state in memory. Production operation requires ACID persistent storage for ZEC note leases/nullifiers, external key management (HSM/signer), and broadcast/sync integration with `zebrad` / `zcashd` and `lightwalletd`.
6. **Public Anti-Sybil Rate Limiting:** Bounded active quotes (`10,000`) and TTL leases prevent OOM and permanent pool lockup, but an unauthenticated public endpoint can still have its ZEC note inventory transiently saturated by repeated `/sponsor` requests. Production operators should gate `/api/v1/quote` and `/api/v1/sponsor` with per-peer rate limits, anonymous proof-of-work, or Privacy Pass tokens.
