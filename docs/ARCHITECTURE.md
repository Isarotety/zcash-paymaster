# Architecture — Zcash Private Paymaster (Gasless ZSA)

## 1. Overview & Motivation

Zcash Shielded Assets (**ZIP 226 / ZIP 227**) enable private, protocol-native tokens on Zcash, while **ZIP 317** mandates that every transaction pay a network fee in native **ZEC** proportional to its logical action count (`max(2, actions) × 5,000 zatoshi`).

This creates a classic onboarding barrier: a user who receives a private ZSA (such as shielded `USDC`) with `0 ZEC` cannot spend it without first acquiring native `ZEC` through a centralized exchange (often requiring KYC) or a faucet.

**Zcash Private Paymaster** solves this natively at the transaction-construction layer using **ZIP 374 (Partially Constructed Zcash Transactions — PCZT)** — requiring **zero smart contracts** and **zero protocol changes** beyond ZSA and PCZT:

- The **Client** holds only ZSA (`0 ZEC`) and constructs a PCZT that spends its ZSA note, pays the recipient, and pays a small ZSA fee to the relayer.
- The **Relayer** validates the quote and ZSA balance, reserves a shielded ZEC note from its `notepool`, appends the ZEC spend and ZEC change output, and executes the `IOFinalizer` role to freeze all inputs/outputs and compute a single canonical `sighash`.
- The **Client** independently verifies that all of its original ZSA actions were preserved byte-for-byte (defending against a rogue relayer), then executes `Prover` + `Signer` **first** (Anti-Griefing).
- The **Relayer** verifies the client's proof and signature against the frozen snapshot, co-signs its ZEC spend, executes `Combiner` (`BindingSig`) and `Extractor` (`FinalTransaction`), broadcasts to the zero-trust `mempool`, and atomically commits the ZEC spend + returns the ZEC change note to the pool.

---

## 2. Repository Structure

```text
zcash-paymaster/
├── go.mod                          # Go 1.22+, zero external dependencies
├── Makefile                        # build, vet, test, run-relayer, demo, clean
├── README.md                       # Project overview, Quick Start, invariants
├── SECURITY.md                     # Threat model, trust boundaries, data visibility
├── LICENSE                         # MIT License
├── docs/
│   ├── ARCHITECTURE.md             # Protocol design, roles, invariants, boundaries
│   └── SUBMISSION.md               # Ready-to-paste hackathon submission copy
├── assets/
│   ├── demo.gif                    # Animated terminal demo embedded in README
│   └── hackathon_demo.mp4          # Full 1280x720 pitch + live terminal video
├── pkg/pczt/
│   ├── types.go                    # ZIP 374 PCZT model, 7 roles, strict state machine
│   ├── validator.go                # ZIP 317 fee calculation & overflow-safe balance checks
│   └── engine.go                   # CryptoEngine interface (opaque []byte) + MockEd25519Engine
├── internal/
│   ├── notepool/
│   │   └── pool.go                 # Concurrency-safe ZEC note pool with TTL leases & best-fit
│   ├── mempool/
│   │   └── simulator.go            # Zero-trust transaction validator & global nullifier set
│   └── relayer/
│       ├── quotes.go               # One-time ZIP 317 quotes, 128-bit ceiling rate math, TTL eviction
│       ├── service.go              # /quote, /sponsor, /submit orchestration & session snapshots
│       └── handler.go              # net/http API with strict JSON decoding & sanitized errors
└── cmd/
    ├── relayer/main.go             # Composition root, slog middleware, timeouts, graceful shutdown
    └── client/main.go              # CLI wallet, rogue-relayer defense, transfer & tamper demos
```

---

## 3. ZIP 374 Role Lifecycle & State Machine

Every `PCZT` strictly progresses through 7 immutable-forward states gated by the 7 ZIP 374 roles in `pkg/pczt/types.go`:

```text
StateCreated ──(Constructor)──▶ StateConstructing ──(IOFinalizer)──▶ StateIOFinalized
                                                                            │
                                                                   (Prover + Signer)
                                                                            ▼
StateExtracted ◀──(Extractor)── StateCombined ◀──(Combiner)── StateFullySigned ◀──(Prover + Signer)── StatePartiallySigned
```

- **Pre-finalization (`StateCreated`, `StateConstructing`):** Actions may be appended via `AddAction`; witness data (`Proof`, `Signature`, `Sighash`, `BindingSig`) is strictly forbidden (`ErrUnexpectedWitness`).
- **IO Freeze (`StateIOFinalized` and later):** Inputs, outputs, and fees are immutable (`ErrIOAlreadyFinalized`). `FinalizeIO(fee, engine)` computes the canonical 32-byte `Sighash` atomically on a candidate copy with strong exception safety.
- **Anti-Griefing Co-Signing (`StatePartiallySigned` → `StateFullySigned`):** Client signs its ZSA spend first; relayer validates every client proof/signature before signing its ZEC spend.
- **Combination & Extraction (`StateCombined` → `StateExtracted`):** `Combiner` attaches the 96-byte Ed25519 `BindingSig`; `Extractor` produces a canonical binary `FinalTransaction` with deterministic `TxID`.

---

## 4. HTTP Protocol Flow

1. **`GET /api/v1/quote?asset=USDC&actions=3`**
   - Computes worst-case final action count (`client_actions + 2` for relayer ZEC spend + ZEC change output) and ZIP 317 minimum fee: `max(2, total_actions) × 5,000 zatoshi`.
   - Converts `zec_fee` to required ZSA payment using overflow-safe 128-bit ceiling arithmetic (`math/bits.Mul64` + `bits.Div64`).
   - Returns one-time `quote_id`, `relayer_address`, `required_zsa_amount`, `zec_fee`, and `expires_at`.

2. **`POST /api/v1/sponsor`**
   - Client sends `quote_id` and `PCZT` in `StateConstructing` (e.g., Spend `100 USDC`, Output `99.85 USDC` to recipient, Output `0.15 USDC` to relayer).
   - Relayer atomically claims `quote_id` (two-phase `inFlight` → `used` lock), verifies ZSA balance == `0`, verifies payment to `relayer_address >= required_zsa_amount`, rejects any client-supplied native ZEC actions or relayer pubkeys, reserves a ZEC note in `notepool` (`best-fit`, TTL `leaseID`), injects ZEC spend + optional ZEC change output, runs `FinalizeIO`, saves an immutable session snapshot, and returns the `StateIOFinalized` PCZT.

3. **`POST /api/v1/submit`**
   - Client verifies `verifySponsoredPCZT` (rogue-relayer defense), generates spend proof and signature over `Sighash`, and submits the `StatePartiallySigned` PCZT.
   - Relayer acquires a single-flight session lock, verifies TTL, checks `snapshot.StructuralEqual(incoming)`, independently recomputes `ComputeSighash(incoming)` (never trusting the JSON `sighash` field), verifies all client proofs & signatures, co-signs its own ZEC spend, builds `BindingSig`, extracts `FinalTransaction`, submits to `mempool.Simulator`, and calls `notepool.CommitSpend(leaseID, changeNote)` **only after** mempool acceptance.
   - On any validation error or mempool rejection prior to commit, the relayer immediately calls `notepool.Release(leaseID)` and cleans up the session.

4. **`GET /health`**
   - Returns `status`, `pool` (`available_count`, `reserved_count`, `spent_count`, `available_balance`, `reserved_balance`), and `mempool_tx_count`.

---

## 5. Six Security & Engineering Invariants

1. **Sighash Atomicity & Anti-Fraud:** Canonical binary `ComputeSighash` with domain separation tag (`ZCASH-PAYMASTER-SIGHASH-V1`) and explicit `uint32` length-prefixing for all variable-length fields (no `json.Marshal`). Mutating even 1 bit of any `Spend`, `Output`, `Fee`, or `ExpiryHeight` breaks proof, signature, and `BindingSig` verification. Client-side `verifySponsoredPCZT` equally protects users against a rogue relayer mutating ZSA outputs during `/sponsor`.
2. **Signature Ordering (Anti-Griefing):** The client **always** proves and signs first; the relayer signs last and broadcasts the final transaction itself only after verifying all client spend authorizations.
3. **Note Pool & Memory Protection:** Unfinished `/sponsor` sessions automatically release their ZEC note back to the pool upon TTL expiry. Lease tokens (`leaseID`) prevent waking/stale clients from releasing or spending notes re-leased to other clients (`ErrLeaseExpired`). Two concurrent requests can never receive the same note. Expired quotes and sessions are evicted into O(1) bounded ring buffers (`boundedIDRing`) with an active quote cap (`429 too_many_quotes`).
4. **Multi-Asset Balance & ZIP 317 Enforcement:** Overflow-safe summation (`math/bits.Add64`, `bits.Sub64`, `bits.Mul64`) guarantees `sum(Spends) == sum(Outputs)` for every `AssetID != ZEC`, and `sum(ZEC Spends) - sum(ZEC Outputs) == fee >= CalculateZIP317Fee(actions)`. Enforced independently by both the relayer and the zero-trust `mempool.Simulator`.
5. **Cryptographic Boundary Isolation:** All packages outside `pkg/pczt` interact with cryptography exclusively through the `pczt.CryptoEngine` interface using opaque `[]byte` slices (zero `crypto/ed25519` imports in `internal/*` or `cmd/*`, zero concrete key types exported in `pkg/pczt`, zero private keys logged, zero raw internal errors leaked in HTTP responses).
6. **Engineering Hygiene:** Zero third-party Go dependencies (`go.mod` uses the Go standard library only), clean `go vet ./...`, race-free `go test -race -count=1 ./...` (495+ test cases), zero `time.Sleep` in tests (deterministic injectable clocks), and Go fuzz coverage (~900k executions, 0 panics).

---

## 6. Cryptography Boundary & Production Path

The MVP implements `pczt.CryptoEngine` via `MockEd25519Engine` (real Ed25519 signatures, SHA-256 domain-separated action proofs, deterministic canonical binary serialization, and a verifiable 96-byte Ed25519 `BindingSig` committing to sighash, sorted asset balances, and witnesses).

Because all higher-level components (`internal/notepool`, `internal/mempool`, `internal/relayer`, `cmd/*`) depend strictly on `pczt.CryptoEngine` and opaque `[]byte`:

1. **Drop-in `librustzcash` FFI / CGo Backend:** Replace `MockEd25519Engine` with a CGo/FFI adapter wrapping the official Rust `pczt` crate (Orchard / ZSA ZIP 226/227, Halo 2 proofs, ZIP 244 sighash, RedPallas signatures) with zero changes to relayer, mempool, or note pool business logic.
2. **Additive / Threshold `BindingSig`:** Split value-commitment randomness (`rcv = rcv_client + rcv_relayer`) so the relayer can verify its own fee output via its incoming viewing key without learning the client's recipient amount.
3. **Network-Layer Privacy & Persistence:** Route client HTTP traffic over Tor Onion Services or Nym mixnet to hide IP metadata, persist note pool leases in a transactional database, and connect `mempool` submission to `zebrad`/`zcashd` + `lightwalletd`.
