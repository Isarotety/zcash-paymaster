# Zcash Private Paymaster — Gasless ZSA Transfers via ZIP 374 (PCZT)

Protocol-level **Private Paymaster** for **gasless Zcash Shielded Asset (ZSA)** transfers built on **ZIP 374 (PCZT)**, **ZIP 226/227**, and **ZIP 317** — requiring **no smart contracts** and **no CEX/KYC onboarding** to acquire native `ZEC` for gas. A user holding only private `USDC` (`0 ZEC`) and a relayer co-construct a single atomic shielded transaction where the user pays a small ZSA fee to the relayer and the relayer funds the native ZEC network fee.

![Go 1.22+](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/External%20Deps-0%20(stdlib%20only)-22C55E)
![Race-Free Tests](https://img.shields.io/badge/Tests-495%2B%20race--free%20PASS-22C55E)
![Fuzz Tested](https://img.shields.io/badge/Fuzz-~900k%20execs%20%7C%200%20panics-F4B728)
![ZIP 374 PCZT](https://img.shields.io/badge/Protocol-ZIP%20374%20%7C%20ZIP%20226%2F227%20%7C%20ZIP%20317-F4B728)
![License MIT](https://img.shields.io/badge/License-MIT-blue)

- **Zero external Go dependencies** (`go list -m all` → Go stdlib only)
- **495+ race-free tests** across all 6 packages (`go test -race -count=1 ./...`) & **~900k fuzz executions** (0 panics)
- **Full 7-role ZIP 374 PCZT lifecycle** (`Creator` → `Constructor` → `IOFinalizer` → `Prover` → `Signer` → `Combiner` → `Extractor`)
- **Accurate ZIP 317 fee calculation** (`max(2, total_actions) × 5,000 zatoshi`) accounting for relayer-added actions
- **Two-way Anti-Fraud:** Relayer defends against tampered client PCZTs (`400 tampered_pczt`), and Client defends against a **Rogue Relayer** (`verifySponsoredPCZT`) before ever signing

![Gasless ZSA Paymaster Demo](assets/demo.gif)

---

## Quick Start (5 Seconds)

Requires Go 1.22+, `make`, and `curl`.

```bash
# Run the self-contained E2E demo:
# builds binaries, starts relayer on 127.0.0.1:18080, runs a full gasless USDC
# transfer + adversarial tamper-demo, and shuts down cleanly via SIGTERM.
make demo
```

Other targets:

```bash
make test         # Run full test suite with race detector (go test -race -count=1 ./...)
make vet          # Run static analysis (go vet ./...)
make build        # Build bin/relayer and bin/client
make run-relayer  # Start relayer server on :8080 (override with RELAYER_ADDR=:9090)
make clean        # Remove compiled bin/ artifacts
```

### Verified CLI Flags

**Relayer (`cmd/relayer/main.go`)** — supports both CLI flags and `RELAYER_*` environment variables (CLI flags override env):

```bash
./bin/relayer \
  --addr 127.0.0.1:8080 \
  --notes 5 \
  --note-amount 100000 \
  --quote-ttl 60s \
  --lease-ttl 30s \
  --rate-num 6 \
  --rate-den 1 \
  --relayer-address zs1relayerpaymaster000000000000000000000000 \
  --log-level info
```

Supported environment variables: `RELAYER_ADDR`, `RELAYER_NOTE_COUNT`, `RELAYER_NOTE_AMOUNT`, `RELAYER_QUOTE_TTL`, `RELAYER_LEASE_TTL`, `RELAYER_RATE_NUM`, `RELAYER_RATE_DEN`, `RELAYER_ADDRESS`, `RELAYER_LOG_LEVEL`.

**Client (`cmd/client/main.go`)** — modes `transfer`, `tamper-demo`, `full-demo`:

```bash
# Gasless ZSA transfer only (100.000000 USDC with 0 ZEC)
./bin/client --relayer http://127.0.0.1:8080 --asset USDC --amount 100000000 \
  --recipient zs1recipient000000000000000000000000000000 --mode transfer --timeout 10s

# Adversarial fee-tampering demo only (verifies HTTP 400 tampered_pczt + instant lease release)
./bin/client --relayer http://127.0.0.1:8080 --mode tamper-demo

# Both transfer and tamper-demo sequentially (default)
./bin/client --relayer http://127.0.0.1:8080 --mode full-demo
```

---

## Architecture & Protocol Flow

```mermaid
sequenceDiagram
    autonumber
    participant C as Client (0 ZEC, 100 USDC)
    participant R as Relayer HTTP API
    participant P as ZEC NotePool (TTL Leases)
    participant M as Zero-Trust Mempool

    C->>R: GET /api/v1/quote?asset=USDC&actions=3
    R-->>C: 200 OK {quote_id, zec_fee=25000, zsa_fee=150000, expires_at}

    Note over C: Creator + Constructor:<br/>Spend 100 USDC -> 99.85 Recipient + 0.15 Relayer
    C->>R: POST /api/v1/sponsor {quote_id, pczt (Constructing)}
    R->>P: Reserve(minAmount=25000, ttl=30s)
    P-->>R: (ZEC Note 100000, leaseID)
    Note over R: Verify ZSA==0 & payment >= 150000,<br/>inject ZEC spend + 75000 ZEC change,<br/>IOFinalizer -> freeze IO & compute Sighash
    R-->>C: 200 OK {pczt (StateIOFinalized)}

    Note over C: Rogue-Relayer Defense (verifySponsoredPCZT):<br/>verify client actions byte-for-byte, ZEC-only relayer actions,<br/>ZIP 317 balance & canonical Sighash.<br/>Prover + Signer (CLIENT SIGNS FIRST)
    C->>R: POST /api/v1/submit {pczt (StatePartiallySigned)}
    Note over R: Verify StructuralEqual + recompute Sighash,<br/>verify client Proof & Signature,<br/>sign ZEC spend -> Combiner (BindingSig) -> Extractor
    R->>M: Submit(FinalTransaction)
    Note over M: Re-verify TxID, Sighash, ZIP 317 balances,<br/>all Proofs, Signatures, BindingSig & nullifiers
    M-->>R: Accepted (nullifiers recorded)
    R->>P: CommitSpend(leaseID, changeNote=75000)
    P-->>R: Original note spent, 75000 change available
    R-->>C: 200 OK {tx_id, transaction}
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the complete module layout, state transition rules, and API error semantics.

---

## Six Verified Security Invariants

| # | Invariant | Enforcement & Verification |
|---|-----------|----------------------------|
| **1** | **Sighash Atomicity & Two-Way Anti-Fraud** | Canonical binary `ComputeSighash` with domain separation tag (`ZCASH-PAYMASTER-SIGHASH-V1`) and explicit `uint32` length-prefixing (no `json.Marshal`). Any 1-bit structural mutation breaks `VerifyProof`, `VerifySignature`, and 96-byte Ed25519 `VerifyBindingSig`. Client-side `verifySponsoredPCZT` blocks **Rogue Relayer** substitution before signing (8/8 attack variants rejected with 0 `/submit` calls). |
| **2** | **Signature Ordering (Anti-Griefing)** | Client **always** proves and signs first (`StatePartiallySigned`). Relayer verifies all client proofs & signatures before signing its ZEC spend or broadcasting. Unsigned or forged submissions are rejected (`400 client_not_signed` / `400 invalid_client_auth`) and immediately release the ZEC lease. |
| **3** | **Note Pool, Lease Tokens & Bounded Memory** | `notepool.Pool` issues unique `leaseID` tokens with best-fit selection and deterministic TTL expiration (`WithClock`, zero `time.Sleep` in tests). Stale/waking clients receive `ErrLeaseExpired` (`410`) without disturbing re-leased notes. Quotes & sessions evict into O(1) bounded ring buffers (`boundedIDRing`) with active quote cap (`429 too_many_quotes`). **48-goroutine E2E Chaos Audit** verified exact ZEC conservation: `1,200,000 == 550,000 (available) + 650,000 (mempool fees)` and `reserved_count == 0`. |
| **4** | **Multi-Asset Balance & ZIP 317 Consensus** | Overflow-safe `math/bits.Add64`/`Sub64`/`Mul64` (`ErrAmountOverflow`) enforces `sum(Spends) == sum(Outputs)` for every `AssetID != ZEC` and `sum(ZEC Spends) - sum(ZEC Outputs) == fee >= CalculateZIP317Fee(actions)`. Quotes price `clientActions + 2` worst-case actions using 128-bit ceiling arithmetic; zero-trust `mempool.Simulator` independently re-validates every transaction and tracks global nullifiers (`409 double_spend`). |
| **5** | **Cryptographic Boundary Isolation** | Zero `crypto/ed25519` imports anywhere in `internal/*` or `cmd/*`; zero concrete key types exported in `pkg/pczt` (`[]byte` only). Private keys are never logged in `log/slog`, and HTTP handlers return curated static messages without leaking raw internal error strings (`0` occurrences of `err.Error()` in `handler.go`). |
| **6** | **Engineering Hygiene** | Zero external Go dependencies (`go.mod` stdlib only), `make vet` passes with 0 warnings, `go test -race -count=1 ./...` passes **495+ test cases** with 0 races (`76.9%–97.1%` statement coverage across all 6 packages), and ~900k Go fuzz executions complete with 0 panics. |

---

## Cryptography Boundary & Path to Production

**Transparent MVP Scope:** This prototype implements `pczt.CryptoEngine` with `MockEd25519Engine` (`pkg/pczt/engine.go`), using real `crypto/ed25519` spend authorization signatures, domain-separated SHA-256 action proofs, canonical binary `ComputeSighash`, and an independently verifiable 96-byte Ed25519 `BindingSig` committing to sighash, sorted asset balances, and witnesses. No verification function is stubbed.

**Drop-in Upgrade Path for Zcash v6 (ZSA Activation):**
Because `internal/relayer`, `internal/notepool`, `internal/mempool`, and `cmd/*` interact with cryptography strictly through `pczt.CryptoEngine` and opaque `[]byte` slices:

1. **Swap `MockEd25519Engine` for `librustzcash` (`pczt` crate) via CGo/FFI:** Plug in real Orchard + ZSA (ZIP 226/227) Halo 2 proofs, ZIP 244 sighash, and RedPallas spend-auth signatures without modifying a single line of relayer, mempool, or note pool business logic.
2. **Additive / Threshold `BindingSig` for Amount Privacy:** Split value-commitment randomness (`rcv = rcv_client + rcv_relayer`) so the relayer verifies only its own ZSA fee output via its incoming viewing key without learning the client's recipient transfer amount.
3. **Transport Anonymity & Node Integration:** Route client requests over Tor Onion Services or Nym mixnet to hide IP metadata, back `notepool` with transactional storage, and wire transaction broadcast to `zebrad`/`zcashd` + `lightwalletd`.

---

## License

MIT — see [LICENSE](LICENSE).
