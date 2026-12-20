# zcash-paymaster

`zcash-paymaster` is a protocol-level Private Paymaster for gasless Zcash Shielded Asset (ZSA) transfers built on [ZIP 374 (PCZT)](https://zips.z.cash/zip-0374), [ZIP 226](https://zips.z.cash/zip-0226) / [ZIP 227](https://zips.z.cash/zip-0227), and [ZIP 317](https://zips.z.cash/zip-0317). A user holding only private ZSA (`0 ZEC`) and a relayer co-construct one atomic shielded transaction in which the user pays the relayer a fee in ZSA while the relayer supplies native ZEC for the network fee, without smart contracts or centralized exchange onboarding.

![Gasless ZSA Paymaster Demo](assets/demo.gif)

---

## 1. Project & Team

- **Project Name:** `zcash-paymaster` (Zcash Private Paymaster)
- **Event & Category:** Zcash Build Weekend 2026 — **Category VI — Developer Tools & Infrastructure**
- **Target Audience:** Zcash wallet developers, ZSA issuers/integrators, and users who receive shielded ZSA tokens with `0 ZEC` and need to transact without acquiring native ZEC through a KYC exchange.
- **License:** MIT — see [LICENSE](LICENSE).

| Team Member | Role |
|---|---|
| `[Author Name / GitHub Handle]` | Protocol design, Go implementation, security testing, documentation |

*(Private contact details are submitted separately via the official form; no personal phone numbers or email addresses are stored in this repository.)*

---

## 2. Problem & Solution

### Problem

Under [ZIP 226](https://zips.z.cash/zip-0226) / [ZIP 227](https://zips.z.cash/zip-0227), users can hold private Zcash Shielded Assets (such as shielded `USDC`), while [ZIP 317](https://zips.z.cash/zip-0317) requires every transaction to pay a network fee in native `ZEC` proportional to logical action count (`max(2, actions) * 5,000 zatoshi`). A wallet holding `100 USDC` and `0 ZEC` cannot spend its balance without first obtaining native ZEC from an exchange or faucet.

### What Works Now

- Pure Go (`Go 1.22+`, zero external dependencies) implementation across 6 packages (`pkg/pczt`, `internal/notepool`, `internal/mempool`, `internal/relayer`, `cmd/relayer`, `cmd/client`).
- 7-role [ZIP 374](https://zips.z.cash/zip-0374) PCZT state machine (`Creator` through `Extractor`) with post-`IOFinalized` structural immutability.
- Overflow-safe multi-asset balance enforcement and [ZIP 317](https://zips.z.cash/zip-0317) fee calculation (`128-bit` ceiling quote pricing).
- Concurrency-safe ZEC note pool with best-fit selection, random `leaseID` tokens, deterministic TTL expiry, and atomic `CommitSpend`.
- Two-way anti-fraud: server-side structural snapshot validation against client tampering (`400 tampered_pczt` + immediate lease release) and client-side `verifySponsoredPCZT` rejecting 8/8 Rogue Relayer substitution attacks before signing.
- End-to-end CLI demonstration (`make demo`) executing both a gasless `USDC` transfer (`0 ZEC` client spend) and a live adversarial tamper rejection over HTTP.

### How It Works

```mermaid
sequenceDiagram
    participant C as Client (0 ZEC, 100 USDC)
    participant R as Relayer HTTP API
    participant P as NotePool (ZEC)
    participant M as Mempool Simulator

    C->>R: GET /api/v1/quote?asset=USDC&actions=3
    R-->>C: {quote_id, zec_fee: 25000, required_zsa_amount: 150000}

    C->>R: POST /api/v1/sponsor {quote_id, pczt (Constructing)}
    R->>P: Reserve(min=25000, ttl=30s)
    P-->>R: (note=100000, leaseID)
    R-->>C: {pczt (IOFinalized, +ZEC spend, +75000 change, sighash)}

    Note over C: verifySponsoredPCZT (client actions intact, ZEC-only additions)<br/>Prover + Signer (client signs first)
    C->>R: POST /api/v1/submit {pczt (PartiallySigned)}
    Note over R: StructuralEqual + recompute sighash + verify client auth<br/>Relayer signs ZEC spend + BindingSig + ExtractTransaction
    R->>M: Submit(FinalTransaction)
    M-->>R: Accepted (nullifiers recorded)
    R->>P: CommitSpend(leaseID, change=75000)
    R-->>C: {tx_id, transaction}
```

Full package architecture, state transitions, and HTTP error codes are documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## 3. Quick Start (Installation & Running)

### Prerequisites & Dependencies

- **Environment:** Linux or macOS with `Go 1.22+`, `make`, and `curl`.
- **External Dependencies:** `0` third-party Go modules (`go.mod` uses the Go standard library only). No API keys, seed phrases, or external services are required; `cmd/relayer` generates an ephemeral keypair and in-memory ZEC note pool at startup.

### Commands

```bash
# Build binaries, start relayer on 127.0.0.1:18080, run gasless USDC transfer
# + adversarial tamper demo, and shut down cleanly via SIGTERM.
make demo
```

Other Makefile targets:

```bash
make build        # Compile bin/relayer and bin/client
make vet          # Run go vet ./...
make test         # Run go test -race -count=1 ./...
make run-relayer  # Run relayer on :8080 (override via RELAYER_ADDR)
make clean        # Remove bin/
```

### Configuration & CLI Flags

**Relayer** (`cmd/relayer/main.go` — CLI flags override `RELAYER_*` environment variables):

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--addr` | `RELAYER_ADDR` | `:8080` | HTTP listen address |
| `--notes` | `RELAYER_NOTE_COUNT` | `5` | Initial ZEC fee notes in pool |
| `--note-amount` | `RELAYER_NOTE_AMOUNT` | `100000` | Amount per initial ZEC note (zatoshi) |
| `--quote-ttl` | `RELAYER_QUOTE_TTL` | `60s` | One-time quote validity duration |
| `--lease-ttl` | `RELAYER_LEASE_TTL` | `30s` | ZEC note reservation lease duration |
| `--rate-num` | `RELAYER_RATE_NUM` | `6` | ZSA/ZEC exchange rate numerator |
| `--rate-den` | `RELAYER_RATE_DEN` | `1` | ZSA/ZEC exchange rate denominator |
| `--relayer-address` | `RELAYER_ADDRESS` | `zs1relayerpaymaster000000000000000000000000` | Relayer shielded address |
| `--log-level` | `RELAYER_LOG_LEVEL` | `info` | Structured log level (`debug`, `info`, `warn`, `error`) |

Example manual run:

```bash
./bin/relayer --addr 127.0.0.1:8080 --notes 5 --note-amount 100000 --log-level info
```

**Client** (`cmd/client/main.go`):

| Flag | Default | Description |
|---|---|---|
| `--relayer` | `http://127.0.0.1:8080` | Relayer HTTP(S) base URL |
| `--asset` | `USDC` | ZSA asset ID used to pay the fee (`USDC`, `ZSA-USDC`) |
| `--amount` | `100000000` | Total client ZSA spend amount in base units (`100.000000 USDC`) |
| `--recipient` | `zs1recipient000000000000000000000000000000` | Recipient shielded address |
| `--mode` | `full-demo` | Execution mode: `transfer`, `tamper-demo`, or `full-demo` |
| `--timeout` | `10s` | HTTP request timeout |

```bash
./bin/client --relayer http://127.0.0.1:8080 --mode transfer
./bin/client --relayer http://127.0.0.1:8080 --mode tamper-demo
./bin/client --relayer http://127.0.0.1:8080 --mode full-demo
```

---

## 4. Zcash Integration & Privacy Boundary

- **Network Used:** **Local simulation.** ZSA v6 ([ZIP 226](https://zips.z.cash/zip-0226) / [ZIP 227](https://zips.z.cash/zip-0227)) is not yet active on public Zcash testnet or mainnet.
- **Protocols Used:** [ZIP 374](https://zips.z.cash/zip-0374) (PCZT role lifecycle), [ZIP 226](https://zips.z.cash/zip-0226) / [ZIP 227](https://zips.z.cash/zip-0227) (multi-asset shielded transfers), [ZIP 317](https://zips.z.cash/zip-0317) (proportional fee calculation).

### Separation of Guarantees

- **Zcash Protocol Design:** Defines multi-party PCZT role separation, per-asset zero-sum shielded balances, ZIP 317 fee rules, single-use nullifiers, and atomic transaction sighash binding.
- **Application (`zcash-paymaster`):** Enforces the 7-state PCZT machine, overflow-safe balance and fee validation, canonical binary sighash computation, client-signs-first ordering, server-side `StructuralEqual` checks, client-side `verifySponsoredPCZT`, TTL lease isolation, bounded memory rings, and `[]byte` cryptographic boundary isolation.
- **Relayer Operator Assumptions:** Availability/liveness (relayer can refuse to sponsor or drop `/submit`, but cannot steal ZSA funds), ZSA/ZEC exchange-rate pricing, ZEC note pool liquidity, and non-logging of client IP metadata.
- **Locally Simulated Components:** ZSA v6 consensus execution (`internal/mempool.Simulator`), in-memory ZEC note inventory (`internal/notepool`), and `MockEd25519Engine` standing in for Orchard/Halo 2 proving behind `pczt.CryptoEngine`.

### What Remains Private & Who Sees What

- **Private to Client:** Client ZSA spending private key never leaves the client process.
- **Visible to Relayer (Current MVP):** Client ZSA spend nullifier, recipient address, transfer amount, and relayer ZSA fee output (transmitted in plaintext PCZT JSON), plus client IP address over HTTP.
- **Target Production Visibility:** With Orchard/ZSA encrypted outputs, split-`rcv` additive `bindingSig`, and Tor/Nym transport, the relayer observes only its own ZSA fee output (via its Incoming Viewing Key) and the transaction structure, without learning the recipient address, transfer amount, or client IP.

See [SECURITY.md](SECURITY.md) for the full Threat Model and Data Visibility Matrix.

---

## 5. Security & Verification

Full threat analysis and trust boundaries are documented in [SECURITY.md](SECURITY.md).

### Verification Commands

```bash
# Static analysis
make vet

# Full race-detector test suite
make test

# Fuzzing (JSON/structure parsing + canonical sighash determinism)
go test -fuzz=FuzzPCZTJSONAndValidateStructure -fuzztime=3s ./pkg/pczt
go test -fuzz=FuzzSighashCanonicalDeterminism -fuzztime=3s ./pkg/pczt

# End-to-end live HTTP demonstration (transfer + adversarial tamper)
make demo
```

### Expected Results (Observed)

- `make vet`: Exits `0` with zero warnings.
- `make test`: `495` race-free tests pass across all 6 packages (`76.9%–97.1%` statement coverage).
- Fuzzing: `~900k` executions across `FuzzPCZTJSONAndValidateStructure` and `FuzzSighashCanonicalDeterminism` with `0` panics and `0` determinism failures.
- Chaos E2E (`TestE2EChaosMixedTrafficAndZECConservation`): 48 concurrent goroutines running mixed honest, tampering, replay, griefing, and double-spend traffic confirm exact ZEC conservation (`1,200,000 == 550,000 + 650,000` zatoshi and `reserved_count == 0`).
- Rogue Relayer Defense (`TestClientDefendsAgainstRogueRelayer`): `8/8` rogue relayer attacks rejected client-side before `/submit` is called.
- Live Demo (`make demo`): Completes gasless `100 USDC` transfer (`0 ZEC` client spend, relayer pool balance drops by exact `25,000 zatoshi` ZIP 317 fee, change returned), then confirms tampered PCZT rejection (`HTTP 400 tampered_pczt`) with immediate ZEC lease restoration.

---

## 6. Cryptography Scope & Limitations

- **Active Cryptographic Engine (`MockEd25519Engine`):** Located in `pkg/pczt/engine.go`, implementing `pczt.CryptoEngine` over opaque `[]byte` slices. It uses real `crypto/ed25519` spend authorization signatures, domain-separated SHA-256 action proofs, length-prefixed canonical binary `ComputeSighash` (`ZCASH-PAYMASTER-SIGHASH-V1`), and an independently verifiable 96-byte Ed25519 `BindingSig` committing to sighash, sorted asset balances, and witnesses. No verification method is stubbed.
- **Not Yet Integrated (`librustzcash`):** `MockEd25519Engine` does not generate Halo 2 zk-SNARK proofs, Orchard note commitments, ZIP 244 sighashes, or RedPallas signatures. Because zero `crypto/ed25519` imports exist in `internal/*` or `cmd/*`, replacing it with a CGo/FFI adapter around the Rust `pczt` crate (`librustzcash`) requires changes only behind `pczt.CryptoEngine`.
- **Incomplete Features & Known Limitations:**
  - Local simulation only (no `zebrad`/`zcashd` or `lightwalletd` RPC integration; ZSA v6 is not yet live on public testnet/mainnet).
  - Plaintext recipient and transfer amount visibility to the relayer in MVP JSON until split-`rcv` additive `bindingSig` is implemented.
  - Plain HTTP transport without Tor Onion Service or Nym mixnet wrapping.
  - In-memory note pool, quote store, and mempool simulator (state resets on restart; production requires ACID persistence and public anti-Sybil rate limiting).

---

## 7. Existing Work & AI Disclosure

- **Prior Work:** None. All code, tests, and documentation were written during Zcash Build Weekend 2026.
- **Third-Party Code & Libraries:** None beyond the Go 1.22+ standard library (`go.mod` has `0` external dependencies).
- **AI Assistance Disclosure:** AI coding tools assisted with implementation, code review, documentation drafting, and adversarial test authoring. All protocol design, invariants, and code paths were reviewed and verified by the author via `go vet`, `go test -race`, Go fuzzing, and live `make demo` execution.

---

## 8. Submitted Version & Demo

- **Repository URL:** `https://github.com/<OWNER>/zcash-paymaster`
- **Submitted Version:** Identified by the exact 40-character commit hash (`git rev-parse HEAD`) submitted via `https://buildz.cash/submit`.
- **Demo Video:** Recorded in [assets/hackathon_demo.mp4](assets/hackathon_demo.mp4) (`<= 3` minutes) and posted to `https://t.me/zcashkz/595` (exact Telegram message link provided in the submission form).
- **Application URL:** Not applicable — `zcash-paymaster` is a local developer infrastructure prototype (HTTP relayer daemon + CLI wallet) rather than a hosted web application.
